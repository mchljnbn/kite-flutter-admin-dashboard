import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:crypto/crypto.dart';
import 'package:pointycastle/export.dart';

import 'zte_models.dart';

const _ivString = r'ZTE%FN$GponNJ025';
const configMagic = <int>[
  0x99,
  0x99,
  0x99,
  0x99,
  0x44,
  0x44,
  0x44,
  0x44,
  0x55,
  0x55,
  0x55,
  0x55,
  0xaa,
  0xaa,
  0xaa,
  0xaa,
];

String sha256Hex(String value) => sha256.convert(utf8.encode(value)).toString();

/// Decodes a PEM body into DER bytes.
Uint8List decodePemDer(String pem) {
  final body = pem
      .replaceAll(RegExp(r'-----BEGIN [^-]+-----'), '')
      .replaceAll(RegExp(r'-----END [^-]+-----'), '')
      .replaceAll(RegExp(r'\s'), '');
  if (body.isEmpty) {
    throw const ZteException('The bundled router certificate is empty.');
  }
  try {
    return Uint8List.fromList(base64.decode(body));
  } on FormatException {
    throw const ZteException(
      'The bundled router certificate is not valid PEM.',
    );
  }
}

class _Tlv {
  const _Tlv({
    required this.tag,
    required this.start,
    required this.length,
    required this.end,
  });

  final int tag;
  final int start;
  final int length;
  final int end;
}

_Tlv _readTlv(Uint8List bytes, int offset) {
  if (offset + 2 > bytes.length) {
    throw const ZteException('The bundled router key is truncated.');
  }
  final tag = bytes[offset];
  var cursor = offset + 1;
  var length = bytes[cursor++];
  if ((length & 0x80) != 0) {
    final count = length & 0x7f;
    if (count == 0 || count > 4 || cursor + count > bytes.length) {
      throw const ZteException('The bundled router key has an invalid length.');
    }
    length = 0;
    for (var i = 0; i < count; i++) {
      length = (length << 8) | bytes[cursor++];
    }
  }
  final end = cursor + length;
  if (end > bytes.length) {
    throw const ZteException('The bundled router key is truncated.');
  }
  return _Tlv(tag: tag, start: cursor, length: length, end: end);
}

BigInt _readInteger(Uint8List bytes, _Tlv tlv) {
  var start = tlv.start;
  var end = tlv.end;
  while (start < end && bytes[start] == 0) {
    start++;
  }
  if (start == end) return BigInt.zero;
  final hex = bytes
      .sublist(start, end)
      .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
      .join();
  return BigInt.parse(hex, radix: 16);
}

/// Parses a SubjectPublicKeyInfo PEM without pulling in an ASN.1 package.
RSAPublicKey parseRsaPublicKey(String pem) {
  final der = decodePemDer(pem);
  final outer = _readTlv(der, 0);
  if (outer.tag != 0x30) {
    throw const ZteException('Router key is not an ASN.1 SEQUENCE.');
  }
  final algorithm = _readTlv(der, outer.start);
  if (algorithm.tag != 0x30) {
    throw const ZteException('Router key has an unexpected algorithm field.');
  }
  final bitString = _readTlv(der, algorithm.end);
  if (bitString.tag != 0x03 || bitString.length < 2) {
    throw const ZteException('Router key has no public-key bit string.');
  }
  if (der[bitString.start] != 0) {
    throw const ZteException('Router key bit string has unused bits.');
  }
  final keySequence = _readTlv(der, bitString.start + 1);
  if (keySequence.tag != 0x30) {
    throw const ZteException('Router key has an invalid RSA structure.');
  }
  final modulus = _readTlv(der, keySequence.start);
  final exponent = _readTlv(der, modulus.end);
  if (modulus.tag != 0x02 || exponent.tag != 0x02) {
    throw const ZteException('Router key has invalid RSA integers.');
  }
  return RSAPublicKey(_readInteger(der, modulus), _readInteger(der, exponent));
}

Uint8List rsaPkcs1Encrypt(RSAPublicKey key, Uint8List data) {
  final cipher = PKCS1Encoding(RSAEngine())
    ..init(true, PublicKeyParameter<RSAPublicKey>(key));
  return cipher.process(data);
}

/// ZTE's dashboard uses AES-256-CBC with explicit zero padding.
String aesEncryptText(String plain, String keyString, String ivString) {
  // The dashboard passes the SHA-256 hex digests to OpenSSL's -K/-iv, which
  // parses them as hexadecimal bytes. PointyCastle needs those raw bytes.
  final key = Uint8List.fromList(sha256.convert(utf8.encode(keyString)).bytes);
  final iv = Uint8List.fromList(
    sha256.convert(utf8.encode(ivString)).bytes.sublist(0, 16),
  );
  final raw = utf8.encode(plain);
  final padded = Uint8List((raw.length + 15) ~/ 16 * 16);
  padded.setAll(0, raw);

  final cipher = CBCBlockCipher(AESEngine())
    ..init(true, ParametersWithIV(KeyParameter(key), iv));
  final encrypted = Uint8List(padded.length);
  for (var offset = 0; offset < padded.length; offset += 16) {
    cipher.processBlock(padded, offset, encrypted, offset);
  }
  return base64.encode(encrypted);
}

({String key, String iv}) randomKeyIv() {
  final random = Random.secure();
  String digits() =>
      random.nextInt(10000000000000000).toString().padLeft(16, '0');
  return (key: digits(), iv: digits());
}

int _u32(Uint8List bytes, int offset) {
  if (offset + 4 > bytes.length) {
    throw const ZteException('Backup payload is truncated.');
  }
  return (bytes[offset] << 24) |
      (bytes[offset + 1] << 16) |
      (bytes[offset + 2] << 8) |
      bytes[offset + 3];
}

bool _hasMagic(Uint8List bytes) {
  if (bytes.length < configMagic.length) return false;
  for (var i = 0; i < configMagic.length; i++) {
    if (bytes[i] != configMagic[i]) return false;
  }
  return true;
}

/// Decrypts a ZTE `config.bin` into the XML inside it.
Uint8List decryptConfig(
  Uint8List backup, {
  required String serial,
  required String mac,
}) {
  if (!_hasMagic(backup)) {
    throw const ZteException('The backup does not look like a ZTE config.bin.');
  }

  // 16-byte magic + 112-byte header + checksum/version/type fields.
  const ciphertextOffset = 217;
  final ciphertext = backup.sublist(ciphertextOffset);
  final blockLength = ciphertext.length ~/ 16 * 16;
  if (blockLength == 0) {
    throw const ZteException('The backup contains no encrypted payload.');
  }

  final reversedMac = mac.toLowerCase().split(':').reversed.join();
  final key = Uint8List.fromList(
    sha256.convert(utf8.encode('${serial.substring(4)}$reversedMac')).bytes,
  );
  final iv = Uint8List.fromList(
    sha256.convert(utf8.encode(_ivString)).bytes.sublist(0, 16),
  );
  final cipher = CBCBlockCipher(AESEngine())
    ..init(false, ParametersWithIV(KeyParameter(key), iv));
  final inner = Uint8List(blockLength);
  for (var offset = 0; offset < blockLength; offset += 16) {
    cipher.processBlock(ciphertext, offset, inner, offset);
  }

  final total = _u32(inner, 8);
  final output = BytesBuilder(copy: false);
  var position = 60;
  while (output.length < total) {
    final compressedLength = _u32(inner, position + 4);
    position += 12;
    if (position + compressedLength > inner.length) {
      throw const ZteException('Backup payload is truncated.');
    }
    final inflated = const ZLibDecoder().decodeBytes(
      inner.sublist(position, position + compressedLength),
    );
    output.add(inflated);
    position += compressedLength;
  }
  final bytes = output.takeBytes();
  if (bytes.length < total) {
    throw const ZteException('Backup payload is shorter than expected.');
  }
  return Uint8List.fromList(bytes.sublist(0, total));
}
