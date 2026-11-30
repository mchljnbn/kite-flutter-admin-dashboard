import 'dart:convert';
import 'dart:math';

import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;
import 'package:pointycastle/export.dart';
import 'package:xml/xml.dart';

import 'zte_config.dart';
import 'zte_crypto.dart';
import 'zte_http.dart';
import 'zte_models.dart';

const _baseUrl = 'https://192.168.1.1';
const _loginEntry = '/?_type=loginData&_tag=login_entry';
const _loginToken = '/?_type=loginData&_tag=login_token';

final RegExp _safeTag = RegExp(r'^[A-Za-z0-9_.-]+$');
final RegExp _sessionExpired = RegExp(
  r'has expired|-1452',
  caseSensitive: false,
);

/// A session-scoped client for one ZTE dashboard login.
///
/// It never logs passwords, POST bodies or raw router HTML.
class ZteClient {
  ZteClient._({
    required this.username,
    required this.password,
    required http.Client httpClient,
    required RSAPublicKey key,
  }) : _http = httpClient,
       _publicKey = key;

  final String username;
  final String password;

  final http.Client _http;
  final RSAPublicKey _publicKey;
  final Map<String, String> _cookies = <String, String>{};

  String _postToken = '';
  bool _loggedIn = false;

  static Future<ZteClient> create({
    required String username,
    required String password,
  }) async {
    final certificatePem = await rootBundle.loadString(
      'assets/router_cert.pem',
    );
    final publicKeyPem = await rootBundle.loadString('assets/zte_pub.pem');
    return ZteClient._(
      username: username,
      password: password,
      httpClient: createZteHttpClient(
        certificatePem: utf8.encode(certificatePem),
        certificateDer: decodePemDer(certificatePem),
      ),
      key: parseRsaPublicKey(publicKeyPem),
    );
  }

  bool get isLoggedIn => _loggedIn;

  Future<void> close() async => _http.close();

  Uri _queryUri({
    required String type,
    required String tag,
    Map<String, String> extra = const <String, String>{},
  }) {
    if (!_safeTag.hasMatch(tag)) {
      throw const ZteException('Invalid router menu tag.');
    }
    return Uri.parse(_baseUrl).replace(
      path: '/',
      queryParameters: <String, String>{'_type': type, '_tag': tag, ...extra},
    );
  }

  void _storeCookies(Map<String, String> headers) {
    final raw = headers['set-cookie'];
    if (raw == null || raw.isEmpty) return;
    for (final cookie in raw.split(RegExp(r',(?=\s*[^;,=]+\s*=)'))) {
      final pair = cookie.split(';').first.trim();
      final separator = pair.indexOf('=');
      if (separator < 1) continue;
      final name = pair.substring(0, separator).trim();
      final value = pair.substring(separator + 1).trim();
      if (RegExp(
        r'(^|;)\s*Max-Age\s*=\s*0',
        caseSensitive: false,
      ).hasMatch(cookie)) {
        _cookies.remove(name);
      } else if (value.isNotEmpty) {
        _cookies[name] = value;
      }
    }
  }

  String get _cookieHeader {
    final names = _cookies.keys.toList()..sort();
    return [for (final name in names) '$name=${_cookies[name]}'].join('; ');
  }

  Future<({Uint8List bytes, Map<String, String> headers})> _request(
    Uri uri, {
    String method = 'GET',
    Uint8List? body,
    Map<String, String> headers = const <String, String>{},
    Duration timeout = const Duration(seconds: 25),
  }) async {
    final request = http.Request(method, uri)
      ..headers.addAll(<String, String>{
        'Referer': '$_baseUrl/',
        'User-Agent': 'ZteCompanion/1.0',
        if (_cookies.isNotEmpty) 'Cookie': _cookieHeader,
        ...headers,
      });
    if (body != null) request.bodyBytes = body;

    final response = await _http.send(request).timeout(timeout);
    _storeCookies(response.headers);
    final bytes = await response.stream.toBytes();
    if (response.statusCode >= 400) {
      throw ZteException(
        'Router returned HTTP ${response.statusCode}.',
        statusCode: response.statusCode,
      );
    }
    return (bytes: bytes, headers: response.headers);
  }

  String _text(Uint8List bytes) => utf8.decode(bytes, allowMalformed: true);

  Future<void> login() async {
    _loggedIn = false;
    _postToken = '';
    _cookies.clear();

    final entry = _text(
      (await _request(Uri.parse(_baseUrl + _loginEntry))).bytes,
    );
    final session = RegExp(r'"sess_token"\s*:\s*"([^"]+)"')
        .firstMatch(entry)
        ?.group(1);
    if (session == null || session.isEmpty) {
      throw const ZteException(
        'Could not read the router session token. Check the bundled certificate.',
      );
    }

    final challengeRaw = _text(
      (await _request(Uri.parse(_baseUrl + _loginToken))).bytes,
    );
    final challengeMatch = RegExp(
      r'<root>(.*?)</root>',
      dotAll: true,
    ).firstMatch(challengeRaw);
    final challenge = htmlUnescape(challengeMatch?.group(1) ?? '').trim();
    if (challenge.isEmpty) {
      throw const ZteException('Could not read the router login challenge.');
    }
    _postToken = challenge;

    final body = Uri(
      queryParameters: <String, String>{
        'action': 'login',
        'Password': sha256Hex('$password$challenge'),
        'Username': username,
        '_sessionTOKEN': session,
      },
    ).query;
    final response = await _request(
      Uri.parse(_baseUrl + _loginEntry),
      method: 'POST',
      body: utf8.encode(body),
      headers: <String, String>{
        'X-Requested-With': 'XMLHttpRequest',
        'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
      },
    );
    final text = _text(response.bytes);
    final errorId = RegExp(r'IF_ERRORID>\s*(-?\d+)').firstMatch(text)?.group(1);
    if ((errorId != null && errorId != '0') ||
        text.toLowerCase().contains('login failed')) {
      _postToken = '';
      throw const ZteException(
        'Router rejected the saved credentials. Check the username and password in setup.',
      );
    }
    _loggedIn = true;
  }

  Future<void> ensureLogin() async {
    if (!_loggedIn) await login();
  }

  Future<String> menuView(String page) async {
    await ensureLogin();
    final uri = _queryUri(
      type: 'menuView',
      tag: page,
      extra: const <String, String>{'Menu3Location': '0'},
    );
    return _text((await _request(uri)).bytes);
  }

  bool _isExpired(String text) =>
      _sessionExpired.hasMatch(text) || text.contains("'-1452'");

  Future<AjaxResponse> menuData(
    String tag, {
    Map<String, String> extra = const <String, String>{},
  }) async {
    for (var attempt = 0; attempt < 2; attempt++) {
      await ensureLogin();
      final uri = _queryUri(type: 'menuData', tag: tag, extra: extra);
      final pageUri = _queryUri(
        type: 'menuView',
        tag: tag,
        extra: const <String, String>{'Menu3Location': '0'},
      );
      final response = await _request(
        uri,
        headers: <String, String>{
          'X-Requested-With': 'XMLHttpRequest',
          'Referer': pageUri.toString(),
        },
      );
      final text = _text(response.bytes);
      if (_isExpired(text)) {
        _loggedIn = false;
        continue;
      }
      return parseAjaxResponse(text);
    }
    throw const ZteException(
      'Router session expired. Open setup to sign in again.',
    );
  }

  Future<String> formAction(String page, String tag) async {
    final html = await menuView(page);
    final match = RegExp(
      r'<span class="form-action">(.*?)</span>',
      dotAll: true,
      caseSensitive: false,
    ).firstMatch(html);
    final action = match == null
        ? '/?_type=menuData&_tag=$tag'
        : htmlUnescape(match.group(1)!.trim());
    final uri = Uri.tryParse(action);
    if (uri == null || (uri.hasScheme && uri.host != '192.168.1.1')) {
      return '/?_type=menuData&_tag=$tag';
    }
    return action;
  }

  Future<AjaxResponse> postForm({
    required String page,
    required String tag,
    required Map<String, String> fields,
    String action = 'Apply',
  }) async {
    await ensureLogin();
    if (!_safeTag.hasMatch(page) || !_safeTag.hasMatch(tag)) {
      throw const ZteException('Invalid router page or menu tag.');
    }
    if (!RegExp(r'^[A-Za-z]+$').hasMatch(action)) {
      throw const ZteException('Invalid router action.');
    }

    final data = await menuData(tag);
    final encodedNames = (data.meta['encode'] ?? '')
        .split(',')
        .map((value) => value.trim())
        .where((value) => value.isNotEmpty)
        .toList();
    final values = <String, String>{...fields};

    final encodedKeys = <String>{};
    for (final name in encodedNames) {
      for (final key in values.keys) {
        if (key == name || key.startsWith(name)) {
          encodedKeys.add(key);
          break;
        }
      }
    }
    if (encodedKeys.isNotEmpty) {
      final keys = randomKeyIv();
      for (final key in encodedKeys) {
        var value = values[key] ?? '';
        if (key.startsWith('Password') &&
            (value.trim().isEmpty || value.contains('\t'))) {
          value = password;
        }
        if (key.startsWith('UserName') &&
            (value.trim().isEmpty || value.contains('\t'))) {
          value = username;
        }
        values[key] = aesEncryptText(value, keys.key, keys.iv);
      }
      values['encode'] = base64.encode(
        rsaPkcs1Encrypt(_publicKey, utf8.encode('${keys.key}+${keys.iv}')),
      );
    }

    final ordered = <String, String>{'IF_ACTION': action, ...values};
    ordered['_sessionTOKEN'] = _postToken;
    final body = Uri(queryParameters: ordered).query;
    final check = base64.encode(
      rsaPkcs1Encrypt(_publicKey, utf8.encode(sha256Hex(body))),
    );
    final pageUri = _queryUri(
      type: 'menuView',
      tag: page,
      extra: const <String, String>{'Menu3Location': '0'},
    );
    final response = await _request(
      Uri.parse(_baseUrl + await formAction(page, tag)),
      method: 'POST',
      body: utf8.encode(body),
      headers: <String, String>{
        'X-Requested-With': 'XMLHttpRequest',
        'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
        'Check': check,
        'Referer': pageUri.toString(),
      },
      timeout: const Duration(seconds: 40),
    );
    return parseAjaxResponse(_text(response.bytes));
  }

  Future<Uint8List> downloadConfig() async {
    await ensureLogin();
    final html = await menuView('usrCfgMgr');
    final match = RegExp(
      r'id="TOKEN_DOWNLOAD"[^>]*value="([^"]*)"',
      caseSensitive: false,
    ).firstMatch(html);
    final downloadToken = htmlUnescape(match?.group(1) ?? '').trim().isEmpty
        ? _postToken
        : htmlUnescape(match!.group(1)!).trim();

    final allowUri = Uri.parse(
      '$_baseUrl/?_type=menuData&_tag=updownload_prevent_ctl.lua'
      '&sessToken=${Uri.encodeComponent(downloadToken)}',
    );
    final allow = await _request(
      allowUri,
      headers: <String, String>{
        'X-Requested-With': 'XMLHttpRequest',
        'Referer': '$_baseUrl/?_type=menuView&_tag=usrCfgMgr&Menu3Location=0',
      },
    );
    final allowResponse = parseAjaxResponse(_text(allow.bytes));
    if (!allowResponse.ok) {
      throw const ZteException('Router refused backup permission.');
    }

    final boundary = '----ZteCompanion${_randomHex(16)}';
    final parts = <String>[
      '--$boundary\r\n'
          'Content-Disposition: form-data; name="config"\r\n\r\n\r\n',
      '--$boundary\r\n'
          'Content-Disposition: form-data; name="TOKEN_DOWNLOAD"\r\n\r\n'
          '$downloadToken\r\n',
      '--$boundary--\r\n',
    ];
    final response = await _request(
      Uri.parse('$_baseUrl/?_type=menuData&_tag=do_download_usercfg.lua'),
      method: 'POST',
      body: utf8.encode(parts.join()),
      headers: <String, String>{
        'X-Requested-With': 'XMLHttpRequest',
        'Content-Type': 'multipart/form-data; boundary=$boundary',
        'Referer': '$_baseUrl/?_type=menuView&_tag=usrCfgMgr&Menu3Location=0',
      },
      timeout: const Duration(seconds: 60),
    );
    if (response.bytes.length < 16 ||
        response.bytes.sublist(0, 16).join(',') != configMagic.join(',')) {
      throw const ZteException('Router returned an unexpected backup file.');
    }
    return response.bytes;
  }
}

String _randomHex(int length) {
  final random = Random.secure();
  return List.generate(
    length,
    (_) => random.nextInt(256).toRadixString(16).padLeft(2, '0'),
  ).join();
}

String htmlUnescape(String text) => text.replaceAllMapped(
  RegExp(r'&(?:#(\d+)|#x([0-9A-Fa-f]+)|amp|lt|gt|quot|apos|nbsp|#39);'),
  (match) {
    final decimal = match.group(1);
    final hex = match.group(2);
    if (decimal != null) return String.fromCharCode(int.parse(decimal));
    if (hex != null) return String.fromCharCode(int.parse(hex, radix: 16));
    return switch (match.group(0)) {
      '&amp;' => '&',
      '&lt;' => '<',
      '&gt;' => '>',
      '&quot;' => '"',
      '&apos;' => "'",
      '&#39;' => "'",
      '&nbsp;' => ' ',
      _ => match.group(0)!,
    };
  },
);

AjaxResponse parseAjaxResponse(String text) {
  try {
    final root = XmlDocument.parse(text).rootElement;
    final meta = <String, String>{};
    final error = <String, String>{};
    final groups = <String, List<Map<String, String>>>{};

    for (final child in root.childElements) {
      final tag = child.name.local;
      if (tag.startsWith('IF_ERROR')) {
        error[tag] = child.innerText.trim();
      } else if (tag == 'Instance') {
        groups.putIfAbsent('_root', () => []).add(_instanceRow(child));
      } else {
        final instances = child.childElements
            .where((element) => element.name.local == 'Instance')
            .toList();
        if (instances.isNotEmpty) {
          groups[tag] = sanitizeRows([
            for (final instance in instances) _instanceRow(instance),
          ]);
        } else {
          meta[tag] = child.innerText.trim();
        }
      }
    }
    return AjaxResponse(meta: meta, error: error, groups: groups);
  } on FormatException {
    throw const ZteException('Router returned an unexpected response.');
  }
}

Map<String, String> _instanceRow(XmlElement instance) {
  final children = instance.childElements.toList();
  final row = <String, String>{};
  for (var i = 0; i + 1 < children.length; i += 2) {
    if (children[i].name.local == 'ParaName') {
      row[children[i].innerText.trim()] = children[i + 1].innerText.trim();
    }
  }
  return row;
}
