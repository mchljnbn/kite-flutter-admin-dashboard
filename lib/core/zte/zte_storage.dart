import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:path_provider/path_provider.dart';

import 'zte_config.dart';
import 'zte_crypto.dart';
import 'zte_models.dart';

/// Private on-device storage for backups, decrypted config and audit entries.
class ZteStorage {
  const ZteStorage({
    this.serial = 'ZTEGD4A8F45A',
    this.mac = 'F4:2D:06:CA:3B:A2',
  });

  final String serial;
  final String mac;

  Future<Directory> _directory([String child = '']) async {
    final documents = await getApplicationDocumentsDirectory();
    final path = child.isEmpty
        ? '${documents.path}/zte-companion'
        : '${documents.path}/zte-companion/$child';
    final directory = Directory(path);
    if (!await directory.exists()) {
      await directory.create(recursive: true);
    }
    return directory;
  }

  static String _stamp(DateTime now) {
    String two(int value) => value.toString().padLeft(2, '0');
    return '${now.year}${two(now.month)}${two(now.day)}-'
        '${two(now.hour)}${two(now.minute)}${two(now.second)}';
  }

  /// Saves a downloaded backup and its decrypted XML side by side.
  Future<ZteBackup> saveBackup(Uint8List bytes) async {
    final directory = await _directory('backups');
    final stamp = _stamp(DateTime.now());
    final file = File('${directory.path}/config-app-backup-$stamp.bin');
    final xmlFile = File('${directory.path}/config-app-backup-$stamp.xml');
    final temporary = File('${file.path}.part');

    await temporary.writeAsBytes(bytes, flush: true);
    await temporary.rename(file.path);
    final decrypted = decryptConfig(bytes, serial: serial, mac: mac);
    await xmlFile.writeAsBytes(decrypted, flush: true);

    return ZteBackup(
      name: file.uri.pathSegments.last,
      path: file.path,
      xmlPath: xmlFile.path,
      size: bytes.length,
      modifiedAt: file.statSync().modified,
      sha256: sha256.convert(bytes).toString(),
    );
  }

  Future<List<ZteBackup>> listBackups() async {
    final directory = await _directory('backups');
    final files = <File>[];
    await for (final entity in directory.list()) {
      if (entity is File && entity.path.endsWith('.bin')) files.add(entity);
    }
    files.sort(
      (a, b) => b.statSync().modified.compareTo(a.statSync().modified),
    );

    return [
      for (final file in files)
        ZteBackup(
          name: file.uri.pathSegments.last,
          path: file.path,
          xmlPath: file.path.replaceFirst(RegExp(r'\.bin$'), '.xml'),
          size: file.statSync().size,
          modifiedAt: file.statSync().modified,
        ),
    ];
  }

  Future<File?> latestConfig() async {
    final directory = await _directory('backups');
    final files = <File>[];
    await for (final entity in directory.list()) {
      if (entity is File && entity.path.endsWith('.xml')) files.add(entity);
    }
    if (files.isEmpty) return null;
    files.sort(
      (a, b) => b.statSync().modified.compareTo(a.statSync().modified),
    );
    return files.first;
  }

  Future<ConfigSummary?> configSummary() async {
    final file = await latestConfig();
    if (file == null) return null;
    final summary = summarizeConfigBytes(await file.readAsBytes());
    return ConfigSummary(
      file: file.uri.pathSegments.last,
      tableCount: summary.tableCount,
      features: summary.features,
    );
  }

  Future<List<Map<String, String>>> configTable(String name) async {
    if (!RegExp(r'^[A-Za-z0-9_.-]+$').hasMatch(name)) {
      throw const ZteException('Invalid config table name.');
    }
    final file = await latestConfig();
    if (file == null) return const [];
    return configTableRows(await file.readAsBytes(), name);
  }

  Future<void> audit(ZteAuditEntry entry) async {
    final directory = await _directory();
    final file = File('${directory.path}/audit.jsonl');
    await file.writeAsString(
      '${jsonEncode(entry.toJson())}\n',
      mode: FileMode.append,
    );
  }

  Future<List<ZteAuditEntry>> readAudit() async {
    final directory = await _directory();
    final file = File('${directory.path}/audit.jsonl');
    if (!await file.exists()) return const [];
    return ZteAuditEntry.decodeLines(await file.readAsLines());
  }
}
