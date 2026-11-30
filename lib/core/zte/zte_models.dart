import 'dart:convert';

/// Errors that are safe to show in the UI.
///
/// Messages never include POST bodies, password fields or router HTML: those
/// can contain credentials or session tokens.
class ZteException implements Exception {
  const ZteException(this.message, {this.statusCode});

  final String message;
  final int? statusCode;

  @override
  String toString() => message;
}

/// A log-safe label for a failure.
///
/// ZTE messages are deliberately token-free; all other exceptions contribute
/// only their type name so logcat never receives credentials or router bodies.
String zteFailureLabel(Object error) =>
    error is ZteException ? error.message : error.runtimeType.toString();

/// Parsed `<ajax_response_xml_root>` payload.
class AjaxResponse {
  const AjaxResponse({
    this.meta = const <String, String>{},
    this.error = const <String, String>{},
    this.groups = const <String, List<Map<String, String>>>{},
  });

  final Map<String, String> meta;
  final Map<String, String> error;
  final Map<String, List<Map<String, String>>> groups;

  bool get ok {
    final id = error['IF_ERRORID'];
    return id == null || id.isEmpty || id == '0' || id == 'SUCC';
  }

  String? get errorMessage {
    final message = error['IF_ERRORSTR'];
    if (message == null || message.isEmpty || message == 'SUCC') return null;
    return message;
  }

  List<Map<String, String>> rows(String group) => groups[group] ?? const [];

  /// All rows in every group, useful for compact read-only tables.
  List<Map<String, String>> get allRows => [
    for (final rows in groups.values) ...rows,
  ];
}

class ZteBackup {
  const ZteBackup({
    required this.name,
    required this.path,
    required this.size,
    required this.modifiedAt,
    this.sha256 = '',
    this.xmlPath = '',
  });

  final String name;
  final String path;
  final int size;
  final DateTime modifiedAt;
  final String sha256;
  final String xmlPath;

  String get sizeLabel {
    if (size < 1024) return '$size B';
    if (size < 1024 * 1024) return '${(size / 1024).toStringAsFixed(1)} KB';
    return '${(size / (1024 * 1024)).toStringAsFixed(1)} MB';
  }
}

class ConfigTable {
  const ConfigTable({
    required this.table,
    required this.rowCount,
    required this.fields,
    required this.sample,
  });

  final String table;
  final int rowCount;
  final List<String> fields;
  final List<Map<String, String>> sample;
}

class ConfigFeature {
  const ConfigFeature({required this.name, required this.tables});

  final String name;
  final List<ConfigTable> tables;
}

class ConfigSummary {
  const ConfigSummary({
    required this.file,
    required this.tableCount,
    required this.features,
  });

  final String file;
  final int tableCount;
  final List<ConfigFeature> features;
}

class ActionResult {
  const ActionResult({
    required this.ok,
    required this.response,
    required this.backup,
  });

  final bool ok;
  final AjaxResponse response;
  final ZteBackup? backup;

  String? get errorMessage => response.errorMessage;
}

class ZteAuditEntry {
  const ZteAuditEntry({
    required this.at,
    required this.action,
    this.page = '',
    this.tag = '',
    this.change = '',
    this.fieldNames = const <String>[],
    this.backupFile = '',
    this.result = '',
  });

  final DateTime at;
  final String action;
  final String page;
  final String tag;
  final String change;
  final List<String> fieldNames;
  final String backupFile;
  final String result;

  Map<String, Object?> toJson() => <String, Object?>{
    'at': at.toIso8601String(),
    'action': action,
    'page': page,
    'tag': tag,
    'change': change,
    'fieldNames': fieldNames,
    'backup': backupFile,
    'result': result,
  };

  factory ZteAuditEntry.fromJson(Map<String, Object?> json) {
    final fieldNames = json['fieldNames'];
    return ZteAuditEntry(
      at: DateTime.tryParse('${json['at'] ?? ''}') ?? DateTime.now(),
      action: '${json['action'] ?? ''}',
      page: '${json['page'] ?? ''}',
      tag: '${json['tag'] ?? ''}',
      change: '${json['change'] ?? ''}',
      fieldNames: fieldNames is List
          ? fieldNames.map((value) => '$value').toList()
          : const <String>[],
      backupFile: '${json['backup'] ?? ''}',
      result: '${json['result'] ?? ''}',
    );
  }

  static List<ZteAuditEntry> decodeLines(Iterable<String> lines) {
    final entries = <ZteAuditEntry>[];
    for (final line in lines) {
      if (line.trim().isEmpty) continue;
      try {
        entries.add(
          ZteAuditEntry.fromJson(json.decode(line) as Map<String, Object?>),
        );
      } on Object {
        // A truncated final line must not hide the rest of the audit log.
      }
    }
    return entries;
  }
}
