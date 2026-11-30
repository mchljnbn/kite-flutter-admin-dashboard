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

final RegExp _loginChallengeElement = RegExp(
  r'<(?:root|ajax_response_xml_root)>(.*?)</(?:root|ajax_response_xml_root)>',
  dotAll: true,
);

/// Extracts the login challenge from either router response shape.
///
/// Current F670L firmware returns `<ajax_response_xml_root>`; older bridge
/// notes used `<root>`. Returns null when neither form carries a value.
String? parseLoginChallenge(String raw) {
  final match = _loginChallengeElement.firstMatch(raw);
  if (match == null) return null;
  final value = htmlUnescape(match.group(1) ?? '').trim();
  return value.isEmpty ? null : value;
}

/// Detects both XML and JSON login failure responses without exposing text.
bool isZteLoginFailure(String raw) {
  final errorId = RegExp(r'IF_ERRORID>\s*(-?\d+)').firstMatch(raw)?.group(1);
  if (errorId != null && errorId != '0') return true;

  final jsonError = RegExp(
    r'"lockingTime"\s*:\s*(-?\d+)|"loginErrMsg"\s*:\s*"([^"]+)"',
  ).firstMatch(raw);
  final lockingTime = int.tryParse(jsonError?.group(1) ?? '');
  if (lockingTime != null && lockingTime < 0) return true;
  if ((jsonError?.group(2) ?? '').trim().isNotEmpty) return true;

  return raw.toLowerCase().contains('login failed');
}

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
