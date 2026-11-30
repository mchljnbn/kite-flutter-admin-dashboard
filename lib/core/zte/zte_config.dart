import 'dart:convert';

import 'package:xml/xml.dart';

import 'zte_models.dart';

final RegExp _sensitive = RegExp(
  r'(password|passwd|pwd|passphrase|pre.?shared|psk|secret|token|credential|'
  r'private|session|keyword|seed|auth|key|'
  r'(^|_)user(name)?($|_)|account|serial|(^|_)sn($|_)|'
  r'mac|chaddr|bssid|dmac|linklocal)',
  caseSensitive: false,
);

/// True for field names that may carry a secret or device identifier.
bool isSensitiveField(String key) => _sensitive.hasMatch(key);

/// Redacts any field that could carry a secret or device identifier.
String redactValue(String key, Object? value, {int limit = 240}) {
  if (value == null) return '';
  final text = value.toString();
  if (isSensitiveField(key) && text.isNotEmpty) return '••••••';
  if (text.length > limit) return '${text.substring(0, limit)}…';
  return text;
}

List<Map<String, String>> sanitizeRows(Iterable<Map<String, String>> rows) => [
  for (final row in rows)
    {
      for (final entry in row.entries)
        entry.key: redactValue(entry.key, entry.value),
    },
];

/// Parses a `menuData` response into redacted rows and metadata.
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
        groups.putIfAbsent('_root', () => []).add(_ajaxInstanceRow(child));
      } else {
        final instances = child.childElements
            .where((element) => element.name.local == 'Instance')
            .toList();
        if (instances.isNotEmpty) {
          groups[tag] = sanitizeRows([
            for (final instance in instances) _ajaxInstanceRow(instance),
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

Map<String, String> _ajaxInstanceRow(XmlElement instance) {
  final children = instance.childElements.toList();
  final row = <String, String>{};
  for (var i = 0; i + 1 < children.length; i += 2) {
    if (children[i].name.local == 'ParaName') {
      row[children[i].innerText.trim()] = children[i + 1].innerText.trim();
    }
  }
  return row;
}

const List<(List<String>, String)> _tableFeatures = [
  (['voip', 'devpots', 'voipvp'], 'VoIP / Telephony'),
  (['guestwifi'], 'Guest Wi-Fi'),
  (['wlan', 'wifi', 'multiap', 'aclcfg', 'ssidbackup'], 'Wi-Fi'),
  (['natptmapping', 'natpt', 'nat'], 'Port Forwarding / NAT'),
  (['fwpm', 'fw', 'portcontrol', 'portredirect', 'upnp'], 'Firewall / NAT'),
  (['dhcp4', 'dhcpscomm', 'landhcp'], 'DHCPv4 / LAN'),
  (
    ['dhcp6', 'addr6', 'prefix', 'ipv6', '6rd', 'ndifset', 'nd', 'rais', 'ra'],
    'IPv6',
  ),
  (['dns'], 'DNS'),
  (['gpon', 'optical', 'tcont', 'omci'], 'PON / Optical'),
  (
    [
      'tr069',
      'mgtserver',
      'paraminfo',
      'paramattr',
      'scheduleinform',
      'cmdparaminfo',
      'ddns',
    ],
    'TR-069 / ISP Management',
  ),
  (
    [
      'devinfo',
      'userif',
      'devauthinfo',
      'acwebaccess',
      'telnetcfg',
      'ftpserver',
      'ftpuser',
      'samba',
      'usb',
      'upgrade',
      'portbinding',
      'srmcfg',
      'timepolicy',
      'fwpurl',
      'thtfwportsc',
    ],
    'Management / Admin',
  ),
  (
    [
      'sntp',
      'timesyn',
      'log',
      'hlt',
      'cpu',
      'ffe',
      'wdinfo',
      'multiwd',
      'dms',
      'dss',
      'downloaddiag',
      'uploaddiag',
      'downloadlist',
      'uploadlist',
      'pingdiag',
      'udpechosdiag',
      'supporteddatamodel',
    ],
    'System / Time / Logs',
  ),
  (['igmp', 'mld', 'multicast'], 'Multicast'),
  (['qos'], 'QoS'),
  (
    [
      'eth',
      'brport',
      'brgrp',
      'bridge',
      'lan',
      'loop',
      'portlocate',
      'falsifydefend',
      'banport',
      'hostname',
      'macfilter',
    ],
    'Ethernet / LAN',
  ),
  (
    [
      'wan',
      'ppp',
      'ipinterface',
      'ipglobal',
      'ipv4',
      'router',
      'route',
      'prong',
      'proute',
      'prip',
      'rip',
      'dslite',
      'l2tp',
      'multiuplink',
      'relation',
      'wwan',
    ],
    'WAN / PPPoE / Routing',
  ),
];

String featureForTable(String name) {
  final lowered = name.toLowerCase();
  for (final (prefixes, feature) in _tableFeatures) {
    if (prefixes.any(lowered.startsWith)) return feature;
  }
  return 'Other';
}

Map<String, String> _dmRow(XmlElement row) => {
  for (final child in row.childElements)
    if (child.name.local == 'DM')
      (child.getAttribute('name') ?? ''): (child.getAttribute('val') ?? ''),
};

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

List<Map<String, String>> _tableRows(XmlElement table) => sanitizeRows([
  for (final child in table.childElements)
    if (child.name.local == 'Row' || child.name.local == 'Instance')
      child.name.local == 'Row' ? _dmRow(child) : _instanceRow(child),
]);

XmlDocument _parse(List<int> bytes) => XmlDocument.parse(utf8.decode(bytes));

ConfigSummary summarizeConfigBytes(List<int> bytes) {
  final document = _parse(bytes);
  final tables = document.findAllElements('Tbl').toList();
  final grouped = <String, List<ConfigTable>>{};

  for (final table in tables) {
    final name = table.getAttribute('name') ?? '';
    final rows = _tableRows(table);
    final fields = <String>{for (final row in rows) ...row.keys}.toList()
      ..sort();
    grouped
        .putIfAbsent(featureForTable(name), () => [])
        .add(
          ConfigTable(
            table: name,
            rowCount: rows.length,
            fields: fields,
            sample: rows.take(1).toList(),
          ),
        );
  }

  final features =
      grouped.entries
          .map((entry) => ConfigFeature(name: entry.key, tables: entry.value))
          .toList()
        ..sort((a, b) => a.name.compareTo(b.name));
  return ConfigSummary(
    file: 'decrypted config',
    tableCount: tables.length,
    features: features,
  );
}

List<Map<String, String>> configTableRows(List<int> bytes, String name) {
  for (final table in _parse(bytes).findAllElements('Tbl')) {
    if (table.getAttribute('name') == name) return _tableRows(table);
  }
  return const [];
}

String _protocol(String value) => switch (value.toUpperCase()) {
  '0' => 'TCP',
  '1' => 'UDP',
  '2' => 'BOTH',
  _ => value.toUpperCase(),
};

String _range(String start, String end) => start.isEmpty
    ? end
    : start == end
    ? start
    : '$start-$end';

Map<String, String> _natRules(List<Map<String, String>> rows) => {
  for (final row in rows)
    (row['Alias'] ?? ''): [
      redactValue('Enable', row['Enable']),
      _protocol(row['Protocol'] ?? ''),
      _range(row['ExternPort'] ?? '', row['ExternPortEndRange'] ?? ''),
      _range(row['InternalPort'] ?? '', row['InternalPortEndRange'] ?? ''),
      row['InternalClient'] ?? '',
    ].join('|'),
};

Map<String, String> _firewallRules(List<Map<String, String>> rows) => {
  for (final row in rows)
    (row['Name'] ?? ''): [
      redactValue('Enable', row['Enable']),
      _protocol(row['Protocol'] ?? ''),
      _range(row['MinExtPort'] ?? '', row['MaxExtPort'] ?? ''),
      _range(row['MinIntPort'] ?? '', row['MaxIntPort'] ?? ''),
      row['InternalHost'] ?? '',
    ].join('|'),
};

/// The live dashboard can show NAT rules that no longer match the firewall
/// table. Surface that before a user edits forwarding rules.
String? portForwardWarning(
  List<Map<String, String>> natRows,
  List<Map<String, String>> firewallRows,
) {
  final nat = _natRules(natRows);
  final firewall = _firewallRules(firewallRows);
  final aliases = {...nat.keys, ...firewall.keys}..remove('');
  final differences = <String>[];

  for (final alias in aliases.toList()..sort()) {
    final a = nat[alias];
    final b = firewall[alias];
    if (a == null) {
      differences.add('$alias is only in the firewall table');
    } else if (b == null) {
      differences.add('$alias is only in the NAT table');
    } else if (a != b) {
      differences.add('$alias differs (NAT: $a, firewall: $b)');
    }
  }
  if (differences.isEmpty) return null;
  return 'Config tables disagree: ${differences.join('; ')}. '
      'A backup is created before any change.';
}
