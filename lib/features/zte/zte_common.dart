import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:kite_ui/kite_ui.dart';

import '../../core/zte/zte_models.dart';

/// Read-only menu definitions mirrored from the protocol reference in `server/`.
/// They are page/tag pairs only — no credentials and no response bodies.
const zteMenus = <String, ({String page, String tag})>{
  'Status': (page: 'devmgr_statusmgr', tag: 'devmgr_statusmgr_lua.lua'),
  'WAN': (page: 'ethWanConfig', tag: 'wan_internet_lua.lua'),
  'WAN status': (page: 'ethWanConfig', tag: 'wan_internetstatus_lua.lua'),
  'DNS': (page: 'dns', tag: 'dns_lua.lua'),
  'Wi-Fi radios': (page: 'wlanBasic', tag: 'wlan_wlanbasiconoff_lua.lua'),
  'Wi-Fi SSIDs': (page: 'wlanSsid', tag: 'wlan_wlansssidconf_lua.lua'),
  'Wi-Fi clients': (page: 'wlanClientStat', tag: 'wlan_client_stat_lua.lua'),
  'DHCP': (
    page: 'lanMgrIpv4',
    tag: 'Localnet_LanMgrIpv4_DHCPStaticRule_lua.lua',
  ),
  'Port forwarding': (
    page: 'firewall_portforwarding',
    tag: 'firewall_portforwarding_lua.lua',
  ),
  'Firewall': (page: 'firewall_config', tag: 'firewall_config_lua.lua'),
  'QoS': (page: 'qosBasic', tag: 'qos_basic_m.lua'),
  'Optical': (page: 'pon', tag: 'optical_info_lua.lua'),
  'LAN status': (page: 'localNetStatus', tag: 'status_lan_info_lua.lua'),
  'Backup': (page: 'usrCfgMgr', tag: 'usrCfgMgr'),
};

/// Router strings are untrusted display data. Keep notices short so a
/// malicious or broken response cannot flood the screen.
String safeNotice(String? value, {int limit = 200}) {
  if (value == null || value.trim().isEmpty) return '';
  if (value.length <= limit) return value;
  return '${value.substring(0, limit)}…';
}

class ZtePage extends StatelessWidget {
  const ZtePage({
    super.key,
    required this.title,
    this.description = '',
    required this.children,
    this.actions = const <Widget>[],
  });

  final String title;
  final String description;
  final List<Widget> children;
  final List<Widget> actions;

  @override
  Widget build(BuildContext context) {
    final t = KiteText.of(context);
    return SingleChildScrollView(
      padding: const EdgeInsets.all(KiteSpace.xl),
      child: Align(
        alignment: AlignmentDirectional.topStart,
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 1080),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Row(
                children: [
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(title, style: t.h3),
                        if (description.isNotEmpty) ...[
                          const SizedBox(height: KiteSpace.xs),
                          Text(description, style: t.muted),
                        ],
                      ],
                    ),
                  ),
                  for (final action in actions) ...[
                    const SizedBox(width: KiteSpace.sm),
                    action,
                  ],
                ],
              ),
              const SizedBox(height: KiteSpace.xl),
              for (final child in children) ...[
                child,
                const SizedBox(height: KiteSpace.lg),
              ],
            ],
          ),
        ),
      ),
    );
  }
}

/// Shared loading/error/empty handling for router-backed views.
class ZteStateView<T> extends StatelessWidget {
  const ZteStateView({
    super.key,
    required this.value,
    required this.builder,
    this.emptyMessage = 'No rows returned by the router.',
  });

  final AsyncValue<T> value;
  final Widget Function(T data) builder;
  final String emptyMessage;

  @override
  Widget build(BuildContext context) {
    return value.when(
      loading: () => const Padding(
        padding: EdgeInsets.all(KiteSpace.xl),
        child: Center(child: CircularProgressIndicator()),
      ),
      error: (error, _) => KiteAlert(
        title: 'Could not read router state',
        description: safeNotice(error.toString()),
        tone: KiteTone.warning,
      ),
      data: (data) {
        final rows = switch (data) {
          final AjaxResponse response => response.allRows,
          final List<Map<String, String>> list => list,
          _ => const <Map<String, String>>[],
        };
        if (rows.isEmpty && data is! Map) {
          return KiteAlert(
            title: emptyMessage,
            description: 'The router returned an empty table.',
            tone: KiteTone.info,
          );
        }
        return builder(data);
      },
    );
  }
}

/// Compact, redacted key/value list. Values are sanitized in the core layer,
/// so this widget never needs to know which fields are secrets.
class ZteRows extends StatelessWidget {
  const ZteRows(this.rows, {super.key, this.title});

  final List<Map<String, String>> rows;
  final String? title;

  @override
  Widget build(BuildContext context) {
    final t = KiteText.of(context);
    if (rows.isEmpty) {
      return const SizedBox.shrink();
    }
    return KiteCard(
      title: title,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          for (final row in rows) ...[
            for (final entry in row.entries)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: KiteSpace.xs),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    SizedBox(
                      width: 200,
                      child: Text(
                        entry.key,
                        style: t.muted.copyWith(fontSize: 12),
                      ),
                    ),
                    const SizedBox(width: KiteSpace.md),
                    Expanded(
                      child: Text(
                        entry.value.isEmpty ? '—' : entry.value,
                        style: t.small,
                      ),
                    ),
                  ],
                ),
              ),
            const Divider(height: KiteSpace.lg),
          ],
        ],
      ),
    );
  }
}

/// Every mutation must pass through an explicit, unforced confirmation.
/// Returns false when the dialog is dismissed or the box is left unchecked.
Future<bool> confirmZteAction(
  BuildContext context, {
  required String title,
  required String description,
}) async {
  var checked = false;
  final result = await showDialog<bool>(
    context: context,
    builder: (dialogContext) => StatefulBuilder(
      builder: (context, setState) => AlertDialog(
        title: Text(title),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(description),
            const SizedBox(height: KiteSpace.sm),
            Text(
              'A fresh config backup is saved before the change is sent.',
              style: KiteText.of(context).muted,
            ),
            CheckboxListTile(
              value: checked,
              onChanged: (value) => setState(() => checked = value ?? false),
              title: const Text('I understand and want to apply this change'),
              controlAffinity: ListTileControlAffinity.leading,
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: checked
                ? () => Navigator.of(dialogContext).pop(true)
                : null,
            child: const Text('Continue'),
          ),
        ],
      ),
    ),
  );
  return result ?? false;
}
