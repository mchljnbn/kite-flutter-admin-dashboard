import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:kite_ui/kite_ui.dart';

import '../../core/zte/zte_models.dart';
import '../../core/zte/zte_providers.dart';
import 'zte_common.dart';

class ZteDashboardScreen extends ConsumerWidget {
  const ZteDashboardScreen({super.key});

  Future<void> _backup(BuildContext context, WidgetRef ref) async {
    try {
      final backup = await ref.read(zteMutationsProvider).createBackup();
      if (context.mounted) {
        KiteToast.show(
          context,
          title: 'Backup saved',
          description: backup.name,
        );
        ref.invalidate(zteBackupsProvider);
        ref.invalidate(configSummaryProvider);
        ref.invalidate(portForwardWarningProvider);
      }
    } on Object {
      if (context.mounted) {
        KiteToast.show(
          context,
          title: 'Backup failed',
          description: 'The router did not return a usable config file.',
          tone: KiteTone.danger,
        );
      }
    }
  }

  Future<void> _reboot(BuildContext context, WidgetRef ref) async {
    final confirmed = await confirmZteAction(
      context,
      title: 'Restart the router?',
      description:
          'Connected devices will lose internet access while it restarts.',
    );
    if (!confirmed || !context.mounted) return;
    try {
      await ref.read(zteMutationsProvider).reboot(confirm: true);
      if (context.mounted) {
        KiteToast.show(context, title: 'Restart requested');
        ref.invalidate(zteStatusProvider);
        ref.invalidate(zteAuditProvider);
      }
    } on Object {
      if (context.mounted) {
        KiteToast.show(
          context,
          title: 'Restart failed',
          description: 'Check the audit log for details.',
          tone: KiteTone.danger,
        );
      }
    }
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final status = ref.watch(zteStatusProvider);
    final warning = ref.watch(portForwardWarningProvider);

    return ZtePage(
      title: 'Router overview',
      description: 'Live state read directly from the router dashboard.',
      actions: [
        KiteButton.outline(
          onPressed: () => _backup(context, ref),
          child: const Text('Back up config'),
        ),
        KiteButton.destructive(
          onPressed: () => _reboot(context, ref),
          child: const Text('Restart'),
        ),
      ],
      children: [
        if (warning.hasValue && warning.value != null)
          KiteAlert(
            title: 'Port forwarding tables disagree',
            description: warning.value,
            tone: KiteTone.warning,
          ),
        ZteStateView<Map<String, AjaxResponse>>(
          value: status,
          builder: (data) => Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Wrap(
                spacing: KiteSpace.md,
                runSpacing: KiteSpace.md,
                children: [
                  for (final entry in data.entries)
                    SizedBox(
                      width: 180,
                      child: KiteStat(
                        label: _sectionLabel(entry.key),
                        value: '${entry.value.allRows.length} rows',
                      ),
                    ),
                ],
              ),
              const SizedBox(height: KiteSpace.lg),
              for (final entry in data.entries) ...[
                if (entry.value.errorMessage != null)
                  KiteAlert(
                    title: _sectionLabel(entry.key),
                    description: safeNotice(entry.value.errorMessage),
                    tone: KiteTone.info,
                  )
                else
                  ZteRows(
                    entry.value.allRows.take(3).toList(),
                    title: _sectionLabel(entry.key),
                  ),
              ],
            ],
          ),
        ),
      ],
    );
  }
}

String _sectionLabel(String key) => switch (key) {
  'wanStatus' => 'WAN status',
  'forwarding' => 'Port forwarding',
  'wifi' => 'Wi-Fi',
  'dhcp' => 'DHCP',
  'optical' => 'Optical',
  _ => key.isEmpty ? 'Section' : key[0].toUpperCase() + key.substring(1),
};
