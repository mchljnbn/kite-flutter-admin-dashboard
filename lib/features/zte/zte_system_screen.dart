import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:kite_ui/kite_ui.dart';

import '../../core/zte/zte_providers.dart';
import 'zte_common.dart';

class ZteSystemScreen extends ConsumerWidget {
  const ZteSystemScreen({super.key});

  Future<void> _reboot(BuildContext context, WidgetRef ref) async {
    final confirmed = await confirmZteAction(
      context,
      title: 'Restart the router?',
      description: 'All connected devices will briefly lose connectivity.',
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
    final optical = ref.watch(menuDataProvider('optical_info_lua.lua'));
    return ZtePage(
      title: 'System',
      description: 'Router health and controlled administrative actions.',
      actions: [
        KiteButton.destructive(
          onPressed: () => _reboot(context, ref),
          child: const Text('Restart'),
        ),
      ],
      children: [
        ZteStateView(
          value: optical,
          builder: (response) => Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (response.errorMessage != null)
                KiteAlert(
                  title: 'Optical status unavailable',
                  description: safeNotice(response.errorMessage),
                  tone: KiteTone.warning,
                ),
              ZteRows(response.allRows, title: 'Optical link'),
            ],
          ),
        ),
        const KiteAlert(
          title: 'Changes are backed up first',
          description: 'Every mutation saves a fresh config and writes a value-free audit entry.',
          tone: KiteTone.info,
        ),
      ],
    );
  }
}
