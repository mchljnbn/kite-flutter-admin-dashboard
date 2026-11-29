import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:kite_ui/kite_ui.dart';

import '../../core/zte/zte_models.dart';
import '../../core/zte/zte_providers.dart';
import 'zte_common.dart';

class ZteBackupsScreen extends ConsumerWidget {
  const ZteBackupsScreen({super.key});

  Future<void> _create(BuildContext context, WidgetRef ref) async {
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

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final backups = ref.watch(zteBackupsProvider);
    final t = KiteText.of(context);
    final c = KiteColors.of(context);

    return ZtePage(
      title: 'Backups',
      description: 'Encrypted config.bin files and their decrypted XML are kept only on this device.',
      actions: [
        KiteButton(
          onPressed: () => _create(context, ref),
          child: const Text('Back up now'),
        ),
      ],
      children: [
        ZteStateView<List<ZteBackup>>(
          value: backups,
          builder: (items) => KiteCard(
            title:
                '${items.length} saved backup${items.length == 1 ? '' : 's'}',
            child: items.isEmpty
                ? Text(
                    'No backups yet. Create one before changing settings.',
                    style: t.muted,
                  )
                : Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      for (final backup in items)
                        Padding(
                          padding: const EdgeInsets.symmetric(
                            vertical: KiteSpace.sm,
                          ),
                          child: Row(
                            children: [
                              Icon(
                                Icons.backup_outlined,
                                size: 18,
                                color: c.mutedForeground,
                              ),
                              const SizedBox(width: KiteSpace.md),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    Text(backup.name, style: t.small),
                                    Text(
                                      '${backup.sizeLabel} · ${backup.modifiedAt.toLocal()}',
                                      style: t.muted.copyWith(fontSize: 12),
                                    ),
                                  ],
                                ),
                              ),
                            ],
                          ),
                        ),
                    ],
                  ),
          ),
        ),
        const KiteAlert(
          title: 'Backup files contain secrets',
          description: 'Do not share the .bin or .xml files. The app masks secrets when displaying config data.',
          tone: KiteTone.warning,
        ),
      ],
    );
  }
}
