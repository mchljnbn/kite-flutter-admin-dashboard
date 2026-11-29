import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:kite_ui/kite_ui.dart';

import '../../core/zte/zte_models.dart';
import '../../core/zte/zte_providers.dart';
import 'zte_common.dart';

class ZteAuditScreen extends ConsumerWidget {
  const ZteAuditScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final entries = ref.watch(zteAuditProvider);
    final t = KiteText.of(context);

    return ZtePage(
      title: 'Audit',
      description: 'Local record of changes. Field names are stored, never field values or credentials.',
      children: [
        ZteStateView<List<ZteAuditEntry>>(
          value: entries,
          builder: (items) => KiteCard(
            title: '${items.length} event${items.length == 1 ? '' : 's'}',
            child: items.isEmpty
                ? Text('No changes recorded yet.', style: t.muted)
                : Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      for (final entry in items)
                        Padding(
                          padding: const EdgeInsets.symmetric(
                            vertical: KiteSpace.sm,
                          ),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Row(
                                children: [
                                  KiteBadge(
                                    entry.action,
                                    tone: entry.result == 'ok'
                                        ? KiteTone.success
                                        : KiteTone.warning,
                                  ),
                                  const SizedBox(width: KiteSpace.sm),
                                  Expanded(
                                    child: Text(
                                      entry.at.toLocal().toString(),
                                      style: t.muted.copyWith(fontSize: 12),
                                    ),
                                  ),
                                ],
                              ),
                              const SizedBox(height: KiteSpace.xs),
                              Text(
                                [
                                  if (entry.page.isNotEmpty) entry.page,
                                  if (entry.change.isNotEmpty) entry.change,
                                  if (entry.backupFile.isNotEmpty)
                                    'backup: ${entry.backupFile}',
                                  if (entry.result.isNotEmpty)
                                    'result: ${safeNotice(entry.result, limit: 80)}',
                                ].join(' · '),
                                style: t.small,
                              ),
                              if (entry.fieldNames.isNotEmpty)
                                Text(
                                  'Fields: ${entry.fieldNames.join(', ')}',
                                  style: t.muted.copyWith(fontSize: 12),
                                ),
                            ],
                          ),
                        ),
                    ],
                  ),
          ),
        ),
      ],
    );
  }
}
