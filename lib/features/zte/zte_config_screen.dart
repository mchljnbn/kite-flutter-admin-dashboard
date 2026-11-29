import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:kite_ui/kite_ui.dart';

import '../../core/zte/zte_models.dart';
import '../../core/zte/zte_providers.dart';
import 'zte_common.dart';

class ZteConfigScreen extends ConsumerStatefulWidget {
  const ZteConfigScreen({super.key});

  @override
  ConsumerState<ZteConfigScreen> createState() => _ZteConfigScreenState();
}

class _ZteConfigScreenState extends ConsumerState<ZteConfigScreen> {
  String? _selectedTable;

  @override
  Widget build(BuildContext context) {
    final summary = ref.watch(configSummaryProvider);
    final warning = ref.watch(portForwardWarningProvider);
    final t = KiteText.of(context);

    return ZtePage(
      title: 'Config explorer',
      description: 'Read-only view of the most recent decrypted backup. Secrets and device identifiers are masked.',
      children: [
        if (warning.hasValue && warning.value != null)
          KiteAlert(
            title: 'FWPM and NatPtMapping are inconsistent',
            description: warning.value,
            tone: KiteTone.warning,
          ),
        ZteStateView<ConfigSummary?>(
          value: summary,
          emptyMessage: 'No decrypted config is available yet.',
          builder: (value) {
            if (value == null) {
              return const KiteAlert(
                title: 'No config yet',
                description: 'Create a backup on the Backups screen first.',
                tone: KiteTone.info,
              );
            }
            return Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                KiteCard(
                  title: '${value.file} · ${value.tableCount} tables',
                  child: Wrap(
                    spacing: KiteSpace.sm,
                    runSpacing: KiteSpace.sm,
                    children: [
                      for (final feature in value.features)
                        ChoiceChip(
                          label: Text(
                            '${feature.name} (${feature.tables.length})',
                          ),
                          selected: false,
                          onSelected: (_) => _showTables(feature),
                        ),
                    ],
                  ),
                ),
                if (_selectedTable != null) _TableRows(table: _selectedTable!),
                Text(
                  'Fields such as passwords, tokens, serial numbers and MAC addresses are replaced with ••••••.',
                  style: t.muted.copyWith(fontSize: 12),
                ),
              ],
            );
          },
        ),
      ],
    );
  }

  void _showTables(ConfigFeature feature) {
    showModalBottomSheet<void>(
      context: context,
      builder: (sheetContext) => SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(KiteSpace.lg),
          children: [
            Text(feature.name, style: KiteText.of(sheetContext).large),
            const SizedBox(height: KiteSpace.md),
            for (final table in feature.tables)
              ListTile(
                title: Text(table.table),
                subtitle: Text(
                  '${table.rowCount} row${table.rowCount == 1 ? '' : 's'} · '
                  '${table.fields.length} field${table.fields.length == 1 ? '' : 's'}',
                ),
                onTap: () {
                  setState(() => _selectedTable = table.table);
                  Navigator.of(sheetContext).pop();
                },
              ),
          ],
        ),
      ),
    );
  }
}

class _TableRows extends ConsumerWidget {
  const _TableRows({required this.table});

  final String table;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final rows = ref.watch(configTableProvider(table));
    return ZteStateView<List<Map<String, String>>>(
      value: rows,
      builder: (values) => ZteRows(values, title: table),
    );
  }
}
