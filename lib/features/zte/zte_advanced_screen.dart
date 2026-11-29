import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:kite_ui/kite_ui.dart';

import '../../core/zte/zte_config.dart';
import '../../core/zte/zte_providers.dart';
import 'zte_common.dart';

/// Controlled editor for router menu forms.
///
/// It only sends fields that came back from the router menu, never guessed
/// field names. Sensitive fields start empty and are filled from the Keystore
/// by the client only when the router says that field is encoded.
class ZteAdvancedScreen extends ConsumerStatefulWidget {
  const ZteAdvancedScreen({super.key});

  @override
  ConsumerState<ZteAdvancedScreen> createState() => _ZteAdvancedScreenState();
}

class _ZteAdvancedScreenState extends ConsumerState<ZteAdvancedScreen> {
  String _menuName = 'Wi-Fi radios';
  Map<String, String>? _selected;
  final Map<String, TextEditingController> _controllers = {};
  String _action = 'Apply';
  bool _busy = false;

  @override
  void dispose() {
    for (final controller in _controllers.values) {
      controller.dispose();
    }
    super.dispose();
  }

  ({String page, String tag}) get _menu => zteMenus[_menuName]!;

  void _selectRow(Map<String, String> row) {
    for (final controller in _controllers.values) {
      controller.dispose();
    }
    _controllers.clear();
    for (final entry in row.entries) {
      if (entry.key == '_InstID' || isSensitiveField(entry.key)) continue;
      _controllers[entry.key] = TextEditingController(text: entry.value);
    }
    if (row.containsKey('_InstID')) {
      _controllers['_InstID'] = TextEditingController(
        text: row['_InstID'] ?? '',
      );
    }
    setState(() => _selected = row);
  }

  Future<void> _submit() async {
    if (_busy || _selected == null) return;
    final confirmed = await confirmZteAction(
      context,
      title: 'Apply router change?',
      description:
          '$_action on ${_menu.tag}. Only the selected row is submitted.',
    );
    if (!confirmed || !mounted) return;

    final fields = <String, String>{
      for (final entry in _controllers.entries)
        entry.key: entry.value.text.trim(),
    };
    setState(() => _busy = true);
    try {
      final result = await ref
          .read(zteMutationsProvider)
          .apply(
            page: _menu.page,
            tag: _menu.tag,
            fields: fields,
            confirm: true,
            action: _action,
          );
      if (!mounted) return;
      if (!result.ok) {
        KiteToast.show(
          context,
          title: 'Router rejected the change',
          description: safeNotice(result.errorMessage),
          tone: KiteTone.danger,
        );
      } else {
        KiteToast.show(context, title: 'Change applied');
        ref.invalidate(menuDataProvider(_menu.tag));
        ref.invalidate(zteStatusProvider);
        ref.invalidate(zteAuditProvider);
      }
    } on Object {
      if (mounted) {
        KiteToast.show(
          context,
          title: 'Change failed',
          description: 'No change was confirmed. Check the audit log.',
          tone: KiteTone.danger,
        );
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final data = ref.watch(menuDataProvider(_menu.tag));
    final t = KiteText.of(context);

    return ZtePage(
      title: 'Advanced control',
      description: 'Pick a router menu, then a row. Fields come from the router itself and secrets stay blank.',
      children: [
        KiteCard(
          title: 'Router menu',
          child: DropdownButton<String>(
            value: _menuName,
            isExpanded: true,
            items: [
              for (final name in zteMenus.keys)
                DropdownMenuItem<String>(value: name, child: Text(name)),
            ],
            onChanged: (value) {
              if (value == null) return;
              setState(() {
                _menuName = value;
                _selected = null;
              });
            },
          ),
        ),
        ZteStateView(
          value: data,
          builder: (response) => KiteCard(
            title: 'Rows · ${response.allRows.length}',
            child: response.allRows.isEmpty
                ? Text('This menu has no editable rows.', style: t.muted)
                : Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      for (final row in response.allRows)
                        ListTile(
                          dense: true,
                          selected: identical(row, _selected),
                          title: Text(
                            row.entries
                                .map((entry) => '${entry.key}: ${entry.value}')
                                .join(' · '),
                            maxLines: 2,
                            overflow: TextOverflow.ellipsis,
                            style: t.small,
                          ),
                          onTap: () => _selectRow(row),
                        ),
                    ],
                  ),
          ),
        ),
        if (_selected != null)
          KiteCard(
            title: 'Edit selected row',
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                for (final entry in _controllers.entries) ...[
                  KiteField(
                    label: entry.key,
                    hint: entry.key == '_InstID'
                        ? 'Leave unchanged for edits; clear when adding a new row.'
                        : null,
                    child: KiteInput(controller: entry.value),
                  ),
                ],
                for (final key in _selected!.keys)
                  if (isSensitiveField(key))
                    Padding(
                      padding: const EdgeInsets.only(bottom: KiteSpace.sm),
                      child: Text(
                        '$key: value hidden. Leave blank to keep the saved value.',
                        style: t.muted.copyWith(fontSize: 12),
                      ),
                    ),
                KiteField(
                  label: 'Action',
                  child: DropdownButton<String>(
                    value: _action,
                    isExpanded: true,
                    items: [
                      for (final action in const ['Apply', 'Add', 'Delete'])
                        DropdownMenuItem<String>(
                          value: action,
                          child: Text(action),
                        ),
                    ],
                    onChanged: (value) {
                      if (value != null) setState(() => _action = value);
                    },
                  ),
                ),
                const KiteAlert(
                  title: 'Verify the full form',
                  description:
                      'Multi-row tables may require other rows to be submitted as well. '
                      'A backup is created before the change.',
                  tone: KiteTone.warning,
                ),
                const SizedBox(height: KiteSpace.md),
                KiteButton(
                  onPressed: _busy ? null : _submit,
                  enabled: !_busy,
                  expands: true,
                  child: Text(_busy ? 'Applying…' : 'Review and apply'),
                ),
              ],
            ),
          ),
      ],
    );
  }
}
