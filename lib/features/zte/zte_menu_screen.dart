import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:kite_ui/kite_ui.dart';

import '../../core/zte/zte_providers.dart';
import 'zte_common.dart';

/// Read-only view of any router menu table exposed by `menuData`.
class ZteMenuScreen extends ConsumerWidget {
  const ZteMenuScreen({super.key, required this.title, required this.tag});

  final String title;
  final String tag;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final data = ref.watch(menuDataProvider(tag));
    return ZtePage(
      title: title,
      description:
          'Values that could identify or authenticate a device are masked.',
      children: [
        ZteStateView(
          value: data,
          builder: (response) => Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (response.errorMessage != null)
                KiteAlert(
                  title: 'Router response',
                  description: safeNotice(response.errorMessage),
                  tone: KiteTone.warning,
                ),
              ZteRows(response.allRows),
            ],
          ),
        ),
      ],
    );
  }
}
