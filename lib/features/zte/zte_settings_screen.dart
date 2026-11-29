import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:kite_ui/kite_ui.dart';

import '../../core/router/routes.dart';
import '../../core/theme/app_theme.dart';
import '../../core/zte/zte_providers.dart';
import '../../l10n/app_localizations.dart';
import 'zte_common.dart';

class ZteSettingsScreen extends ConsumerWidget {
  const ZteSettingsScreen({super.key});

  Future<void> _forget(BuildContext context, WidgetRef ref) async {
    final confirmed = await confirmZteAction(
      context,
      title: 'Forget this router?',
      description: 'Saved credentials are removed from Android Keystore. Backups and the audit log stay on the device.',
    );
    if (!confirmed || !context.mounted) return;
    await ref.read(zteAuthRepositoryProvider)?.forgetRouter();
    if (context.mounted) context.go(R.signIn);
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final theme = ref.watch(themeProvider);
    final controller = ref.read(themeProvider.notifier);
    final t = KiteText.of(context);
    final l = L.of(context);

    return ZtePage(
      title: 'Settings',
      description: 'App appearance and local router profile.',
      children: [
        KiteCard(
          title: 'Appearance',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text('Theme', style: t.small),
              const SizedBox(height: KiteSpace.sm),
              Wrap(
                spacing: KiteSpace.sm,
                children: [
                  for (final mode in ThemeMode.values)
                    ChoiceChip(
                      label: Text(switch (mode) {
                        ThemeMode.light => l.light,
                        ThemeMode.dark => l.dark,
                        ThemeMode.system => l.systemMode,
                      }),
                      selected: theme.mode == mode,
                      onSelected: (_) => controller.setMode(mode),
                    ),
                ],
              ),
              const SizedBox(height: KiteSpace.lg),
              Text('Accent', style: t.small),
              const SizedBox(height: KiteSpace.sm),
              Wrap(
                spacing: KiteSpace.sm,
                children: [
                  for (final accent in KiteAccent.values)
                    ChoiceChip(
                      label: Text(switch (accent) {
                        KiteAccent.slate => l.accentSlate,
                        KiteAccent.blue => l.accentBlue,
                        KiteAccent.violet => l.accentViolet,
                      }),
                      selected: theme.accent == accent,
                      onSelected: (_) => controller.setAccent(accent),
                    ),
                ],
              ),
            ],
          ),
        ),
        KiteCard(
          title: 'Router profile',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                'Credentials are stored in Android Keystore and are never displayed.',
                style: t.muted,
              ),
              const SizedBox(height: KiteSpace.md),
              KiteButton.destructive(
                onPressed: () => _forget(context, ref),
                child: const Text('Forget saved credentials'),
              ),
            ],
          ),
        ),
        Text(
          'Only https://192.168.1.1/ is contacted, using the bundled router certificate.',
          style: t.muted.copyWith(fontSize: 12),
        ),
      ],
    );
  }
}
