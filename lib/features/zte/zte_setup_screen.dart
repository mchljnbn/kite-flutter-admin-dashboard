import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:kite_ui/kite_ui.dart';

import '../../core/auth/session.dart';
import '../../core/router/routes.dart';
import '../../core/zte/zte_models.dart';

/// Local router setup. Credentials are written to Android Keystore by the
/// auth repository and are never shown back, logged or sent anywhere except
/// the router at https://192.168.1.1/.
class ZteSetupScreen extends ConsumerStatefulWidget {
  const ZteSetupScreen({super.key});

  @override
  ConsumerState<ZteSetupScreen> createState() => _ZteSetupScreenState();
}

class _ZteSetupScreenState extends ConsumerState<ZteSetupScreen> {
  final _username = TextEditingController();
  final _password = TextEditingController();
  bool _busy = false;
  String? _error;

  @override
  void dispose() {
    _username.dispose();
    _password.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    if (_busy) return;
    final username = _username.text.trim();
    final password = _password.text;
    if (username.isEmpty || password.isEmpty) {
      setState(() => _error = 'Enter the router username and password.');
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await ref
          .read(sessionProvider.notifier)
          .signIn(email: username, password: password);
      if (mounted) context.go(R.dashboard);
    } on Object catch (error) {
      // Never surface router response bodies: they can contain tokens.
      // Log only the error class so logcat stays free of credentials.
      debugPrint('ZTE sign-in failed: ${zteFailureLabel(error)}');
      if (mounted) {
        setState(
          () => _error = error is ZteException
              ? error.message
              : 'Could not sign in. Check the credentials and that the router '
                    'is reachable at https://192.168.1.1/.',
        );
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final c = KiteColors.of(context);
    final t = KiteText.of(context);
    return Scaffold(
      backgroundColor: c.background,
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(KiteSpace.xl),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 460),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Icon(Icons.router_outlined, size: 40, color: c.primary),
                  const SizedBox(height: KiteSpace.md),
                  Text('Cliantech: Wifi Dashboard', style: t.h3),
                  const SizedBox(height: KiteSpace.xs),
                  Text(
                    'Local admin access to your F670L. Nothing is sent to a cloud service.',
                    style: t.muted,
                  ),
                  const SizedBox(height: KiteSpace.xl),
                  KiteCard(
                    title: 'Router sign in',
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        KiteField(
                          label: 'Username',
                          child: KiteInput(
                            controller: _username,
                            placeholder: 'Router admin username',
                            onSubmitted: (_) => _submit(),
                          ),
                        ),
                        KiteField(
                          label: 'Password',
                          child: KiteInput(
                            controller: _password,
                            placeholder: 'Router admin password',
                            obscure: true,
                            onSubmitted: (_) => _submit(),
                          ),
                        ),
                        if (_error != null) ...[
                          KiteAlert(
                            title: 'Sign in failed',
                            description: _error,
                            tone: KiteTone.danger,
                          ),
                          const SizedBox(height: KiteSpace.md),
                        ],
                        KiteButton(
                          onPressed: _busy ? null : _submit,
                          expands: true,
                          enabled: !_busy,
                          child: Text(_busy ? 'Connecting…' : 'Sign in'),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: KiteSpace.md),
                  Text(
                    'Credentials are stored in Android Keystore. They never appear in exports, '
                    'the audit log or screenshots. Only HTTPS to 192.168.1.1 is trusted.',
                    style: t.muted.copyWith(fontSize: 12),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
