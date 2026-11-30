import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'app.dart';
import 'core/auth/auth_repository.dart';
import 'core/preferences/preferences_store.dart';
import 'core/zte/zte_auth_repository.dart';
import 'core/zte/zte_models.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await _start();
}

Future<void> _start() async {
  PreferencesStore? preferences;
  ZteAuthRepository? repository;
  try {
    preferences = await PreferencesStore.load();
    repository = await ZteAuthRepository.create();
    // An unreachable router or stale credentials leave the app on setup.
    // Never render the underlying exception: it can contain token details.
    try {
      await repository.restore();
    } on Object catch (error) {
      // Log only the error class: messages can contain router token details.
      debugPrint('ZTE restore failed: ${zteFailureLabel(error)}');
    }
    runApp(
      ProviderScope(
        overrides: [
          preferencesStoreProvider.overrideWithValue(preferences),
          authRepositoryProvider.overrideWithValue(repository),
        ],
        child: const CliantechApp(),
      ),
    );
  } on Object catch (error) {
    debugPrint('ZTE startup failed: ${zteFailureLabel(error)}');
    preferences?.dispose();
    await repository?.dispose();
    runApp(
      const MaterialApp(
        home: Scaffold(
          body: Center(
            child: Padding(
              padding: EdgeInsets.all(24),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(
                    'Cliantech: Wifi Dashboard could not start on this device.',
                    textAlign: TextAlign.center,
                  ),
                  SizedBox(height: 16),
                  FilledButton(onPressed: _start, child: Text('Try again')),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
