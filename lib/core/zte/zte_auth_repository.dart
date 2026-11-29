import 'dart:async';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import '../auth/auth_models.dart';
import '../auth/auth_repository.dart';
import 'zte_client.dart';

const _usernameKey = 'zte.router.username';
const _passwordKey = 'zte.router.password';

/// Router auth adapter for Kite's existing session plumbing.
///
/// Credentials live in Android Keystore via `flutter_secure_storage`. The
/// visible identity is deliberately generic so the username never appears in
/// the sidebar, account menu, screenshots or audit log.
class ZteAuthRepository implements AuthRepository {
  ZteAuthRepository._(this._storage);

  final FlutterSecureStorage _storage;
  final StreamController<SessionUser?> _changes =
      StreamController<SessionUser?>.broadcast(sync: true);

  ZteClient? _client;
  SessionUser? _user;

  static Future<ZteAuthRepository> create({
    FlutterSecureStorage? storage,
  }) async => ZteAuthRepository._(storage ?? const FlutterSecureStorage());

  @override
  bool get isDemo => false;

  @override
  SessionUser? get currentUser => _user;

  @override
  String? get accessToken => null;

  /// The live client, or null until credentials have been saved.
  ZteClient? get client => _client;

  @override
  Stream<SessionUser?> get changes => _changes.stream;

  static const _identity = SessionUser(
    id: 'router-admin',
    name: 'Router Admin',
    email: 'router@local',
    role: UserRole.admin,
  );

  void _emit(SessionUser? user) {
    _user = user;
    if (!_changes.isClosed) _changes.add(user);
  }

  /// Restores saved credentials and opens a fresh dashboard session.
  ///
  /// A failed restore leaves the app on setup instead of showing a stale
  /// signed-in shell.
  Future<void> restore() async {
    final username = await _storage.read(key: _usernameKey);
    final password = await _storage.read(key: _passwordKey);
    if (username == null ||
        username.isEmpty ||
        password == null ||
        password.isEmpty) {
      return;
    }
    await _openSession(username: username, password: password);
  }

  Future<void> _openSession({
    required String username,
    required String password,
  }) async {
    await _client?.close();
    final client = await ZteClient.create(
      username: username,
      password: password,
    );
    try {
      await client.login();
    } on Object {
      await client.close();
      rethrow;
    }
    _client = client;
    _emit(_identity);
  }

  @override
  Future<void> signIn({required String email, required String password}) async {
    final username = email.trim();
    if (username.isEmpty || password.isEmpty) {
      throw const AuthFailure(AuthFailureCode.invalidCredentials);
    }
    await _openSession(username: username, password: password);
    await _storage.write(key: _usernameKey, value: username);
    await _storage.write(key: _passwordKey, value: password);
  }

  /// Signs out but keeps the saved router profile for the next launch.
  @override
  Future<void> signOut() async {
    _emit(null);
  }

  /// Removes saved credentials as well as the current session.
  Future<void> forgetRouter() async {
    await _client?.close();
    _client = null;
    await Future.wait([
      _storage.delete(key: _usernameKey),
      _storage.delete(key: _passwordKey),
    ]);
    _emit(null);
  }

  Future<String?> savedUsername() => _storage.read(key: _usernameKey);

  @override
  Future<bool> signUp({
    required String email,
    required String password,
    required String name,
  }) => throw const AuthFailure(AuthFailureCode.unavailable);

  @override
  Future<void> verifyEmail({required String email, required String token}) =>
      throw const AuthFailure(AuthFailureCode.unavailable);

  @override
  Future<void> resendVerification(String email) =>
      throw const AuthFailure(AuthFailureCode.unavailable);

  @override
  Future<void> requestPasswordReset(String email) =>
      throw const AuthFailure(AuthFailureCode.unavailable);

  @override
  Future<void> updatePassword(String password) =>
      throw const AuthFailure(AuthFailureCode.unavailable);

  @override
  Future<void> dispose() async {
    await _changes.close();
    await _client?.close();
  }
}
