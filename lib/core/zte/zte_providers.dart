import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../auth/auth_repository.dart';
import 'zte_auth_repository.dart';
import 'zte_client.dart';
import 'zte_config.dart';
import 'zte_models.dart';
import 'zte_storage.dart';

final zteAuthRepositoryProvider = Provider<ZteAuthRepository?>((ref) {
  final repository = ref.watch(authRepositoryProvider);
  return repository is ZteAuthRepository ? repository : null;
});

final zteClientProvider = Provider<ZteClient?>((ref) {
  return ref.watch(zteAuthRepositoryProvider)?.client;
});

final zteStorageProvider = Provider<ZteStorage>((ref) => const ZteStorage());

/// All router mutations go through this gate: explicit confirmation first,
/// then a fresh config backup, then the POST, then a value-free audit entry.
class ZteMutations {
  const ZteMutations({required this.client, required this.storage});

  final ZteClient? client;
  final ZteStorage storage;

  ZteClient get _client {
    final client = this.client;
    if (client == null) {
      throw const ZteException(
        'Open setup and sign in before changing the router.',
      );
    }
    return client;
  }

  Future<ZteBackup> createBackup() async {
    final backup = await storage.saveBackup(await _client.downloadConfig());
    await storage.audit(
      ZteAuditEntry(
        at: DateTime.now(),
        action: 'backup',
        backupFile: backup.name,
        result: 'ok',
      ),
    );
    return backup;
  }

  Future<ActionResult> apply({
    required String page,
    required String tag,
    required Map<String, String> fields,
    required bool confirm,
    String action = 'Apply',
  }) async {
    if (!confirm) {
      throw const ZteException('Changes require explicit confirmation.');
    }
    final backup = await createBackup();
    final response = await _client.postForm(
      page: page,
      tag: tag,
      fields: fields,
      action: action,
    );
    final fieldNames = fields.keys.toList()..sort();
    await storage.audit(
      ZteAuditEntry(
        at: DateTime.now(),
        action: 'router-change',
        page: page,
        tag: tag,
        change: action,
        fieldNames: fieldNames,
        backupFile: backup.name,
        result: response.ok ? 'ok' : response.errorMessage ?? 'failed',
      ),
    );
    return ActionResult(ok: response.ok, response: response, backup: backup);
  }

  Future<void> reboot({required bool confirm}) async {
    if (!confirm) {
      throw const ZteException('Reboot requires explicit confirmation.');
    }
    final backup = await createBackup();
    final response = await _client.postForm(
      page: 'devmgr_restartmgr',
      tag: 'devmgr_restartmgr_lua.lua',
      fields: const <String, String>{},
      action: 'Restart',
    );
    await storage.audit(
      ZteAuditEntry(
        at: DateTime.now(),
        action: 'reboot',
        page: 'devmgr_restartmgr',
        tag: 'devmgr_restartmgr_lua.lua',
        change: 'Restart',
        backupFile: backup.name,
        result: response.ok ? 'ok' : response.errorMessage ?? 'failed',
      ),
    );
    if (!response.ok) {
      throw ZteException(
        response.errorMessage ?? 'Router rejected the reboot.',
      );
    }
  }
}

final zteMutationsProvider = Provider<ZteMutations>((ref) {
  return ZteMutations(
    client: ref.watch(zteClientProvider),
    storage: ref.watch(zteStorageProvider),
  );
});

final zteBackupsProvider = FutureProvider<List<ZteBackup>>((ref) async {
  ref.watch(zteClientProvider);
  return ref.watch(zteStorageProvider).listBackups();
});

final zteAuditProvider = FutureProvider<List<ZteAuditEntry>>((ref) async {
  ref.watch(zteClientProvider);
  final entries = await ref.watch(zteStorageProvider).readAudit();
  return entries.reversed.toList();
});

final configSummaryProvider = FutureProvider<ConfigSummary?>((ref) async {
  ref.watch(zteClientProvider);
  return ref.watch(zteStorageProvider).configSummary();
});

final configTableProvider =
    FutureProvider.family<List<Map<String, String>>, String>((ref, name) async {
      return ref.watch(zteStorageProvider).configTable(name);
    });

final portForwardWarningProvider = FutureProvider<String?>((ref) async {
  final storage = ref.watch(zteStorageProvider);
  final nat = await storage.configTable('NatPtMapping');
  final firewall = await storage.configTable('FWPM');
  if (nat.isEmpty && firewall.isEmpty) return null;
  return portForwardWarning(nat, firewall);
});

final menuDataProvider = FutureProvider.family<AjaxResponse, String>((
  ref,
  tag,
) async {
  final client = ref.watch(zteClientProvider);
  if (client == null) {
    throw const ZteException('Open setup and sign in to read router state.');
  }
  return client.menuData(tag);
});

final zteStatusProvider = FutureProvider<Map<String, AjaxResponse>>((
  ref,
) async {
  final client = ref.watch(zteClientProvider);
  if (client == null) {
    throw const ZteException('Open setup and sign in to read router state.');
  }
  const tags = <String, String>{
    'status': 'devmgr_statusmgr_lua.lua',
    'wan': 'wan_internet_lua.lua',
    'wanStatus': 'wan_internetstatus_lua.lua',
    'wifi': 'wlan_wlanbasiconoff_lua.lua',
    'dhcp': 'Localnet_LanMgrIpv4_DHCPStaticRule_lua.lua',
    'forwarding': 'firewall_portforwarding_lua.lua',
    'qos': 'qos_basic_m.lua',
    'optical': 'optical_info_lua.lua',
  };
  final status = <String, AjaxResponse>{};
  for (final entry in tags.entries) {
    try {
      status[entry.key] = await client.menuData(entry.value);
    } on ZteException catch (error) {
      status[entry.key] = AjaxResponse(
        error: <String, String>{
          'IF_ERRORID': '-1',
          'IF_ERRORSTR': error.message,
        },
      );
    }
  }
  return status;
});
