import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../features/system/error_screen.dart';
import '../../features/zte/zte_advanced_screen.dart';
import '../../features/zte/zte_audit_screen.dart';
import '../../features/zte/zte_backups_screen.dart';
import '../../features/zte/zte_config_screen.dart';
import '../../features/zte/zte_dashboard_screen.dart';
import '../../features/zte/zte_menu_screen.dart';
import '../../features/zte/zte_settings_screen.dart';
import '../../features/zte/zte_setup_screen.dart';
import '../../features/zte/zte_system_screen.dart';
import '../../shared/layout/app_shell.dart';
import '../auth/session.dart';
import 'auth_redirect.dart';
import 'routes.dart';

/// Bridges Riverpod state into go_router's `refreshListenable`, so signing in
/// or out re-evaluates the guard immediately rather than on the next
/// navigation.
class _SessionRefresh extends ChangeNotifier {
  _SessionRefresh(Ref ref) {
    ref.listen(sessionProvider, (_, _) => notifyListeners());
  }
}

final routerProvider = Provider<GoRouter>((ref) {
  final refresh = _SessionRefresh(ref);
  final router = GoRouter(
    initialLocation: R.dashboard,
    refreshListenable: refresh,
    redirect: (context, state) => authRedirect(
      signedIn: ref.read(sessionProvider) != null,
      location: state.uri,
      role: ref.read(sessionProvider)?.role,
      needsPasswordReset:
          ref.read(sessionProvider)?.needsPasswordReset ?? false,
    ),
    errorBuilder: (context, state) => NotFoundScreen(location: state.uri.path),
    routes: [
      GoRoute(path: R.signIn, builder: (_, _) => const ZteSetupScreen()),
      GoRoute(
        path: R.forbidden,
        builder: (_, _) => const NotFoundScreen(location: R.forbidden),
      ),
      ShellRoute(
        builder: (context, state, child) =>
            AppShell(location: state.matchedLocation, child: child),
        routes: [
          GoRoute(
            path: R.dashboard,
            builder: (_, _) => const ZteDashboardScreen(),
          ),
          GoRoute(
            path: R.wan,
            builder: (_, _) =>
                const ZteMenuScreen(title: 'WAN', tag: 'wan_internet_lua.lua'),
          ),
          GoRoute(
            path: R.wifi,
            builder: (_, _) => const ZteMenuScreen(
              title: 'Wi-Fi',
              tag: 'wlan_wlanbasiconoff_lua.lua',
            ),
          ),
          GoRoute(
            path: R.lan,
            builder: (_, _) => const ZteMenuScreen(
              title: 'LAN / DHCP',
              tag: 'Localnet_LanMgrIpv4_DHCPStaticRule_lua.lua',
            ),
          ),
          GoRoute(
            path: R.forwarding,
            builder: (_, _) => const ZteMenuScreen(
              title: 'Port Forwarding',
              tag: 'firewall_portforwarding_lua.lua',
            ),
          ),
          GoRoute(
            path: R.firewall,
            builder: (_, _) => const ZteMenuScreen(
              title: 'Firewall',
              tag: 'firewall_config_lua.lua',
            ),
          ),
          GoRoute(
            path: R.dns,
            builder: (_, _) =>
                const ZteMenuScreen(title: 'DNS', tag: 'dns_localdns_lua.lua'),
          ),
          GoRoute(
            path: R.qos,
            builder: (_, _) =>
                const ZteMenuScreen(title: 'QoS', tag: 'qos_basic_m.lua'),
          ),
          GoRoute(path: R.backups, builder: (_, _) => const ZteBackupsScreen()),
          GoRoute(path: R.config, builder: (_, _) => const ZteConfigScreen()),
          GoRoute(path: R.audit, builder: (_, _) => const ZteAuditScreen()),
          GoRoute(path: R.system, builder: (_, _) => const ZteSystemScreen()),
          GoRoute(
            path: R.advanced,
            builder: (_, _) => const ZteAdvancedScreen(),
          ),
          GoRoute(
            path: R.settings,
            builder: (_, _) => const ZteSettingsScreen(),
          ),
        ],
      ),
    ],
  );
  ref.onDispose(() {
    router.dispose();
    refresh.dispose();
  });
  return router;
});
