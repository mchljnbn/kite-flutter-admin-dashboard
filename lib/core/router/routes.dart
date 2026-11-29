import 'package:flutter/material.dart';

import '../../l10n/app_localizations.dart';

/// Route paths in one place so the router, the sidebar and every `context.go`
/// call agree. Typed constants rather than string literals scattered around.
abstract final class R {
  static const signIn = '/sign-in';
  static const resetPassword = '/reset-password';
  static const authCallback = '/auth/callback';
  static const forbidden = '/403';
  static const signUp = '/sign-up';
  static const forgot = '/forgot-password';
  static const otp = '/verify';
  static const lock = '/lock';

  static const dashboard = '/';
  static const projects = '/projects';
  static const serverError = '/500';
  static const orders = '/orders';
  static const customers = '/customers';
  static const products = '/products';
  static const inbox = '/inbox';
  static const kanban = '/board';
  static const calendar = '/calendar';
  static const chat = '/chat';
  static const components = '/components';
  static const forms = '/forms';
  static const wizard = '/wizard';
  static const settings = '/settings';
  static const profile = '/profile';

  // ZTE companion routes. The legacy constants above remain so existing
  // protocol/test helpers keep compiling; only these routes are navigable.
  static const wan = '/wan';
  static const wifi = '/wifi';
  static const lan = '/lan';
  static const forwarding = '/forwarding';
  static const firewall = '/firewall';
  static const dns = '/dns';
  static const qos = '/qos';
  static const backups = '/backups';
  static const config = '/config';
  static const audit = '/audit';
  static const system = '/system';
  static const advanced = '/advanced';

  static bool isAuthRoute(String location) => const {
    signIn,
    signUp,
    forgot,
    otp,
    lock,
    resetPassword,
    authCallback,
  }.contains(location);
}

@immutable
class NavItem {
  const NavItem(this.label, this.path, this.icon, {this.inSidebar = true});

  /// English label. Also the fallback if a translation is missing.
  final String label;
  final String path;
  final IconData icon;

  /// Whether the sidebar lists this item.
  ///
  /// Profile is reachable from the account menu, where people look for it, and
  /// listing it again under "Build" both mis-grouped it and pushed the last
  /// real nav row under the promo card. It stays here so the command palette
  /// and the page-title lookup still resolve it.
  final bool inSidebar;

  /// Localised label. Kept as a lookup rather than a stored string so the
  /// sidebar re-reads it when the locale changes.
  String labelOf(L l) => switch (path) {
    R.dashboard => l.navDashboard,
    R.projects => l.navProjects,
    R.orders => l.navOrders,
    R.customers => l.navCustomers,
    R.products => l.navProducts,
    R.inbox => l.navInbox,
    R.kanban => l.navBoard,
    R.calendar => l.navCalendar,
    R.chat => l.navChat,
    R.components => l.navComponents,
    R.forms => l.navForms,
    R.wizard => l.navWizard,
    R.settings => l.navSettings,
    R.profile => l.navProfile,
    _ => label,
  };
}

/// The sidebar on desktop, the bottom bar on mobile — same source, so the two
/// can never drift apart.
///
/// Grouped rather than flat: eleven undifferentiated rows is a list to read,
/// four labelled groups is a structure to scan.
@immutable
class NavGroup {
  const NavGroup(this.label, this.items);
  final String label;
  final List<NavItem> items;

  String labelOf(L l) => switch (label) {
    'Overview' => l.navOverview,
    'Manage' => l.navManage,
    'Apps' => l.navApps,
    'Build' => l.navBuild,
    _ => label,
  };
}

const kNavGroups = <NavGroup>[
  NavGroup('Router', [
    NavItem('Dashboard', R.dashboard, Icons.dashboard_outlined),
    NavItem('WAN', R.wan, Icons.public_outlined),
    NavItem('Wi-Fi', R.wifi, Icons.wifi_outlined),
    NavItem('LAN / DHCP', R.lan, Icons.router_outlined),
  ]),
  NavGroup('Network', [
    NavItem('Port Forwarding', R.forwarding, Icons.send_outlined),
    NavItem('Firewall', R.firewall, Icons.security_outlined),
    NavItem('DNS', R.dns, Icons.dns_outlined),
    NavItem('QoS', R.qos, Icons.speed_outlined),
  ]),
  NavGroup('Maintenance', [
    NavItem('Backups', R.backups, Icons.backup_outlined),
    NavItem('Config Explorer', R.config, Icons.folder_open_outlined),
    NavItem('Audit', R.audit, Icons.history_outlined),
    NavItem('System', R.system, Icons.settings_applications_outlined),
    NavItem('Advanced', R.advanced, Icons.tune_outlined),
    NavItem('Settings', R.settings, Icons.settings_outlined),
  ]),
];

/// Flattened, for the mobile bottom bar and for resolving the page title.
final kNav = [for (final g in kNavGroups) ...g.items];
