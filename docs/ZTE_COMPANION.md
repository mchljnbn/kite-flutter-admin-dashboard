# Cliantech: Wifi Dashboard

A local-only Flutter app for the ZTE F670L. It talks directly to the router
dashboard at `https://192.168.1.1/` from an Android device on the LAN. There is
no Python bridge, terminal, or local server in the runtime path. `server/` is
kept only as a protocol reference.

## Runtime architecture

- `lib/core/zte/zte_client.dart` implements login, `menuView`, `menuData`,
  encoded form posts, config download and session renewal in Dart.
- `lib/core/zte/zte_crypto.dart` implements the dashboard integrity `Check`
  header (RSA PKCS#1 v1.5 over a SHA-256 hex digest), AES-256-CBC form encoding
  with zero padding, and `config.bin` decryption.
- `lib/core/zte/zte_http_io.dart` pins the bundled router certificate with
  `SecurityContext.setTrustedCertificatesBytes` and a narrow callback that
  accepts only a byte-for-byte match on `192.168.1.1:443`. There is no blanket
  `badCertificateCallback`.
- `lib/core/zte/zte_auth_repository.dart` stores the router username and
  password in Android Keystore through `flutter_secure_storage`. The visible
  identity is always `Router Admin`; credentials are never rendered, logged or
  included in exports.
- `lib/core/zte/zte_storage.dart` keeps backups, decrypted config and the
  audit log in the app's private documents directory.
- `lib/core/zte/zte_providers.dart` gates every mutation: explicit confirmation
  first, then a fresh config backup, then the POST, then a value-free audit
  entry.

Kite remains the UI system. App screens live in `lib/features/zte/` and use
only the `package:kite_ui` surface. No YALA source, layout or substantial
expression was copied; YALA was used only as an architectural reference.

## Using the app

1. Open the app on a device connected to the router's LAN.
2. Enter the router admin username and password on the setup screen.
3. Use the sidebar (or drawer/bottom bar on mobile) to inspect WAN, Wi-Fi, LAN,
   forwarding, firewall, DNS and QoS state.
4. Use **Advanced** to edit a row from a router menu. Each change asks for
   confirmation and creates a backup before sending anything.
5. Use **Config explorer** to browse the decrypted backup. Passwords, tokens,
   keys, usernames, serial numbers, MAC addresses and similar values are masked.
6. Use **Audit** to see what changed, which fields were touched and which
   backup was taken. Values are never recorded.

Only `https://192.168.1.1/` is contacted. Plain HTTP times out on this router.

The login challenge is read from either `<ajax_response_xml_root>` (current
F670L firmware) or `<root>` (older bridge notes). Login success is JSON with
`login_need_refresh`; failure carries `lockingTime < 0` or `loginErrMsg`. No
router message, session token or challenge is logged or displayed.

Router tables are not standalone URLs. The client first loads the `menuView`
page that advertises the table, then uses the exact `<span class="form-action">`
URL for that `_tag`. This preserves per-page parameters such as `TypeUplink`
and `pageType` and avoids `SessionTimeout`/empty-table responses from guessed
`menuData` URLs.

## Known router state

- `NatPtMapping` forwards Storj TCP `28967` and Mysterium UDP `10000–60000` to
  `192.168.1.9`. There is no `4449` rule.
- `FWPM` still contains stale entries (Storj listed as UDP and Mysterium as
  `56000–56100`). The app surfaces this as a warning until the tables are
  reconciled. It does not silently "fix" them.
- DNS remains `8.8.8.8` / `1.1.1.1`. There is no guest SSID.
- 6RD is unused because the ISP did not provide tunnel parameters.

## Limitations

- The WAN address is CGNAT (`100.68.0.253`), so inbound IPv4 from the internet
  is impossible without a public IP, VPS or tunnel. Port forwarding to
  `192.168.1.9` only works from inside the LAN.
- There is no usable global IPv6 address or delegated prefix, so IPv6 does not
  restore inbound reachability.
- The F670L cannot host the native Piso Wi-Fi captive portal. That requires a
  separate gateway such as a Raspberry Pi, Orange Pi or OpenWrt device.
- 160 MHz Wi-Fi is unsupported by the hardware/firmware; 5 GHz tops out at
  80 MHz.
- "Robust mode" is not a router setting; it means doing the work thoroughly.

## Secrets and backups

- `config.bin` and its decrypted XML contain router secrets. Do not share them.
  The app masks those values on screen and in the audit log; raw backup files
  remain only in the app's private storage because they are needed to restore
  the router. Router admin credentials are written only to Keystore.
- The PPPoE secret file (`/root/router-backups/pppoe-credentials-2026-11-28.txt`,
  mode `600`) is private and must never be pasted into chat or committed.
- The verified dashboard credentials are not hardcoded in Dart. Enter them on
  the setup screen; they are saved only to Keystore.

## Validation

Validated with Flutter 3.47.9 / Dart 3.13.7:

```sh
flutter pub get
dart format --set-exit-if-changed .
flutter analyze --fatal-infos
flutter test
ANDROID_HOME=/opt/android-sdk flutter build apk --release
```

- Formatting is clean (104 files, 0 changed).
- Static analysis reports no issues.
- The full suite passes (95 tests), including `test/zte_core_test.dart`.

## Release signing

The Android release APK is signed in GitHub Actions. Configure these repository
secrets before running `.github/workflows/zte-release.yml`:

- `ANDROID_KEYSTORE_BASE64` — base64-encoded JKS keystore
- `ANDROID_KEYSTORE_PASSWORD` — keystore password
- `ANDROID_KEY_ALIAS` — key alias
- `ANDROID_KEY_PASSWORD` — key password

The manifest grants `android.permission.INTERNET`. The app only contacts
`https://192.168.1.1/` with the bundled certificate; no cleartext traffic is
enabled.

On Android, `setTrustedCertificatesBytes` receives the bundled PEM text. The
router certificate has no IP SAN, so a narrow callback allows an IP-address
match only when the presented certificate is byte-for-byte identical to the
bundled one and the endpoint is exactly `192.168.1.1:443`. No other certificate
or host is accepted.
