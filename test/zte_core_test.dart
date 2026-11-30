import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:kite/core/zte/zte_client.dart';
import 'package:kite/core/zte/zte_config.dart';
import 'package:kite/core/zte/zte_crypto.dart';
import 'package:kite/core/zte/zte_http_io.dart';
import 'package:kite/core/zte/zte_models.dart';
import 'package:kite/core/zte/zte_pages.dart';
import 'package:kite/core/zte/zte_providers.dart';
import 'package:kite/core/zte/zte_storage.dart';
import 'package:kite/features/zte/zte_common.dart';

void main() {
  group('config redaction', () {
    test('masks secrets, keys and device identifiers', () {
      for (final key in [
        'Password',
        'PassSeed',
        'PreSharedKey',
        'KeyPassphrase',
        'UserName',
        'Token',
        'SerialNumber',
        'MAC',
        'chaddr',
        'BSSID',
      ]) {
        expect(redactValue(key, 'super-secret-value'), '••••••', reason: key);
      }
    });

    test('keeps ordinary router fields readable', () {
      expect(redactValue('SSID', 'Home-5G'), 'Home-5G');
      expect(redactValue('Enable', '1'), '1');
    });

    test('sanitizes parsed config tables', () {
      const xml =
          '<Root><Tbl name="WLANPSK"><Row>'
          '<DM name="SSID" val="Home-5G"/>'
          '<DM name="PreSharedKey" val="hunter2"/>'
          '</Row></Tbl></Root>';
      final summary = summarizeConfigBytes(utf8.encode(xml));
      expect(summary.tableCount, 1);
      expect(summary.features.single.name, 'Wi-Fi');
      final row = summary.features.single.tables.single.sample.single;
      expect(row['SSID'], 'Home-5G');
      expect(row['PreSharedKey'], '••••••');
    });
  });

  group('protocol helpers', () {
    test('parses the bundled router RSA public key', () {
      final pem = File('assets/zte_pub.pem').readAsStringSync();
      final key = parseRsaPublicKey(pem);
      final modulus = key.modulus!;
      expect(modulus.bitLength, greaterThan(1024));
      expect(
        rsaPkcs1Encrypt(key, utf8.encode('abc')).length,
        (modulus.bitLength + 7) ~/ 8,
      );
    });

    test('uses zero-padded AES-256-CBC with the documented key derivation', () {
      final encrypted = aesEncryptText(
        'hello',
        '1234567890123456',
        '6543210987654321',
      );
      expect(encrypted, '0vtvNrmYlxrBcpu0DIW2RA==');
    });

    test('rejects a backup without the ZTE magic header', () {
      expect(
        () => decryptConfig(
          Uint8List(512),
          serial: 'ZTEGD4A8F45A',
          mac: 'F4:2D:06:CA:3B:A2',
        ),
        throwsA(isA<ZteException>()),
      );
    });
  });

  group('ajax responses', () {
    test('masks secret fields even in live dashboard data', () {
      final response = parseAjaxResponse(
        '<ajax_response_xml_root>'
        '<IF_ERRORID>0</IF_ERRORID>'
        '<PPP><Instance><ParaName>Password</ParaName>'
        '<ParaValue>hunter2</ParaValue></Instance></PPP>'
        '</ajax_response_xml_root>',
      );
      expect(response.ok, isTrue);
      expect(response.rows('PPP').single['Password'], '••••••');
    });

    test('selects the advertised action for the requested table', () {
      const html =
          '<span class="form-action">'
          '/?_type=menuData&amp;_tag=wan_internetstatus_lua.lua'
          '&amp;TypeUplink=2&amp;pageType=1</span>'
          '<span class="form-action">'
          '/?_type=menuData&amp;_tag=wan_internet_lua.lua'
          '&amp;TypeUplink=2&amp;pageType=0</span>';
      expect(
        parseFormAction(html, 'wan_internet_lua.lua'),
        contains('pageType=0'),
      );
      expect(
        parseFormAction(html, 'wan_internetstatus_lua.lua'),
        contains('pageType=1'),
      );
      expect(parseFormAction(html, 'missing_lua.lua'), isNull);
    });

    test('maps every displayed table to a router menu page', () {
      for (final menu in zteMenus.values) {
        if (menu.tag == 'usrCfgMgr') continue;
        expect(zteMenuPageByTag[menu.tag], menu.page, reason: menu.tag);
      }
    });

    test('keeps malformed audit lines from hiding later entries', () {
      final entries = ZteAuditEntry.decodeLines([
        '{broken',
        '{"at":"2026-01-01T00:00:00.000","action":"backup","result":"ok"}',
      ]);
      expect(entries, hasLength(1));
      expect(entries.single.result, 'ok');
    });
  });

  group('port forwarding consistency', () {
    test('reports stale FWPM rules that disagree with NAT', () {
      final warning = portForwardWarning(
        [
          {
            'Alias': 'Storj_TCP',
            'Enable': '1',
            'Protocol': '0',
            'ExternPort': '28967',
            'ExternPortEndRange': '28967',
            'InternalPort': '28967',
            'InternalPortEndRange': '28967',
            'InternalClient': '192.168.1.9',
          },
        ],
        [
          {
            'Name': 'Storj_TCP',
            'Protocol': '0',
            'MinExtPort': '28967',
            'MaxExtPort': '28967',
            'MinIntPort': '28967',
            'MaxIntPort': '28967',
            'InternalHost': '192.168.1.9',
          },
        ],
      );
      expect(warning, contains('Storj_TCP'));
      expect(warning, contains('differs'));
    });

    test('stays quiet when the two tables agree', () {
      final nat = [
        {
          'Alias': 'Rule',
          'Enable': '1',
          'Protocol': '0',
          'ExternPort': '80',
          'ExternPortEndRange': '80',
          'InternalPort': '8080',
          'InternalPortEndRange': '8080',
          'InternalClient': '192.168.1.9',
        },
      ];
      final firewall = [
        {
          'Name': 'Rule',
          'Enable': '1',
          'Protocol': '0',
          'MinExtPort': '80',
          'MaxExtPort': '80',
          'MinIntPort': '8080',
          'MaxIntPort': '8080',
          'InternalHost': '192.168.1.9',
        },
      ];
      expect(portForwardWarning(nat, firewall), isNull);
    });
  });

  group('router certificate pin', () {
    test('accepts only the pinned certificate on the router endpoint', () {
      final pem = File('assets/router_cert.pem').readAsStringSync();
      final der = decodePemDer(pem);
      expect(
        isPinnedRouterCertificate(
          actualDer: der,
          pinnedDer: der,
          host: '192.168.1.1',
          port: 443,
        ),
        isTrue,
      );
      expect(
        isPinnedRouterCertificate(
          actualDer: der,
          pinnedDer: der,
          host: '192.168.1.2',
          port: 443,
        ),
        isFalse,
      );
      expect(
        isPinnedRouterCertificate(
          actualDer: der,
          pinnedDer: der,
          host: '192.168.1.1',
          port: 80,
        ),
        isFalse,
      );
      expect(
        isPinnedRouterCertificate(
          actualDer: Uint8List.fromList([...der, 0]),
          pinnedDer: der,
          host: '192.168.1.1',
          port: 443,
        ),
        isFalse,
      );
    });
  });

  group('login challenge parsing', () {
    test('reads the challenge from both router response shapes', () {
      expect(
        parseLoginChallenge(
          '<ajax_response_xml_root>abc123</ajax_response_xml_root>',
        ),
        'abc123',
      );
      expect(parseLoginChallenge('<root>abc123</root>'), 'abc123');
    });

    test('unescapes the challenge and rejects blank responses', () {
      expect(parseLoginChallenge('<root>a&amp;b</root>'), 'a&b');
      expect(
        parseLoginChallenge(
          '<ajax_response_xml_root>  </ajax_response_xml_root>',
        ),
        isNull,
      );
      expect(parseLoginChallenge('<html>login</html>'), isNull);
    });

    test('recognizes JSON and XML login failures', () {
      expect(
        isZteLoginFailure(
          '{"lockingTime":-1,"loginErrMsg":"bad","promptMsg":"","sess_token":"x"}',
        ),
        isTrue,
      );
      expect(
        isZteLoginFailure(
          '<ajax_response_xml_root><IF_ERRORID>-1</IF_ERRORID></ajax_response_xml_root>',
        ),
        isTrue,
      );
      expect(
        isZteLoginFailure('{"sess_token":"x","login_need_refresh":true}'),
        isFalse,
      );
    });
  });

  group('mutation guard', () {
    test('refuses a change without explicit confirmation', () async {
      const mutations = ZteMutations(client: null, storage: ZteStorage());
      expect(
        () => mutations.apply(
          page: 'wlanBasic',
          tag: 'wlan_wlanbasiconoff_lua.lua',
          fields: const {'Enable': '0'},
          confirm: false,
        ),
        throwsA(isA<ZteException>()),
      );
      expect(
        () => mutations.reboot(confirm: false),
        throwsA(isA<ZteException>()),
      );
    });
  });
}
