#!/usr/bin/env python3
"""Local bridge between the Flutter companion app and a ZTE F670L router.

Design rules:
- Router credentials stay on this machine; the Flutter app never receives them.
- Every mutation creates a config backup first unless explicitly disabled.
- All responses are JSON; audit logs contain field names but never field values.
- Only Python's standard library and the openssl CLI are required.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import html
import http.cookiejar
import json
import os
import re
import secrets
import ssl
import struct
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib
from datetime import datetime
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from xml.etree import ElementTree as ET

BASE_URL = os.getenv('ZTE_BASE_URL', 'https://192.168.1.1').rstrip('/')
BACKUP_DIR = Path(os.getenv('ZTE_BACKUP_DIR', '/root/router-backups'))
STATE_DIR = Path(os.getenv('ZTE_STATE_DIR', str(Path.home() / '.zte-companion')))
PUBKEY_PATH = Path(os.getenv('ZTE_PUBKEY', str(Path(__file__).resolve().parent / 'certs' / 'zte_pub.pem')))
BRIDGE_PORT = int(os.getenv('ZTE_BRIDGE_PORT', '8787'))
SERIAL = os.getenv('ZTE_SERIAL', 'ZTEGD4A8F45A')
MAC = os.getenv('ZTE_MAC', 'F4:2D:06:CA:3B:A2')
IV_STRING = 'ZTE%FN$GponNJ025'

CREDENTIALS_PATH = STATE_DIR / 'router-credentials.json'
TOKEN_PATH = STATE_DIR / 'bridge_token'
AUDIT_PATH = STATE_DIR / 'audit.jsonl'

ZTE_MAGIC = b'\x99\x99\x99\x99\x44\x44\x44\x44\x55\x55\x55\x55\xaa\xaa\xaa\xaa'

MENUS: dict[str, dict[str, str]] = {
    'status': {'page': 'devmgr_statusmgr', 'tag': 'devmgr_statusmgr_lua.lua'},
    'wan': {'page': 'ethWanConfig', 'tag': 'wan_internet_lua.lua'},
    'wanStatus': {'page': 'ethWanConfig', 'tag': 'wan_internetstatus_lua.lua'},
    'dns': {'page': 'dns', 'tag': 'dns_lua.lua'},
    'wifiOnOff': {'page': 'wlanBasic', 'tag': 'wlan_wlanbasiconoff_lua.lua'},
    'wifiBasic': {'page': 'wlanBasic', 'tag': 'wlan_wlanbasicadconf_lua.lua'},
    'wifiSsid': {'page': 'wlanSsid', 'tag': 'wlan_wlansssidconf_lua.lua'},
    'wifiStatus': {'page': 'wlanStatus', 'tag': 'wlan_wlanstatus_lua.lua'},
    'wifiClients': {'page': 'wlanClientStat', 'tag': 'wlan_client_stat_lua.lua'},
    'dhcpBasic': {'page': 'lanMgrIpv4', 'tag': 'Localnet_LanMgrIpv4_DHCPBasicCfg_lua.lua'},
    'dhcpReservations': {'page': 'lanMgrIpv4', 'tag': 'Localnet_LanMgrIpv4_DHCPStaticRule_lua.lua'},
    'dhcpHosts': {'page': 'lanMgrIpv4', 'tag': 'Localnet_LanMgrIpv4_DHCPHostInfo_lua.lua'},
    'portForwarding': {'page': 'firewall_portforwarding', 'tag': 'firewall_portforwarding_lua.lua'},
    'firewall': {'page': 'firewall_config', 'tag': 'firewall_config_lua.lua'},
    'qos': {'page': 'qosBasic', 'tag': 'qos_basic_m.lua'},
    'optical': {'page': 'pon', 'tag': 'optical_info_lua.lua'},
    'lanStatus': {'page': 'localNetStatus', 'tag': 'status_lan_info_lua.lua'},
    'backup': {'page': 'usrCfgMgr', 'tag': 'usrCfgMgr'},
    'reboot': {'page': 'devmgr_restartmgr', 'tag': 'devmgr_restartmgr_lua.lua'},
}

SENSITIVE_RE = re.compile(
    r'(password|passwd|pwd|secret|token|credential|private|session|'
    r'(^|_)user(name)?($|_)|account|serial|(^|_)sn($|_)|'
    r'mac|chaddr|bssid|dmac|linklocal)',
    re.IGNORECASE,
)

TABLE_FEATURES: list[tuple[tuple[str, ...], str]] = [
    (('voip', 'devpots', 'voipvp'), 'VoIP / Telephony'),
    (('guestwifi',), 'Guest Wi-Fi'),
    (('wlan', 'wifi', 'multiap', 'aclcfg', 'ssidbackup'), 'Wi-Fi'),
    (('natptmapping', 'natpt', 'nat'), 'Port Forwarding / NAT'),
    (('fwpm', 'fw', 'portcontrol', 'portredirect', 'upnp'), 'Firewall / NAT'),
    (('dhcp4', 'dhcpscomm', 'landhcp'), 'DHCPv4 / LAN'),
    (('dhcp6', 'addr6', 'prefix', 'ipv6', '6rd', 'ndifset', 'nd', 'rais', 'ra'), 'IPv6'),
    (('dns',), 'DNS'),
    (('gpon', 'optical', 'tcont', 'omci'), 'PON / Optical'),
    (('tr069', 'mgtserver', 'paraminfo', 'paramattr', 'scheduleinform',
      'cmdparaminfo', 'ddns'), 'TR-069 / ISP Management'),
    (('devinfo', 'userif', 'devauthinfo', 'acwebaccess', 'telnetcfg', 'ftpserver',
      'ftpuser', 'samba', 'usb', 'upgrade', 'portbinding', 'srmcfg', 'timepolicy',
      'fwpurl', 'thtfwportsc'), 'Management / Admin'),
    (('sntp', 'timesyn', 'log', 'hlt', 'cpu', 'ffe', 'wdinfo', 'multiwd', 'dms',
      'dss', 'downloaddiag', 'uploaddiag', 'downloadlist', 'uploadlist',
      'pingdiag', 'udpechosdiag', 'supporteddatamodel'), 'System / Time / Logs'),
    (('igmp', 'mld', 'multicast'), 'Multicast'),
    (('qos',), 'QoS'),
    (('eth', 'brport', 'brgrp', 'bridge', 'lan', 'loop', 'portlocate',
      'falsifydefend', 'banport', 'hostname', 'macfilter'), 'Ethernet / LAN'),
    (('wan', 'ppp', 'ipinterface', 'ipglobal', 'ipv4', 'router', 'route',
      'prong', 'proute', 'prip', 'rip', 'dslite', 'l2tp', 'multiuplink', 'relation',
      'wwan'), 'WAN / PPPoE / Routing'),
]


class BridgeError(Exception):
    def __init__(self, message: str, status: int = 500):
        super().__init__(message)
        self.status = status


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def now_stamp() -> str:
    return datetime.now().strftime('%Y%m%d-%H%M%S')


def ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        path.chmod(0o700)
    except OSError:
        pass


def load_credentials() -> tuple[str, str]:
    username = os.getenv('ZTE_USERNAME', '')
    password = os.getenv('ZTE_PASSWORD', '')
    if username and password:
        return username, password
    if CREDENTIALS_PATH.exists():
        try:
            payload = json.loads(CREDENTIALS_PATH.read_text(encoding='utf-8'))
            username = username or str(payload.get('username', ''))
            password = password or str(payload.get('password', ''))
        except (OSError, ValueError) as exc:
            raise BridgeError(f'Could not read credentials file: {exc}', 500) from exc
    if not username or not password:
        raise BridgeError(
            'Router credentials are not configured. Set ZTE_USERNAME/ZTE_PASSWORD or run: '
            'python3 server/zte_bridge.py --setup-credentials',
            503,
        )
    return username, password


def load_bridge_token() -> str | None:
    configured = os.getenv('ZTE_BRIDGE_TOKEN')
    if configured is not None:
        return None if configured.lower() in {'none', 'disabled', 'off', ''} else configured
    ensure_private_dir(STATE_DIR)
    if TOKEN_PATH.exists():
        token = TOKEN_PATH.read_text(encoding='utf-8').strip()
        if token:
            return token
    token = secrets.token_urlsafe(24)
    TOKEN_PATH.write_text(token + '\n', encoding='utf-8')
    TOKEN_PATH.chmod(0o600)
    print(f'Generated bridge token: {token}', file=sys.stderr)
    print(f'Store it in the Flutter app settings. Token file: {TOKEN_PATH}', file=sys.stderr)
    return token


def rsa_pkcs1_encrypt(data: bytes) -> bytes:
    if not PUBKEY_PATH.exists():
        raise BridgeError(f'Missing router public key: {PUBKEY_PATH}', 500)
    result = subprocess.run(
        [
            'openssl', 'pkeyutl', '-encrypt', '-pubin', '-inkey', str(PUBKEY_PATH),
            '-pkeyopt', 'rsa_padding_mode:pkcs1',
        ],
        input=data,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise BridgeError(f'RSA encryption failed: {result.stderr.decode(errors="ignore")}', 500)
    return result.stdout


def aes_encrypt_text(plain: str, keystr: str, ivstr: str) -> str:
    key = sha256_hex(keystr)
    iv = sha256_hex(ivstr)[:32]
    raw = plain.encode()
    padded = raw + b'\x00' * ((-len(raw)) % 16)
    with subprocess.Popen(
        [
            'openssl', 'enc', '-aes-256-cbc', '-nopad', '-K', key, '-iv', iv,
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc:
        encrypted, err = proc.communicate(padded)
    if proc.returncode != 0:
        raise BridgeError(f'AES encryption failed: {err.decode(errors="ignore")}', 500)
    return base64.b64encode(encrypted).decode()


def random_key_iv() -> tuple[str, str]:
    return (
        f'{secrets.randbelow(10 ** 16):016d}',
        f'{secrets.randbelow(10 ** 16):016d}',
    )


def parse_ajax_response(text: str) -> dict:
    result: dict = {'meta': {}, 'groups': {}, 'error': {}}
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        result['raw'] = text[:4000]
        return result
    for child in root:
        tag = child.tag
        value = (child.text or '').strip()
        if tag.startswith('IF_ERROR'):
            result['error'][tag] = value
        elif tag == 'Instance':
            result['groups'].setdefault('_root', []).append(_instance_to_dict(child))
        elif child.find('Instance') is not None:
            rows = []
            for inst in child.findall('Instance'):
                rows.append(_instance_to_dict(inst))
            result['groups'][tag] = rows
        else:
            result['meta'][tag] = value
    return result


def _instance_to_dict(inst: ET.Element) -> dict[str, str]:
    """Parse a live menuData <Instance> with alternating ParaName/ParaValue."""
    row: dict[str, str] = {}
    children = list(inst)
    for index in range(0, len(children) - 1, 2):
        if children[index].tag == 'ParaName':
            row[children[index].text or ''] = children[index + 1].text or ''
    return row


def _dm_row(row: ET.Element) -> dict[str, str]:
    """Parse a stored config <Row> containing <DM name=... val=... /> entries."""
    return {
        dm.get('name', ''): dm.get('val', '')
        for dm in row.findall('DM')
    }


def is_success(parsed: dict) -> bool:
    error = parsed.get('error', {})
    error_id = str(error.get('IF_ERRORID', '0'))
    return error_id in {'0', 'SUCC', ''}


def redact_value(key: str, value: object, limit: int = 240) -> object:
    if value is None:
        return None
    text = str(value)
    if SENSITIVE_RE.search(key) and text:
        return '••••••'
    if len(text) > limit:
        return text[:limit] + '…'
    return text


def sanitize_rows(rows: list[dict]) -> list[dict]:
    return [{key: redact_value(key, value) for key, value in row.items()} for row in rows]


def feature_for_table(name: str) -> str:
    lowered = name.lower()
    for prefixes, feature in TABLE_FEATURES:
        if any(lowered.startswith(prefix) for prefix in prefixes):
            return feature
    return 'Other'


class FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.fields: list[dict] = []
        self._current: dict | None = None
        self._option: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = {key: (value or '') for key, value in attrs}
        if tag in {'input', 'select', 'textarea'}:
            field = {
                'tag': tag,
                'id': attr.get('id'),
                'name': attr.get('name'),
                'type': attr.get('type', 'text' if tag == 'input' else tag),
                'value': attr.get('value', '') if tag == 'input' else None,
                'encode': attr.get('encode', ''),
                'hidden': tag == 'input' and attr.get('type') == 'hidden',
                'disabled': 'disabled' in attr,
                'options': [],
            }
            if field['id']:
                self.fields.append(field)
                self._current = field
        elif tag == 'option' and self._current and self._current['tag'] == 'select':
            self._option = {
                'value': html.unescape(attr.get('value', '')),
                'label': '',
            }

    def handle_data(self, data: str) -> None:
        if self._option is not None:
            self._option['label'] += data.strip()

    def handle_endtag(self, tag: str) -> None:
        if tag == 'option' and self._option is not None and self._current is not None:
            self._current['options'].append(self._option)
            self._option = None
        elif tag in {'input', 'select', 'textarea'}:
            self._current = None


class ZteClient:
    def __init__(self, username: str, password: str) -> None:
        self.username = username
        self.password = password
        self.token = ''
        self.logged_in = False
        self.cookies = http.cookiejar.CookieJar()
        context = ssl._create_unverified_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context),
            urllib.request.HTTPCookieProcessor(self.cookies),
        )

    def _request(
        self,
        path: str,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: int = 25,
    ) -> tuple[bytes, dict[str, str]]:
        default_headers = {
            'Referer': f'{BASE_URL}/',
            'User-Agent': 'ZteCompanionBridge/1.0',
        }
        if headers:
            default_headers.update(headers)
        request = urllib.request.Request(BASE_URL + path, data=data, headers=default_headers)
        try:
            with self.opener.open(request, timeout=timeout) as response:
                return response.read(), {k.lower(): v for k, v in response.headers.items()}
        except urllib.error.HTTPError as exc:
            body = exc.read()
            raise BridgeError(f'Router HTTP {exc.code}: {body[:300]!r}', 502) from exc
        except urllib.error.URLError as exc:
            raise BridgeError(f'Cannot reach router at {BASE_URL}: {exc.reason}', 502) from exc

    def login(self) -> None:
        self.logged_in = False
        self.token = ''
        self.cookies.clear()
        entry_raw, _ = self._request('/?_type=loginData&_tag=login_entry')
        entry = entry_raw.decode('utf-8', errors='ignore')
        session_match = re.search(r'"sess_token"\s*:\s*"([^"]+)"', entry)
        if not session_match:
            raise BridgeError('Could not read router session token', 502)
        sess_token = session_match.group(1)

        token_raw, _ = self._request('/?_type=loginData&_tag=login_token')
        token_match = re.search(
            r'<(?:root|ajax_response_xml_root)>(.*?)</(?:root|ajax_response_xml_root)>',
            token_raw.decode('utf-8', errors='ignore'),
            re.S,
        )
        if not token_match:
            raise BridgeError('Could not read router login challenge token', 502)
        self.token = html.unescape(token_match.group(1)).strip()

        password_hash = sha256_hex(self.password + self.token)
        body = urllib.parse.urlencode({
            'action': 'login',
            'Password': password_hash,
            'Username': self.username,
            '_sessionTOKEN': sess_token,
        }).encode()
        response, _ = self._request(
            '/?_type=loginData&_tag=login_entry',
            data=body,
            headers={
                'X-Requested-With': 'XMLHttpRequest',
                'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
            },
        )
        text = response.decode('utf-8', errors='ignore')
        json_error = re.search(
            r'"lockingTime"\s*:\s*(-?\d+)|"loginErrMsg"\s*:\s*"([^"]+)"',
            text,
        )
        locking_time = int(json_error.group(1)) if json_error and json_error.group(1) else 0
        login_message = json_error.group(2).strip() if json_error and json_error.group(2) else ''
        if (
            re.search(r'IF_ERRORID>\s*(?!0\b)-?\d+', text)
            or locking_time < 0
            or login_message
            or 'login failed' in text.lower()
        ):
            raise BridgeError('Router rejected the saved credentials', 401)
        self.logged_in = True

    def ensure_login(self) -> None:
        if not self.logged_in:
            self.login()

    def menu_view(self, page: str) -> str:
        self.ensure_login()
        path = f'/?_type=menuView&_tag={urllib.parse.quote(page)}&Menu3Location=0'
        raw, _ = self._request(path)
        return raw.decode('utf-8', errors='ignore')

    def menu_data(self, tag: str, extra: str = '') -> dict:
        for attempt in range(2):
            self.ensure_login()
            path = f'/?_type=menuData&_tag={urllib.parse.quote(tag)}{extra}'
            raw, _ = self._request(
                path,
                headers={
                    'X-Requested-With': 'XMLHttpRequest',
                    'Referer': f'{BASE_URL}/?_type=menuView&_tag={urllib.parse.quote(tag)}&Menu3Location=0',
                },
            )
            text = raw.decode('utf-8', errors='ignore')
            if 'has expired' in text.lower() or '-1452' in text:
                self.logged_in = False
                continue
            return parse_ajax_response(text)
        raise BridgeError('Router session expired and re-login did not help', 401)

    def get_form(self, page: str, tag: str) -> dict:
        page_html = self.menu_view(page)
        parser = FormParser()
        parser.feed(page_html)
        action_match = re.search(r'<span class="form-action">(.*?)</span>', page_html, re.S)
        action = html.unescape(action_match.group(1)).strip() if action_match else (
            f'/?_type=menuData&_tag={urllib.parse.quote(tag)}'
        )
        return {
            'page': page,
            'tag': tag,
            'url': action,
            'fields': parser.fields,
        }

    def post_form(self, page: str, tag: str, fields: dict, action: str = 'Apply') -> dict:
        self.ensure_login()
        form = self.get_form(page, tag)
        data = self.menu_data(tag)
        encoded_names = {
            part.strip()
            for part in str(data.get('meta', {}).get('encode', '')).split(',')
            if part.strip()
        }
        values: dict[str, str] = {}
        for key, value in fields.items():
            if value is None:
                continue
            values[str(key)] = str(value)

        encoded_keys: list[str] = []
        for name in encoded_names:
            for key in values:
                if key == name or key.startswith(name):
                    encoded_keys.append(key)
                    break

        keystr = ivstr = ''
        if encoded_keys:
            keystr, ivstr = random_key_iv()
            for key in encoded_keys:
                value = values[key]
                if key.startswith('Password') and (not value.strip() or '\t' in value):
                    value = self.password
                elif key.startswith('UserName') and (not value.strip() or '\t' in value):
                    value = self.username
                values[key] = aes_encrypt_text(value, keystr, ivstr)
            values['encode'] = base64.b64encode(
                rsa_pkcs1_encrypt(f'{keystr}+{ivstr}'.encode())
            ).decode()

        ordered: dict[str, str] = {'IF_ACTION': action}
        ordered.update(values)
        ordered['_sessionTOKEN'] = self.token
        body = urllib.parse.urlencode(ordered)
        check = base64.b64encode(rsa_pkcs1_encrypt(sha256_hex(body).encode())).decode()
        response, _ = self._request(
            form['url'],
            data=body.encode(),
            headers={
                'X-Requested-With': 'XMLHttpRequest',
                'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
                'Check': check,
                'Referer': f'{BASE_URL}/?_type=menuView&_tag={urllib.parse.quote(page)}&Menu3Location=0',
            },
            timeout=40,
        )
        return parse_ajax_response(response.decode('utf-8', errors='ignore'))


def decrypt_config_file(src: Path, dst: Path) -> None:
    ensure_private_dir(STATE_DIR)
    blob = src.read_bytes()
    if not blob.startswith(ZTE_MAGIC):
        raise BridgeError('Backup file does not look like a ZTE config.bin', 400)
    ciphertext_offset = 16 + 112 + 12 + 5 + 24 + 36 + 12
    ciphertext = blob[ciphertext_offset:]
    key = hashlib.sha256(
        (SERIAL[4:] + ''.join(reversed(MAC.lower().split(':')))).encode()
    ).digest()
    iv = hashlib.sha256(IV_STRING.encode()).digest()[:16]
    inner_path = STATE_DIR / f'zte-inner-{uuid.uuid4().hex}.bin'
    try:
        inner_path.write_bytes(ciphertext)
        result = subprocess.run(
            [
                'openssl', 'enc', '-d', '-aes-256-cbc', '-K', key.hex(), '-iv', iv.hex(),
                '-nopad', '-in', str(inner_path),
            ],
            capture_output=True,
            check=False,
        )
        if result.returncode != 0:
            raise BridgeError(f'Config decryption failed: {result.stderr.decode(errors="ignore")}', 500)
        inner = result.stdout
        total = struct.unpack('>I', inner[8:12])[0]
        position = 60
        output = bytearray()
        while len(output) < total:
            if position + 12 > len(inner):
                raise BridgeError('Truncated compressed config payload', 500)
            raw_len, comp_len, _more = struct.unpack('>3I', inner[position:position + 12])
            position += 12
            output += zlib.decompress(inner[position:position + comp_len])
            position += comp_len
        dst.write_bytes(bytes(output[:total]))
    finally:
        inner_path.unlink(missing_ok=True)


def create_backup(client: ZteClient) -> dict:
    ensure_private_dir(BACKUP_DIR)
    page_html = client.menu_view('usrCfgMgr')
    token_match = re.search(
        r'id="TOKEN_DOWNLOAD"[^>]*value="([^"]*)"', page_html, re.I
    )
    download_token = html.unescape(token_match.group(1)) if token_match else client.token
    allow_path = '/?_type=menuData&_tag=updownload_prevent_ctl.lua&sessToken=' + urllib.parse.quote(download_token)
    allow_raw, _ = client._request(
        allow_path,
        headers={
            'X-Requested-With': 'XMLHttpRequest',
            'Referer': f'{BASE_URL}/?_type=menuView&_tag=usrCfgMgr&Menu3Location=0',
        },
    )
    allow = parse_ajax_response(allow_raw.decode('utf-8', errors='ignore'))
    if not is_success(allow):
        raise BridgeError(f'Router refused backup permission: {allow.get("error", {})}', 502)

    boundary = '----ZteCompanion' + uuid.uuid4().hex
    parts = []
    for name, value in (('config', ''), ('TOKEN_DOWNLOAD', download_token)):
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
        )
    parts.append(f'--{boundary}--\r\n'.encode())
    body = b''.join(parts)
    raw, _ = client._request(
        '/?_type=menuData&_tag=do_download_usercfg.lua',
        data=body,
        headers={
            'X-Requested-With': 'XMLHttpRequest',
            'Content-Type': f'multipart/form-data; boundary={boundary}',
            'Referer': f'{BASE_URL}/?_type=menuView&_tag=usrCfgMgr&Menu3Location=0',
        },
        timeout=60,
    )
    if not raw.startswith(ZTE_MAGIC):
        raise BridgeError(
            f'Unexpected backup response: {raw[:300]!r}',
            502,
        )
    stamp = now_stamp()
    bin_path = BACKUP_DIR / f'config-app-backup-{stamp}.bin'
    xml_path = bin_path.with_suffix('.xml')
    tmp_path = bin_path.with_suffix('.bin.part')
    tmp_path.write_bytes(raw)
    tmp_path.replace(bin_path)
    decrypt_config_file(bin_path, xml_path)
    return {
        'file': bin_path.name,
        'path': str(bin_path),
        'xml': str(xml_path),
        'size': len(raw),
        'sha256': hashlib.sha256(raw).hexdigest(),
        'createdAt': datetime.now().isoformat(timespec='seconds'),
    }


def list_backups() -> list[dict]:
    items = []
    for path in sorted(BACKUP_DIR.glob('*.bin'), key=lambda p: p.stat().st_mtime, reverse=True):
        stat = path.stat()
        items.append({
            'file': path.name,
            'path': str(path),
            'size': stat.st_size,
            'modifiedAt': datetime.fromtimestamp(stat.st_mtime).isoformat(timespec='seconds'),
        })
    return items


def latest_config_xml() -> Path | None:
    candidates = list(BACKUP_DIR.glob('*.xml'))
    if not candidates:
        return None
    return max(candidates, key=lambda p: p.stat().st_mtime)


def summarize_config(path: Path) -> dict:
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError) as exc:
        raise BridgeError(f'Could not parse config XML: {exc}', 500) from exc
    features: dict[str, list[dict]] = {}
    for table in root.findall('Tbl'):
        name = table.get('name', '')
        rows = [_dm_row(child) for child in table if child.tag in {'Row', 'Instance'}]
        fields = sorted({key for row in rows for key in row})
        feature = feature_for_table(name)
        features.setdefault(feature, []).append({
            'table': name,
            'rowCount': len(rows),
            'fields': fields,
            'sample': sanitize_rows(rows[:1]),
        })
    return {
        'file': path.name,
        'path': str(path),
        'tableCount': len(root.findall('Tbl')),
        'features': [
            {'name': feature, 'tables': tables}
            for feature, tables in sorted(features.items())
        ],
    }


def table_detail(table_name: str) -> dict:
    xml_path = latest_config_xml()
    if xml_path is None:
        raise BridgeError('No decrypted config XML is available yet', 404)
    if not re.fullmatch(r'[A-Za-z0-9_.-]+', table_name):
        raise BridgeError('Invalid table name', 400)
    root = ET.parse(xml_path).getroot()
    for table in root.findall('Tbl'):
        if table.get('name') == table_name:
            rows = [_dm_row(child) for child in table if child.tag in {'Row', 'Instance'}]
            return {
                'file': xml_path.name,
                'table': table_name,
                'rowCount': len(rows),
                'rows': sanitize_rows(rows),
            }
    raise BridgeError(f'Table not found: {table_name}', 404)


def audit(action: str, detail: dict) -> None:
    ensure_private_dir(STATE_DIR)
    entry = {
        'at': datetime.now().isoformat(timespec='seconds'),
        'action': action,
        **detail,
    }
    with AUDIT_PATH.open('a', encoding='utf-8') as handle:
        handle.write(json.dumps(entry, ensure_ascii=False) + '\n')
    try:
        AUDIT_PATH.chmod(0o600)
    except OSError:
        pass


class BridgeHandler(BaseHTTPRequestHandler):
    server_version = 'ZteCompanionBridge/1.0'
    client: ZteClient
    bridge_token: str | None
    lock: threading.Lock

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write('%s - %s\n' % (self.address_string(), fmt % args))

    def _send(self, payload: object, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type, X-Bridge-Token')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.end_headers()
        self.wfile.write(body)

    def _error(self, exc: BridgeError) -> None:
        self._send({'ok': False, 'error': str(exc)}, exc.status)

    def _authorized(self) -> bool:
        if self.bridge_token is None:
            return True
        return secrets.compare_digest(self.headers.get('X-Bridge-Token', ''), self.bridge_token)

    def _query(self) -> dict[str, str]:
        parsed = urllib.parse.urlparse(self.path)
        return {key: value[0] for key, value in urllib.parse.parse_qs(parsed.query).items()}

    def _read_json(self) -> dict:
        length = int(self.headers.get('Content-Length', '0'))
        if length <= 0:
            return {}
        try:
            payload = json.loads(self.rfile.read(length).decode('utf-8'))
        except (ValueError, UnicodeDecodeError) as exc:
            raise BridgeError(f'Invalid JSON body: {exc}', 400) from exc
        if not isinstance(payload, dict):
            raise BridgeError('JSON body must be an object', 400)
        return payload

    def do_OPTIONS(self) -> None:
        self._send({'ok': True})

    def do_GET(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        try:
            if path == '/api/health':
                self._send({
                    'ok': True,
                    'service': 'zte-companion-bridge',
                    'authRequired': self.bridge_token is not None,
                    'time': datetime.now().isoformat(timespec='seconds'),
                })
                return
            if not self._authorized():
                raise BridgeError('Missing or invalid bridge token', 401)
            if path == '/api/menus':
                self._send({'ok': True, 'menus': MENUS})
                return
            if path == '/api/status':
                with self.lock:
                    status = {}
                    for name in ('status', 'wan', 'wanStatus', 'wifiOnOff', 'wifiBasic',
                                 'dhcpReservations', 'portForwarding', 'qos', 'optical'):
                        menu = MENUS[name]
                        try:
                            parsed = self.client.menu_data(menu['tag'])
                            status[name] = {
                                'ok': is_success(parsed),
                                'error': parsed.get('error', {}),
                                'meta': parsed.get('meta', {}),
                                'groups': {
                                    key: sanitize_rows(rows)
                                    for key, rows in parsed.get('groups', {}).items()
                                },
                            }
                        except BridgeError as exc:
                            status[name] = {'ok': False, 'error': {'message': str(exc)}}
                    self._send({
                        'ok': True,
                        'router': BASE_URL,
                        'backups': len(list_backups()),
                        'status': status,
                    })
                return
            if path == '/api/router/data':
                query = self._query()
                tag = query.get('tag', '')
                extra = query.get('extra', '')
                if not re.fullmatch(r'[A-Za-z0-9_.-]+', tag):
                    raise BridgeError('Invalid data tag', 400)
                if extra and not re.fullmatch(r'[A-Za-z0-9_.&=+-]+', extra):
                    raise BridgeError('Invalid extra query', 400)
                with self.lock:
                    parsed = self.client.menu_data(tag, '&' + extra.lstrip('&') if extra else '')
                self._send({
                    'ok': is_success(parsed),
                    'error': parsed.get('error', {}),
                    'meta': parsed.get('meta', {}),
                    'groups': {
                        key: sanitize_rows(rows)
                        for key, rows in parsed.get('groups', {}).items()
                    },
                })
                return
            if path == '/api/router/form':
                query = self._query()
                page = query.get('page', '')
                tag = query.get('tag', '')
                if not re.fullmatch(r'[A-Za-z0-9_.-]+', page) or not re.fullmatch(r'[A-Za-z0-9_.-]+', tag):
                    raise BridgeError('Invalid page or tag', 400)
                with self.lock:
                    form = self.client.get_form(page, tag)
                self._send({'ok': True, 'form': form})
                return
            if path == '/api/backups':
                self._send({'ok': True, 'backups': list_backups()})
                return
            if path == '/api/config/summary':
                xml_path = latest_config_xml()
                if xml_path is None:
                    raise BridgeError('No decrypted config XML is available', 404)
                self._send({'ok': True, 'summary': summarize_config(xml_path)})
                return
            if path == '/api/config/table':
                table_name = self._query().get('name', '')
                self._send({'ok': True, 'table': table_detail(table_name)})
                return
            raise BridgeError('Not found', 404)
        except BridgeError as exc:
            self._error(exc)
        except Exception as exc:  # keep the bridge alive on unexpected errors
            self._error(BridgeError(f'Unexpected bridge error: {exc}', 500))

    def do_POST(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        try:
            if not self._authorized():
                raise BridgeError('Missing or invalid bridge token', 401)
            payload = self._read_json()
            if path == '/api/login':
                with self.lock:
                    self.client.login()
                audit('login', {'result': 'ok'})
                self._send({'ok': True, 'router': BASE_URL})
                return
            if path == '/api/backups':
                with self.lock:
                    backup = create_backup(self.client)
                audit('backup', {'file': backup['file']})
                self._send({'ok': True, 'backup': backup})
                return
            if path == '/api/action':
                if payload.get('confirm') is not True:
                    raise BridgeError('Actions require confirm=true', 400)
                page = str(payload.get('page', ''))
                tag = str(payload.get('dataTag') or payload.get('tag', ''))
                action = str(payload.get('action', 'Apply'))
                fields = payload.get('fields', {})
                if not re.fullmatch(r'[A-Za-z0-9_.-]+', page) or not re.fullmatch(r'[A-Za-z0-9_.-]+', tag):
                    raise BridgeError('Invalid page or dataTag', 400)
                if not re.fullmatch(r'[A-Za-z]+', action):
                    raise BridgeError('Invalid action', 400)
                if not isinstance(fields, dict):
                    raise BridgeError('fields must be an object', 400)
                do_backup = payload.get('backup', True) is not False
                with self.lock:
                    backup = create_backup(self.client) if do_backup else None
                    result = self.client.post_form(page, tag, fields, action)
                audit('action', {
                    'page': page,
                    'tag': tag,
                    'action': action,
                    'fieldNames': sorted(str(key) for key in fields),
                    'backup': backup['file'] if backup else None,
                    'result': result.get('error', {}).get('IF_ERRORSTR', ''),
                })
                self._send({
                    'ok': is_success(result),
                    'error': result.get('error', {}),
                    'meta': result.get('meta', {}),
                    'backup': backup,
                })
                return
            raise BridgeError('Not found', 404)
        except BridgeError as exc:
            self._error(exc)
        except Exception as exc:
            self._error(BridgeError(f'Unexpected bridge error: {exc}', 500))


def setup_credentials() -> None:
    ensure_private_dir(STATE_DIR)
    username = input('Router username: ').strip()
    password = getpass.getpass('Router password: ')
    CREDENTIALS_PATH.write_text(
        json.dumps({'username': username, 'password': password}, ensure_ascii=False) + '\n',
        encoding='utf-8',
    )
    CREDENTIALS_PATH.chmod(0o600)
    print(f'Saved credentials to {CREDENTIALS_PATH} (0600).')


def main() -> None:
    parser = argparse.ArgumentParser(description='ZTE F670L companion bridge')
    parser.add_argument('--setup-credentials', action='store_true', help='Store router credentials privately')
    parser.add_argument('--print-token', action='store_true', help='Print the current bridge token')
    args = parser.parse_args()

    ensure_private_dir(STATE_DIR)
    if args.setup_credentials:
        setup_credentials()
        return
    if args.print_token:
        print(load_bridge_token() or '<disabled>')
        return

    username, password = load_credentials()
    client = ZteClient(username, password)
    handler = BridgeHandler
    handler.client = client
    handler.bridge_token = load_bridge_token()
    handler.lock = threading.Lock()

    server = ThreadingHTTPServer(('0.0.0.0', BRIDGE_PORT), handler)
    print(f'ZTE companion bridge listening on http://0.0.0.0:{BRIDGE_PORT}', file=sys.stderr)
    print(f'Router: {BASE_URL}', file=sys.stderr)
    print(f'Backups: {BACKUP_DIR}', file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == '__main__':
    main()
