import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';

const _routerHost = '192.168.1.1';
const _routerPort = 443;

/// Builds an HTTP client that trusts only the bundled router certificate.
///
/// `setTrustedCertificatesBytes` requires PEM text, not decoded DER bytes.
/// The bundled F670L certificate is self-signed and has no IP SAN, so Android
/// also reports an IP address mismatch after it is trusted. The callback below
/// is deliberately narrow: it accepts only an exact byte match for that pinned
/// certificate on the router address. It is not a blanket trust override.
http.Client buildZteHttpClient({
  required List<int> certificatePem,
  required List<int> certificateDer,
}) {
  final context = SecurityContext(withTrustedRoots: false)
    ..setTrustedCertificatesBytes(Uint8List.fromList(certificatePem));
  final client = HttpClient(context: context);
  client.badCertificateCallback =
      (X509Certificate cert, String host, int port) {
        return isPinnedRouterCertificate(
          actualDer: cert.der,
          pinnedDer: certificateDer,
          host: host,
          port: port,
        );
      };
  return IOClient(client);
}

/// Returns true only for the pinned router certificate on the exact endpoint.
bool isPinnedRouterCertificate({
  required List<int> actualDer,
  required List<int> pinnedDer,
  required String host,
  required int port,
}) {
  if (host != _routerHost || port != _routerPort) return false;
  return _sameBytes(actualDer, pinnedDer);
}

bool _sameBytes(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}
