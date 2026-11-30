import 'package:http/http.dart' as http;

import 'zte_http_stub.dart' if (dart.library.io) 'zte_http_io.dart';

/// Builds an HTTP client that trusts only the bundled router certificate.
///
/// On native platforms `buildZteHttpClient` installs the bundled PEM as the
/// sole trust anchor and allows only an exact certificate match for
/// `192.168.1.1:443`. Web builds get a stub because the router is only
/// reachable from the local network.
http.Client createZteHttpClient({
  required List<int> certificatePem,
  required List<int> certificateDer,
}) => buildZteHttpClient(
  certificatePem: certificatePem,
  certificateDer: certificateDer,
);
