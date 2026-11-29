import 'package:http/http.dart' as http;

import 'zte_http_stub.dart' if (dart.library.io) 'zte_http_io.dart';

/// Builds an HTTP client that trusts only the bundled router certificate.
///
/// On native platforms `buildZteHttpClient` pins the router's self-signed DER
/// certificate in a `SecurityContext`. It deliberately does not install a
/// blanket `badCertificateCallback`. Web builds get a stub because the router
/// is only reachable from the local network.
http.Client createZteHttpClient(List<int> certificateDer) =>
    buildZteHttpClient(certificateDer);
