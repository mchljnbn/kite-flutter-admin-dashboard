import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';

/// Trusts only the router certificate bundled in `assets/router_cert.pem`.
http.Client buildZteHttpClient(List<int> certificateDer) {
  final context = SecurityContext()
    ..setTrustedCertificatesBytes(Uint8List.fromList(certificateDer));
  return IOClient(HttpClient(context: context));
}
