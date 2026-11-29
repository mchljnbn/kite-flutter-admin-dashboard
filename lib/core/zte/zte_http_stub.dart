import 'package:http/http.dart' as http;

/// Web has no direct LAN access to the router; kept so analysis still passes.
http.Client buildZteHttpClient(List<int> certificateDer) => http.Client();
