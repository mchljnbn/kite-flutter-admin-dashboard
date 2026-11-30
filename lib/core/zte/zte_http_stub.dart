import 'package:http/http.dart' as http;

http.Client buildZteHttpClient({
  required List<int> certificatePem,
  required List<int> certificateDer,
}) => http.Client();
