import 'package:wifi_scan/wifi_scan.dart';
import '../utils/oui_helper.dart';
import '../utils/vendor_classifier.dart';
import 'network_scanner.dart';

class WifiScanner {
  final LogCallback onLog;

  WifiScanner({required this.onLog});

  Future<List<Map<String, dynamic>>> scanAccessPoints() async {
    final canScan = await WiFiScan.instance.canStartScan();
    if (canScan != CanStartScan.yes) return [];
    await WiFiScan.instance.startScan();
    await Future.delayed(const Duration(seconds: 3));
    final results = await WiFiScan.instance.getScannedResults();
    final List<Map<String, dynamic>> suspicious = [];
    for (final ap in results) {
      final vendor = OuiHelper.lookup(ap.bssid);
      final category = VendorClassifier.classify(vendor);
      final isSuspicious =
          category == VendorCategory.camera ||
          category == VendorCategory.recorder ||
          ap.ssid.toLowerCase().contains('cam') ||
          ap.ssid.toLowerCase().contains('ipc') ||
          ap.ssid.isEmpty;
      if (isSuspicious) {
        suspicious.add({
          'ssid': ap.ssid.isEmpty ? 'Hidden' : ap.ssid,
          'bssid': ap.bssid,
          'vendor': vendor,
          'rssi': ap.level,
          'frequency': ap.frequency,
        });
        onLog('📡 Wi‑Fi: ${ap.ssid} (${ap.bssid}) - $vendor');
      }
    }
    return suspicious;
  }
}