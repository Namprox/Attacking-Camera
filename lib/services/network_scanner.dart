import 'dart:io';
import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';
import 'package:network_info_plus/network_info_plus.dart';
import '../utils/oui_helper.dart';
import '../utils/vendor_classifier.dart';

typedef LogCallback = void Function(String msg);

class NetworkScanner {
  final LogCallback onLog;

  NetworkScanner({required this.onLog});

  static const List<int> ports = [80, 443, 554, 8080, 8000, 37777, 34567];
  static const Duration timeout = Duration(milliseconds: 80);
  static const int batchSize = 20;
  static const List<String> subnets = [
    '192.168.0.',
    '192.168.1.',
    '192.168.2.',
    '10.0.0.',
    '172.16.0.',
    '172.31.0.',
  ];
  static const List<String> defaultIps = [
    '192.168.1.64',
    '192.168.1.108',
    '192.168.1.100',
    '192.168.0.20',
    '192.168.0.100',
    '192.168.0.64',
    '192.168.1.10',
    '192.168.1.101',
    '192.168.1.102',
    '10.0.0.64',
    '10.0.0.100',
    '172.16.0.64',
  ];

  // API chính (trả về danh sách chi tiết)
  Future<List<Map<String, dynamic>>> scanEnhanced(
    bool Function() isCancelRequested,
  ) async {
    final List<Map<String, dynamic>> allDevices = [];

    final currentSubnet = await _getCurrentSubnet();
    if (currentSubnet != null && !isCancelRequested()) {
      onLog('🔍 Quét dải mạng hiện tại: $currentSubnet*');
      final devices = await _scanSubnetEnhanced(
        currentSubnet,
        isCancelRequested,
      );
      allDevices.addAll(devices);
    }

    for (String subnet in subnets) {
      if (isCancelRequested()) break;
      if (currentSubnet == subnet) continue;
      onLog('🔍 Quét dải mạng mở rộng: $subnet*');
      final devices = await _scanSubnetEnhanced(subnet, isCancelRequested);
      allDevices.addAll(devices);
    }

    if (!isCancelRequested()) {
      onLog('🔍 Dò tìm IP mặc định của camera');
      final defaultDevices = await _scanDefaultIpsEnhanced(isCancelRequested);
      allDevices.addAll(defaultDevices);
    }

    if (!isCancelRequested()) {
      final mdnsDevices = await _scanMdnsEnhanced(isCancelRequested);
      allDevices.addAll(mdnsDevices);
    }

    // Loại bỏ trùng lặp theo IP
    final uniqueDevices = <String, Map<String, dynamic>>{};
    for (var device in allDevices) {
      final ip = device['ip'] as String;
      if (!uniqueDevices.containsKey(ip)) {
        uniqueDevices[ip] = device;
      } else {
        // Hợp nhất cổng mở
        final existingPorts = Set<int>.from(
          uniqueDevices[ip]!['openPorts'] as List<int>,
        );
        existingPorts.addAll(device['openPorts'] as List<int>);
        uniqueDevices[ip]!['openPorts'] = existingPorts.toList();
      }
    }

    return uniqueDevices.values.toList();
  }

  // Hàm lấy MAC qua ARP
  Future<String?> _getMacFromIp(String ip) async {
    try {
      if (Platform.isAndroid || Platform.isLinux) {
        final result = await Process.run('cat', ['/proc/net/arp']);
        final lines = result.stdout.toString().split('\n');
        for (var line in lines) {
          if (line.contains(ip)) {
            final parts = line.split(RegExp(r'\s+'));
            if (parts.length >= 4) {
              final mac = parts[3].toUpperCase();
              if (mac != '00:00:00:00:00:00') return mac;
            }
          }
        }
      } else if (Platform.isMacOS || Platform.isWindows) {
        final result = await Process.run('arp', ['-a']);
        final lines = result.stdout.toString().split('\n');
        final ipPattern = RegExp(r'(\d{1,3}\.){3}\d{1,3}');
        final macPattern = RegExp(r'([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})');
        for (var line in lines) {
          if (line.contains(ip)) {
            final macMatch = macPattern.firstMatch(line);
            if (macMatch != null) {
              return macMatch.group(0)?.replaceAll('-', ':').toUpperCase();
            }
          }
        }
      }
    } catch (e) {
      onLog('⚠️ Lỗi đọc ARP: $e');
    }
    return null;
  }

  // Quét TCP nâng cao (có MAC, vendor, category)
  Future<Map<String, dynamic>?> _scanSingleIpEnhanced(
    String ip,
    bool Function() isCancelRequested,
  ) async {
    if (isCancelRequested()) return null;
    final List<int> openPorts = [];
    for (int port in ports) {
      if (await _checkPort(ip, port)) openPorts.add(port);
    }
    if (openPorts.isEmpty) return null;

    final mac = await _getMacFromIp(ip);
    String vendor = "Không xác định";
    if (mac != null && mac.isNotEmpty) {
      vendor = OuiHelper.lookup(mac);
    }
    final category = VendorClassifier.classify(vendor);
    final isCamera =
        (category == VendorCategory.camera ||
        category == VendorCategory.recorder);

    onLog(
      '🎯 Phát hiện: $ip | Cổng: ${openPorts.join(', ')} | Vendor: $vendor | ${isCamera ? '🔴 NGHI VẤN CAMERA' : '🟢 BÌNH THƯỜNG'}',
    );

    return {
      'ip': ip,
      'openPorts': openPorts,
      'mac': mac ?? '',
      'vendor': vendor,
      'category': category.name,
      'isCamera': isCamera,
    };
  }

  Future<List<Map<String, dynamic>>> _scanSubnetEnhanced(
    String subnet,
    bool Function() isCancelRequested,
  ) async {
    final List<Map<String, dynamic>> devices = [];
    final List<int> ipList = List.generate(254, (i) => i + 1);

    for (int start = 0; start < ipList.length; start += batchSize) {
      if (isCancelRequested()) break;
      final end = (start + batchSize < ipList.length)
          ? start + batchSize
          : ipList.length;
      final batch = ipList.sublist(start, end);

      final futures = batch.map(
        (i) => _scanSingleIpEnhanced('$subnet$i', isCancelRequested),
      );
      final results = await Future.wait(futures);
      for (var res in results) {
        if (res != null) devices.add(res);
      }

      if (!isCancelRequested()) {
        onLog('📊 Đã quét $end/254 IP trong dải $subnet');
      }
      await Future.delayed(Duration.zero);
    }
    return devices;
  }

  Future<List<Map<String, dynamic>>> _scanDefaultIpsEnhanced(
    bool Function() isCancelRequested,
  ) async {
    final List<Map<String, dynamic>> devices = [];
    for (String ip in defaultIps) {
      if (isCancelRequested()) break;
      final device = await _scanSingleIpEnhanced(ip, isCancelRequested);
      if (device != null) devices.add(device);
    }
    return devices;
  }

  // mDNS nâng cao (có vendor)
  Future<List<Map<String, dynamic>>> _scanMdnsEnhanced(
    bool Function() isCancelRequested,
  ) async {
    final List<Map<String, dynamic>> devices = [];
    onLog('🔍 Bắt đầu quét mDNS (Bonjour) tìm camera cloud');
    RawDatagramSocket? socket;

    try {
      socket = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0);
      const serviceTypes = [
        '_rtsp._tcp.local',
        '_onvif._tcp.local',
        '_http._tcp.local',
        '_tuya._tcp.local',
        '_ezviz._tcp.local',
        '_x-p2p._udp.local',
        '_airplay._tcp.local',
        '_services._dns-sd._udp.local',
      ];

      for (var query in serviceTypes) {
        if (isCancelRequested()) break;
        final packet = _buildMdnsQueryPacket(query);
        socket!.send(packet, InternetAddress('224.0.0.251'), 5353);
        onLog('🔍 [mDNS] Đã gửi truy vấn: $query');
      }

      final Set<String> foundIps = {};
      await Future.delayed(const Duration(seconds: 3));
      // (Trong thực tế cần lắng nghe phản hồi, nhưng hiện tại _parseMdnsResponse đã có)
      // Ở đây ta tái sử dụng logic cũ nhưng bổ sung vendor khi có IP
      // Vì đơn giản, ta sẽ quét lại các IP tìm được qua mDNS và tra cứu vendor
      final ips = await _collectMdnsResponses(socket);
      for (String ip in ips) {
        if (foundIps.contains(ip)) continue;
        foundIps.add(ip);
        final mac = await _getMacFromIp(ip);
        String vendor = "Không xác định";
        if (mac != null && mac.isNotEmpty) vendor = OuiHelper.lookup(mac);
        final category = VendorClassifier.classify(vendor);
        final isCamera =
            (category == VendorCategory.camera ||
            category == VendorCategory.recorder);
        devices.add({
          'ip': ip,
          'openPorts': <int>[],
          'mac': mac ?? '',
          'vendor': vendor,
          'category': category.name,
          'isCamera': isCamera,
        });
        onLog('🎥 Phát hiện camera cloud qua mDNS: $ip | Vendor: $vendor');
      }
    } catch (e) {
      onLog('⚠️ Lỗi mDNS: $e');
    } finally {
      socket?.close();
    }
    return devices;
  }

  Future<List<String>> _collectMdnsResponses(RawDatagramSocket? socket) async {
    final List<String> results = [];
    final completer = Completer<List<String>>();
    if (socket == null) return [];
    socket.listen((RawSocketEvent event) {
      if (event == RawSocketEvent.read) {
        final datagram = socket.receive();
        if (datagram != null) {
          final ips = _parseMdnsResponse(datagram.data);
          results.addAll(ips);
        }
      }
    });
    Future.delayed(const Duration(seconds: 3), () {
      if (!completer.isCompleted) completer.complete(results.toSet().toList());
    });
    return completer.future;
  }

  Uint8List _buildMdnsQueryPacket(String domain) {
    final writer = _BytePacketWriter();
    writer.writeUint16(0x0000);
    writer.writeUint16(0x0100);
    writer.writeUint16(0x0001);
    writer.writeUint16(0x0000);
    writer.writeUint16(0x0000);
    writer.writeUint16(0x0000);
    for (var label in domain.split('.')) {
      writer.writeUint8(label.length);
      writer.writeBytes(utf8.encode(label));
    }
    writer.writeUint8(0x00);
    writer.writeUint16(0x000c);
    writer.writeUint16(0x8001);
    return writer.buffer;
  }

  List<String> _parseMdnsResponse(Uint8List data) {
    final List<String> ips = [];
    final ipPattern = RegExp(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b');
    final decoded = utf8.decode(data, allowMalformed: true);
    for (var match in ipPattern.allMatches(decoded)) {
      final ip = match.group(0);
      if (ip != null && _isValidIp(ip) && !ips.contains(ip)) {
        ips.add(ip);
      }
    }
    return ips;
  }

  bool _isValidIp(String ip) {
    final parts = ip.split('.');
    if (parts.length != 4) return false;
    for (var part in parts) {
      final num = int.tryParse(part);
      if (num == null || num < 0 || num > 255) return false;
    }
    return true;
  }

  // Hàm hỗ trợ
  Future<String?> _getCurrentSubnet() async {
    try {
      final info = NetworkInfo();
      final ip = await info.getWifiIP();
      if (ip != null && ip.isNotEmpty) {
        final parts = ip.split('.');
        if (parts.length == 4) return '${parts[0]}.${parts[1]}.${parts[2]}.';
      }
    } catch (e) {}
    return null;
  }

  Future<bool> _checkPort(String ip, int port) async {
    try {
      final socket = await Socket.connect(ip, port, timeout: timeout);
      socket.destroy();
      return true;
    } catch (e) {
      return false;
    }
  }

  // Giữ lại phương thức cũ để tương thích
  @Deprecated('Dùng scanEnhanced thay thế')
  Future<List<String>> scan(bool Function() isCancelRequested) async {
    final devices = await scanEnhanced(isCancelRequested);
    return devices.map((d) => d['ip'] as String).toList();
  }
}

// Helper class để ghi byte
class _BytePacketWriter {
  final List<int> _bytes = [];

  Uint8List get buffer => Uint8List.fromList(_bytes);

  void writeUint8(int value) => _bytes.add(value & 0xFF);

  void writeUint16(int value) {
    _bytes.add((value >> 8) & 0xFF);
    _bytes.add(value & 0xFF);
  }

  void writeBytes(List<int> bytes) => _bytes.addAll(bytes);
}