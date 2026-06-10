import 'dart:io';
import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';
import '../utils/oui_helper.dart';
import '../utils/vendor_classifier.dart';

typedef LogCallback = void Function(String msg);

class MdnsService {
  final String name;
  final String ip;
  final int port;
  final String vendor;
  final String category;
  final bool isCamera;

  MdnsService({
    required this.name,
    required this.ip,
    required this.port,
    required this.vendor,
    required this.category,
    required this.isCamera,
  });

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is MdnsService &&
          runtimeType == other.runtimeType &&
          ip == other.ip &&
          port == other.port;

  @override
  int get hashCode => ip.hashCode ^ port.hashCode;
}

class MdnsScanner {
  final LogCallback onLog;

  MdnsScanner({required this.onLog});

  // Quét mDNS để tìm các dịch vụ camera (RTSP, ONVIF, HTTP, P2P...)
  Future<List<MdnsService>> scan() async {
    List<MdnsService> foundServices = [];
    final completer = Completer<List<MdnsService>>();

    // Các loại dịch vụ cần quét (thêm tùy ý)
    const List<String> serviceTypes = [
      '_rtsp._tcp.local',
      '_onvif._tcp.local',
      '_http._tcp.local',
      '_tuya._tcp.local',
      '_ezviz._tcp.local',
      '_x-p2p._udp.local',
      '_airplay._tcp.local',
      '_services._dns-sd._udp.local',
    ];

    RawDatagramSocket.bind(InternetAddress.anyIPv4, 0)
        .then((socket) {
          // Gửi truy vấn cho từng loại dịch vụ
          for (var type in serviceTypes) {
            _sendQuery(socket, type);
          }

          final List<MdnsService> results = [];

          socket.listen((RawSocketEvent event) async {
            if (event == RawSocketEvent.read) {
              Datagram? dg = socket.receive();
              if (dg != null) {
                var services = await _parseResponse(dg.data, dg.address);
                for (var svc in services) {
                  if (!results.contains(svc)) {
                    results.add(svc);
                    final cameraIcon = svc.isCamera ? '🔴' : '🟢';
                    onLog(
                      '$cameraIcon [mDNS] Phát hiện: ${svc.name} tại ${svc.ip}:${svc.port} | Vendor: ${svc.vendor}',
                    );
                  }
                }
              }
            }
          });

          // Sau 3 giây, đóng socket và trả kết quả
          Future.delayed(const Duration(seconds: 3), () {
            socket.close();
            if (!completer.isCompleted) {
              completer.complete(results);
            }
          });
        })
        .catchError((e) {
          onLog('⚠️ Lỗi khởi tạo mDNS: $e');
          if (!completer.isCompleted) completer.complete([]);
        });

    return completer.future;
  }

  void _sendQuery(RawDatagramSocket socket, String serviceType) {
    final packet = _buildMdnsQueryPacket(serviceType);
    socket.send(packet, InternetAddress('224.0.0.251'), 5353);
    onLog('🔍 [mDNS] Đã gửi truy vấn: $serviceType');
  }

  // Xây dựng gói DNS query theo chuẩn mDNS
  Uint8List _buildMdnsQueryPacket(String domain) {
    final writer = _BytePacketWriter();
    // Transaction ID: 0x0000
    writer.writeUint16(0x0000);
    // Flags: standard query (0x0100)
    writer.writeUint16(0x0100);
    // QDCOUNT: 1 câu hỏi
    writer.writeUint16(0x0001);
    // ANCOUNT, NSCOUNT, ARCOUNT = 0
    writer.writeUint16(0x0000);
    writer.writeUint16(0x0000);
    writer.writeUint16(0x0000);
    // QNAME (domain name)
    final labels = domain.split('.');
    for (var label in labels) {
      writer.writeUint8(label.length);
      writer.writeBytes(utf8.encode(label));
    }
    writer.writeUint8(0x00);
    // QTYPE: 12 (PTR record)
    writer.writeUint16(0x000c);
    // QCLASS: 1 (IN) + bit unicast-response (0x8001)
    writer.writeUint16(0x8001);
    return writer.buffer;
  }

  // Lấy địa chỉ MAC từ IP thông qua ARP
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

  // Phân tích gói phản hồi, trả về danh sách dịch vụ tìm thấy (có vendor)
  Future<List<MdnsService>> _parseResponse(
    Uint8List data,
    InternetAddress sender,
  ) async {
    List<MdnsService> services = [];
    final decoded = utf8.decode(data, allowMalformed: true);

    // Tìm tên dịch vụ (kết thúc bằng .local)
    final namePattern = RegExp(r'[a-zA-Z0-9_\-]+\.local');
    final nameMatches = namePattern.allMatches(decoded);
    String? serviceName;
    for (var match in nameMatches) {
      serviceName = match.group(0);
      if (serviceName != null) break;
    }

    // Tìm địa chỉ IP trong gói
    final ipPattern = RegExp(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b');
    final ipMatch = ipPattern.firstMatch(decoded);
    String? ip;
    if (ipMatch != null) {
      ip = ipMatch.group(0);
      if (!_isValidIp(ip!)) ip = null;
    }

    // Nếu ko tìm thấy IP trong payload, dùng IP người gửi
    if (ip == null) {
      ip = sender.address;
    }

    // Tìm cổng (thường nằm cạnh từ "port" hoặc trong số có 4-5 chữ số)
    final portPattern = RegExp(
      r'\bport[=:]\s*(\d{1,5})\b',
      caseSensitive: false,
    );
    int port = 0;
    final portMatch = portPattern.firstMatch(decoded);
    if (portMatch != null) {
      port = int.tryParse(portMatch.group(1)!) ?? 0;
    }

    if (serviceName != null && ip != null) {
      // Lấy MAC và vendor
      final mac = await _getMacFromIp(ip);
      String vendor = "Không xác định";
      if (mac != null && mac.isNotEmpty) {
        vendor = OuiHelper.lookup(mac);
      }
      final category = VendorClassifier.classify(vendor);
      final isCamera =
          (category == VendorCategory.camera ||
          category == VendorCategory.recorder);
      services.add(
        MdnsService(
          name: serviceName,
          ip: ip,
          port: port,
          vendor: vendor,
          category: category.name,
          isCamera: isCamera,
        ),
      );
    }

    return services;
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
}

// Helper class để ghi byte vào buffer
class _BytePacketWriter {
  final List<int> _bytes = [];

  Uint8List get buffer => Uint8List.fromList(_bytes);

  void writeUint8(int value) {
    _bytes.add(value & 0xFF);
  }

  void writeUint16(int value) {
    _bytes.add((value >> 8) & 0xFF);
    _bytes.add(value & 0xFF);
  }

  void writeBytes(List<int> bytes) {
    _bytes.addAll(bytes);
  }
}