import 'dart:io';
import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';
import 'package:network_info_plus/network_info_plus.dart';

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

  Future<List<String>> scan(bool Function() isCancelRequested) async {
    Set<String> allFound = {};

    final currentSubnet = await _getCurrentSubnet();
    if (currentSubnet != null && !isCancelRequested()) {
      onLog('🔍 Quét dải mạng hiện tại: $currentSubnet*');
      final found = await _scanSubnet(currentSubnet, isCancelRequested);
      allFound.addAll(found);
    }

    for (String subnet in subnets) {
      if (isCancelRequested()) break;
      if (currentSubnet == subnet) continue;
      onLog('🔍 Quét dải mạng mở rộng: $subnet*');
      final found = await _scanSubnet(subnet, isCancelRequested);
      allFound.addAll(found);
    }

    if (!isCancelRequested()) {
      onLog('🔍 Dò tìm IP mặc định của camera');
      final foundDefault = await _scanDefaultIps(isCancelRequested);
      allFound.addAll(foundDefault);
    }

    if (!isCancelRequested()) {
      final mdnsFound = await _scanMdns(isCancelRequested);
      allFound.addAll(mdnsFound);
    }

    return allFound.toList();
  }

  // mDNS tự viết (ko dùng multicast_dns)
  Future<List<String>> _scanMdns(bool Function() isCancelRequested) async {
    List<String> found = [];
    onLog('🔍 Bắt đầu quét mDNS (Bonjour) tìm camera cloud');

    final Completer<List<String>> completer = Completer();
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

      final List<String> results = [];
      socket!.listen((RawSocketEvent event) {
        if (event == RawSocketEvent.read) {
          final datagram = socket!.receive();
          if (datagram != null) {
            final ips = _parseMdnsResponse(datagram.data);
            for (var ip in ips) {
              if (!results.contains(ip)) {
                results.add(ip);
                onLog('🎥 Phát hiện camera cloud qua mDNS: $ip');
              }
            }
          }
        }
      });

      await Future.delayed(const Duration(seconds: 3));
      found = results;
    } catch (e) {
      onLog('⚠️ Lỗi mDNS tự viết: $e');
    } finally {
      socket?.close();
    }

    return found;
  }

  Uint8List _buildMdnsQueryPacket(String domain) {
    final writer = _BytePacketWriter();
    writer.writeUint16(0x0000); // ID
    writer.writeUint16(0x0100); // flags
    writer.writeUint16(0x0001); // QDCOUNT
    writer.writeUint16(0x0000); // ANCOUNT
    writer.writeUint16(0x0000); // NSCOUNT
    writer.writeUint16(0x0000); // ARCOUNT
    for (var label in domain.split('.')) {
      writer.writeUint8(label.length);
      writer.writeBytes(utf8.encode(label));
    }
    writer.writeUint8(0x00);
    writer.writeUint16(0x000c); // QTYPE PTR
    writer.writeUint16(0x8001); // QCLASS with unicast bit
    return writer.buffer;
  }

  List<String> _parseMdnsResponse(Uint8List data) {
    List<String> ips = [];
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

  // Các hàm quét TCP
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

  Future<List<String>> _scanSubnet(
    String subnet,
    bool Function() isCancelRequested,
  ) async {
    List<String> found = [];
    List<int> ipList = List.generate(254, (i) => i + 1);

    for (int start = 0; start < ipList.length; start += batchSize) {
      if (isCancelRequested()) break;
      int end = (start + batchSize < ipList.length)
          ? start + batchSize
          : ipList.length;
      List<int> batch = ipList.sublist(start, end);

      List<Future<List<String>>> futures = [];
      for (int i in batch) {
        futures.add(_scanSingleIp('$subnet$i', isCancelRequested));
      }
      List<List<String>> results = await Future.wait(futures);
      for (var res in results) found.addAll(res);

      if (!isCancelRequested()) {
        onLog('📊 Đã quét $end/254 IP trong dải $subnet');
      }
      await Future.delayed(Duration.zero);
    }
    return found;
  }

  Future<List<String>> _scanSingleIp(
    String ip,
    bool Function() isCancelRequested,
  ) async {
    if (isCancelRequested()) return [];
    List<String> found = [];
    List<Future> portFutures = [];
    for (int port in ports) {
      portFutures.add(
        _checkPort(ip, port).then((open) {
          if (open && !found.contains(ip)) {
            found.add(ip);
            onLog('🎯 Phát hiện: $ip (cổng $port mở)');
          }
        }),
      );
    }
    await Future.wait(portFutures);
    return found;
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

  Future<List<String>> _scanDefaultIps(
    bool Function() isCancelRequested,
  ) async {
    List<String> found = [];
    for (String ip in defaultIps) {
      if (isCancelRequested()) break;
      for (int port in ports) {
        if (isCancelRequested()) break;
        try {
          final socket = await Socket.connect(ip, port, timeout: timeout);
          socket.destroy();
          if (!found.contains(ip)) {
            found.add(ip);
            onLog('🎯 Phát hiện IP mặc định: $ip (cổng $port)');
          }
          break;
        } catch (e) {}
      }
    }
    return found;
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