import 'package:flutter/material.dart';
import '../services/network_scanner.dart';
import '../services/attack_service.dart';

class JammerScreen extends StatefulWidget {
  const JammerScreen({super.key});

  @override
  State<JammerScreen> createState() => _JammerScreenState();
}

class _JammerScreenState extends State<JammerScreen> {
  // Lưu danh sách thiết bị chi tiết (ip, vendor, category, isCamera, openPorts, mac)
  List<Map<String, dynamic>> _devices = [];
  Set<String> _selectedDeviceIps = {};
  String _log = '';
  bool _isScanning = false;
  bool _isAttacking = false;
  bool _cancelScan = false;

  final TextEditingController _durationController = TextEditingController(
    text: '120',
  );
  final TextEditingController _threadsController = TextEditingController(
    text: '12',
  );
  final TextEditingController _manualIpController = TextEditingController();

  void _addLog(String msg) {
    final timestamp = DateTime.now().toLocal().toIso8601String().substring(
      11,
      23,
    );
    setState(() {
      _log = '$timestamp - $msg\n$_log';
      if (_log.length > 15000) _log = _log.substring(0, 12000);
    });
    debugPrint(msg);
  }

  Future<void> _scan() async {
    if (_isScanning) {
      _addLog('⚠️ Quét đang chạy, hãy hủy trước nếu muốn quét lại.');
      return;
    }
    setState(() {
      _isScanning = true;
      _devices = [];
      _selectedDeviceIps.clear();
      _cancelScan = false;
    });
    _addLog('🔍 Bắt đầu quét tổng lực + mDNS (tìm camera cloud)');
    final scanner = NetworkScanner(onLog: _addLog);
    final devices = await scanner.scanEnhanced(() => _cancelScan);
    setState(() {
      _devices = devices;
      _isScanning = false;
    });
    _addLog(
      '✅ Quét hoàn tất. Tìm thấy ${_devices.length} thiết bị (bao gồm cloud).',
    );
  }

  void _addManualIp() {
    String ip = _manualIpController.text.trim();
    if (ip.isEmpty) {
      _addLog('⚠️ Vui lòng nhập địa chỉ IP hợp lệ.');
      return;
    }
    final pattern = RegExp(r'^(\d{1,3}\.){3}\d{1,3}$');
    if (!pattern.hasMatch(ip)) {
      _addLog('⚠️ Định dạng IP không hợp lệ. Ví dụ: 192.168.1.100');
      return;
    }
    // Kiểm tra xem IP đã tồn tại chưa
    if (_devices.any((d) => d['ip'] == ip)) {
      _addLog('⚠️ IP $ip đã tồn tại trong danh sách.');
      return;
    }
    setState(() {
      _devices.add({
        'ip': ip,
        'openPorts': <int>[],
        'mac': '',
        'vendor': 'Thủ công',
        'category': 'unknown',
        'isCamera': true, // Mặc định coi là camera để ưu tiên tấn công
      });
      _selectedDeviceIps.add(ip);
    });
    _addLog('➕ Đã thêm IP thủ công: $ip (được đánh dấu là camera)');
    _manualIpController.clear();
  }

  Future<void> _attackSelected() async {
    if (_selectedDeviceIps.isEmpty) {
      _addLog('⚠️ Chưa chọn thiết bị nào.');
      return;
    }
    if (_isAttacking) return;
    setState(() => _isAttacking = true);
    final int duration = int.tryParse(_durationController.text) ?? 120;
    final int threads = int.tryParse(_threadsController.text) ?? 12;
    _addLog(
      '🚀 Tấn công ${_selectedDeviceIps.length} thiết bị đã chọn, $threads luồng/thiết bị, $duration giây',
    );
    final attackService = AttackService(onLog: _addLog);
    await attackService.attackAll(
      _selectedDeviceIps.toList(),
      duration,
      threads,
    );
    setState(() => _isAttacking = false);
    _addLog('🎉 Hoàn thành tấn công các thiết bị đã chọn.');
  }

  Future<void> _attackAll() async {
    if (_devices.isEmpty) {
      _addLog('⚠️ Chưa có thiết bị nào. Hãy quét mạng hoặc thêm IP thủ công.');
      return;
    }
    if (_isAttacking) return;
    setState(() => _isAttacking = true);
    final int duration = int.tryParse(_durationController.text) ?? 120;
    final int threads = int.tryParse(_threadsController.text) ?? 12;
    final allIps = _devices.map((d) => d['ip'] as String).toList();
    _addLog(
      '🚀 Tấn công ĐỒNG LOẠT ${allIps.length} thiết bị, $threads luồng/thiết bị, $duration giây',
    );
    final attackService = AttackService(onLog: _addLog);
    await attackService.attackAll(allIps, duration, threads);
    setState(() => _isAttacking = false);
    _addLog('🎉 Hoàn thành tấn công tất cả thiết bị.');
  }

  void _cancelScanning() {
    if (_isScanning) {
      _cancelScan = true;
      _addLog('⏹ Đang yêu cầu hủy quét');
    }
  }

  @override
  void dispose() {
    _durationController.dispose();
    _threadsController.dispose();
    _manualIpController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Attacking Camera'),
        centerTitle: true,
        backgroundColor: Colors.black87,
      ),
      body: GestureDetector(
        onTap: () => FocusScope.of(context).unfocus(),
        child: Column(
          children: [
            Padding(
              padding: const EdgeInsets.all(12.0),
              child: Column(
                children: [
                  Row(
                    children: [
                      Expanded(
                        child: TextField(
                          controller: _durationController,
                          decoration: const InputDecoration(
                            labelText: 'Thời gian (giây)',
                            border: OutlineInputBorder(),
                          ),
                          keyboardType: TextInputType.number,
                        ),
                      ),
                      const SizedBox(width: 12),
                      Expanded(
                        child: TextField(
                          controller: _threadsController,
                          decoration: const InputDecoration(
                            labelText: 'Số luồng/thiết bị',
                            border: OutlineInputBorder(),
                          ),
                          keyboardType: TextInputType.number,
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 12),
                  Row(
                    children: [
                      Expanded(
                        child: TextField(
                          controller: _manualIpController,
                          decoration: const InputDecoration(
                            labelText: 'Nhập IP thủ công',
                            border: OutlineInputBorder(),
                          ),
                          keyboardType: TextInputType.number,
                        ),
                      ),
                      const SizedBox(width: 8),
                      ElevatedButton(
                        onPressed: _addManualIp,
                        style: ElevatedButton.styleFrom(
                          backgroundColor: Colors.teal,
                          foregroundColor: Colors.white,
                          padding: const EdgeInsets.symmetric(
                            horizontal: 16,
                            vertical: 16,
                          ),
                        ),
                        child: const Text(
                          'THÊM IP',
                          style: TextStyle(fontWeight: FontWeight.bold),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 16),
                  if (!_isScanning)
                    ElevatedButton(
                      onPressed: _scan,
                      style: ElevatedButton.styleFrom(
                        backgroundColor: Colors.blue,
                        foregroundColor: Colors.white,
                        minimumSize: const Size(double.infinity, 50),
                        shape: RoundedRectangleBorder(
                          borderRadius: BorderRadius.circular(8),
                        ),
                      ),
                      child: const Text(
                        'QUÉT MẠNG + CLOUD (mDNS)',
                        style: TextStyle(
                          fontSize: 16,
                          fontWeight: FontWeight.bold,
                        ),
                      ),
                    )
                  else
                    ElevatedButton(
                      onPressed: _cancelScanning,
                      style: ElevatedButton.styleFrom(
                        backgroundColor: Colors.orange,
                        foregroundColor: Colors.white,
                        minimumSize: const Size(double.infinity, 50),
                        shape: RoundedRectangleBorder(
                          borderRadius: BorderRadius.circular(8),
                        ),
                      ),
                      child: const Text(
                        'HỦY QUÉT',
                        style: TextStyle(
                          fontSize: 16,
                          fontWeight: FontWeight.bold,
                        ),
                      ),
                    ),
                  const SizedBox(height: 12),
                  ElevatedButton(
                    onPressed: (_devices.isEmpty || _isAttacking)
                        ? null
                        : _attackAll,
                    style: ElevatedButton.styleFrom(
                      backgroundColor: Colors.red,
                      foregroundColor: Colors.white,
                      minimumSize: const Size(double.infinity, 50),
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(8),
                      ),
                    ),
                    child: Text(
                      _isAttacking ? 'ĐANG TẤN CÔNG' : 'TẤN CÔNG TẤT CẢ',
                      style: const TextStyle(
                        fontSize: 16,
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                  ),
                  const SizedBox(height: 12),
                  ElevatedButton(
                    onPressed: (_selectedDeviceIps.isEmpty || _isAttacking)
                        ? null
                        : _attackSelected,
                    style: ElevatedButton.styleFrom(
                      backgroundColor: Colors.purple,
                      foregroundColor: Colors.white,
                      minimumSize: const Size(double.infinity, 50),
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(8),
                      ),
                    ),
                    child: Text(
                      _isAttacking
                          ? 'ĐANG TẤN CÔNG'
                          : 'TẤN CÔNG ĐÃ CHỌN (${_selectedDeviceIps.length})',
                      style: const TextStyle(
                        fontSize: 16,
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                  ),
                  const SizedBox(height: 16),
                  if (_devices.isNotEmpty)
                    Container(
                      constraints: const BoxConstraints(maxHeight: 100),
                      child: SingleChildScrollView(
                        scrollDirection: Axis.horizontal,
                        child: Wrap(
                          spacing: 8,
                          runSpacing: 8,
                          children: _devices.map((device) {
                            final ip = device['ip'] as String;
                            final isCamera = device['isCamera'] as bool;
                            final vendor = device['vendor'] as String;
                            final label = isCamera
                                ? '🔴 $ip ($vendor)'
                                : '🟢 $ip ($vendor)';
                            return ChoiceChip(
                              label: Text(label),
                              selected: _selectedDeviceIps.contains(ip),
                              onSelected: (selected) {
                                setState(() {
                                  if (selected) {
                                    _selectedDeviceIps.add(ip);
                                  } else {
                                    _selectedDeviceIps.remove(ip);
                                  }
                                });
                              },
                              selectedColor: isCamera
                                  ? Colors.redAccent
                                  : Colors.green,
                              backgroundColor: Colors.grey.shade800,
                              labelStyle: const TextStyle(
                                color: Colors.white,
                                fontSize: 12,
                              ),
                            );
                          }).toList(),
                        ),
                      ),
                    ),
                ],
              ),
            ),
            Expanded(
              child: Container(
                width: double.infinity,
                decoration: BoxDecoration(
                  border: Border.all(color: Colors.grey.shade700, width: 1.5),
                  borderRadius: BorderRadius.circular(12),
                  color: Colors.black12,
                ),
                margin: const EdgeInsets.all(12),
                child: SingleChildScrollView(
                  reverse: true,
                  padding: const EdgeInsets.all(12),
                  child: Text(
                    _log.isEmpty ? '' : _log,
                    style: const TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 13,
                      height: 1.3,
                    ),
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}