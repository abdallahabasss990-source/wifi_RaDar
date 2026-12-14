import 'dart:async';
import 'dart:io';
import 'package:flutter/material.dart';

void main() {
  runApp(const WifiRadarApp());
}

class WifiRadarApp extends StatelessWidget {
  const WifiRadarApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      title: 'رادار الشبكة',
      theme: ThemeData.dark().copyWith(
        scaffoldBackgroundColor: const Color(0xFF0F172A),
        primaryColor: const Color(0xFF38BDF8),
        cardColor: const Color(0xFF1E293B),
      ),
      home: const Directionality(
        textDirection: TextDirection.rtl,
        child: ScannerScreen(),
      ),
    );
  }
}

class NetworkDevice {
  final String ip;
  final String name;
  final bool isMe;
  final bool isRouter;
  final int pingMs;

  NetworkDevice({
    required this.ip,
    required this.name,
    required this.isMe,
    required this.isRouter,
    required this.pingMs,
  });
}

class ScannerScreen extends StatefulWidget {
  const ScannerScreen({super.key});

  @override
  State<ScannerScreen> createState() => _ScannerScreenState();
}

class _ScannerScreenState extends State<ScannerScreen> {
  List<NetworkDevice> _devices = [];
  final Map<String, String> _customNames = {};
  bool _isScanning = false;
  double _progress = 0.0;
  String _myIp = 'جاري التعرف...';

  @override
  void initState() {
    super.initState();
    _startScan();
  }

  Future<String?> _getLocalWifiIp() async {
    try {
      final interfaces = await NetworkInterface.list(
        type: InternetAddressType.IPv4,
        includeLinkLocal: false,
      );
      for (var interface in interfaces) {
        for (var addr in interface.addresses) {
          if (!addr.isLoopback &&
              (addr.address.startsWith('192.168.') ||
                  addr.address.startsWith('10.') ||
                  addr.address.startsWith('172.'))) {
            return addr.address;
          }
        }
      }
    } catch (_) {}
    return null;
  }

  Future<int?> _probeHost(String ip) async {
    final stopwatch = Stopwatch()..start();
    // فحص المنافذ الشائعة للهواتف والراوترات؛ رفض الاتصال (ConnectionRefused) يثبت أن الجهاز حي!
    const ports = [80, 443, 62078, 5353, 8080, 5555];
    for (final port in ports) {
      try {
        final socket = await Socket.connect(
          ip,
          port,
          timeout: const Duration(milliseconds: 220),
        );
        socket.destroy();
        stopwatch.stop();
        return stopwatch.elapsedMilliseconds;
      } on SocketException catch (e) {
        // كود 111 في لينكس/أندرويد يعني الجهاز موجود ورفض الاتصال فوراً
        if (e.osError?.errorCode == 111 ||
            e.message.contains('Connection refused')) {
          stopwatch.stop();
          return stopwatch.elapsedMilliseconds;
        }
      } catch (_) {}
    }
    return null;
  }

  Future<String> _resolveName(String ip, bool isMe, bool isRouter) async {
    if (isRouter) return 'الراوتر الرئيسي (Gateway)';
    if (isMe) return 'هاتفك الحالي';
    try {
      final host = await InternetAddress(ip)
          .reverse()
          .timeout(const Duration(milliseconds: 500));
      if (host.host != ip && host.host.isNotEmpty) {
        return host.host.split('.').first;
      }
    } catch (_) {}
    return 'جهاز متصل';
  }

  Future<void> _startScan() async {
    if (_isScanning) return;
    setState(() {
      _isScanning = true;
      _progress = 0.05;
      _devices = [];
    });

    final localIp = await _getLocalWifiIp();
    if (localIp == null) {
      setState(() {
        _isScanning = false;
        _myIp = 'غير متصل بشبكة Wi-Fi';
      });
      return;
    }

    setState(() => _myIp = localIp);
    final subnet = localIp.substring(0, localIp.lastIndexOf('.'));
    final found = <NetworkDevice>[];

    // تقسيم الفحص إلى دفعات متوازية لسرعة الأداء (أقل من 4 ثوانٍ)
    const batchSize = 32;
    for (int start = 1; start <= 254; start += batchSize) {
      final end = (start + batchSize - 1).clamp(1, 254);
      final futures = <Future<void>>[];

      for (int i = start; i <= end; i++) {
        final targetIp = '$subnet.$i';
        futures.add(() async {
          final isMe = targetIp == localIp;
          final isRouter = i == 1;
          int? ping = isMe ? 0 : await _probeHost(targetIp);

          if (ping != null || isMe) {
            final name = await _resolveName(targetIp, isMe, isRouter);
            found.add(NetworkDevice(
              ip: targetIp,
              name: name,
              isMe: isMe,
              isRouter: isRouter,
              pingMs: ping ?? 1,
            ));
          }
        }());
      }

      await Future.wait(futures);
      if (mounted) {
        setState(() {
          _progress = end / 254.0;
          found.sort((a, b) => int.parse(a.ip.split('.').last)
              .compareTo(int.parse(b.ip.split('.').last)));
          _devices = List.from(found);
        });
      }
    }

    if (mounted) {
      setState(() {
        _isScanning = false;
        _progress = 1.0;
      });
    }
  }

  void _renameDevice(NetworkDevice dev) {
    final controller =
        TextEditingController(text: _customNames[dev.ip] ?? dev.name);
    showDialog(
      context: context,
      builder: (ctx) => Directionality(
        textDirection: TextDirection.rtl,
        child: AlertDialog(
          backgroundColor: const Color(0xFF1E293B),
          title: const Text('تسمية الجهاز'),
          content: TextField(
            controller: controller,
            decoration: const InputDecoration(hintText: 'اكتب اسماً مميزاً...'),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: const Text('إلغاء'),
            ),
            ElevatedButton(
              onPressed: () {
                if (controller.text.trim().isNotEmpty) {
                  setState(() => _customNames[dev.ip] = controller.text.trim());
                }
                Navigator.pop(ctx);
              },
              child: const Text('حفظ'),
            ),
          ],
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        backgroundColor: const Color(0xFF1E293B),
        title: const Text('📡 رادار الشبكة',
            style: TextStyle(
                color: Color(0xFF38BDF8), fontWeight: FontWeight.bold)),
        actions: [
          Center(
            child: Container(
              margin: const EdgeInsets.only(left: 16),
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 5),
              decoration: BoxDecoration(
                color: const Color(0xFF38BDF8).withOpacity(0.15),
                borderRadius: BorderRadius.circular(20),
                border: Border.all(color: const Color(0xFF38BDF8)),
              ),
              child: Text(
                '${_devices.length} متصل',
                style: const TextStyle(
                    color: Color(0xFF38BDF8), fontWeight: FontWeight.bold),
              ),
            ),
          )
        ],
      ),
      body: Column(
        children: [
          if (_isScanning)
            LinearProgressIndicator(
              value: _progress,
              backgroundColor: const Color(0xFF1E293B),
              color: const Color(0xFF38BDF8),
            ),
          Container(
            width: double.infinity,
            padding: const EdgeInsets.all(14),
            color: const Color(0xFF1E293B).withOpacity(0.6),
            child: Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Text('عنوان هاتفك: $_myIp',
                    style: const TextStyle(color: Colors.white70)),
                ElevatedButton.icon(
                  onPressed: _isScanning ? null : _startScan,
                  icon: const Icon(Icons.radar, size: 18),
                  label: Text(_isScanning ? 'جاري الفحص...' : 'فحص الآن'),
                  style: ElevatedButton.styleFrom(
                    backgroundColor: const Color(0xFF0284C7),
                    foregroundColor: Colors.white,
                  ),
                ),
              ],
            ),
          ),
          Expanded(
            child: _devices.isEmpty && !_isScanning
                ? const Center(
                    child: Text('لم يتم العثور على أجهزة، تأكد من اتصال الواي فاي'))
                : ListView.builder(
                    padding: const EdgeInsets.all(12),
                    itemCount: _devices.length,
                    itemBuilder: (context, index) {
                      final dev = _devices[index];
                      final displayName = _customNames[dev.ip] ?? dev.name;
                      final accentColor = dev.isRouter
                          ? const Color(0xFF10B981)
                          : (dev.isMe
                              ? const Color(0xFF38BDF8)
                              : const Color(0xFF64748B));

                      return Card(
                        margin: const EdgeInsets.only(bottom: 10),
                        shape: RoundedRectangleBorder(
                          borderRadius: BorderRadius.circular(14),
                          side: BorderSide(color: accentColor, width: 1.2),
                        ),
                        child: ListTile(
                          onTap: () => _renameDevice(dev),
                          leading: CircleAvatar(
                            backgroundColor: accentColor.withOpacity(0.2),
                            child: Icon(
                              dev.isRouter
                                  ? Icons.router
                                  : (dev.isMe
                                      ? Icons.smartphone
                                      : Icons.devices),
                              color: accentColor,
                            ),
                          ),
                          title: Text(displayName,
                              style:
                                  const TextStyle(fontWeight: FontWeight.bold)),
                          subtitle: Text('IP: ${dev.ip}  •  ${dev.pingMs}ms',
                              style: const TextStyle(fontFamily: 'monospace')),
                          trailing: const Icon(Icons.edit,
                              size: 16, color: Colors.white38),
                        ),
                      );
                    },
                  ),
          ),
        ],
      ),
    );
  }
}