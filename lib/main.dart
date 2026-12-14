import 'dart:async';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';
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
  final String info;
  final bool isMe;
  final bool isRouter;
  final bool isLaptop;

  const NetworkDevice({
    required this.ip,
    required this.name,
    required this.info,
    required this.isMe,
    required this.isRouter,
    required this.isLaptop,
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
      for (final iface in interfaces) {
        for (final addr in iface.addresses) {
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

  /// استخراج اسم جهاز الويندوز من رد حزمة NetBIOS (منفذ 137)
  static String? _parseNetBiosName(Uint8List data) {
    try {
      if (data.length < 57) return null;
      final numNames = data[56];
      int offset = 57;
      for (int i = 0; i < numNames; i++) {
        if (offset + 18 > data.length) break;
        final nameBytes = data.sublist(offset, offset + 15);
        final suffix = data[offset + 15];
        final flags = (data[offset + 16] << 8) | data[offset + 17];
        final isGroup = (flags & 0x8000) != 0;
        if (suffix == 0x00 && !isGroup) {
          final name = String.fromCharCodes(nameBytes).trim();
          if (name.isNotEmpty) return name;
        }
        offset += 18;
      }
    } catch (_) {}
    return null;
  }

  /// الفحص الشامل في خيط معزول (Isolate) لعدم استهلاك الرامات أو التأثير على الفريمات
  static Future<List>> _scanWorker(String localIp) async {
    final subnet = localIp.substring(0, localIp.lastIndexOf('.'));
    final found = <String, Map<String, dynamic>>{
      localIp: {
        'ip': localIp,
        'name': 'هاتفك الحالي',
        'info': 'هذا الجهاز',
        'isMe': true,
        'isRouter': false,
        'isLaptop': false,
      },
      '$subnet.1': {
        'ip': '$subnet.1',
        'name': 'الراوتر الرئيسي (Gateway)',
        'info': 'بوابة الشبكة',
        'isMe': false,
        'isRouter': true,
        'isLaptop': false,
      },
    };

    // 1. إرسال استعلام NetBIOS Node Status الحقيقي لكل الشبكة (يصطاد ويندوز واللابتوب الصامت)
    RawDatagramSocket? nbnsSocket;
    try {
      nbnsSocket = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0);
      // حزمة استعلام NBSTAT القياسية (50 بايت)
      final nbnsQuery = Uint8List.fromList([
        0x13, 0x37, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x20, 0x43, 0x4B, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x00, 0x00, 0x21,
        0x00, 0x01
      ]);

      nbnsSocket.listen((event) {
        if (event == RawSocketEvent.read) {
          final dg = nbnsSocket?.receive();
          if (dg != null) {
            final ip = dg.address.address;
            final winName = _parseNetBiosName(dg.data);
            found[ip] = {
              'ip': ip,
              'name': winName ?? 'كمبيوتر / لابتوب Windows',
              'info': 'استجابة NetBIOS',
              'isMe': ip == localIp,
              'isRouter': ip.endsWith('.1'),
              'isLaptop': true,
            };
          }
        }
      });

      for (int i = 1; i <= 254; i++) {
        final target = InternetAddress('$subnet.$i');
        nbnsSocket.send(nbnsQuery, target, 137);
        nbnsSocket.send(const [0x00], target, 5353);
      }
      await Future.delayed(const Duration(milliseconds: 500));
    } catch (_) {
    } finally {
      nbnsSocket?.close();
    }

    // 2. فحص المنافذ الشائعة بدفعات خفيفة (16 اتصالاً في اللحظة لحماية المعالج)
    const ports = [80, 443, 445, 135, 139, 62078, 5353, 8080];
    const batchSize = 16;
    for (int start = 1; start <= 254; start += batchSize) {
      final end = (start + batchSize - 1).clamp(1, 254);
      final futures = <Future<void>>[];

      for (int i = start; i <= end; i++) {
        final ip = '$subnet.$i';
        if (found.containsKey(ip)) continue;

        futures.add(() async {
          final sw = Stopwatch()..start();
          for (final port in ports) {
            try {
              final socket = await Socket.connect(
                ip,
                port,
                timeout: const Duration(milliseconds: 240),
              );
              socket.destroy();
              sw.stop();
              found[ip] = {
                'ip': ip,
                'name': (port == 445 || port == 135 || port == 139)
                    ? 'كمبيوتر / لابتوب'
                    : 'جهاز متصل',
                'info': '${sw.elapsedMilliseconds}ms',
                'isMe': false,
                'isRouter': false,
                'isLaptop': port == 445 || port == 135 || port == 139,
              };
              return;
            } on SocketException catch (e) {
              final code = e.osError?.errorCode;
              if (code == 111 ||
                  code == 104 ||
                  e.message.contains('Connection refused') ||
                  e.message.contains('Connection reset')) {
                sw.stop();
                found[ip] = {
                  'ip': ip,
                  'name': 'جهاز متصل',
                  'info': '${sw.elapsedMilliseconds}ms',
                  'isMe': false,
                  'isRouter': false,
                  'isLaptop': false,
                };
                return;
              }
            } catch (_) {}
          }
        }());
      }
      await Future.wait(futures);
    }

    // 3. قراءة جدول ARP (في الإصدارات التي تدعمه) لالتقاط أي جهاز صامت متبقٍ
    try {
      final res = await Process.run('ip', ['neigh', 'show']);
      if (res.exitCode == 0) {
        for (final line in res.stdout.toString().split('\n')) {
          final parts = line.trim().split(RegExp(r'\s+'));
          if (parts.length >= 5 &&
              !line.contains('FAILED') &&
              !line.contains('INCOMPLETE')) {
            final ip = parts[0];
            final idx = parts.indexOf('lladdr');
            final mac =
                (idx != -1 && idx + 1 < parts.length) ? parts[idx + 1] : '';
            if (ip.startsWith('$subnet.') && !found.containsKey(ip)) {
              found[ip] = {
                'ip': ip,
                'name': 'جهاز صامت',
                'info': mac.toUpperCase(),
                'isMe': false,
                'isRouter': ip.endsWith('.1'),
                'isLaptop': false,
              };
            }
          }
        }
      }
    } catch (_) {}

    // 4. محاولة جلب الاسم العكسي من الراوتر (Reverse DNS)
    final list = found.values.toList();
    for (final item in list) {
      if (item['isMe'] == true || item['isRouter'] == true) continue;
      if (item['name'] == 'جهاز متصل' || item['name'] == 'جهاز صامت') {
        try {
          final rev = await InternetAddress(item['ip'] as String)
              .reverse()
              .timeout(const Duration(milliseconds: 300));
          if (rev.host != item['ip'] && rev.host.isNotEmpty) {
            item['name'] = rev.host.split('.').first;
          }
        } catch (_) {}
      }
    }

    list.sort((a, b) => int.parse((a['ip'] as String).split('.').last)
        .compareTo(int.parse((b['ip'] as String).split('.').last)));
    return list;
  }

  Future<void> _startScan() async {
    if (_isScanning) return;
    setState(() => _isScanning = true);

    final localIp = await _getLocalWifiIp();
    if (localIp == null) {
      if (mounted) {
        setState(() {
          _isScanning = false;
          _myIp = 'غير متصل بشبكة Wi-Fi';
        });
      }
      return;
    }

    if (mounted) setState(() => _myIp = localIp);

    final rawList = await Isolate.run(() => _scanWorker(localIp));

    if (mounted) {
      setState(() {
        _devices = rawList
            .map((e) => NetworkDevice(
                  ip: e['ip'] as String,
                  name: e['name'] as String,
                  info: e['info'] as String,
                  isMe: e['isMe'] as bool,
                  isRouter: e['isRouter'] as bool,
                  isLaptop: e['isLaptop'] as bool,
                ))
            .toList();
        _isScanning = false;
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
            const LinearProgressIndicator(
              backgroundColor: Color(0xFF1E293B),
              color: Color(0xFF38BDF8),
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
                    child:
                        Text('لم يتم العثور على أجهزة، تأكد من اتصال الواي فاي'))
                : ListView.builder(
                    padding: const EdgeInsets.all(12),
                    itemCount: _devices.length,
                    itemExtent: 82,
                    itemBuilder: (context, index) {
                      final dev = _devices[index];
                      final displayName = _customNames[dev.ip] ?? dev.name;
                      final accentColor = dev.isRouter
                          ? const Color(0xFF10B981)
                          : (dev.isMe
                              ? const Color(0xFF38BDF8)
                              : const Color(0xFFF59E0B));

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
                                      : (dev.isLaptop
                                          ? Icons.laptop
                                          : Icons.devices)),
                              color: accentColor,
                            ),
                          ),
                          title: Text(displayName,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style:
                                  const TextStyle(fontWeight: FontWeight.bold)),
                          subtitle: Text('IP: ${dev.ip} • ${dev.info}',
                              maxLines: 1,
                              style: const TextStyle(
                                  fontFamily: 'monospace', fontSize: 12)),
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
