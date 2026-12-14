import 'dart:async';
import 'dart:io';
import 'dart:isolate';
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
  final String mac;
  final String vendor;
  final bool isMe;
  final bool isRouter;
  final int pingMs;

  const NetworkDevice({
    required this.ip,
    required this.name,
    required this.mac,
    required this.vendor,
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

  /// التعرف المحلي السريع على الشركة المصنعة من أول 3 أجزاء في الـ MAC
  static String _guessVendor(String mac) {
    if (mac.length < 8) return '';
    final prefix = mac.substring(0, 8).toUpperCase();
    const ouiMap = {
      '00:1A:11': 'Google',
      '3C:5A:B4': 'Google',
      'F4:F5:D8': 'Google',
      '00:17:F2': 'Apple',
      '28:CF:E9': 'Apple',
      '3C:22:FB': 'Apple',
      'A4:83:E7': 'Apple',
      'F0:18:98': 'Apple',
      '00:1B:63': 'Apple',
      '00:1E:C2': 'Apple',
      '00:21:6A': 'Intel (لابتوب)',
      '00:1E:64': 'Intel (لابتوب)',
      '34:13:E8': 'Intel (لابتوب)',
      '48:51:B7': 'Intel (لابتوب)',
      '80:86:F2': 'Intel (لابتوب)',
      'A4:34:D9': 'Intel (لابتوب)',
      'D8:FC:93': 'Intel (لابتوب)',
      'E8:B1:FC': 'Intel (لابتوب)',
      '00:E0:4C': 'Realtek (لابتوب/كمبيوتر)',
      '52:54:00': 'جهاز افتراضي (VM)',
      '00:50:56': 'VMware',
      '08:00:27': 'VirtualBox',
      'B8:27:EB': 'Raspberry Pi',
      'DC:A6:32': 'Raspberry Pi',
      '00:1A:79': 'Samsung',
      '24:4B:81': 'Samsung',
      '50:01:BB': 'Samsung',
      '8C:77:12': 'Samsung',
      'BC:14:85': 'Samsung',
      'CC:07:AB': 'Samsung',
      '64:CC:2E': 'Xiaomi',
      '78:11:DC': 'Xiaomi',
      'F8:A4:5F': 'Xiaomi',
      '00:9E:C8': 'Xiaomi',
      '28:6C:07': 'Xiaomi',
      '00:E0:FC': 'Huawei',
      '24:09:95': 'Huawei',
      '48:46:FB': 'Huawei',
      '70:72:3C': 'Huawei',
      'C8:D1:5E': 'Huawei',
      '18:D6:C7': 'TP-Link',
      '50:C7:BF': 'TP-Link',
      'B0:BE:76': 'TP-Link',
      'C0:25:E9': 'TP-Link',
    };
    if (ouiMap.containsKey(prefix)) return ouiMap[prefix]!;
    // البت الثاني في البايت الأول إذا كان 2 أو 6 أو A أو E يعني MAC عشوائي (هاتف حديث)
    if (prefix.length >= 2) {
      final secondChar = prefix[1];
      if (secondChar == '2' ||
          secondChar == '6' ||
          secondChar == 'A' ||
          secondChar == 'E') {
        return 'هاتف ذكي (MAC خاص)';
      }
    }
    return '';
  }

  /// تشغيل الفحص بالكامل في معالج خلفي معزول (Isolate) لعدم تأثر الفريمات أو الرامات
  static Future<List>> _stealthScanWorker(
      String localIp) async {
    final subnet = localIp.substring(0, localIp.lastIndexOf('.'));
    final aliveIps = <String, int>{localIp: 0, '$subnet.1': 1};

    // 1. إرسال نبضات اكتشاف ARP/UDP خفيفة على دفعات صغيرة (1 بايت) لإجبار كارت الواي فاي على تحديث جدول ARP
    try {
      final udp = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0);
      const payload = [0x01];
      for (int batch = 1; batch <= 254; batch += 32) {
        final end = (batch + 31).clamp(1, 254);
        for (int i = batch; i <= end; i++) {
          final target = InternetAddress('$subnet.$i');
          udp.send(payload, target, 137); // NetBIOS (Windows)
          udp.send(payload, target, 5355); // LLMNR (Windows 10/11)
          udp.send(payload, target, 5353); // mDNS (Apple/Android/Linux)
          udp.send(payload, target, 1900); // SSDP
        }
        await Future.delayed(const Duration(milliseconds: 25));
      }
      await Future.delayed(const Duration(milliseconds: 250));
      udp.close();
    } catch (_) {}

    // 2. فحص سريع للمنافذ الشائعة بدفعات خفيفة (16 اتصالاً فقط في اللحظة)
    const ports = [80, 443, 445, 135, 139, 62078, 5353, 8080];
    const batchSize = 16;
    for (int start = 1; start <= 254; start += batchSize) {
      final end = (start + batchSize - 1).clamp(1, 254);
      final futures = <Future<void>>[];

      for (int i = start; i <= end; i++) {
        final ip = '$subnet.$i';
        if (aliveIps.containsKey(ip)) continue;

        futures.add(() async {
          final sw = Stopwatch()..start();
          for (final port in ports) {
            try {
              final socket = await Socket.connect(
                ip,
                port,
                timeout: const Duration(milliseconds: 220),
              );
              socket.destroy();
              sw.stop();
              aliveIps[ip] = sw.elapsedMilliseconds;
              return;
            } on SocketException catch (e) {
              final code = e.osError?.errorCode;
              if (code == 111 ||
                  code == 104 ||
                  e.message.contains('Connection refused') ||
                  e.message.contains('Connection reset')) {
                sw.stop();
                aliveIps[ip] = sw.elapsedMilliseconds;
                return;
              }
            } catch (_) {}
          }
        }());
      }
      await Future.wait(futures);
    }

    // 3. قراءة جدول ARP من نواة النظام (ip neigh + /proc/net/arp) لاصطياد الأجهزة الصامتة تماماً
    final arpMap = <String, String>{};
    try {
      final res = await Process.run('ip', ['neigh', 'show']);
      if (res.exitCode == 0) {
        for (final line in res.stdout.toString().split('\n')) {
          final parts = line.trim().split(RegExp(r'\s+'));
          if (parts.length >= 5 &&
              !line.contains('FAILED') &&
              !line.contains('INCOMPLETE')) {
            final idx = parts.indexOf('lladdr');
            if (idx != -1 && idx + 1 < parts.length) {
              arpMap[parts[0]] = parts[idx + 1].toUpperCase();
            }
          }
        }
      }
    } catch (_) {}

    try {
      final arpFile = File('/proc/net/arp');
      if (await arpFile.exists()) {
        final lines = await arpFile.readAsLines();
        for (int i = 1; i < lines.length; i++) {
          final parts = lines[i].trim().split(RegExp(r'\s+'));
          if (parts.length >= 4 &&
              parts[3] != '00:00:00:00:00:00' &&
              parts[2] != '0x0') {
            arpMap[parts[0]] = parts[3].toUpperCase();
          }
        }
      }
    } catch (_) {}

    // دمج كل عنوان IP ظهر في جدول ARP مع نتائج الفحص
    for (final ip in arpMap.keys) {
      if (ip.startsWith('$subnet.') && !aliveIps.containsKey(ip)) {
        aliveIps[ip] = 2;
      }
    }

    // 4. تجهيز القائمة النهائية وأسماء الأجهزة
    final results = >[];
    for (final entry in aliveIps.entries) {
      final ip = entry.key;
      final mac = arpMap[ip] ?? '';
      final vendor = _guessVendor(mac);
      final isMe = ip == localIp;
      final isRouter = ip.endsWith('.1');

      String hostName = isRouter
          ? 'الراوتر الرئيسي (Gateway)'
          : (isMe
              ? 'هاتفك الحالي'
              : (vendor.isNotEmpty ? vendor : 'جهاز متصل (صامت)'));

      if (!isMe && !isRouter) {
        try {
          final rev = await InternetAddress(ip)
              .reverse()
              .timeout(const Duration(milliseconds: 300));
          if (rev.host != ip && rev.host.isNotEmpty) {
            hostName = rev.host.split('.').first;
          }
        } catch (_) {}
      }

      results.add({
        'ip': ip,
        'name': hostName,
        'mac': mac,
        'vendor': vendor,
        'isMe': isMe,
        'isRouter': isRouter,
        'pingMs': entry.value,
      });
    }

    results.sort((a, b) => int.parse((a['ip'] as String).split('.').last)
        .compareTo(int.parse((b['ip'] as String).split('.').last)));
    return results;
  }

  Future<void> _startScan() async {
    if (_isScanning) return;
    setState(() {
      _isScanning = true;
      _progress = 0.25;
    });

    final localIp = await _getLocalWifiIp();
    if (localIp == null) {
      setState(() {
        _isScanning = false;
        _myIp = 'غير متصل بشبكة Wi-Fi';
      });
      return;
    }

    setState(() {
      _myIp = localIp;
      _progress = 0.55;
    });

    final rawList = await Isolate.run(() => _stealthScanWorker(localIp));

    if (mounted) {
      setState(() {
        _devices = rawList
            .map((e) => NetworkDevice(
                  ip: e['ip'] as String,
                  name: e['name'] as String,
                  mac: e['mac'] as String,
                  vendor: e['vendor'] as String,
                  isMe: e['isMe'] as bool,
                  isRouter: e['isRouter'] as bool,
                  pingMs: e['pingMs'] as int,
                ))
            .toList();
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
                    child:
                        Text('لم يتم العثور على أجهزة، تأكد من اتصال الواي فاي'))
                : ListView.builder(
                    padding: const EdgeInsets.all(12),
                    itemCount: _devices.length,
                    itemExtent: 82,
                    itemBuilder: (context, index) {
                      final dev = _devices[index];
                      final displayName = _customNames[dev.ip] ?? dev.name;
                      final isLaptop = dev.vendor.contains('لابتوب');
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
                                      : (isLaptop
                                          ? Icons.laptop_mac
                                          : Icons.devices)),
                              color: accentColor,
                            ),
                          ),
                          title: Text(displayName,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style:
                                  const TextStyle(fontWeight: FontWeight.bold)),
                          subtitle: Text(
                            dev.mac.isNotEmpty
                                ? '${dev.ip} • ${dev.mac}'
                                : 'IP: ${dev.ip} • ${dev.pingMs}ms',
                            maxLines: 1,
                            style: const TextStyle(
                                fontFamily: 'monospace', fontSize: 12),
                          ),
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
