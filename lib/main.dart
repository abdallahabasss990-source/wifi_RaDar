import 'dart:async';
import 'dart:io';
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

  String? _parseNetBiosName(Uint8List data) {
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

    final subnet = localIp.substring(0, localIp.lastIndexOf('.'));
    final found = <String, NetworkDevice>{
      localIp: NetworkDevice(
        ip: localIp,
        name: 'هاتفك الحالي',
        info: 'هذا الجهاز',
        isMe: true,
        isRouter: false,
        isLaptop: false,
      ),
      '$subnet.1': NetworkDevice(
        ip: '$subnet.1',
        name: 'الراوتر الرئيسي (Gateway)',
        info: 'بوابة الشبكة',
        isMe: false,
        isRouter: true,
        isLaptop: false,
      ),
    };

    if (mounted) setState(() => _devices = found.values.toList());

    try {
      await Future.wait([
        _multicastDiscovery(subnet, localIp, found),
        _unicastScan(subnet, localIp, found),
      ]).timeout(const Duration(seconds: 5));
    } catch (_) {}

    final sortedList = found.values.toList()
      ..sort((a, b) => int.parse(a.ip.split('.').last)
          .compareTo(int.parse(b.ip.split('.').last)));

    if (mounted) {
      setState(() {
        _devices = sortedList;
        _isScanning = false;
      });
    }
  }

  /// البث الجماعي (SSDP + mDNS) الذي يرد عليه ويندوز تلقائياً حتى مع جدار الحماية
  Future<void> _multicastDiscovery(
      String subnet, String localIp, Map<String, NetworkDevice> found) async {
    RawDatagramSocket? mSocket;
    try {
      mSocket = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0);
      mSocket.broadcastEnabled = true;

      mSocket.listen((event) {
        if (event == RawSocketEvent.read) {
          final dg = mSocket?.receive();
          if (dg != null) {
            final ip = dg.address.address;
            if (ip.startsWith('$subnet.') &&
                ip != localIp &&
                !ip.endsWith('.1') &&
                !found.containsKey(ip)) {
              final text = String.fromCharCodes(dg.data);
              final isWin = text.contains('Windows') ||
                  text.contains('Microsoft') ||
                  text.contains('UPnP');
              found[ip] = NetworkDevice(
                ip: ip,
                name: isWin ? 'كمبيوتر / لابتوب Windows' : 'جهاز ذكي (Multicast)',
                info: 'اكتشاف بث جماعي',
                isMe: false,
                isRouter: false,
                isLaptop: isWin,
              );
            }
          }
        }
      });

      const ssdpPayload = 'M-SEARCH * HTTP/1.1\r\n'
          'HOST: 239.255.255.250:1900\r\n'
          'MAN: "ssdp:discover"\r\n'
          'MX: 2\r\n'
          'ST: ssdp:all\r\n\r\n';

      final mdnsQuery = Uint8List.fromList([
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x09, 0x5f, 0x73, 0x65, 0x72, 0x76, 0x69, 0x63, 0x65, 0x73, 0x07, 0x5f,
        0x64, 0x6e, 0x73, 0x2d, 0x73, 0x64, 0x04, 0x5f, 0x75, 0x64, 0x70, 0x05,
        0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x00, 0x00, 0x0c, 0x00, 0x01
      ]);

      final ssdpAddr = InternetAddress('239.255.255.250');
      final mdnsAddr = InternetAddress('224.0.0.251');
      final broadcastAddr = InternetAddress('$subnet.255');

      for (int k = 0; k < 3; k++) {
        mSocket.send(ssdpPayload.codeUnits, ssdpAddr, 1900);
        mSocket.send(mdnsQuery, mdnsAddr, 5353);
        mSocket.send(ssdpPayload.codeUnits, broadcastAddr, 1900);
        await Future.delayed(const Duration(milliseconds: 350));
      }
      await Future.delayed(const Duration(milliseconds: 800));
    } catch (_) {
    } finally {
      mSocket?.close();
    }
  }

  /// الفحص المباشر للمنافذ واستعلام NetBIOS القياسي
  Future<void> _unicastScan(
      String subnet, String localIp, Map<String, NetworkDevice> found) async {
    RawDatagramSocket? udp;
    try {
      udp = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0);
      final nbnsQuery = Uint8List.fromList([
        0x13, 0x37, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x20, 0x43, 0x4B, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x00, 0x00, 0x21,
        0x00, 0x01
      ]);

      udp.listen((event) {
        if (event == RawSocketEvent.read) {
          final dg = udp?.receive();
          if (dg != null) {
            final ip = dg.address.address;
            if (ip != localIp && !ip.endsWith('.1')) {
              final winName = _parseNetBiosName(dg.data);
              found[ip] = NetworkDevice(
                ip: ip,
                name: winName ?? 'كمبيوتر / لابتوب Windows',
                info: 'NetBIOS (منفذ 137)',
                isMe: false,
                isRouter: false,
                isLaptop: true,
              );
            }
          }
        }
      });

      for (int i = 1; i <= 254; i++) {
        udp.send(nbnsQuery, InternetAddress('$subnet.$i'), 137);
      }
      await Future.delayed(const Duration(milliseconds: 400));
    } catch (_) {
    } finally {
      udp?.close();
    }

    const ports = [445, 135, 139, 80, 443, 62078, 5353, 8080, 3389, 5357];
    const batchSize = 32;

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
                timeout: const Duration(milliseconds: 200),
              );
              socket.destroy();
              sw.stop();
              final isWin =
                  port == 445 || port == 135 || port == 3389 || port == 5357;
              found[ip] = NetworkDevice(
                ip: ip,
                name: isWin ? 'كمبيوتر / لابتوب' : 'جهاز متصل',
                info: '${sw.elapsedMilliseconds}ms (منفذ $port)',
                isMe: false,
                isRouter: false,
                isLaptop: isWin,
              );
              return;
            } on SocketException catch (e) {
              final code = e.osError?.errorCode;
              if (code == 111 ||
                  code == 104 ||
                  e.message.contains('Connection refused') ||
                  e.message.contains('Connection reset')) {
                sw.stop();
                found[ip] = NetworkDevice(
                  ip: ip,
                  name: 'جهاز متصل',
                  info: '${sw.elapsedMilliseconds}ms',
                  isMe: false,
                  isRouter: false,
                  isLaptop: false,
                );
                return;
              }
            } catch (_) {}
          }
        }());
      }
      await Future.wait(futures);

      if (mounted) {
        final partial = found.values.toList()
          ..sort((a, b) => int.parse(a.ip.split('.').last)
              .compareTo(int.parse(b.ip.split('.').last)));
        setState(() => _devices = partial);
      }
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
            child: ListView.builder(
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
                        style: const TextStyle(fontWeight: FontWeight.bold)),
                    subtitle: Text('IP: ${dev.ip} • ${dev.info}',
                        maxLines: 1,
                        style: const TextStyle(
                            fontFamily: 'monospace', fontSize: 12)),
                    trailing:
                        const Icon(Icons.edit, size: 16, color: Colors.white38),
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
