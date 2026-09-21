import 'dart:async';
import 'dart:collection';
import 'dart:io';

class UdpMtuProxy {
  UdpMtuProxy._(
    this._clientSocket,
    this._upstreamSocket,
    this.targetAddress,
    this.targetPort,
    this.clientToServerPayloadLimit,
    this.serverToClientPayloadLimit,
    this.verbose,
  );

  static Future<UdpMtuProxy> bind({
    InternetAddress? listenAddress,
    int listenPort = 0,
    required InternetAddress targetAddress,
    int targetPort = 443,
    required int clientToServerMtu,
    required int serverToClientMtu,
    bool verbose = false,
  }) async {
    final clientSocket = await RawDatagramSocket.bind(
      listenAddress ?? InternetAddress.loopbackIPv4,
      listenPort,
    );
    final upstreamSocket = await RawDatagramSocket.bind(
      targetAddress.type == InternetAddressType.IPv6
          ? InternetAddress.anyIPv6
          : InternetAddress.anyIPv4,
      0,
    );
    final ipHeaderLength =
        targetAddress.type == InternetAddressType.IPv6 ? 40 : 20;
    final clientToServerPayloadLimit =
        clientToServerMtu - ipHeaderLength - 8;
    final serverToClientPayloadLimit =
        serverToClientMtu - ipHeaderLength - 8;
    if (clientToServerPayloadLimit < 1200 ||
        serverToClientPayloadLimit < 1200) {
      clientSocket.close();
      upstreamSocket.close();
      throw ArgumentError(
        'MTU must leave room for QUIC\'s 1200-byte minimum UDP payload',
      );
    }
    final proxy = UdpMtuProxy._(
      clientSocket,
      upstreamSocket,
      targetAddress,
      targetPort,
      clientToServerPayloadLimit,
      serverToClientPayloadLimit,
      verbose,
    );
    proxy._listen();
    return proxy;
  }

  final RawDatagramSocket _clientSocket;
  final RawDatagramSocket _upstreamSocket;
  final InternetAddress targetAddress;
  final int targetPort;
  final int clientToServerPayloadLimit;
  final int serverToClientPayloadLimit;
  final bool verbose;

  StreamSubscription<RawSocketEvent>? _clientSubscription;
  StreamSubscription<RawSocketEvent>? _upstreamSubscription;
  InternetAddress? _clientAddress;
  int? _clientPort;
  bool _closed = false;

  int clientToServerDatagrams = 0;
  int clientToServerBytes = 0;
  int clientToServerDropped = 0;
  int clientToServerDroppedBytes = 0;
  int serverToClientDatagrams = 0;
  int serverToClientBytes = 0;
  int serverToClientDropped = 0;
  int serverToClientDroppedBytes = 0;
  int largestClientToServerDatagram = 0;
  int largestServerToClientDatagram = 0;
  final _clock = Stopwatch()..start();
  final SplayTreeMap<int, int> _clientToServerSizes = SplayTreeMap();
  final SplayTreeMap<int, int> _serverToClientSizes = SplayTreeMap();
  final SplayTreeMap<int, int> _clientToServerDroppedSizes = SplayTreeMap();
  final SplayTreeMap<int, int> _serverToClientDroppedSizes = SplayTreeMap();

  InternetAddress get address => _clientSocket.address;
  int get port => _clientSocket.port;
  Map<int, int> get clientToServerSizes =>
      Map<int, int>.unmodifiable(_clientToServerSizes);
  Map<int, int> get serverToClientSizes =>
      Map<int, int>.unmodifiable(_serverToClientSizes);
  Map<int, int> get clientToServerDroppedSizes =>
      Map<int, int>.unmodifiable(_clientToServerDroppedSizes);
  Map<int, int> get serverToClientDroppedSizes =>
      Map<int, int>.unmodifiable(_serverToClientDroppedSizes);

  void _record(SplayTreeMap<int, int> histogram, int length) {
    histogram.update(length, (count) => count + 1, ifAbsent: () => 1);
  }

  String get _elapsed =>
      (_clock.elapsedMicroseconds / 1000000).toStringAsFixed(6);

  void _listen() {
    _clientSubscription = _clientSocket.listen((event) {
      if (event != RawSocketEvent.read) return;
      Datagram? datagram;
      while ((datagram = _clientSocket.receive()) != null) {
        _handleClientDatagram(datagram!);
      }
    });
    _upstreamSubscription = _upstreamSocket.listen((event) {
      if (event != RawSocketEvent.read) return;
      Datagram? datagram;
      while ((datagram = _upstreamSocket.receive()) != null) {
        _handleUpstreamDatagram(datagram!);
      }
    });
  }

  void _handleClientDatagram(Datagram datagram) {
    _clientAddress = datagram.address;
    _clientPort = datagram.port;
    final length = datagram.data.length;
    _record(_clientToServerSizes, length);
    clientToServerDatagrams++;
    clientToServerBytes += length;
    if (length > largestClientToServerDatagram) {
      largestClientToServerDatagram = length;
    }
    if (length > clientToServerPayloadLimit) {
      _record(_clientToServerDroppedSizes, length);
      clientToServerDropped++;
      clientToServerDroppedBytes += length;
      print('t=$_elapsed DROP client->server udp=$length '
          'limit=$clientToServerPayloadLimit');
      return;
    }
    _upstreamSocket.send(datagram.data, targetAddress, targetPort);
    if (verbose) print('t=$_elapsed PASS client->server udp=$length');
  }

  void _handleUpstreamDatagram(Datagram datagram) {
    if (datagram.address.address != targetAddress.address ||
        datagram.port != targetPort) {
      if (verbose) {
        print('IGNORE server datagram from '
            '${datagram.address.address}:${datagram.port}');
      }
      return;
    }
    final clientAddress = _clientAddress;
    final clientPort = _clientPort;
    if (clientAddress == null || clientPort == null) return;
    final length = datagram.data.length;
    _record(_serverToClientSizes, length);
    serverToClientDatagrams++;
    serverToClientBytes += length;
    if (length > largestServerToClientDatagram) {
      largestServerToClientDatagram = length;
    }
    if (length > serverToClientPayloadLimit) {
      _record(_serverToClientDroppedSizes, length);
      serverToClientDropped++;
      serverToClientDroppedBytes += length;
      print('t=$_elapsed DROP server->client udp=$length '
          'limit=$serverToClientPayloadLimit');
      return;
    }
    _clientSocket.send(datagram.data, clientAddress, clientPort);
    if (verbose) print('t=$_elapsed PASS server->client udp=$length');
  }

  String summary() {
    return 'client->server packets=$clientToServerDatagrams '
        'bytes=$clientToServerBytes dropped=$clientToServerDropped '
        'droppedBytes=$clientToServerDroppedBytes '
        'largest=$largestClientToServerDatagram '
        'sizes=$_clientToServerSizes '
        'droppedSizes=$_clientToServerDroppedSizes; '
        'server->client packets=$serverToClientDatagrams '
        'bytes=$serverToClientBytes dropped=$serverToClientDropped '
        'droppedBytes=$serverToClientDroppedBytes '
        'largest=$largestServerToClientDatagram '
        'sizes=$_serverToClientSizes '
        'droppedSizes=$_serverToClientDroppedSizes';
  }

  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    await _clientSubscription?.cancel();
    await _upstreamSubscription?.cancel();
    _clientSocket.close();
    _upstreamSocket.close();
  }
}

Future<void> main(List<String> arguments) async {
  final options = _ProxyOptions.parse(arguments);
  final targetAddress = InternetAddress(options.targetAddress);
  final proxy = await UdpMtuProxy.bind(
    listenAddress: InternetAddress(options.listenAddress),
    listenPort: options.listenPort,
    targetAddress: targetAddress,
    targetPort: options.targetPort,
    clientToServerMtu: options.clientToServerMtu,
    serverToClientMtu: options.serverToClientMtu,
    verbose: options.verbose,
  );
  print('UDP MTU proxy listening on ${proxy.address.address}:${proxy.port} '
      'target=${targetAddress.address}:${options.targetPort} '
      'clientToServerPayload=${proxy.clientToServerPayloadLimit} '
      'serverToClientPayload=${proxy.serverToClientPayloadLimit}');

  final stop = Completer<void>();
  ProcessSignal.sigint.watch().listen((_) {
    if (!stop.isCompleted) stop.complete();
  });
  ProcessSignal.sigterm.watch().listen((_) {
    if (!stop.isCompleted) stop.complete();
  });
  await stop.future;
  print(proxy.summary());
  await proxy.close();
}

class _ProxyOptions {
  _ProxyOptions({
    required this.listenAddress,
    required this.listenPort,
    required this.targetAddress,
    required this.targetPort,
    required this.clientToServerMtu,
    required this.serverToClientMtu,
    required this.verbose,
  });

  final String listenAddress;
  final int listenPort;
  final String targetAddress;
  final int targetPort;
  final int clientToServerMtu;
  final int serverToClientMtu;
  final bool verbose;

  static _ProxyOptions parse(List<String> arguments) {
    var listenAddress = '127.0.0.1';
    var listenPort = 0;
    String? targetAddress;
    var targetPort = 443;
    var clientToServerMtu = 1492;
    var serverToClientMtu = 1492;
    var verbose = false;

    for (var index = 0; index < arguments.length; index++) {
      switch (arguments[index]) {
        case '--listen-address':
          listenAddress = arguments[++index];
        case '--listen-port':
          listenPort = int.parse(arguments[++index]);
        case '--target-address':
          targetAddress = arguments[++index];
        case '--target-port':
          targetPort = int.parse(arguments[++index]);
        case '--mtu':
          final mtu = int.parse(arguments[++index]);
          clientToServerMtu = mtu;
          serverToClientMtu = mtu;
        case '--client-to-server-mtu':
          clientToServerMtu = int.parse(arguments[++index]);
        case '--server-to-client-mtu':
          serverToClientMtu = int.parse(arguments[++index]);
        case '--verbose':
          verbose = true;
        case '--help' || '-h':
          _usage();
        default:
          throw ArgumentError('Unknown option ${arguments[index]}');
      }
    }
    if (targetAddress == null) {
      throw ArgumentError('--target-address is required');
    }
    return _ProxyOptions(
      listenAddress: listenAddress,
      listenPort: listenPort,
      targetAddress: targetAddress,
      targetPort: targetPort,
      clientToServerMtu: clientToServerMtu,
      serverToClientMtu: serverToClientMtu,
      verbose: verbose,
    );
  }

  static Never _usage() {
    print('Usage: dart run bin/udp_mtu_proxy.dart '
        '--target-address IP [--target-port 443] [--mtu 1492] '
        '[--client-to-server-mtu 1492] [--server-to-client-mtu 1492] '
        '[--listen-address 127.0.0.1] [--listen-port 0] [--verbose]');
    exit(0);
  }
}
