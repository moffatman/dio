import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:dio_http2_adapter/dio_http3_adapter.dart';
import 'package:http2/http2.dart';
import 'package:http2/multiprotocol_server.dart';

const _defaultQuicheServer =
    '/Users/callum/Code/quiche/target/debug/quiche-server';
const _defaultQuicheCertificate =
    '/Users/callum/Code/quiche/apps/src/bin/cert.crt';
const _defaultQuichePrivateKey =
    '/Users/callum/Code/quiche/apps/src/bin/cert.key';

// QUIC loss is a real dropped UDP datagram and is recovered by quiche. The
// TCP side cannot discard bytes without corrupting the connection, so it
// models a lost segment by delaying that segment and all later ordered bytes.
Future<void> main(List<String> arguments) async {
  final options = _BenchmarkOptions.parse(arguments);
  final servers = await _LocalServers.start(options);
  print('h2=${servers.http2Origin} h3=${servers.http3Origin}');
  print('objects=${options.requestCount} bytes=${options.objectBytes} '
      'drop packet ${options.lossEvery} '
      'count=${options.lossCount == 0 ? 'unlimited' : options.lossCount} '
      'recoveryDelay=${options.recoveryDelay.inMilliseconds}ms '
      'quicUdp=${options.useNativeUdp ? 'native' : 'dart'} '
      'network=${options.direct ? 'direct' : 'loss-proxy'}');
  print('H3 drops real response datagrams. H2 delays a synthetic lost TCP '
      'segment and all bytes ordered after it.');
  print('Loss is armed after a full warm-up batch; setup is not measured.');

  final results = <_BenchmarkResult>[];
  try {
    if (options.protocol != 'h3') {
      results.addAll(await _runHttp2(
        options,
        servers.http2Origin.replace(
          path: '/stream-bytes/${options.objectBytes}',
        ),
        InternetAddress.loopbackIPv4,
      ));
    }
    if (options.protocol != 'h2') {
      results.addAll(await _runHttp3(
        options,
        servers.http3Origin.replace(
          path: '/stream-bytes/${options.objectBytes}',
        ),
        InternetAddress.loopbackIPv4,
      ));
    }
  } catch (_) {
    if (servers.quicheOutput.isNotEmpty) {
      print('quiche-server output:\n${servers.quicheOutput.join('\n')}');
    }
    rethrow;
  } finally {
    await servers.close();
  }

  print('');
  print('Summary (all requests start together)');
  for (final result in results) {
    print(result.summary());
    print(result.orderingSummary());
  }

  if (options.protocol == 'both') {
    final h2Clean = results[0];
    final h2Loss = results[1];
    final h3Clean = results[2];
    final h3Loss = results[3];
    print('');
    print('Loss penalty: '
        'h2 total=${_ratio(h2Loss.elapsed, h2Clean.elapsed)}, '
        'p90=${_ratio(h2Loss.p90, h2Clean.p90)}; '
        'h3 total=${_ratio(h3Loss.elapsed, h3Clean.elapsed)}, '
        'p90=${_ratio(h3Loss.p90, h3Clean.p90)}');
  }
}

Future<List<_BenchmarkResult>> _runHttp2(
  _BenchmarkOptions options,
  Uri origin,
  InternetAddress targetAddress,
) async {
  final proxy = options.direct
      ? null
      : await _TcpHolProxy.bind(
          targetAddress: targetAddress,
          targetPort: origin.port,
          segmentSize: options.packetSize,
          lossEvery: options.lossEvery,
          recoveryDelay: options.recoveryDelay,
          lossCount: options.lossCount,
        );
  ClientTransportConnection? connection;
  try {
    final rawSocket = await Socket.connect(
      proxy?.address ?? targetAddress,
      proxy?.port ?? origin.port,
      timeout: options.timeout,
    );
    rawSocket.setOption(SocketOption.tcpNoDelay, true);
    final secureSocket = await SecureSocket.secure(
      rawSocket,
      host: origin.host,
      supportedProtocols: const <String>['h2'],
      onBadCertificate: (_) => true,
    ).timeout(options.timeout);
    if (secureSocket.selectedProtocol != 'h2') {
      throw StateError(
        'Origin negotiated ${secureSocket.selectedProtocol}, not h2',
      );
    }
    connection = ClientTransportConnection.viaSocket(
      secureSocket,
      settings: const ClientSettings(
        streamWindowSize: 2 * 1024 * 1024,
        connectionWindowSize: 10 * 1024 * 1024,
        concurrentStreamLimit: 100,
        noRfc7540Priorities: true,
      ),
    );

    print('Warming h2...');
    await Future.wait(
      List<Future<_ObjectResult>>.generate(
        options.requestCount,
        (index) => _fetchHttp2Object(
          connection!,
          _requestUri(origin, index, 'h2-warmup'),
        ),
      ),
    ).timeout(options.timeout);
    proxy?.beginMeasurement(drop: false);
    final clean = await _measure(
      'h2 clean',
      options.requestCount,
      (index) => _fetchHttp2Object(
        connection!,
        _requestUri(origin, index, 'h2-clean'),
      ),
      options.timeout,
    );
    final cleanWithStats = clean.withNetworkStats(
      packets: proxy?.serverToClientSegments ?? 0,
      lost: proxy?.delayedSegments ?? 0,
    );
    print(cleanWithStats.summary());
    proxy?.beginMeasurement(drop: true);
    final loss = await _measure(
      'h2 loss',
      options.requestCount,
      (index) => _fetchHttp2Object(
        connection!,
        _requestUri(origin, index, 'h2-loss'),
      ),
      options.timeout,
    );
    final lossWithStats = loss.withNetworkStats(
      packets: proxy?.serverToClientSegments ?? 0,
      lost: proxy?.delayedSegments ?? 0,
    );
    print(lossWithStats.summary());
    return <_BenchmarkResult>[
      cleanWithStats,
      lossWithStats,
    ];
  } finally {
    if (connection != null) {
      try {
        await connection.finish().timeout(const Duration(seconds: 2));
      } catch (_) {}
    }
    await proxy?.close();
  }
}

Future<_ObjectResult> _fetchHttp2Object(
  ClientTransportConnection connection,
  Uri uri,
) async {
  final stopwatch = Stopwatch()..start();
  final authority = uri.hasPort && uri.port != 443
      ? '${uri.host}:${uri.port}'
      : uri.host;
  final path = uri.hasQuery ? '${uri.path}?${uri.query}' : uri.path;
  final stream = connection.makeRequest(<Header>[
    Header.ascii(':method', 'GET'),
    Header.ascii(':scheme', 'https'),
    Header.ascii(':authority', authority),
    Header.ascii(':path', path.isEmpty ? '/' : path),
    Header.ascii('accept-encoding', 'identity'),
  ], endStream: true);

  var status = 0;
  var bytes = 0;
  var chunks = 0;
  Duration? firstByte;
  await for (final message in stream.incomingMessages) {
    if (message is HeadersStreamMessage) {
      for (final header in message.headers) {
        if (ascii.decode(header.name) == ':status') {
          status = int.parse(ascii.decode(header.value));
        }
      }
    } else if (message is DataStreamMessage) {
      firstByte ??= stopwatch.elapsed;
      bytes += message.bytes.length;
      chunks++;
    }
  }
  stopwatch.stop();
  if (status != HttpStatus.ok) {
    throw HttpException('HTTP/2 request returned $status', uri: uri);
  }
  return _ObjectResult(
    bytes,
    chunks,
    firstByte ?? stopwatch.elapsed,
    stopwatch.elapsed,
  );
}

Future<List<_BenchmarkResult>> _runHttp3(
  _BenchmarkOptions options,
  Uri origin,
  InternetAddress targetAddress,
) async {
  final proxy = options.direct
      ? null
      : await _UdpLossProxy.bind(
          targetAddress: targetAddress,
          targetPort: origin.port,
          lossEvery: options.lossEvery,
          lossCount: options.lossCount,
        );
  final manager = Http3ConnectionManager(
    idleTimeout: options.timeout.inMilliseconds + 5000,
    preferHttp3WithoutAltSvc: true,
    http3ConnectTimeout: options.timeout,
    useNativeUdp: options.useNativeUdp,
    onClientCreate: (_, settings) {
      settings.onBadCertificate = (_) => true;
    },
    datagramSocketFactory: proxy == null ? null : (socketOptions) async {
      final rawSocket = await RawDatagramSocket.bind(
        InternetAddress.loopbackIPv4,
        0,
      );
      try {
        return await RawDatagramSecureSocket.secure(
          rawSocket,
          remoteAddress: proxy.address,
          remotePort: proxy.port,
          host: socketOptions.host,
          context: socketOptions.context,
          onBadCertificate: socketOptions.onBadCertificate,
          supportedProtocols: const <String>['h3'],
          protocolSettings: socketOptions.protocolSettings,
          useEchGrease: socketOptions.useEchGrease,
          initialToken: socketOptions.initialToken,
          resumptionState: socketOptions.resumptionState,
          enableEarlyData: socketOptions.enableEarlyData,
          useNativeUdp: socketOptions.useNativeUdp,
        ).timeout(socketOptions.timeout);
      } catch (_) {
        rawSocket.close();
        rethrow;
      }
    },
  );
  try {
    final warmupUri = _requestUri(origin, -1, 'h3-connect-warmup');
    final warmupOptions = _http3RequestOptions(warmupUri, options.timeout);
    final connection = await manager.getConnection(warmupOptions);
    if (connection == null) {
      throw StateError('HTTP/3 connection was not attempted');
    }
    await _fetchHttp3Object(connection, warmupUri, options.timeout)
        .timeout(options.timeout);
    print('Warming h3...');
    await Future.wait(
      List<Future<_ObjectResult>>.generate(
        options.requestCount,
        (index) => _fetchHttp3Object(
          connection,
          _requestUri(origin, index, 'h3-warmup'),
          options.timeout,
        ),
      ),
    ).timeout(options.timeout);
    proxy?.beginMeasurement(drop: false);
    final clean = await _measure(
      'h3 clean',
      options.requestCount,
      (index) => _fetchHttp3Object(
        connection,
        _requestUri(origin, index, 'h3-clean'),
        options.timeout,
      ),
      options.timeout,
    );
    final cleanWithStats = clean.withNetworkStats(
      packets: proxy?.serverToClientDatagrams ?? 0,
      lost: proxy?.droppedDatagrams ?? 0,
    );
    print(cleanWithStats.summary());
    proxy?.beginMeasurement(drop: true);
    final loss = await _measure(
      'h3 loss',
      options.requestCount,
      (index) => _fetchHttp3Object(
        connection,
        _requestUri(origin, index, 'h3-loss'),
        options.timeout,
      ),
      options.timeout,
    );
    final lossWithStats = loss.withNetworkStats(
      packets: proxy?.serverToClientDatagrams ?? 0,
      lost: proxy?.droppedDatagrams ?? 0,
    );
    print(lossWithStats.summary());
    return <_BenchmarkResult>[
      cleanWithStats,
      lossWithStats,
    ];
  } finally {
    manager.close(force: true);
    await proxy?.close();
  }
}

Future<_ObjectResult> _fetchHttp3Object(
  Http3ClientConnection connection,
  Uri uri,
  Duration timeout,
) async {
  final stopwatch = Stopwatch()..start();
  final response = await connection
      .fetch(_http3RequestOptions(uri, timeout), null, null)
      .timeout(timeout);
  var bytes = 0;
  var chunks = 0;
  Duration? firstByte;
  await for (final chunk in response.stream.timeout(timeout)) {
    firstByte ??= stopwatch.elapsed;
    bytes += chunk.length;
    chunks++;
  }
  stopwatch.stop();
  if (response.statusCode != HttpStatus.ok) {
    throw HttpException(
      'HTTP/3 request returned ${response.statusCode}',
      uri: uri,
    );
  }
  return _ObjectResult(
    bytes,
    chunks,
    firstByte ?? stopwatch.elapsed,
    stopwatch.elapsed,
  );
}

RequestOptions _http3RequestOptions(Uri uri, Duration timeout) {
  return RequestOptions(
    path: uri.toString(),
    method: 'GET',
    connectTimeout: timeout.inMilliseconds,
    receiveTimeout: timeout.inMilliseconds,
    headers: const <String, Object>{'accept-encoding': 'identity'},
  );
}

Uri _requestUri(Uri origin, int index, String run) {
  final query = Map<String, String>.of(origin.queryParameters);
  query['loss_benchmark_run'] = run;
  query['loss_benchmark_object'] = '$index';
  return origin.replace(queryParameters: query);
}

Future<_BenchmarkResult> _measure(
  String name,
  int requestCount,
  Future<_ObjectResult> Function(int index) fetch,
  Duration timeout,
) async {
  print('Running $name...');
  final stopwatch = Stopwatch()..start();
  final completionOrder = <int>[];
  final objects = await Future.wait(List<Future<_ObjectResult>>.generate(
    requestCount,
    (index) async {
      final result = await fetch(index);
      completionOrder.add(index);
      return result;
    },
  )).timeout(timeout);
  stopwatch.stop();
  final firstByteOrder = List<int>.generate(requestCount, (index) => index)
    ..sort((a, b) => objects[a].firstByte.compareTo(objects[b].firstByte));
  final result = _BenchmarkResult(
    name: name,
    elapsed: stopwatch.elapsed,
    completionTimes: objects.map((result) => result.elapsed).toList(),
    firstByteOrder: firstByteOrder,
    completionOrder: completionOrder,
    bytes: objects.fold(0, (sum, result) => sum + result.bytes),
    chunks: objects.fold(0, (sum, result) => sum + result.chunks),
  );
  return result;
}

String _ratio(Duration impaired, Duration clean) {
  if (clean.inMicroseconds == 0) return 'n/a';
  return '${(impaired.inMicroseconds / clean.inMicroseconds).toStringAsFixed(2)}x';
}

class _ObjectResult {
  const _ObjectResult(this.bytes, this.chunks, this.firstByte, this.elapsed);

  final int bytes;
  final int chunks;
  final Duration firstByte;
  final Duration elapsed;
}

class _BenchmarkResult {
  _BenchmarkResult({
    required this.name,
    required this.elapsed,
    required this.completionTimes,
    required this.firstByteOrder,
    required this.completionOrder,
    required this.bytes,
    required this.chunks,
    this.packets = 0,
    this.lost = 0,
  }) {
    completionTimes.sort();
  }

  final String name;
  final Duration elapsed;
  final List<Duration> completionTimes;
  final List<int> firstByteOrder;
  final List<int> completionOrder;
  final int bytes;
  final int chunks;
  final int packets;
  final int lost;

  Duration get p50 => _percentile(0.50);
  Duration get p90 => _percentile(0.90);
  Duration get p99 => _percentile(0.99);

  Duration _percentile(double percentile) {
    final index = min(
      completionTimes.length - 1,
      (completionTimes.length * percentile).ceil() - 1,
    );
    return completionTimes[index];
  }

  _BenchmarkResult withNetworkStats({required int packets, required int lost}) {
    return _BenchmarkResult(
      name: name,
      elapsed: elapsed,
      completionTimes: completionTimes,
      firstByteOrder: firstByteOrder,
      completionOrder: completionOrder,
      bytes: bytes,
      chunks: chunks,
      packets: packets,
      lost: lost,
    );
  }

  String summary() {
    final loss = packets == 0 ? 0 : lost * 100 / packets;
    return '${name.padRight(8)} total=${_milliseconds(elapsed)} '
        'p50=${_milliseconds(p50)} p90=${_milliseconds(p90)} '
        'p99=${_milliseconds(p99)} bytes=$bytes chunks=$chunks packets=$packets '
        'impaired=$lost (${loss.toStringAsFixed(1)}%)';
  }

  String orderingSummary() {
    return '$name first-byte=${_orderLabel(firstByteOrder)} '
        '(${_rankCorrelation(firstByteOrder).toStringAsFixed(3)}) '
        '${firstByteOrder.join(',')}\n'
        '$name completion=${_orderLabel(completionOrder)} '
        '(${_rankCorrelation(completionOrder).toStringAsFixed(3)}) '
        '${completionOrder.join(',')}';
  }

  static String _orderLabel(List<int> order) {
    final correlation = _rankCorrelation(order);
    if (correlation >= 0.95) return 'FIFO';
    if (correlation <= -0.95) return 'LIFO';
    if (correlation > 0.25) return 'FIFO-biased';
    if (correlation < -0.25) return 'LIFO-biased';
    return 'mixed';
  }

  static double _rankCorrelation(List<int> order) {
    if (order.length < 2) return 1;
    var squaredRankDifference = 0;
    for (var rank = 0; rank < order.length; rank++) {
      final difference = rank - order[rank];
      squaredRankDifference += difference * difference;
    }
    final n = order.length;
    return 1 - (6 * squaredRankDifference) / (n * (n * n - 1));
  }

  static String _milliseconds(Duration duration) {
    return '${(duration.inMicroseconds / 1000).toStringAsFixed(1)}ms';
  }
}

class _UdpLossProxy {
  _UdpLossProxy._(
    this._clientSocket,
    this._upstreamSocket,
    this.targetAddress,
    this.targetPort,
    this.lossEvery,
    this.lossCount,
  );

  static Future<_UdpLossProxy> bind({
    required InternetAddress targetAddress,
    required int targetPort,
    required int lossEvery,
    required int lossCount,
  }) async {
    final clientSocket = await RawDatagramSocket.bind(
      InternetAddress.loopbackIPv4,
      0,
    );
    final upstreamSocket = await RawDatagramSocket.bind(
      targetAddress.type == InternetAddressType.IPv6
          ? InternetAddress.anyIPv6
          : InternetAddress.anyIPv4,
      0,
    );
    final proxy = _UdpLossProxy._(
      clientSocket,
      upstreamSocket,
      targetAddress,
      targetPort,
      lossEvery,
      lossCount,
    );
    proxy._listen();
    return proxy;
  }

  final RawDatagramSocket _clientSocket;
  final RawDatagramSocket _upstreamSocket;
  final InternetAddress targetAddress;
  final int targetPort;
  final int lossEvery;
  final int lossCount;

  StreamSubscription<RawSocketEvent>? _clientSubscription;
  StreamSubscription<RawSocketEvent>? _upstreamSubscription;
  InternetAddress? _clientAddress;
  int? _clientPort;
  bool _measuring = false;
  bool _dropEnabled = false;
  bool _closed = false;
  int serverToClientDatagrams = 0;
  int droppedDatagrams = 0;

  InternetAddress get address => _clientSocket.address;
  int get port => _clientSocket.port;

  void beginMeasurement({required bool drop}) {
    serverToClientDatagrams = 0;
    droppedDatagrams = 0;
    _dropEnabled = drop;
    _measuring = true;
  }

  void _listen() {
    _clientSubscription = _clientSocket.listen((event) {
      if (event != RawSocketEvent.read) return;
      Datagram? datagram;
      while ((datagram = _clientSocket.receive()) != null) {
        _clientAddress = datagram!.address;
        _clientPort = datagram.port;
        _upstreamSocket.send(datagram.data, targetAddress, targetPort);
      }
    });
    _upstreamSubscription = _upstreamSocket.listen((event) {
      if (event != RawSocketEvent.read) return;
      Datagram? datagram;
      while ((datagram = _upstreamSocket.receive()) != null) {
        final current = datagram!;
        if (current.address.address != targetAddress.address ||
            current.port != targetPort) {
          continue;
        }
        final clientAddress = _clientAddress;
        final clientPort = _clientPort;
        if (clientAddress == null || clientPort == null) continue;
        if (_measuring) {
          serverToClientDatagrams++;
          if (_dropEnabled &&
              lossEvery > 0 &&
              (lossCount == 0 || droppedDatagrams < lossCount) &&
              serverToClientDatagrams % lossEvery == 0) {
            droppedDatagrams++;
            continue;
          }
        }
        _clientSocket.send(current.data, clientAddress, clientPort);
      }
    });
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

class _TcpHolProxy {
  _TcpHolProxy._(
    this._server,
    this.targetAddress,
    this.targetPort,
    this.segmentSize,
    this.lossEvery,
    this.lossCount,
    this.recoveryDelay,
  );

  static Future<_TcpHolProxy> bind({
    required InternetAddress targetAddress,
    required int targetPort,
    required int segmentSize,
    required int lossEvery,
    required int lossCount,
    required Duration recoveryDelay,
  }) async {
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final proxy = _TcpHolProxy._(
      server,
      targetAddress,
      targetPort,
      segmentSize,
      lossEvery,
      lossCount,
      recoveryDelay,
    );
    proxy._subscription = server.listen(proxy._accept);
    return proxy;
  }

  final ServerSocket _server;
  final InternetAddress targetAddress;
  final int targetPort;
  final int segmentSize;
  final int lossEvery;
  final int lossCount;
  final Duration recoveryDelay;

  StreamSubscription<Socket>? _subscription;
  final List<Socket> _sockets = <Socket>[];
  final List<Future<void>> _connections = <Future<void>>[];
  bool _measuring = false;
  bool _delayEnabled = false;
  bool _closed = false;
  int _bytesRemainingInSegment = 0;
  int serverToClientSegments = 0;
  int delayedSegments = 0;

  InternetAddress get address => _server.address;
  int get port => _server.port;

  void beginMeasurement({required bool drop}) {
    serverToClientSegments = 0;
    delayedSegments = 0;
    _bytesRemainingInSegment = 0;
    _delayEnabled = drop;
    _measuring = true;
  }

  void _accept(Socket client) {
    final future = _serve(client);
    _connections.add(future);
    unawaited(future.whenComplete(() => _connections.remove(future)));
  }

  Future<void> _serve(Socket client) async {
    Socket? upstream;
    try {
      client.setOption(SocketOption.tcpNoDelay, true);
      upstream = await Socket.connect(targetAddress, targetPort);
      upstream.setOption(SocketOption.tcpNoDelay, true);
      _sockets.add(client);
      _sockets.add(upstream);

      final uploadDone = Completer<void>();
      final upload = client.listen(
        upstream.add,
        onError: uploadDone.completeError,
        onDone: uploadDone.complete,
        cancelOnError: true,
      );
      final downloadDone = _forwardDownload(upstream, client);
      await Future.any(<Future<void>>[uploadDone.future, downloadDone]);
      await upload.cancel();
    } catch (_) {
      if (!_closed) rethrow;
    } finally {
      client.destroy();
      upstream?.destroy();
      _sockets.remove(client);
      _sockets.remove(upstream);
    }
  }

  Future<void> _forwardDownload(Socket upstream, Socket client) async {
    await for (final chunk in upstream) {
      var offset = 0;
      while (offset < chunk.length) {
        if (_bytesRemainingInSegment == 0) {
          _bytesRemainingInSegment = segmentSize;
        }
        final length = min(_bytesRemainingInSegment, chunk.length - offset);
        final end = offset + length;
        if (_measuring && _bytesRemainingInSegment == segmentSize) {
          serverToClientSegments++;
          if (_delayEnabled &&
              lossEvery > 0 &&
              (lossCount == 0 || delayedSegments < lossCount) &&
              serverToClientSegments % lossEvery == 0) {
            delayedSegments++;
            await Future<void>.delayed(recoveryDelay);
          }
        }
        client.add(Uint8List.sublistView(chunk, offset, end));
        _bytesRemainingInSegment -= length;
        offset = end;
      }
    }
  }

  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    await _subscription?.cancel();
    await _server.close();
    for (final socket in List<Socket>.of(_sockets)) {
      socket.destroy();
    }
    await Future.wait(_connections.map((future) => future.catchError((_) {})));
  }
}

class _LocalServers {
  _LocalServers._(
    this._http2,
    this._quicheProcess,
    this._quichePort,
    this._quicheRoot,
    this.quicheOutput,
    this._quicheStdout,
    this._quicheStderr,
  );

  final MultiProtocolHttpServer _http2;
  final Process _quicheProcess;
  final int _quichePort;
  final Directory _quicheRoot;
  final List<String> quicheOutput;
  final StreamSubscription<String> _quicheStdout;
  final StreamSubscription<String> _quicheStderr;

  Uri get http2Origin => Uri.parse('https://127.0.0.1:${_http2.port}');
  Uri get http3Origin => Uri.parse('https://127.0.0.1:$_quichePort');

  static Future<_LocalServers> start(_BenchmarkOptions options) async {
    final serverFile = File(options.quicheServer);
    final certificateFile = File(options.certificate);
    final privateKeyFile = File(options.privateKey);
    for (final file in <File>[serverFile, certificateFile, privateKeyFile]) {
      if (!file.existsSync()) {
        throw StateError('Required local benchmark file is missing: ${file.path}');
      }
    }

    final context = SecurityContext()
      ..useCertificateChain(certificateFile.path)
      ..usePrivateKey(privateKeyFile.path);
    final body = Uint8List(options.objectBytes)..fillRange(0, options.objectBytes, 0x57);
    final http2 = await MultiProtocolHttpServer.bind(
      InternetAddress.loopbackIPv4,
      0,
      context,
      settings: const ServerSettings(
        streamWindowSize: 2 * 1024 * 1024,
        connectionWindowSize: 10 * 1024 * 1024,
        concurrentStreamLimit: 100,
      ),
    );
    http2.startServing(
      (request) async {
        request.response.statusCode = HttpStatus.httpVersionNotSupported;
        await request.response.close();
      },
      (stream) {
        unawaited(_serveHttp2Object(stream, body));
      },
      onError: (error, stackTrace) {
        stderr.writeln('local h2 server: $error\n$stackTrace');
      },
    );

    final quichePort = await _reserveUdpPort();
    final quicheRoot = await Directory.systemTemp.createTemp(
      'h2-h3-loss-benchmark-',
    );
    final process = await Process.start(
      serverFile.resolveSymbolicLinksSync(),
      <String>[
        '--listen',
        '127.0.0.1:$quichePort',
        '--cert',
        certificateFile.path,
        '--key',
        privateKeyFile.path,
        '--root',
        quicheRoot.path,
        '--http-version',
        'HTTP/3',
        '--no-retry',
        '--disable-gso',
        '--initial-rtt',
        '20',
      ],
      environment: const <String, String>{'RUST_LOG': 'info'},
    );
    final output = <String>[];
    final ready = Completer<void>();
    void onQuicheLine(String line) {
      output.add(line);
      if (!ready.isCompleted && line.contains('listening on 127.0.0.1:$quichePort')) {
        ready.complete();
      }
    }

    final stdoutSubscription = process.stdout
        .transform(const SystemEncoding().decoder)
        .transform(const LineSplitter())
        .listen(onQuicheLine);
    final stderrSubscription = process.stderr
        .transform(const SystemEncoding().decoder)
        .transform(const LineSplitter())
        .listen(onQuicheLine);
    try {
      await Future.any<void>(<Future<void>>[
        ready.future,
        process.exitCode.then((code) {
          if (!ready.isCompleted) {
            throw StateError(
              'quiche-server exited with code $code:\n${output.join('\n')}',
            );
          }
        }),
      ]).timeout(const Duration(seconds: 10));
      return _LocalServers._(
        http2,
        process,
        quichePort,
        quicheRoot,
        output,
        stdoutSubscription,
        stderrSubscription,
      );
    } catch (_) {
      process.kill(ProcessSignal.sigkill);
      await stdoutSubscription.cancel();
      await stderrSubscription.cancel();
      await http2.close(force: true);
      await quicheRoot.delete(recursive: true);
      rethrow;
    }
  }

  static Future<void> _serveHttp2Object(
    ServerTransportStream stream,
    Uint8List body,
  ) async {
    try {
      await for (final _ in stream.incomingMessages) {}
      stream.outgoingMessages.add(HeadersStreamMessage(<Header>[
        Header.ascii(':status', '200'),
        Header.ascii('content-length', '${body.length}'),
        Header.ascii('content-type', 'application/octet-stream'),
      ]));
      stream.outgoingMessages.add(DataStreamMessage(body, endStream: true));
      await stream.outgoingMessages.close();
    } catch (error, stackTrace) {
      stderr.writeln('local h2 stream: $error\n$stackTrace');
      stream.terminate();
    }
  }

  Future<void> close() async {
    await _http2.close(force: true);
    _quicheProcess.kill(ProcessSignal.sigterm);
    await _quicheProcess.exitCode.timeout(
      const Duration(seconds: 5),
      onTimeout: () {
        _quicheProcess.kill(ProcessSignal.sigkill);
        return _quicheProcess.exitCode;
      },
    );
    await _quicheStdout.cancel();
    await _quicheStderr.cancel();
    await _quicheRoot.delete(recursive: true);
  }
}

Future<int> _reserveUdpPort() async {
  final socket = await RawDatagramSocket.bind(InternetAddress.loopbackIPv4, 0);
  final port = socket.port;
  socket.close();
  return port;
}

class _BenchmarkOptions {
  const _BenchmarkOptions({
    required this.quicheServer,
    required this.certificate,
    required this.privateKey,
    required this.protocol,
    required this.requestCount,
    required this.objectBytes,
    required this.lossEvery,
    required this.lossCount,
    required this.packetSize,
    required this.recoveryDelay,
    required this.timeout,
    required this.useNativeUdp,
    required this.direct,
  });

  final String quicheServer;
  final String certificate;
  final String privateKey;
  final String protocol;
  final int requestCount;
  final int objectBytes;
  final int lossEvery;
  final int lossCount;
  final int packetSize;
  final Duration recoveryDelay;
  final Duration timeout;
  final bool useNativeUdp;
  final bool direct;

  static _BenchmarkOptions parse(List<String> arguments) {
    var quicheServer = Platform.environment['QUICHE_SERVER'] ??
        _defaultQuicheServer;
    var certificate =
        Platform.environment['QUICHE_CERT'] ?? _defaultQuicheCertificate;
    var privateKey =
        Platform.environment['QUICHE_KEY'] ?? _defaultQuichePrivateKey;
    var protocol = 'both';
    var requestCount = 96;
    var objectBytes = 4096;
    var lossEvery = 20;
    var lossCount = 1;
    var packetSize = 1200;
    var recoveryDelay = const Duration(milliseconds: 40);
    var timeout = const Duration(seconds: 30);
    var useNativeUdp = true;
    var direct = false;

    for (var index = 0; index < arguments.length; index++) {
      switch (arguments[index]) {
        case '--quiche-server':
          quicheServer = arguments[++index];
        case '--cert':
          certificate = arguments[++index];
        case '--key':
          privateKey = arguments[++index];
        case '--protocol':
          protocol = arguments[++index];
        case '--requests':
          requestCount = int.parse(arguments[++index]);
        case '--object-bytes':
          objectBytes = int.parse(arguments[++index]);
        case '--loss-every':
          lossEvery = int.parse(arguments[++index]);
        case '--loss-count':
          lossCount = int.parse(arguments[++index]);
        case '--packet-size':
          packetSize = int.parse(arguments[++index]);
        case '--recovery-delay-ms':
          recoveryDelay = Duration(milliseconds: int.parse(arguments[++index]));
        case '--timeout-seconds':
          timeout = Duration(seconds: int.parse(arguments[++index]));
        case '--native-udp':
          useNativeUdp = true;
        case '--dart-udp':
          useNativeUdp = false;
        case '--direct':
          direct = true;
        case '--help' || '-h':
          _usage();
        default:
          throw ArgumentError('Unknown option ${arguments[index]}');
      }
    }
    if (requestCount < 1) throw ArgumentError('--requests must be positive');
    if (protocol != 'both' && protocol != 'h2' && protocol != 'h3') {
      throw ArgumentError('--protocol must be h2, h3, or both');
    }
    if (objectBytes < 1) throw ArgumentError('--object-bytes must be positive');
    if (lossEvery < 2) throw ArgumentError('--loss-every must be at least 2');
    if (lossCount < 0) throw ArgumentError('--loss-count must not be negative');
    if (packetSize < 1) throw ArgumentError('--packet-size must be positive');
    if (recoveryDelay.isNegative) {
      throw ArgumentError('--recovery-delay-ms must not be negative');
    }
    return _BenchmarkOptions(
      quicheServer: quicheServer,
      certificate: certificate,
      privateKey: privateKey,
      protocol: protocol,
      requestCount: requestCount,
      objectBytes: objectBytes,
      lossEvery: lossEvery,
      lossCount: lossCount,
      packetSize: packetSize,
      recoveryDelay: recoveryDelay,
      timeout: timeout,
      useNativeUdp: useNativeUdp,
      direct: direct,
    );
  }

  static Never _usage() {
    print('Usage: dart run bin/http2_http3_loss_benchmark.dart '
        '[--quiche-server PATH] [--cert PATH] [--key PATH] '
        '[--protocol both|h2|h3] '
        '[--requests 96] [--object-bytes 4096] '
        '[--loss-every 20] [--loss-count 1] [--packet-size 1200] '
        '[--recovery-delay-ms 40] [--timeout-seconds 30] '
        '[--native-udp|--dart-udp] [--direct]');
    exit(0);
  }
}
