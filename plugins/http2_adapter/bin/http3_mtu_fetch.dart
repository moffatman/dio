import 'dart:async';
import 'dart:io';

import 'package:dio/dio.dart';
import 'package:dio_http2_adapter/dio_http3_adapter.dart';

import 'udp_mtu_proxy.dart';

const _defaultUrl =
    'https://i.4cdn.org/wsg/1787881743706623.mp4';

Future<void> main(List<String> arguments) async {
  final options = _FetchOptions.parse(arguments);
  final uri = Uri.parse(options.url);
  if (!uri.isScheme('https')) {
    throw ArgumentError('HTTP/3 diagnostic URL must use https');
  }

  final targetAddress = options.targetAddress == null
      ? await _resolveTarget(uri.host)
      : InternetAddress(options.targetAddress!);
  final proxy = await UdpMtuProxy.bind(
    targetAddress: targetAddress,
    targetPort: uri.port,
    clientToServerMtu: options.clientToServerMtu,
    serverToClientMtu: options.serverToClientMtu,
    verbose: options.verboseProxy,
  );
  print('target=${targetAddress.address}:${uri.port} '
      'proxy=${proxy.address.address}:${proxy.port} '
      'clientToServerPayload=${proxy.clientToServerPayloadLimit} '
      'serverToClientPayload=${proxy.serverToClientPayloadLimit}');

  final manager = Http3ConnectionManager(
    idleTimeout: options.linger.inMilliseconds + 5000 > 15000
        ? options.linger.inMilliseconds + 5000
        : 15000,
    preferHttp3WithoutAltSvc: true,
    http3ConnectTimeout: options.connectTimeout,
    useNativeUdp: options.useNativeUdp,
    datagramSocketFactory: (socketOptions) async {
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

  final request = RequestOptions(
    path: uri.toString(),
    method: 'GET',
    connectTimeout: options.connectTimeout.inMilliseconds,
    receiveTimeout: options.receiveTimeout.inMilliseconds,
    headers: const {'accept-encoding': 'identity'},
  );
  final stopwatch = Stopwatch()..start();
  var received = 0;
  var nextProgress = 1024 * 1024;
  try {
    final connection = await manager.getConnection(request);
    if (connection == null) {
      throw StateError('HTTP/3 connection was not attempted');
    }
    for (var attempt = 1; attempt <= options.repeat; attempt++) {
      var requestBytes = 0;
      final response = await connection.fetch(request, null, null);
      print('request=$attempt status=${response.statusCode} '
          'headers=${response.headers}');
      await for (final chunk
          in response.stream.timeout(options.receiveTimeout)) {
        requestBytes += chunk.length;
        received += chunk.length;
        if (received >= nextProgress) {
          final seconds = stopwatch.elapsedMicroseconds / 1000000;
          final mibPerSecond = received / 1048576 / seconds;
          print('request=$attempt received=$received '
              'elapsed=${stopwatch.elapsed} '
              'rate=${mibPerSecond.toStringAsFixed(2)} MiB/s');
          nextProgress = ((received ~/ (1024 * 1024)) + 1) * 1024 * 1024;
        }
      }
      print('request=$attempt complete bytes=$requestBytes '
          'elapsed=${stopwatch.elapsed}');
      if (attempt != options.repeat && options.betweenRequests != Duration.zero) {
        await Future<void>.delayed(options.betweenRequests);
      }
    }
    if (options.linger != Duration.zero) {
      print('lingering for ${options.linger.inMilliseconds}ms to observe PMTU '
          'probes on the established connection');
      await Future<void>.delayed(options.linger);
    }
    stopwatch.stop();
    print('complete bytes=$received elapsed=${stopwatch.elapsed}');
  } catch (error, stackTrace) {
    stopwatch.stop();
    print('FAILED bytes=$received elapsed=${stopwatch.elapsed}: $error');
    if (options.verboseErrors) print(stackTrace);
    rethrow;
  } finally {
    print(proxy.summary());
    manager.close(force: true);
    await proxy.close();
  }
}

Future<InternetAddress> _resolveTarget(String host) async {
  final addresses = await InternetAddress.lookup(
    host,
    type: InternetAddressType.IPv4,
  );
  if (addresses.isEmpty) {
    throw SocketException('No IPv4 address found for $host');
  }
  return addresses.first;
}

class _FetchOptions {
  _FetchOptions({
    required this.url,
    required this.targetAddress,
    required this.clientToServerMtu,
    required this.serverToClientMtu,
    required this.connectTimeout,
    required this.receiveTimeout,
    required this.useNativeUdp,
    required this.verboseProxy,
    required this.verboseErrors,
    required this.repeat,
    required this.betweenRequests,
    required this.linger,
  });

  final String url;
  final String? targetAddress;
  final int clientToServerMtu;
  final int serverToClientMtu;
  final Duration connectTimeout;
  final Duration receiveTimeout;
  final bool useNativeUdp;
  final bool verboseProxy;
  final bool verboseErrors;
  final int repeat;
  final Duration betweenRequests;
  final Duration linger;

  static _FetchOptions parse(List<String> arguments) {
    var url = _defaultUrl;
    String? targetAddress;
    var clientToServerMtu = 1492;
    var serverToClientMtu = 1492;
    var connectTimeout = const Duration(seconds: 15);
    var receiveTimeout = const Duration(seconds: 30);
    var useNativeUdp = false;
    var verboseProxy = false;
    var verboseErrors = false;
    var repeat = 1;
    var betweenRequests = Duration.zero;
    var linger = Duration.zero;

    for (var index = 0; index < arguments.length; index++) {
      switch (arguments[index]) {
        case '--url':
          url = arguments[++index];
        case '--target-address':
          targetAddress = arguments[++index];
        case '--mtu':
          final mtu = int.parse(arguments[++index]);
          clientToServerMtu = mtu;
          serverToClientMtu = mtu;
        case '--client-to-server-mtu':
          clientToServerMtu = int.parse(arguments[++index]);
        case '--server-to-client-mtu':
          serverToClientMtu = int.parse(arguments[++index]);
        case '--connect-timeout':
          connectTimeout = Duration(seconds: int.parse(arguments[++index]));
        case '--receive-timeout':
          receiveTimeout = Duration(seconds: int.parse(arguments[++index]));
        case '--native-udp':
          useNativeUdp = true;
        case '--verbose-proxy':
          verboseProxy = true;
        case '--verbose-errors':
          verboseErrors = true;
        case '--repeat':
          repeat = int.parse(arguments[++index]);
        case '--between-requests-ms':
          betweenRequests = Duration(milliseconds: int.parse(arguments[++index]));
        case '--linger-ms':
          linger = Duration(milliseconds: int.parse(arguments[++index]));
        case '--help' || '-h':
          _usage();
        default:
          if (arguments[index].startsWith('-')) {
            throw ArgumentError('Unknown option ${arguments[index]}');
          }
          url = arguments[index];
      }
    }
    if (repeat < 1) throw ArgumentError('--repeat must be at least 1');
    if (betweenRequests.isNegative) {
      throw ArgumentError('--between-requests-ms must not be negative');
    }
    if (linger.isNegative) {
      throw ArgumentError('--linger-ms must not be negative');
    }
    return _FetchOptions(
      url: url,
      targetAddress: targetAddress,
      clientToServerMtu: clientToServerMtu,
      serverToClientMtu: serverToClientMtu,
      connectTimeout: connectTimeout,
      receiveTimeout: receiveTimeout,
      useNativeUdp: useNativeUdp,
      verboseProxy: verboseProxy,
      verboseErrors: verboseErrors,
      repeat: repeat,
      betweenRequests: betweenRequests,
      linger: linger,
    );
  }

  static Never _usage() {
    print('Usage: dart run bin/http3_mtu_fetch.dart [URL] '
        '[--target-address IP] [--mtu 1492] '
        '[--client-to-server-mtu 1492] [--server-to-client-mtu 1492] '
        '[--connect-timeout 15] [--receive-timeout 30] '
        '[--repeat 1] [--between-requests-ms 0] [--linger-ms 0] '
        '[--native-udp] [--verbose-proxy] [--verbose-errors]');
    exit(0);
  }
}
