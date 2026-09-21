import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';

void main() {
  test('retransmits the client Initial after PTO', () async {
    final inspector = await _Inspector.start(const [
      '--drop-first-client-datagram',
    ]);

    RawDatagramSecureSocket? socket;
    try {
      socket = await RawDatagramSecureSocket.connect(
        '127.0.0.1',
        inspector.port,
        context: SecurityContext(withTrustedRoots: false),
        onBadCertificate: (_) => true,
        supportedProtocols: const ['h3'],
      ).timeout(const Duration(seconds: 10));
      socket.listen((_) {});

      expect(socket.selectedProtocol, 'h3');
      expect(
        inspector.output,
        contains(startsWith('dropped first client datagram length=')),
      );
    } finally {
      await socket?.close();
      await inspector.close();
    }
  }, timeout: const Timeout(Duration(seconds: 20)));

  test('raises the path MTU only after a probe is acknowledged',
      () async {
    final inspector = await _Inspector.start();
    RawDatagramSecureSocket? socket;
    try {
      socket = await RawDatagramSecureSocket.connect(
        '127.0.0.1',
        inspector.port,
        context: SecurityContext(withTrustedRoots: false),
        onBadCertificate: (_) => true,
        supportedProtocols: const ['h3'],
        useNativeUdp: true,
      ).timeout(const Duration(seconds: 10));
      socket.listen((_) {});

      await inspector.waitFor(
        (line) => line.startsWith('udp.length=1280 '),
        timeout: const Duration(seconds: 5),
      );
      await Future<void>.delayed(const Duration(milliseconds: 150));

      expect(socket.selectedProtocol, 'h3');
      expect(
        inspector.output.where((line) => line.startsWith('udp.length=1280 ')),
        hasLength(1),
        reason: 'An acknowledged PMTU probe must not be retried.',
      );
    } finally {
      await socket?.close();
      await inspector.close();
    }
  }, timeout: const Timeout(Duration(seconds: 20)));

  test('falls back to 1200 when larger path MTU probes are black-holed',
      () async {
    final inspector = await _Inspector.start(const [
      '--drop-client-datagrams-over',
      '1200',
    ]);
    RawDatagramSecureSocket? socket;
    try {
      socket = await RawDatagramSecureSocket.connect(
        '127.0.0.1',
        inspector.port,
        context: SecurityContext(withTrustedRoots: false),
        onBadCertificate: (_) => true,
        supportedProtocols: const ['h3'],
        useNativeUdp: true,
      ).timeout(const Duration(seconds: 10));
      socket.listen((_) {});

      const droppedProbe =
          'dropped oversized client datagram length=1280 limit=1200';
      await inspector.waitUntil(
        () => inspector.output.where((line) => line == droppedProbe).length >= 3,
        timeout: const Duration(seconds: 12),
      );
      await Future<void>.delayed(const Duration(milliseconds: 1500));

      expect(socket.selectedProtocol, 'h3');
      expect(socket.termination, isNull);
      expect(
        inspector.output.where((line) => line == droppedProbe),
        hasLength(3),
        reason: 'The path must cool down after three failed PMTU probes.',
      );
    } finally {
      await socket?.close();
      await inspector.close();
    }
  }, timeout: const Timeout(Duration(seconds: 40)));
}

class _Inspector {
  _Inspector._(
    this.process,
    this.port,
    this.output,
    this._stdoutSubscription,
    this._stderrSubscription,
  );

  final Process process;
  final int port;
  final List<String> output;
  final StreamSubscription<String> _stdoutSubscription;
  final StreamSubscription<String> _stderrSubscription;

  static Future<_Inspector> start([List<String> arguments = const []]) async {
    final process = await Process.start(
      Platform.resolvedExecutable,
      [
        'run',
        'bin/quic_inspector.dart',
        '--port',
        '0',
        ...arguments,
      ],
      workingDirectory: Directory.current.path,
    );
    final output = <String>[];
    final portCompleter = Completer<int>();
    final stdoutSubscription = process.stdout
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen((line) {
      output.add(line);
      const prefix = 'QUIC inspector listening on 127.0.0.1:';
      if (!portCompleter.isCompleted && line.startsWith(prefix)) {
        portCompleter.complete(int.parse(line.substring(prefix.length)));
      }
    });
    final stderrSubscription = process.stderr
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen(output.add);
    try {
      final port = await portCompleter.future.timeout(
        const Duration(seconds: 5),
      );
      return _Inspector._(
        process,
        port,
        output,
        stdoutSubscription,
        stderrSubscription,
      );
    } catch (_) {
      process.kill(ProcessSignal.sigkill);
      await stdoutSubscription.cancel();
      await stderrSubscription.cancel();
      rethrow;
    }
  }

  Future<void> waitFor(
    bool Function(String line) predicate, {
    required Duration timeout,
  }) {
    return waitUntil(
      () => output.any(predicate),
      timeout: timeout,
    );
  }

  Future<void> waitUntil(
    bool Function() predicate, {
    required Duration timeout,
  }) async {
    final deadline = DateTime.now().add(timeout);
    while (!predicate()) {
      if (DateTime.now().isAfter(deadline)) {
        fail('Timed out waiting for inspector output:\n${output.join('\n')}');
      }
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
  }

  Future<void> close() async {
    process.kill(ProcessSignal.sigterm);
    await process.exitCode.timeout(
      const Duration(seconds: 5),
      onTimeout: () {
        process.kill(ProcessSignal.sigkill);
        return process.exitCode;
      },
    );
    await _stdoutSubscription.cancel();
    await _stderrSubscription.cancel();
  }
}
