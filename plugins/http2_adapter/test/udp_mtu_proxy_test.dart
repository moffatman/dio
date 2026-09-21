import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';

import '../bin/udp_mtu_proxy.dart';

void main() {
  test('forwards packets within the MTU and drops oversized packets', () async {
    final upstream = await RawDatagramSocket.bind(
      InternetAddress.loopbackIPv4,
      0,
    );
    final proxy = await UdpMtuProxy.bind(
      targetAddress: InternetAddress.loopbackIPv4,
      targetPort: upstream.port,
      clientToServerMtu: 1228,
      serverToClientMtu: 1228,
    );
    final client = await RawDatagramSocket.bind(
      InternetAddress.loopbackIPv4,
      0,
    );
    final upstreamReceived = Completer<Datagram>();
    final clientReceived = Completer<Datagram>();
    final upstreamSubscription = upstream.listen((event) {
      if (event != RawSocketEvent.read) return;
      final datagram = upstream.receive();
      if (datagram == null) return;
      if (!upstreamReceived.isCompleted) upstreamReceived.complete(datagram);
      upstream.send(datagram.data, datagram.address, datagram.port);
    });
    final clientSubscription = client.listen((event) {
      if (event != RawSocketEvent.read) return;
      final datagram = client.receive();
      if (datagram != null && !clientReceived.isCompleted) {
        clientReceived.complete(datagram);
      }
    });

    try {
      final allowed = Uint8List(1200);
      client.send(allowed, proxy.address, proxy.port);
      final upstreamDatagram = await upstreamReceived.future.timeout(
        const Duration(seconds: 2),
      );
      expect(upstreamDatagram.data, hasLength(1200));
      expect(
        (await clientReceived.future.timeout(const Duration(seconds: 2))).data,
        hasLength(1200),
      );

      client.send(Uint8List(1201), proxy.address, proxy.port);
      upstream.send(
        Uint8List(1201),
        upstreamDatagram.address,
        upstreamDatagram.port,
      );
      await _waitUntil(
        () => proxy.clientToServerDropped == 1 &&
            proxy.serverToClientDropped == 1,
      );

      expect(proxy.clientToServerDatagrams, 2);
      expect(proxy.serverToClientDatagrams, 2);
      expect(proxy.largestClientToServerDatagram, 1201);
      expect(proxy.largestServerToClientDatagram, 1201);
      expect(proxy.clientToServerSizes, {1200: 1, 1201: 1});
      expect(proxy.serverToClientSizes, {1200: 1, 1201: 1});
      expect(proxy.clientToServerDroppedSizes, {1201: 1});
      expect(proxy.serverToClientDroppedSizes, {1201: 1});
    } finally {
      await clientSubscription.cancel();
      await upstreamSubscription.cancel();
      client.close();
      upstream.close();
      await proxy.close();
    }
  });
}

Future<void> _waitUntil(bool Function() condition) async {
  final deadline = DateTime.now().add(const Duration(seconds: 2));
  while (!condition()) {
    if (DateTime.now().isAfter(deadline)) {
      fail('Timed out waiting for proxy drop counters');
    }
    await Future<void>.delayed(const Duration(milliseconds: 10));
  }
}
