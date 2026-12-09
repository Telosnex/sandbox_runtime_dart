// TELOSNEX DEVIATION: child exits are reported by one helper isolate that
// waits on every child's exit descriptor, not by a 10 ms timer per child.
import 'dart:io';

import 'package:sandbox_runtime/sandbox_runtime.dart' show spawnSafe;
import 'package:test/test.dart';

void main() {
  group('child exit', skip: !Platform.isMacOS && !Platform.isLinux, () {
    test('reports the status of many concurrent children', () async {
      final children = [
        for (var i = 0; i < 40; i++)
          await spawnSafe(['/bin/sh', '-c', 'sleep 0.${i % 4}; exit ${i % 7}']),
      ];
      final codes = await Future.wait([
        for (final c in children) c.exitCode,
      ]).timeout(const Duration(seconds: 10));
      expect(codes, [for (var i = 0; i < 40; i++) i % 7]);
    });

    test(
      'reports a killed child, and children after the helper stops',
      () async {
        final long = await spawnSafe(['/bin/sleep', '30']);
        long.kill();
        expect(await long.exitCode.timeout(const Duration(seconds: 5)), -15);
        // Every child has exited, so the helper stopped. A new one starts.
        for (var round = 0; round < 3; round++) {
          final child = await spawnSafe(['/bin/sh', '-c', 'exit 3']);
          expect(await child.exitCode.timeout(const Duration(seconds: 5)), 3);
        }
      },
    );

    test('reports exit without the 10 ms poll delay', () async {
      final watch = Stopwatch()..start();
      for (var i = 0; i < 20; i++) {
        await (await spawnSafe(['/usr/bin/true'])).exitCode;
      }
      // A 10 ms timer per child averaged ~12 ms per child here.
      expect(watch.elapsedMilliseconds / 20, lessThan(8));
    });
  });
}
