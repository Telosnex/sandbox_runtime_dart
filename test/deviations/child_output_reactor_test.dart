// TELOSNEX DEVIATION: child stdout and stderr are read on the shared helper
// isolate, not with File('/dev/fd/N').openRead(). openRead did a blocking
// read on a dart:io thread pool thread for each pipe of each running child,
// so enough children starved the pool, and DNS lookups and file I/O stalled.
import 'dart:convert';
import 'dart:io';

import 'package:sandbox_runtime/sandbox_runtime.dart' show spawnSafe;
import 'package:test/test.dart';

void main() {
  group('child output', skip: !Platform.isMacOS && !Platform.isLinux, () {
    test('running children do not hold dart:io pool threads', () async {
      // Each child keeps stdout and stderr open and writes nothing: 128 idle
      // pipes. The old reader held a pool thread for each.
      final children = [
        for (var i = 0; i < 64; i++) await spawnSafe(['/bin/sleep', '20']),
      ];
      for (final c in children) {
        c.stdout.listen((_) {});
        c.stderr.listen((_) {});
      }
      try {
        await Future<void>.delayed(const Duration(milliseconds: 300));
        // The old reader blocked this until the children exited (20 s).
        final watch = Stopwatch()..start();
        await () async {
          final temp = await Directory.systemTemp.createTemp('srt_pool');
          final file = File('${temp.path}/f');
          await file.writeAsString('x');
          await Future.wait([
            for (var i = 0; i < 16; i++) file.readAsString(),
            for (var i = 0; i < 4; i++) InternetAddress.lookup('localhost'),
          ]);
          await temp.delete(recursive: true);
        }().timeout(const Duration(seconds: 5));
        expect(watch.elapsedMilliseconds, lessThan(2000));
      } finally {
        for (final c in children) {
          c.kill();
        }
        await Future.wait([for (final c in children) c.exitCode]);
      }
    });

    test('delivers all output of both pipes, then exit', () async {
      final child = await spawnSafe([
        '/bin/sh',
        '-c',
        'i=0; while [ \$i -lt 20000 ]; do echo out\$i; echo err\$i >&2; '
            'i=\$((i+1)); done; exit 4',
      ]);
      final out = child.stdout.transform(utf8.decoder).join();
      final err = child.stderr.transform(utf8.decoder).join();
      expect(await child.exitCode.timeout(const Duration(seconds: 20)), 4);
      final outLines = (await out).trim().split('\n');
      final errLines = (await err).trim().split('\n');
      expect(outLines, [for (var i = 0; i < 20000; i++) 'out$i']);
      expect(errLines, [for (var i = 0; i < 20000; i++) 'err$i']);
    });

    test('many short children report output and exit', () async {
      final results = await Future.wait([
        for (var i = 0; i < 40; i++)
          () async {
            final c = await spawnSafe(['/bin/sh', '-c', 'echo $i; exit 0']);
            final text = await c.stdout.transform(utf8.decoder).join();
            await c.exitCode;
            return text.trim();
          }(),
      ]).timeout(const Duration(seconds: 20));
      expect(results, [for (var i = 0; i < 40; i++) '$i']);
    });
  });
}
