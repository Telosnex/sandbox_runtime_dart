// Ported from sandbox-runtime test/sandbox/macos-network-only.test.ts @ 18a8172.
// ignore_for_file: constant_identifier_names
import 'dart:convert' show jsonDecode, jsonEncode;
import 'dart:io' as io;

import 'package:sandbox_runtime/src/node/child_process.dart' show spawnSync;
import 'package:sandbox_runtime/src/node/fs.dart'
    show
        existsSync,
        mkdirSync,
        mkdtempSync,
        readFileSync,
        rmSync,
        writeFileSync,
        symlinkSync;
import 'package:sandbox_runtime/src/node/net.dart'
    show NodeServer, createServer;
import 'package:sandbox_runtime/src/node/path.dart' show join;
import 'package:sandbox_runtime/src/node/process.dart' as process;
import 'package:sandbox_runtime/src/sandbox/macos_sandbox_utils.dart'
    show MacOSSandboxParams, wrapCommandWithSandboxMacOS;
import 'package:sandbox_runtime/src/sandbox/sandbox_schemas.dart'
    show FsReadRestrictionConfig, FsWriteRestrictionConfig;
import 'package:sandbox_runtime/src/utils/shell_quote.dart' show quote;
import 'package:test/test.dart';

import '../helpers/platform.dart' show isMacOS;

// Dart: upstream's script runs under process.execPath, Node or Bun. Here it
// is Dart, compiled once (see setUpAll) so that the sandbox runs a binary.
const TRIES = r'''
import 'dart:convert';
import 'dart:io';

Future<bool> works(Future<Object> Function() start) =>
    start().then((_) => true, onError: (_) => false);
bool runs(String program, List<String> args) {
  try {
    return Process.runSync(program, args).exitCode == 0;
  } catch (_) {
    return false;
  }
}

InternetAddress unix(String path) =>
    InternetAddress(path, type: InternetAddressType.unix);

Future<void> main(List<String> argv) async {
  final ownSocket = '${Platform.environment['TMPDIR']}/s$pid';
  final entries = <String, Object>{
    'ps': runs('/bin/ps', ['-p', '$pid']),
    'signal 0': runs('/bin/kill', ['-0', argv[0]]),
    'terminal': runs('/usr/bin/script', ['-q', '/dev/null', '/usr/bin/true']),
    'own socket': works(() => ServerSocket.bind(unix(ownSocket), 0)).then(
      (bound) async => bound && await works(() => Socket.connect(unix(ownSocket), 0)),
    ),
    'other socket': works(() => Socket.connect(unix('socket'), 0)),
    'port': works(() => ServerSocket.bind(InternetAddress.anyIPv6, 0)),
    'name lookup': works(() => Socket.connect(unix('/var/run/mDNSResponder'), 0)),
  };
  final names = <String>[];
  for (final entry in entries.entries) {
    final value = entry.value;
    if (value is bool ? value : await (value as Future<bool>)) {
      names.add(entry.key);
    }
  }
  stdout.writeln(jsonEncode(names));
  await stdout.flush();
  exit(0);
}
''';

// Dart: `Partial<MacOSSandboxParams>`, as the fields it sets.
String wrap(String command, Map<String, Object?> params) {
  return wrapCommandWithSandboxMacOS(
    MacOSSandboxParams(
      command: command,
      needsNetworkRestriction: true,
      readConfig: params['readConfig'] as FsReadRestrictionConfig?,
      writeConfig: params['writeConfig'] as FsWriteRestrictionConfig?,
      unsetEnvVars: params['unsetEnvVars'] as List<String>?,
      allowByDefault: params['allowByDefault'] as bool?,
      allowLocalBinding: params['allowLocalBinding'] as bool?,
      allowUnixSockets: params['allowUnixSockets'] as List<String>?,
    ),
  );
}

Map<String, Object?> denyingWrites(List<String> denyWithinAllow) => {
  'allowByDefault': true,
  'writeConfig': FsWriteRestrictionConfig(
    allowOnly: ['/'],
    denyWithinAllow: denyWithinAllow,
    allowByDefault: true,
  ),
};

// Dart: `%p` of a Partial<MacOSSandboxParams>.
String _p(Map<String, Object?> params) => jsonEncode(
  params.map(
    (key, value) => MapEntry(
      key,
      value is FsWriteRestrictionConfig
          ? {
              'allowOnly': value.allowOnly,
              'denyWithinAllow': value.denyWithinAllow,
              if (value.allowByDefault != null)
                'allowByDefault': value.allowByDefault,
            }
          : value,
    ),
  ),
);

void main() {
  group('allowByDefault with restrictions of its own', () {
    for (final params in <Map<String, Object?>>[
      {
        'writeConfig': FsWriteRestrictionConfig(
          allowOnly: [],
          denyWithinAllow: [],
        ),
      },
      {
        'unsetEnvVars': ['TOKEN'],
      },
    ]) {
      test('keeps the default profile under ${_p(params)}', () {
        final wrapped = wrap('true', {'allowByDefault': true, ...params});
        expect(wrapped, contains('(deny default'));
        expect(wrapped, isNot(contains('(allow default)')));
      });
    }
  });

  group('macOS allowByDefault', skip: isMacOS ? null : 'requires macOS', () {
    late String folder;
    late NodeServer server;
    // Dart: the compiled TRIES, which upstream writes beside each test.
    late String tries;
    late String triesFolder;
    setUpAll(() {
      triesFolder = mkdtempSync('/private/tmp/tries-');
      writeFileSync(join(triesFolder, 'tries.dart'), TRIES);
      tries = join(triesFolder, 'tries');
      final compiled = io.Process.runSync(io.Platform.resolvedExecutable, [
        'compile',
        'exe',
        join(triesFolder, 'tries.dart'),
        '-o',
        tries,
      ]);
      if (compiled.exitCode != 0) {
        throw StateError('${compiled.stdout}${compiled.stderr}');
      }
    });
    tearDownAll(() {
      rmSync(triesFolder, {'recursive': true});
    });
    setUp(() {
      // A socket's path must be short.
      folder = mkdtempSync('/private/tmp/net-');
      server = createServer().listen(join(folder, 'socket'));
    });
    tearDown(() {
      server.close();
      rmSync(folder, {'recursive': true});
    });

    const onThisMac = ['ps', 'signal 0', 'terminal', 'own socket'];
    for (final row in <(Map<String, Object?>, List<String>)>[
      ({}, []),
      ({'allowByDefault': true}, onThisMac),
      (denyingWrites([]), onThisMac),
      (
        {
          'allowByDefault': true,
          'allowLocalBinding': true,
          'allowUnixSockets': ['/private/tmp/'],
        },
        [...onThisMac, 'other socket', 'port'],
      ),
    ]) {
      final (params, expected) = row;
      test('under ${_p(params)} a command can use ${jsonEncode(expected)}', () {
        final command = quote([tries, '${io.pid}']);
        final stdout =
            spawnSync(wrap(command, params), [], {
                  'shell': true,
                  'encoding': 'utf8',
                  'cwd': folder,
                }).stdout
                as String;
        expect(jsonDecode(stdout), expected);
      });
    }

    test('writes files, but neither writes nor replaces a denyWrite path', () {
      final kept = join(folder, 'kept');
      final own = join(folder, 'own');
      writeFileSync(kept, 'kept');
      final command = 'echo x > $own; cp $own $kept; mv -f $own $kept';
      spawnSync(
        wrap(command, {
          ...denyingWrites([kept]),
        }),
        [],
        {'shell': true},
      );
      expect(readFileSync(kept, 'utf8'), 'kept');
      expect(existsSync(own), true);
    });

    for (final (through, state) in [
      ('a linked folder', 'existing'),
      ('a linked folder', 'absent'),
    ]) {
      test('keeps a denyWrite path through $through, the file $state', () {
        final real = join(folder, 'real');
        mkdirSync(real);
        symlinkSync(real, join(folder, 'link'));
        if (state == 'existing') {
          writeFileSync(join(real, 'kept'), 'kept');
        }
        final command = 'echo x > $real/kept';
        spawnSync(
          wrap(command, {
            ...denyingWrites([join(folder, 'link', 'kept')]),
          }),
          [],
          {'shell': true},
        );
        expect(
          existsSync(join(real, 'kept'))
              ? readFileSync(join(real, 'kept'), 'utf8')
              : 'absent',
          state == 'existing' ? 'kept' : 'absent',
        );
      });
    }

    test('keeps what a dangling denyWrite link leads to', () {
      symlinkSync(join(folder, 'target'), join(folder, 'link'));
      spawnSync(
        wrap('echo x > $folder/target', {
          ...denyingWrites([join(folder, 'link')]),
        }),
        [],
        {'shell': true},
      );
      expect(existsSync(join(folder, 'target')), false);
    });

    test('moves neither a denyWrite folder nor what it holds', () {
      final pinned = join(folder, 'pinned');
      mkdirSync(pinned);
      writeFileSync(join(pinned, 'file'), '');
      final command = 'mv $pinned/file $folder/file; mv $pinned $folder/moved';
      spawnSync(
        wrap(command, {
          ...denyingWrites([pinned]),
        }),
        [],
        {'shell': true},
      );
      expect(existsSync(join(pinned, 'file')), true);
    });

    test(
      'keeps what a denyWrite pattern matches, and writes a shell startup file',
      () {
        final command = 'cd $folder; echo x > a.pem; echo x > .bashrc';
        spawnSync(wrap(command, denyingWrites(['$folder/*.pem'])), [], {
          'shell': true,
          'cwd': folder,
        });
        expect(existsSync(join(folder, 'a.pem')), false);
        expect(existsSync(join(folder, '.bashrc')), true);
      },
    );

    for (final command in [
      'cat kept',
      'ln kept b; cat b',
      'mv kept b; cat b',
      'cp -c kept b; cat b',
    ]) {
      test('keeps a denyRead path from ${jsonEncode(command)}', () {
        writeFileSync(join(folder, 'kept'), 'secret');
        final stdout =
            spawnSync(
                  wrap('$command; echo ran', {
                    ...denyingWrites([]),
                    'readConfig': FsReadRestrictionConfig(
                      denyOnly: [join(folder, 'kept')],
                    ),
                  }),
                  [],
                  {'shell': true, 'encoding': 'utf8', 'cwd': folder},
                ).stdout
                as String;
        expect(stdout, 'ran\n');
      });
    }

    test('has Node use the proxy', () {
      const command = r'echo $NODE_USE_ENV_PROXY';
      final stdout =
          spawnSync(wrap(command, {'allowByDefault': true}), [], {
                'shell': true,
                'encoding': 'utf8',
              }).stdout
              as String;
      expect(stdout, '1\n');
    });

    test('runs under the outer sandbox when it is in one', () {
      final before = process.env;
      process.setEnvForTesting({...before, 'SANDBOX_RUNTIME': '1'});
      try {
        final inner = wrap('echo started', {'allowByDefault': true});
        final stdout =
            spawnSync(wrap(inner, {'allowByDefault': true}), [], {
                  'shell': true,
                  'encoding': 'utf8',
                }).stdout
                as String;
        expect(stdout, 'started\n');
      } finally {
        process.setEnvForTesting(null);
      }
    });
  });
}
