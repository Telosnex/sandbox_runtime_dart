// Ported from sandbox-runtime test/sandbox/default-allow.test.ts @ 47408b1.
import 'dart:convert' show jsonEncode;

import 'package:sandbox_runtime/src/node/child_process.dart' show spawnSync;
import 'package:sandbox_runtime/src/node/fs.dart'
    show existsSync, mkdtempSync, realpathSync, rmSync, writeFileSync;
import 'package:sandbox_runtime/src/node/os.dart' show tmpdir;
import 'package:sandbox_runtime/src/node/path.dart' show join;
import 'package:sandbox_runtime/src/sandbox/sandbox_config.dart';
import 'package:sandbox_runtime/src/sandbox/sandbox_manager.dart';
import 'package:test/test.dart';

import '../helpers/platform.dart' show isLinux, isMacOS;

const lists = FilesystemConfig(denyRead: [], allowWrite: [], denyWrite: []);
const network = NetworkConfig(allowedDomains: [], deniedDomains: []);

// Dart: upstream's `%j` of a Partial<SandboxRuntimeConfig>.
String _j(PartialSandboxRuntimeConfig config) => jsonEncode({
  if (config.default_ != null) 'default': config.default_,
  if (config.network != null) 'network': config.network!.toJson(),
  if (config.filesystem != null) 'filesystem': config.filesystem!.toJson(),
});

void main() {
  group('the default keys', () {
    test('leave a config without them as it is', () {
      final config = {
        'network': network.toJson(),
        'filesystem': {...lists.toJson(), 'disabled': true},
      };
      expect(
        SandboxRuntimeConfigSchema.safeParse({
          ...config,
          'git': <String, Object?>{},
        }).data.toJson(),
        {
          ...config,
          'git': {'safeDirectories': <String>[]},
        },
      );
    });

    for (final row in <(Map<String, Object?>, bool)>[
      ({'default': 'deny'}, true),
      ({'default': 'allow'}, false),
      (
        {
          'default': 'allow',
          'network': {...network.toJson(), 'default': 'deny'},
        },
        isMacOS,
      ),
      (
        {
          'network': {...network.toJson(), 'default': 'allow'},
        },
        false,
      ),
      ({'default': 'yes'}, false),
    ]) {
      final (keys, valid) = row;
      test('take ${jsonEncode(keys)}: $valid', () {
        expect(
          SandboxRuntimeConfigSchema.safeParse({
            'network': network.toJson(),
            'filesystem': lists.toJson(),
            ...keys,
          }).success,
          valid,
        );
      });
    }
  });

  group(
    'writes',
    skip: isLinux || isMacOS ? null : 'requires Linux or macOS',
    () {
      late String folder;
      setUp(() {
        folder = realpathSync(mkdtempSync(join(tmpdir(), 'default-')));
        writeFileSync(join(folder, 'kept'), 'secret');
      });
      tearDown(() async {
        await SandboxManager.reset();
        rmSync(folder, {'recursive': true});
      });

      Future<String> run(
        String command,
        PartialSandboxRuntimeConfig config, [
        PartialSandboxRuntimeConfig? perCall,
      ]) async {
        await SandboxManager.initialize(
          SandboxRuntimeConfig(
            default_: config.default_,
            network: config.network ?? network,
            filesystem: config.filesystem ?? lists,
          ),
        );
        final wrapped = await SandboxManager.wrapWithSandbox(
          command,
          null,
          perCall,
        );
        return spawnSync(wrapped, [], {
              'shell': true,
              'encoding': 'utf8',
            }).stdout
            as String;
      }

      const networkOnly = PartialSandboxRuntimeConfig(
        default_: 'allow',
        network: NetworkConfig(
          default_: 'deny',
          allowedDomains: [],
          deniedDomains: [],
        ),
      );
      for (final row
          in <(bool, PartialSandboxRuntimeConfig, PartialSandboxRuntimeConfig)>[
            (
              false,
              const PartialSandboxRuntimeConfig(),
              const PartialSandboxRuntimeConfig(),
            ),
            (
              true,
              const PartialSandboxRuntimeConfig(
                filesystem: FilesystemConfig(
                  default_: 'allow',
                  denyRead: [],
                  allowWrite: [],
                  denyWrite: [],
                ),
              ),
              const PartialSandboxRuntimeConfig(),
            ),
            (
              false,
              const PartialSandboxRuntimeConfig(
                filesystem: FilesystemConfig(
                  default_: 'allow',
                  disabled: false,
                  denyRead: [],
                  allowWrite: [],
                  denyWrite: [],
                ),
              ),
              const PartialSandboxRuntimeConfig(),
            ),
            (
              false,
              const PartialSandboxRuntimeConfig(
                filesystem: FilesystemConfig(
                  default_: 'allow',
                  denyRead: [],
                  allowWrite: [],
                  denyWrite: [],
                ),
              ),
              const PartialSandboxRuntimeConfig(filesystem: lists),
            ),
            (isMacOS, networkOnly, const PartialSandboxRuntimeConfig()),
            (
              false,
              PartialSandboxRuntimeConfig(
                default_: networkOnly.default_,
                network: networkOnly.network,
                filesystem: const FilesystemConfig(
                  default_: 'deny',
                  denyRead: [],
                  allowWrite: [],
                  denyWrite: [],
                ),
              ),
              const PartialSandboxRuntimeConfig(),
            ),
            (
              false,
              const PartialSandboxRuntimeConfig(default_: 'allow'),
              const PartialSandboxRuntimeConfig(),
            ),
          ]) {
        final (open, config, perCall) = row;
        test(
          'are open ($open) under ${_j(config)}, per call ${_j(perCall)}',
          () async {
            await run('touch $folder/new', config, perCall);
            expect(existsSync(join(folder, 'new')), open);
          },
        );
      }

      test('keep to the deny lists under "allow"', () async {
        final kept = [join(folder, 'kept')];
        final stdout = await run(
          // Dart: `${kept}` is the JS array's toString, its one path.
          'cat ${kept.join(',')}; rm -f ${kept.join(',')}; touch $folder/new; echo ran',
          PartialSandboxRuntimeConfig(
            filesystem: FilesystemConfig(
              default_: 'allow',
              denyRead: kept.map(FilesystemPathSpelling.new).toList(),
              allowWrite: [],
              denyWrite: kept.map(FilesystemPathSpelling.new).toList(),
            ),
          ),
        );
        expect(stdout, 'ran\n');
        expect(existsSync(join(folder, 'kept')), true);
        expect(existsSync(join(folder, 'new')), true);
      });
    },
  );
}
