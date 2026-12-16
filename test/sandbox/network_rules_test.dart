// Ported from sandbox-runtime test/sandbox/network-rules.test.ts @ 18a8172.
// ignore_for_file: constant_identifier_names, slash_for_doc_comments
import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:sandbox_runtime/src/node/events.dart' show once;
import 'package:sandbox_runtime/src/node/fetch.dart' show Request;
import 'package:sandbox_runtime/src/node/http.dart' as http;
import 'package:sandbox_runtime/src/node/net.dart' show NodeAddress, connect;
import 'package:sandbox_runtime/src/sandbox/network_rules.dart';
import 'package:sandbox_runtime/src/sandbox/request_filter.dart'
    show RequestDecision, RequestInfo;
import 'package:sandbox_runtime/src/sandbox/sandbox_config.dart';
import 'package:sandbox_runtime/src/sandbox/sandbox_manager.dart';
import 'package:test/test.dart';

import '../helpers/emitted_connections.dart' show canServeEmittedConnections;

// Dart: a NetworkRules, as judgeConnection and refusalOfRequest take; in
// TS a NetworkRuleLists is one, its ruleCallbacks being optional.
const LISTS = NetworkRules(
  allowRead: ['docs.invalid'],
  allowWrite: ['git.invalid', '*.git.invalid', 'up.invalid/in/*'],
  askRead: ['git.invalid:22', 'git.invalid/private', 'git.invalid/a%20b'],
  askWrite: [
    'api.git.invalid/pastes*',
    NetworkRuleEntry(
      path: 'git.invalid/**/push',
      unless: [
        'git.invalid/acme',
        'other.invalid/me',
        NetworkRuleUnless(when: 'no'),
      ],
    ),
  ],
  denyRead: [
    'denied.git.invalid',
    '*-app.git.invalid',
    NetworkRuleEntry(path: 'api.git.invalid', when: 'no'),
    NetworkRuleEntry(path: 'odd.git.invalid', when: 'throw'),
  ],
  denyWrite: [
    NetworkRuleEntry(path: 'git.invalid/frozen/**', reason: 'frozen'),
    'git.invalid/projects/*/commits',
  ],
);

/// Dart: upstream's `{ asked, network }`.
class Asking {
  Asking(this.asked, this.network);
  final List<String> asked;
  final NetworkRules network;
}

Asking asking([Object answer = 'no']) {
  final asked = <String>[];
  Object ask(RuleQuestion question) {
    asked.add(question.about);
    return answer;
  }

  bool holds(Object? when, Request _) {
    if (when == 'throw') throw StateError('broken');
    return when == 'yes';
  }

  return Asking(
    asked,
    NetworkRules(
      allowRead: LISTS.allowRead,
      allowWrite: LISTS.allowWrite,
      askRead: LISTS.askRead,
      askWrite: LISTS.askWrite,
      denyRead: LISTS.denyRead,
      denyWrite: LISTS.denyWrite,
      ruleCallbacks: RuleCallbacks(ask: ask, holds: holds),
    ),
  );
}

// Dart: LISTS as the plain object the schema reads.
Map<String, Object?> _json(NetworkRuleLists lists) => NetworkConfig(
  allowedDomains: [],
  deniedDomains: [],
  allowRead: lists.allowRead,
  allowWrite: lists.allowWrite,
  askRead: lists.askRead,
  askWrite: lists.askWrite,
  denyRead: lists.denyRead,
  denyWrite: lists.denyWrite,
).toJson();

void main() {
  group('network rules', () {
    for (final (words, expected) in [
      ('GET docs.invalid/a', 'allowed'),
      ('HEAD docs.invalid/a', 'allowed'),
      ('POST docs.invalid/a', 'unlisted'),
      ('PUT up.invalid/in/a', 'allowed'),
      ('PUT up.invalid/in/a/b', 'unlisted'),
      ('POST git.invalid/acme/a/push', 'allowed'),
      ('POST git.invalid/ACME/a/push', 'allowed'),
      ('POST git.invalid/acme2/a/push', 'request'),
      ('POST git.invalid/me/acme/push', 'request'),
      ('POST git.invalid/me/push/a', 'request'),
      ('POST git.invalid/push', 'request'),
      ('POST git.invalid./me/push', 'request'),
      ('GET git.invalid/me/push', 'allowed'),
      ('POST git.invalid/me/a%2F..%2F..%2Facme/push', 'refused'),
      ('POST git.invalid/acme/a%ff%2F..%2F..%2Fme/push', 'refused'),
      ('POST git.invalid/acme/..;/me/push', 'refused'),
      ('POST git.invalid/me;x/push', 'refused'),
      ('POST git.invalid/me/push%00', 'refused'),
      ('POST git.invalid/me%c0%afpush', 'refused'),
      ('POST git.invalid/projects/a%2Fb/commits', 'refused'),
      ('GET git.invalid/private', 'request'),
      ('GET git.invalid/private.json', 'request'),
      ('GET git.invalid/a%20b', 'request'),
      ('POST git.invalid/private/a', 'request'),
      ('GET git.invalid/privateer', 'allowed'),
      ('GET git.invalid/frozen', 'allowed'),
      ('PUT git.invalid/frozen', 'refused'),
      ('PUT git.invalid/frozen/a/b', 'refused'),
      ('POST api.git.invalid/pastes/a', 'request'),
      ('POST api.git.invalid/PASTES.json', 'request'),
      ('POST api.git.invalid/%70astes', 'request'),
      ('POST api.git.invalid//pastes', 'request'),
      ('POST api.git.invalid/pastes%0A', 'refused'),
      ('POST api.git.invalid/repos', 'allowed'),
      ('GET git.invalid:22/', 'address'),
      ('GET denied.git.invalid/', 'refused'),
      ('GET my-app.git.invalid/', 'refused'),
      ('GET odd.git.invalid/', 'refused'),
      ('POST other.invalid/', 'allowed'),
    ]) {
      test('$words: $expected', () async {
        final [method, address] = words.split(' ');
        final Asking(:asked, :network) = asking();
        final request = Request('https://$address', method: method);

        final refusal = await refusalOfRequest(network, request);

        expect(
          refusal == null ? 'allowed' : (asked.firstOrNull ?? 'refused'),
          expected,
        );
      });
    }

    for (final (name, value) in [
      ('content-length', '1'),
      ('transfer-encoding', 'chunked'),
      ('x-http-method-override', 'PUT'),
    ]) {
      test('a GET with $name is a write', () async {
        final headers = {name: value};
        expect(
          await refusalOfRequest(
            LISTS,
            Request('https://docs.invalid/', headers: headers),
          ),
          isA<String>(),
        );
      });
    }

    for (final (method, length, judged) in [
      ('GET', '0', 'GET'),
      ('GET', '1', 'POST'),
      ('PUT', '1', 'PUT'),
    ]) {
      test('asks about a $method of length $length as a $judged', () async {
        final asked = <String>[];
        Object ask(RuleQuestion question) {
          if (question is RuleQuestionRequest) asked.add(question.method);
          return 'no';
        }

        await refusalOfRequest(
          NetworkRules(
            askRead: ['a.invalid/b'],
            ruleCallbacks: RuleCallbacks(ask: ask),
          ),
          Request(
            'https://a.invalid/b',
            method: method,
            headers: {'content-length': length},
          ),
        );

        expect(asked, [judged]);
      });
    }

    test('refuses what is asked, and a condition, with no callbacks', () async {
      for (final url in ['git.invalid/private', 'api.git.invalid/']) {
        expect(
          await refusalOfRequest(LISTS, Request('https://$url')),
          isA<String>(),
        );
      }
    });

    test('refuses an ambiguous target only where a rule reads paths', () async {
      const info = RequestInfo(requestTargetIsAmbiguous: true);
      Future<String?> of(String host) =>
          refusalOfRequest(LISTS, Request('https://$host/'), info);

      expect(await of('git.invalid'), isA<String>());
      expect(await of('other.invalid'), isNull);
    });

    for (final (host, port, sight, expected, about) in [
      ('docs.invalid', 443, 'read', [true, true], <String>[]),
      ('docs.invalid', 443, 'unread', ['refused', 'refused'], <String>[]),
      ('docs.invalid', 443, 'tunnel', ['refused', true], ['tunnel']),
      ('lfs.git.invalid', 443, 'unread', [true, true], <String>[]),
      ('lfs.git.invalid', 443, 'tunnel', [true, true], <String>[]),
      ('api.git.invalid', 443, 'tunnel', ['refused', 'refused'], <String>[]),
      ('git.invalid', 22, 'read', ['refused', true], ['address']),
      ('git.invalid', 22, 'tunnel', ['refused', 'refused'], <String>[]),
      ('denied.git.invalid', 443, 'read', ['refused', 'refused'], <String>[]),
      ('other.invalid', 443, 'tunnel', [null, null], <String>[]),
    ]) {
      test(
        'a connection to $host:$port, $sight, after a no and after a yes',
        () async {
          final [no, yes] = [asking(), asking(true)];
          final answers = [
            await judgeConnection(no.network, host, port, sight),
            await judgeConnection(yes.network, host, port, sight),
          ];

          expect(
            answers.map((each) => each is String ? 'refused' : each).toList(),
            [...expected],
          );
          expect(no.asked, [...about]);
        },
      );
    }

    for (final (lists, expected) in <(Map<String, Object?>, bool)>[
      (
        {
          'allowWrite': ['*'],
        },
        false,
      ),
      (
        {
          'allowWrite': ['*-a.b.invalid'],
        },
        false,
      ),
      (
        {
          'allowWrite': ['https://a.invalid/a'],
        },
        false,
      ),
      (
        {
          'allowRead': [
            {'path': 'a.invalid', 'unless': []},
          ],
        },
        false,
      ),
      (
        {
          'denyWrite': [
            {'path': 'a.invalid', 'typo': 1},
          ],
        },
        false,
      ),
      (
        {
          'denyWrite': [
            {
              'path': '*',
              'unless': ['*'],
            },
          ],
        },
        false,
      ),
      (
        {
          'denyWrite': ['*', '*:22', '[::1]/a'],
        },
        true,
      ),
      (_json(LISTS), true),
    ]) {
      test('the schema takes ${jsonEncode(lists)}: $expected', () {
        expect(
          NetworkConfigSchema.safeParse({
            'allowedDomains': [],
            'deniedDomains': [],
            ...lists,
          }).success,
          expected,
        );
      });
    }
  });

  group(
    'network rules in the proxy',
    skip: canServeEmittedConnections ? null : 'TLS termination unavailable',
    () {
      tearDown(() => SandboxManager.reset());

      /** The status of a plain request, or what comes back through a CONNECT that carries one. */
      Future<List<String>> statuses(
        Map<String, Object?> atStart, [
        Map<String, Object?>? later,
      ]) async {
        later ??= atStart;
        final origin = http
            .createServer((http.IncomingMessage _, http.ServerResponse res) {
              res.end();
            })
            .listen(0, '127.0.0.1');
        await once(origin, 'listening');
        final authority = '127.0.0.1:${(origin.address() as NodeAddress).port}';
        // Dart: the Partial<NetworkConfig> is read as the schema reads it.
        SandboxRuntimeConfig configOf(Map<String, Object?> network) =>
            SandboxRuntimeConfig(
              network: NetworkConfigSchema.safeParse({
                'allowedDomains': [],
                'deniedDomains': [],
                ...network,
              }).data,
              filesystem: const FilesystemConfig(
                denyRead: [],
                allowWrite: [],
                denyWrite: [],
              ),
            );
        await SandboxManager.initialize(configOf(atStart));
        SandboxManager.updateConfig(configOf(later));
        final login = utf8.encode('srt:${SandboxManager.getProxyAuthToken()}');
        final tail =
            ' HTTP/1.1\r\nHost: $authority\r\nProxy-Authorization: Basic ${base64Encode(login)}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n';
        Future<String> send(List<String> parts) async {
          final socket = connect(SandboxManager.getProxyPort()!, '127.0.0.1');
          socket.on('error', (_) {});
          var last = '';
          for (final part in parts) {
            socket.write(part + tail);
            final answer = Completer<String>();
            socket.once('data', (Uint8List data) {
              if (!answer.isCompleted) answer.complete(latin1.decode(data));
            });
            socket.once('close', ([_]) {
              if (!answer.isCompleted) answer.complete('');
            });
            last = await answer.future;
          }
          socket.destroy();
          final words = last.split(' ');
          return words.length > 1 ? words[1] : 'closed';
        }

        try {
          return [
            await send(['GET http://$authority/']),
            await send(['POST http://$authority/']),
            await send(['CONNECT $authority', 'POST /']),
          ];
        } finally {
          origin.close();
        }
      }

      const READS = {
        'allowRead': ['127.0.0.1'],
        'strictAllowlist': true,
      };

      test('holds a host to reads', () async {
        expect(
          await statuses({...READS, 'tlsTerminate': <String, Object?>{}}),
          ['200', '403', 'closed'],
        );
      });

      test('asks, also after updateConfig', () async {
        final ruleCallbacks = RuleCallbacks(ask: (_) => true);
        expect(
          await statuses({
            ...READS,
            'tlsTerminate': <String, Object?>{},
            'ruleCallbacks': ruleCallbacks,
          }),
          ['200', '200', '200'],
        );
      });

      for (final (i, (atStart, later))
          in <(Map<String, Object?>, Map<String, Object?>?)>[
            (READS, READS),
            (
              {
                ...READS,
                'tlsTerminate': {
                  'excludeDomains': ['127.0.0.1'],
                },
              },
              null,
            ),
            (
              {'tlsTerminate': <String, Object?>{}},
              {...READS, 'tlsTerminate': <String, Object?>{}},
            ),
          ].indexed) {
        test("refuses a host that it can't read, case $i", () async {
          const allowed = {
            'allowedDomains': ['127.0.0.1'],
          };
          expect(
            await statuses(
              {...atStart, ...allowed},
              {...(later ?? atStart), ...allowed},
            ),
            ['403', '403', 'closed'],
          );
        });
      }

      test('lets filterRequest refuse first', () async {
        final Asking(:asked, :network) = asking(true);
        await statuses({
          'allowWrite': ['127.0.0.1'],
          'askWrite': ['127.0.0.1/'],
          'tlsTerminate': <String, Object?>{},
          'filterRequest': (Request request, [RequestInfo? info]) async =>
              const RequestDecision(action: 'deny'),
          'ruleCallbacks': network.ruleCallbacks,
        });
        expect(asked, ['tunnel']);
      });
    },
  );
}
