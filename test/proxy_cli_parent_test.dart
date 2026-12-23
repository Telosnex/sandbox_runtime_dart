// Ported from sandbox-runtime test/proxy-cli-parent.test.ts @ 47408b1.
library;

// ignore_for_file: no_leading_underscores_for_local_identifiers, constant_identifier_names, non_constant_identifier_names, slash_for_doc_comments
import 'dart:async';
import 'dart:convert';
import 'dart:io' as io;
import 'dart:typed_data';

import 'package:sandbox_runtime/src/node/buffer.dart' show Buffer;
import 'package:sandbox_runtime/src/node/child_process.dart';
import 'package:sandbox_runtime/src/node/crypto.dart'
    show createHash, randomBytes;
import 'package:sandbox_runtime/src/node/events.dart' show EventEmitter, once;
import 'package:sandbox_runtime/src/node/fs.dart'
    show closeSync, mkdtempSync, openSync, rmSync, writeFileSync;
import 'package:sandbox_runtime/src/node/http.dart'
    show IncomingMessage, ServerResponse;
import 'package:sandbox_runtime/src/node/https.dart' as https;
import 'package:sandbox_runtime/src/node/net.dart' as net;
import 'package:sandbox_runtime/src/node/net.dart' show NodeAddress, connect;
import 'package:sandbox_runtime/src/node/os.dart' show tmpdir;
import 'package:sandbox_runtime/src/node/path.dart' show join;
import 'package:sandbox_runtime/src/node/process.dart' as process;
import 'package:sandbox_runtime/src/node/stream.dart' show Writable;
import 'package:sandbox_runtime/src/node/tls.dart' as tls;
import 'package:sandbox_runtime/src/node/url.dart' show URL;
import 'package:sandbox_runtime/src/sandbox/mitm_ca.dart';
import 'package:sandbox_runtime/src/sandbox/mitm_leaf.dart';
import 'package:sandbox_runtime/src/sandbox/parent_proxy.dart'
    show connectViaParentProxy;
import 'package:test/test.dart';

import 'helpers/fake_decider.dart';

typedef Socket = net.NodeSocket;
typedef RequestListener =
    FutureOr<void> Function(IncomingMessage, ServerResponse);

Future<void> sleep(int ms) => Future<void>.delayed(Duration(milliseconds: ms));

// SRT_TEST_PROXY runs these against a build, such as "node dist/srt-proxy.mjs".
// Dart: process.execPath is the Dart VM, and the entry is bin/srt_proxy.dart.
final _command =
    process.env['SRT_TEST_PROXY']?.split(' ') ??
    [
      io.Platform.resolvedExecutable,
      '${io.Directory.current.path}/bin/srt_proxy.dart',
    ];
final PROGRAM = _command.first;
final ENTRY = _command.sublist(1);
// The flag needs Bun 1.4.4 (docs/srt-proxy.md). CI runs this file on it apart.
// Dart: never Bun.
const BUN_TOO_OLD = false;
// Dart: two cases that dart:io cannot run (PORT_WORKLOG.md, Known port gaps).
const _WRITE_ERROR_GAP =
    'dart:io closes a socket on a failed write, so an answer it has not read '
    'by then is lost';
const _CLOSE_NOTIFY_GAP =
    'dart:io sends no TLS close_notify, so the end of an answer with no '
    'length is the end of the tunnel, which an unread upload makes an error';
final ARGS = [...ENTRY, '--listen', '127.0.0.1:0', '--decider-fd', '3'];
// Never resolves, so a request that arrives went through the parent.
const HOST = 'api.invalid';
const MIB = 1 << 20;

final dir = mkdtempSync(join(tmpdir(), 'srt-parent-'));
final tokenFile = join(dir, 'token');
final _cas = ['session', 'trusted', 'stranger'].map((cn) {
  final generated = generateCa(cn: cn);
  final (certPem, keyPem) = (generated.certPem, generated.keyPem);
  writeFileSync(join(dir, '$cn.crt'), certPem);
  writeFileSync(join(dir, '$cn.pem'), keyPem + certPem);
  return createMitmCA(caCertPem: certPem, caKeyPem: keyPem);
}).toList();
final MitmCA session = _cas[0], trusted = _cas[1], stranger = _cas[2];

final cleanups = <FutureOr<void> Function()>[];

Map<String, String> identity(MitmCA ca, String name) {
  final leaf = mintLeafCert(ca, name);
  return {'cert': leaf.certPem, 'key': leaf.keyPem};
}

Future<int> listen(dynamic server) async {
  await once(server.listen(0, '127.0.0.1') as EventEmitter, 'listening');
  cleanups.add(() => server.close());
  return (server.address() as NodeAddress).port;
}

Future<void> until(bool Function() done) async {
  while (!done()) {
    await sleep(10);
  }
}

String head(String line, [String headers = 'Connection: close\r\n']) {
  return '$line HTTP/1.1\r\nHost: $HOST\r\n$headers\r\n';
}

Future<String> readAll(Socket socket) {
  // Dart: a StringBuffer, as `+=` copies the whole text each time (V8 does not).
  final text = StringBuffer();
  socket.on(
    'data',
    (Object chunk) => text.write(latin1.decode(chunk as List<int>)),
  );
  final closed = Completer<String>();
  socket.once('close', ([Object? _]) => closed.complete(text.toString()));
  return closed.future;
}

/// Dart: the object `setup` returns.
class Setup {
  Setup({
    required this.open,
    required this.send,
    required this.proxy,
    required this.parent,
    required this.connects,
    required this.tunnels,
    required this.requests,
    required this.upstreamPort,
    required this.stderr,
  });
  final Future<Socket> Function([String host, int port]) open;
  final Future<String> Function([String? text]) send;
  final URL proxy;
  final dynamic parent;
  final List<String> connects;
  final Set<Socket> tunnels;
  final List<Map<String, Object?>> requests;
  final int upstreamPort;
  final String Function() stderr;
}

/** Starts client -> srt-proxy -> parent -> upstream. */
Future<Setup> setup({
  String scheme = 'https',
  String answer = '200 OK',
  int answerAfterMs = 0,
  bool sendToken = true,
  Object? token = 'first-token\n',
  String? tokenPath,
  Map<String, String>? parentIdentity,
  Map<String, String>? upstreamIdentity,
  RequestListener? serve,
  String url = '',
}) async {
  tokenPath ??= tokenFile;
  parentIdentity ??= identity(trusted, 'localhost');
  upstreamIdentity ??= identity(trusted, HOST);
  serve ??= (req, res) => res.end('<${req.url}>');
  final requests = <Map<String, Object?>>[];
  final upstreamPort = await listen(
    https.createServer(upstreamIdentity, (
      IncomingMessage req,
      ServerResponse res,
    ) {
      requests.add(req.headers);
      serve!(req, res);
    }),
  );
  final connects = <String>[];
  final tunnels = <Socket>{};
  void accept(Socket client) {
    tunnels.add(client);
    client
      ..on('error', (Object _) {})
      ..once('close', ([Object? _]) => tunnels.remove(client));
    client.once('data', (Object request) async {
      connects.add(utf8.decode(request as List<int>));
      await sleep(answerAfterMs);
      client.write('HTTP/1.1 $answer\r\n\r\n');
      final upstream = connect(upstreamPort, '127.0.0.1');
      upstream.on('error', (Object _) => client.destroy());
      client.once('close', ([Object? _]) => upstream.destroy());
      client.pipe(upstream).pipe(client);
    });
  }

  final dynamic parent = scheme == 'https'
      ? tls.createServer(parentIdentity, accept)
      : net.createServer(accept);
  if (url.isEmpty) url = '$scheme://localhost:${await listen(parent)}';

  if (token == null) {
    rmSync(tokenFile, {'force': true});
  } else {
    writeFileSync(tokenFile, token);
  }
  final caFd = openSync(join(dir, 'session.pem'), 'r');
  final child = spawn(
    PROGRAM,
    [
      ...ARGS,
      '--ca-fd',
      '4',
      '--parent-proxy',
      url,
      ...(sendToken ? ['--parent-proxy-token-file', tokenPath] : <String>[]),
    ],
    {
      'stdio': ['ignore', 'ignore', 'pipe', 'pipe', caFd],
      'env': {
        ...process.env,
        'NO_PROXY': '*',
        'NODE_EXTRA_CA_CERTS': join(dir, 'trusted.crt'),
      },
    },
  );
  closeSync(caFd);
  cleanups.add(() => child.kill());
  final decider = fakeDecider(
    [HOST, '127.0.0.1:$upstreamPort'],
    (frame) => frame['path'] == '/denied'
        ? {'action': 'deny', 'status': 403, 'reason': 'no'}
        : {
            'action': 'allow',
            'cred': 'session-token',
            'credential': 'host-secret',
          },
  );
  final streams = decider['streams']! as Map<String, Object>;
  final input = streams['input']! as dynamic;
  (input.pipe(child.stdio[3]! as Socket) as Socket)
    ..on('error', (Object _) {})
    ..pipe(streams['output']! as Writable);
  var stderr = '';
  child.stderr!.listen((chunk) => stderr += utf8.decode(chunk));
  await until(() => stderr.contains('serving'));
  final proxy = URL(
    'http://${RegExp(r'serving (\S+)').firstMatch(stderr)![1]}',
  );

  Future<Socket> open([String host = HOST, int port = 443]) async {
    final socket = await connectViaParentProxy(proxy, host, port);
    final client = tls.connect({
      'socket': socket,
      'host': host,
      'ca': session.certPem,
    });
    cleanups.add(() => client.destroy());
    await once(client, 'secureConnect');
    return client..on('error', (Object _) {});
  }

  Future<String> send([String? text]) async {
    text ??= head('GET /');
    final client = await open();
    client.write(text);
    return readAll(client);
  }

  return Setup(
    open: open,
    send: send,
    proxy: proxy,
    parent: parent,
    connects: connects,
    tunnels: tunnels,
    requests: requests,
    upstreamPort: upstreamPort,
    stderr: () => stderr,
  );
}

/** Writes until `to` stops taking more or has taken `most` bytes, and returns the count. */
Future<int> fill(dynamic to, int most) async {
  var sent = 0;
  while (sent < most) {
    sent += MIB;
    final written = Completer<bool>();
    to.write(Buffer.alloc(MIB).toUint8List(), ([Object? _]) {
      if (!written.isCompleted) written.complete(true);
    });
    if (!await Future.any([written.future, sleep(1000).then((_) => false)])) {
      break;
    }
  }
  return sent;
}

void main() {
  tearDown(() async {
    for (final cleanup in cleanups.toList()) {
      await cleanup();
    }
    cleanups.clear();
  });
  tearDownAll(() async {
    await Future.wait([session, trusted, stranger].map(disposeMitmCA));
    rmSync(dir, {'recursive': true});
  });

  test(
    'an older Bun refuses --parent-proxy',
    skip: !BUN_TOO_OLD || io.Platform.isWindows
        ? 'needs Bun older than 1.4.4'
        : false,
    () {
      final r = spawnSync(
        PROGRAM,
        [...ARGS, '--parent-proxy', 'http://proxy.invalid'],
        {
          'stdio': ['ignore', 'ignore', 'pipe', 'pipe'],
          'encoding': 'utf8',
        },
      );
      expect(r.status, 2);
      expect(
        r.stderr as String,
        startsWith(
          'srt proxy: --parent-proxy needs Node, or Bun 1.4.4 or later (this is Bun ${process.versions['bun']})',
        ),
      );
    },
  );

  group(
    'srt-proxy --parent-proxy',
    skip: BUN_TOO_OLD || io.Platform.isWindows ? 'needs POSIX' : false,
    () {
      for (final scheme in ['https', 'http']) {
        test(
          "an $scheme parent gets the token, and the upstream only the decider's credential",
          () async {
            final s = await setup(scheme: scheme);
            const forged =
                'Authorization: Bearer guest\r\nProxy-Authorization: Bearer guest\r\nConnection: close\r\n';
            expect(await s.send(head('GET /a', forged)), contains('</a>'));
            expect(s.connects, [
              'CONNECT $HOST:443 HTTP/1.1\r\nHost: $HOST:443\r\nProxy-Authorization: Bearer first-token\r\n\r\n',
            ]);
            expect(s.requests[0]['authorization'], 'Bearer host-secret');
            expect(
              jsonEncode(s.requests),
              isNot(matches(RegExp('guest|first-token'))),
            );
            await until(() => s.tunnels.isEmpty);
          },
        );
      }

      test('a denied request never reaches the parent', () async {
        final s = await setup();
        expect(await s.send(head('GET /denied')), startsWith('HTTP/1.1 403'));
        expect(s.connects, isEmpty);
      });

      test(
        'the token is read for each tunnel, and a malformed one is not sent',
        () async {
          final s = await setup();
          writeFileSync(tokenFile, 'one\r\nX-Injected: two');
          expect(
            await s.send(),
            matches(RegExp(r'^HTTP\/1.1 502[^]*token file')),
          );
          expect(s.connects, isEmpty);
          writeFileSync(tokenFile, 'second-token');
          expect(await s.send(), startsWith('HTTP/1.1 200'));
          expect(s.connects[0], contains('Bearer second-token\r\n'));
        },
      );

      for (final (token, problem) in [
        (null, "can't be read (ENOENT)"),
        ('two secrets', 'does not hold one token'),
      ]) {
        test(
          'a token file that holds ${jsonEncode(token)} is warned about, and may be put right',
          () async {
            final s = await setup(token: token);
            expect(s.stderr(), matches(RegExp(r'warning[^]*serving')));
            expect(s.stderr(), contains(problem));
            final reply = await s.send();
            expect(reply, startsWith('HTTP/1.1 502'));
            expect(reply, contains(problem));
            expect(
              reply + s.stderr(),
              isNot(matches(RegExp('secrets|srt-parent-'))),
            );
            writeFileSync(tokenFile, 'late-token');
            expect(await s.send(), startsWith('HTTP/1.1 200'));
          },
        );
      }

      test('a token given in place of a path is not quoted', () async {
        final tokenPath = 'secret' * 1000;
        final s = await setup(tokenPath: tokenPath);
        expect(s.stderr(), matches(RegExp(r'warning[^]*serving')));
        expect((await s.send()) + s.stderr(), isNot(contains('secret')));
      });

      test(
        'a pipe in place of the token file is refused, not waited on',
        () async {
          final tokenPath = join(dir, 'pipe');
          spawnSync('mkfifo', [tokenPath]);
          final s = await setup(tokenPath: tokenPath);
          expect(
            s.stderr(),
            matches(RegExp(r'warning[^]*not a regular file[^]*serving')),
          );
          expect(
            await s.send(),
            matches(RegExp(r'^HTTP\/1.1 502 .*not a regular file')),
          );
          rmSync(tokenPath);
          writeFileSync(tokenPath, 'late-token');
          expect(await s.send(), startsWith('HTTP/1.1 200'));
        },
      );

      test(
        'a parent elsewhere that is unreachable gets advice on the network',
        () async {
          final s = await setup(
            url: 'http://parent.invalid:3128',
            sendToken: false,
          );
          expect(
            await s.send(),
            matches(RegExp(r"^HTTP\/1.1 502 .*company's proxy.*VPN")),
          );
        },
        timeout: const Timeout(Duration(milliseconds: 30000)),
      );

      for (final (answer, status, code) in [
        ('403 suspended: ask the help desk', 403, 'parent_refused'),
        ('403 unlisted: ask the help desk', 403, 'host_not_allowed'),
        ('407 unauthenticated', 403, 'parent_refused'),
        ('503 overloaded', 502, 'parent_unavailable'),
      ]) {
        test(
          "the client is told of the parent's ${jsonEncode(answer)}",
          () async {
            final s = await setup(answer: answer);
            final reply = await s.send();
            expect(reply, startsWith('HTTP/1.1 $status'));
            expect(reply, contains(code));
            expect(reply.split('\r\n')[0], contains(answer));
            expect(reply.split('\r\n\r\n')[1], contains(answer));
            expect(s.requests, isEmpty);
          },
        );
      }

      test(
        'with the parent down, even a loopback upstream is not dialled',
        () async {
          final s = await setup(
            upstreamIdentity: identity(trusted, '127.0.0.1'),
          );
          s.parent.close();
          final client = await s.open('127.0.0.1', s.upstreamPort);
          client.write(
            head('GET /').replaceFirst(HOST, '127.0.0.1:${s.upstreamPort}'),
          );
          expect(
            await readAll(client),
            matches(
              RegExp(r'^HTTP\/1.1 502 .*runs srt-proxy \(ECONNREFUSED\)'),
            ),
          );
          expect(s.requests, isEmpty);
        },
      );

      for (final (_what, misbehave) in <(String, void Function(Socket))>[
        ('closes', (socket) => socket.end()),
        ('resets', (socket) => socket.resetAndDestroy()),
        ('floods', (socket) => socket.write('x' * MIB)),
      ]) {
        test(
          'a parent that answers and then $_what is not called unreachable',
          () async {
            final s = await setup(scheme: 'http');
            s.parent.removeAllListeners('connection');
            s.parent.on('connection', (Socket socket) {
              socket
                ..on('error', (Object _) {})
                ..once('data', (Object _) => misbehave(socket));
              cleanups.add(() => socket.destroy());
            });
            final reply = await s.send();
            expect(
              reply,
              matches(
                RegExp(
                  r'^HTTP\/1.1 502 the parent proxy did not open the tunnel',
                ),
              ),
            );
            expect(reply, isNot(contains('VPN')));
          },
        );
      }

      test(
        'an https parent that resets before its handshake is not called unreachable',
        () async {
          final server = net.createServer((Socket socket) {
            socket
              ..on('error', (Object _) {})
              ..once('data', (Object _) => socket.resetAndDestroy());
          });
          final s = await setup(
            url: 'https://localhost:${await listen(server)}',
          );
          final reply = await s.send();
          expect(
            reply,
            matches(
              RegExp(
                r'^HTTP\/1.1 502 the parent proxy did not open the tunnel \(ECONNRESET\)',
              ),
            ),
          );
        },
      );

      test(
        'a request ends when nothing answers through its open tunnel',
        () async {
          final s = await setup(scheme: 'http');
          var closed = false;
          s.parent.removeAllListeners('connection');
          s.parent.on('connection', (Socket socket) {
            socket
              ..on('error', (Object _) {})
              ..once('close', ([Object? _]) => closed = true);
            socket.once('data', (Object _) {
              socket.write('HTTP/1.1 200 OK\r\n\r\n');
              socket.resume();
            });
          });
          final reply = await s.send();
          expect(
            reply,
            matches(
              RegExp(
                r'^HTTP\/1.1 502 api.invalid did not answer through the parent proxy within 30 seconds',
              ),
            ),
          );
          expect(reply, contains('parent_unavailable'));
          await until(() => closed);
        },
        timeout: const Timeout(Duration(milliseconds: 45000)),
      );

      for (final scheme in ['http', 'https']) {
        test('an $scheme URL sent without a CONNECT is refused', () async {
          final s = await setup();
          final client = connect(int.parse(s.proxy.port), s.proxy.hostname);
          client.write(head('GET $scheme://$HOST/'));
          expect(
            await readAll(client),
            matches(RegExp(r'^HTTP\/1.1 403[^]*tunnel_required')),
          );
        });
      }

      for (final (_what, ca, name) in <(String, MitmCA, String?)>[
        ('another authority', stranger, null),
        ('another name', trusted, 'other.invalid'),
      ]) {
        test('a certificate with $_what gets no token or request', () async {
          final outer = await setup(
            parentIdentity: identity(ca, name ?? 'localhost'),
          );
          expect(await outer.send(), startsWith('HTTP/1.1 502'));
          expect(outer.connects, isEmpty);
          final inner = await setup(
            upstreamIdentity: identity(ca, name ?? HOST),
          );
          expect(
            await inner.send(),
            matches(
              RegExp(
                r'^HTTP\/1.1 502[^]*parent proxy failed \(\w*(CERT|SIGNATURE)',
              ),
            ),
          );
          expect(inner.requests, isEmpty);
        });
      }

      test('pipelined requests share one tunnel', () async {
        final s = await setup(answerAfterMs: 100);
        expect(
          await s.send(head('GET /1', '') + head('GET /2')),
          matches(RegExp(r'<\/1>[^]*<\/2>')),
        );
        expect(s.connects, hasLength(1));
      });

      test('a closed tunnel is replaced', () async {
        final s = await setup(
          serve: (req, res) => res
            ..setHeader('Connection', 'close')
            ..end('<${req.url}>'),
        );
        expect(
          await s.send(head('GET /1', '') + head('GET /2')),
          matches(RegExp(r'<\/1>[^]*<\/2>')),
        );
        expect(s.connects, hasLength(2));
      });

      test(
        'a tunnel that opens after its client left is closed unused',
        () async {
          final s = await setup(answerAfterMs: 500);
          final client = await s.open();
          client.write(head('GET /'));
          await until(() => s.connects.length == 1);
          client.destroy();
          await until(() => s.tunnels.isEmpty);
          expect(s.requests, isEmpty);
        },
      );

      test(
        'a queued request opens no tunnel once its client has left',
        () async {
          final s = await setup(serve: (_, _) {});
          final client = await s.open();
          client.write(head('GET /1', '') + head('GET /2', ''));
          await until(() => s.requests.length == 1);
          client.destroy();
          await sleep(1000);
          expect(s.tunnels.length, 0);
        },
      );

      test('an idle tunnel that the parent drops is not reused', () async {
        final s = await setup();
        final client = await s.open();
        final reply = readAll(client);
        client.write(head('GET /1', ''));
        await once(client, 'data');
        await sleep(100);
        for (final tunnel in s.tunnels) {
          tunnel.end();
        }
        await sleep(500);
        client.write(head('GET /2'));
        expect(await reply, contains('</2>'));
      });

      test('a 407 with no token configured does not blame a token', () async {
        final s = await setup(answer: '407 needs auth', sendToken: false);
        final reply = await s.send();
        expect(s.connects[0], isNot(contains('Proxy-Authorization')));
        expect(
          reply,
          matches(RegExp(r'^HTTP\/1.1 403 .*srt-proxy has no token')),
        );
        expect(reply, contains('parent_refused'));
      });

      test('a token that the parent echoes is masked', () async {
        final s = await setup(answer: '407 bad token first-token');
        expect(await s.send(), contains('(407 bad token ***)'));
      });

      test('a stream that the parent cuts does not look complete', () async {
        final s = await setup(serve: (_, res) => res.write('event'));
        final client = await s.open();
        client.write(head('GET /', ''));
        final reply = readAll(client);
        await once(client, 'data');
        for (final tunnel in s.tunnels) {
          tunnel.destroy();
        }
        expect(await reply, endsWith('event\r\n'));
      });

      for (final scheme in ['https', 'http']) {
        test(
          'a refused upload is answered, though the $scheme parent then hangs up',
          () async {
            late final Setup s;
            s = await setup(
              scheme: scheme,
              serve: (_, res) {
                for (final tunnel in s.tunnels) {
                  // Dart: write is not assignable. The observer sees each
                  // write, and an empty write after it calls back once that
                  // has gone out.
                  tunnel.callObserver = (String method, List<Object?> args) {
                    if (method != 'write' || (args[0] as List).isEmpty) return;
                    Timer.run(
                      () => tunnel.write(
                        Uint8List(0),
                        null,
                        ([Object? _]) => tunnel.destroy(),
                      ),
                    );
                  };
                }
                res.writeHead(413, {'Content-Length': 0}).end();
              },
            );
            // The hang-up races with the next write, so one try could miss it.
            for (var i = 0; i < 50; i++) {
              final client = await s.open();
              final reply = once(client, 'data');
              client.write(head('POST /', 'Content-Length: ${16 * MIB}\r\n'));
              client.write(Buffer.alloc(16 * MIB).toUint8List());
              expect(
                latin1.decode((await reply)[0]! as List<int>),
                startsWith('HTTP/1.1 413'),
              );
              client.destroy();
            }
          },
          timeout: const Timeout(Duration(milliseconds: 30000)),
          skip: _WRITE_ERROR_GAP,
        );
      }

      for (final scheme in ['https', 'http']) {
        test(
          'an answer cut short ends, though the $scheme parent has stopped reading the upload',
          () async {
            late final Setup s;
            s = await setup(
              scheme: scheme,
              serve: (_, res) async {
                for (final tunnel in s.tunnels) {
                  tunnel.unpipe().pause();
                }
                // With no length, only the end of the answer says it is whole.
                res.useChunkedEncodingByDefault = false;
                res.writeHead(413, {'Connection': 'close'}).write('cut');
                await sleep(200);
                for (final tunnel in s.tunnels) {
                  tunnel.end();
                }
              },
            );
            final client = await s.open();
            final reply = readAll(client);
            client.write(head('POST /', 'Content-Length: ${64 * MIB}\r\n'));
            client.write(Buffer.alloc(64 * MIB).toUint8List());
            expect(await reply, matches(RegExp(r'^HTTP\/1.1 413[^]*cut\r\n$')));
          },
        );
      }

      for (final scheme in ['https', 'http']) {
        test(
          'a whole answer of no stated length stays whole, though the $scheme parent has stopped reading the upload',
          () async {
            late final Setup s;
            s = await setup(
              scheme: scheme,
              serve: (_, res) async {
                for (final tunnel in s.tunnels) {
                  tunnel.unpipe().pause();
                }
                res.useChunkedEncodingByDefault = false;
                res.writeHead(413, {'Connection': 'close'});
                res.end('whole', () => res.socket.end());
              },
            );
            final client = await s.open();
            var reply = '';
            client.on(
              'data',
              (Object chunk) => reply += latin1.decode(chunk as List<int>),
            );
            client.write(head('POST /', 'Content-Length: ${64 * MIB}\r\n'));
            client.write(Buffer.alloc(64 * MIB).toUint8List());
            await until(() => reply.endsWith('whole\r\n0\r\n\r\n'));
            expect(reply, startsWith('HTTP/1.1 413'));
          },
          skip: _CLOSE_NOTIFY_GAP,
        );
      }

      test('large bodies arrive whole in both directions', () async {
        final body = randomBytes(16 * MIB);
        final s = await setup(
          serve: (req, res) async {
            final chunks = <List<int>>[];
            // Dart: a Readable has no async iterator; 'data' until 'end'.
            final ended = Completer<void>();
            req
              ..on('data', (Object chunk) => chunks.add(chunk as List<int>))
              ..once('end', () => ended.complete());
            await ended.future;
            res
              ..setHeader('Connection', 'close')
              ..end(Buffer.concat(chunks).toUint8List());
          },
        );
        final client = await s.open();
        client.write(
          head(
            'POST /',
            'Content-Length: ${body.length}\r\nConnection: close\r\n',
          ),
        );
        client.write(body.toUint8List());
        final echoed = Buffer.from(
          await readAll(client),
          'latin1',
        ).subarray(-body.length);
        String sum(Buffer bytes) =>
            createHash('sha256').update(bytes.toUint8List()).digest('hex')
                as String;
        expect(sum(echoed), sum(body));
      }, timeout: const Timeout(Duration(milliseconds: 20000)));

      test('a slow parent holds back an upload', () async {
        late final Setup s;
        s = await setup(
          serve: (_, _) {
            for (final tunnel in s.tunnels) {
              tunnel.unpipe().pause();
            }
          },
        );
        final client = await s.open();
        client.write(head('POST /', 'Content-Length: ${256 * MIB}\r\n'));
        expect(await fill(client, 256 * MIB), lessThan(128 * MIB));
      }, timeout: const Timeout(Duration(milliseconds: 30000)));

      test('a slow client holds back a download', () async {
        Future<int>? sent;
        final s = await setup(
          serve: (_, res) {
            sent = fill(res, 256 * MIB);
          },
        );
        final client = await s.open();
        client.pause().write(head('GET /'));
        await until(() => sent != null);
        expect(await sent, lessThan(128 * MIB));
      }, timeout: const Timeout(Duration(milliseconds: 30000)));

      const ADDRESS = '--parent-proxy needs http://<host:port> or https://';
      for (final (flags, reason) in [
        ('--parent-proxy=', ADDRESS),
        ('--parent-proxy proxy.invalid:3128', ADDRESS),
        ('--parent-proxy https://ana:hunter2@proxy.invalid', ADDRESS),
        ('--parent-proxy https://proxy.invalid/path', ADDRESS),
        ('--parent-proxy-token-file token', ADDRESS),
        (
          '--parent-proxy http://proxy.invalid --parent-proxy-token-file token',
          '--parent-proxy-token-file needs an https or loopback',
        ),
        (
          '--parent-proxy https://proxy.invalid',
          '--parent-proxy needs --ca-fd',
        ),
      ]) {
        test('$flags stops the start', () {
          final r = spawnSync(
            PROGRAM,
            [...ARGS, ...flags.split(' ')],
            {
              'stdio': ['ignore', 'ignore', 'pipe', 'pipe'],
              'encoding': 'utf8',
            },
          );
          expect(r.status, 2);
          expect(r.stderr as String, startsWith('srt proxy: $reason'));
          expect(r.stderr as String, isNot(contains('hunter2')));
        });
      }
    },
  );
}
