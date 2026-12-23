// Ported from sandbox-runtime src/sandbox/parent-tunnel.ts @ 47408b1.
// ignore_for_file: slash_for_doc_comments, dangling_library_doc_comments, constant_identifier_names, non_constant_identifier_names
/**
 * srt-proxy's `--parent-proxy`: the upstream leg of a terminated connection,
 * carried in a CONNECT tunnel through another proxy.
 *
 * The parent may enforce a policy of its own. So unlike the sandbox's
 * `parentProxy` (parent-proxy.ts), no host bypasses it, and the client is
 * told why it refused.
 */

import 'dart:async';
import 'dart:io' show Platform;

import '../node/abort.dart' as abort;
import '../node/errno.dart';
import '../node/fs.dart' as fs;
import '../node/https.dart' as https;
import '../node/net.dart' as net;
import '../node/stream.dart' as stream;
import '../node/tls.dart' as tls;
import '../node/url.dart' show URL;
import 'address.dart' show isLoopbackAddress, isLoopbackName;
import 'emitted_connection.dart' show runsOnBun;
import 'parent_proxy.dart'
    show
        ConnectRefusedError,
        ConnectTunnelOptions,
        openConnectTunnel,
        stripBrackets;

class ParentTunnel {
  const ParentTunnel({required this.url, this.tokenFile});

  /** The parent's `http:` or `https:` origin. */
  final URL url;

  /** Holds a bearer token for the parent. Read for each tunnel, so the host can renew it. */
  final String? tokenFile;
}

/** A request failed on its way through the parent. The client is shown `message`. */
class ParentTunnelError extends NodeException {
  ParentTunnelError(
    super.message,
    /** Trying again won't help until a token or the parent's policy changes. */
    this.refused, [
    /** The parent said that the host isn't on its allowlist. */
    this.unlisted = false,
  ]);

  final bool refused;
  final bool unlisted;
}

/** Names a failure inside an open tunnel, such as an untrusted certificate, by its code alone. */
ParentTunnelError asParentTunnelError(Object err) {
  if (err is ParentTunnelError) return err;
  final code = err is NodeError ? err.code : null;
  return ParentTunnelError(
    'the connection through the parent proxy failed (${code ?? 'no answer'})',
    false,
  );
}

/** Dart: how long the TLS socket over the carrier must read nothing before a tunnel error ends it. */
const _SETTLE_MS = 10;

/** Dart: a carrier write this recent means that an upload is under way. */
const _UPLOADING_MS = 50;

/** How long a host may take over its TLS handshake once its tunnel is open. */
const _HANDSHAKE_TIMEOUT_MS = 30000;

/** An agent whose every socket reaches its request's host through the parent. */
class ParentTunnelAgent extends https.Agent {
  ParentTunnelAgent(
    this._parent, {
    super.keepAlive,
    super.maxSockets,
    super.ca,
    super.checkServerIdentity,
  });

  final ParentTunnel _parent;
  final abort.AbortController _closed = abort.AbortController();

  // A destroyed agent still opens a socket for a request in its queue.
  @override
  void destroy() {
    super.destroy();
    _closed.abort();
  }

  // The socket is returned before its tunnel is open. An agent doesn't count
  // one that arrives by callback until then, so it would exceed maxSockets
  // and miss destroy().
  @override
  net.NodeSocket createConnection(Map<String, Object?> options) {
    final host = options['host']! as String;
    final opening = _openTunnel(
      _parent,
      host,
      options['port']! as int,
      _closed.signal,
    );
    void whenOpen(void Function(net.NodeSocket tunnel) use) =>
        unawaited(opening.then(use, onError: (Object _) {}));
    // Dart: when the TLS layer last gave the carrier bytes (see 'end' below).
    final sinceWrite = Stopwatch();
    // Write errors are left to the tunnel's 'error' listener below.
    final carrier = stream.Duplex(
      read: ([Object? _]) => whenOpen((tunnel) => tunnel.resume()),
      write: (Object chunk, String _, Function done) {
        sinceWrite
          ..reset()
          ..start();
        whenOpen(
          (tunnel) => tunnel.write(chunk, null, ([Object? _]) => done()),
        );
      },
      finalCallback: (Function done) =>
          whenOpen((tunnel) => tunnel.end(null, null, () => done())),
    );
    final socket = super.createConnection({...options, 'socket': carrier});
    if (runsOnBun()) throw UnimplementedError('Bun only');
    void fail(Object err) => socket.destroy(err);
    carrier.on('error', fail);
    unawaited(
      opening.then((tunnel) {
        // The CONNECT's own time limit ended with the parent's 200.
        final overdue = Timer(
          const Duration(milliseconds: _HANDSHAKE_TIMEOUT_MS),
          () => fail(
            ParentTunnelError(
              '$host did not answer through the parent proxy within ${_HANDSHAKE_TIMEOUT_MS ~/ 1000} seconds',
              false,
            ),
          ),
        );
        for (final settled in ['secureConnect', 'close']) {
          socket.once(settled, ([Object? _]) => overdue.cancel());
        }
        tunnel.setKeepAlive(true, 1000);
        _holdWriteErrorUntilRead(tunnel);
        tunnel.on('data', (Object chunk) {
          if (!carrier.push(chunk)) tunnel.pause();
        });
        // Answering a close_notify fails if the parent has closed already. That
        // must not discard what a slow client has yet to read.
        tunnel.on('error', (Object err) {
          // Dart: what the tunnel gave may still be in the bridge between the
          // carrier and the TLS layer, which no length counts. So the TLS
          // socket must also have read nothing new for a while.
          var seen = -1;
          void failOnceRead() {
            final read = socket.bytesRead;
            if (read == seen &&
                socket.readableLength + carrier.readableLength == 0) {
              fail(err);
              return;
            }
            seen = read;
            Timer(const Duration(milliseconds: _SETTLE_MS), failOnceRead);
          }

          failOnceRead();
        });
        // A parent that has stopped reading the upload would hold off 'close'.
        // This is an error, so that an answer it cut short does not look whole.
        // Dart: an upload is under way also when the carrier holds bytes, or
        // took some just now. Kernel buffers (large on Linux) can take what
        // the parent no longer reads, so the tunnel's own queue can be empty.
        tunnel.once('end', () {
          final uploading =
              carrier.writableLength > 0 ||
              (sinceWrite.isRunning &&
                  sinceWrite.elapsedMilliseconds < _UPLOADING_MS);
          if (tunnel.writableLength > 0 || uploading) {
            tunnel.destroy(NodeError('closed mid-request', code: 'ECONNRESET'));
          }
        });
        tunnel.once('close', ([Object? _]) {
          if (tunnel.errored == null) carrier.push(null);
        });
      }, onError: fail),
    );
    // Without a close_notify, Bun would leave the ended socket in the pool.
    socket.once('end', () => Timer.run(() => socket.destroy()));
    socket.once(
      'close',
      ([Object? _]) => whenOpen((tunnel) => tunnel.destroy()),
    );
    return socket;
  }
}

/**
 * Bun's TLS over a stream calls a write done however full that stream is, so
 * a slow parent would make the proxy hold a whole upload.
 */
// Dart: holdWritesUntilDrained is Bun only, and not ported.

/**
 * A failed write closes a socket with its input unread. That would lose the
 * answer of an upstream that refuses an upload and hangs up.
 */
void _holdWriteErrorUntilRead(net.NodeSocket tunnel) {
  // Dart: `_write` cannot be replaced on an instance; the shim does it.
  tunnel.holdWriteErrorUntilRead = true;
}

/** Network failures, as opposed to those of TLS, which a VPN wouldn't fix. */
final _UNREACHABLE = RegExp(
  r'^(ECONN\w+|EPIPE|E(HOST|NET)\w+|ENOTFOUND|EAI_AGAIN|ESERVFAIL|ETIMED?OUT)$',
);

Future<net.NodeSocket> _openTunnel(
  ParentTunnel parent,
  String destHost,
  int destPort,
  abort.AbortSignal signal,
) async {
  final tokenFile = parent.tokenFile;
  final token = tokenFile == null ? null : await readToken(tokenFile);
  final secure = parent.url.protocol == 'https:';
  final host = stripBrackets(parent.url.hostname);
  final port = int.tryParse(parent.url.port) ?? (secure ? 443 : 80);
  var reached = false;
  try {
    signal.throwIfAborted();
    return await openConnectTunnel(
      ConnectTunnelOptions(
        destHost: destHost,
        destPort: destPort,
        authHeader: token == null ? null : 'Bearer $token',
        readyEvent: secure ? 'secureConnect' : 'connect',
        // Called on the module object, as node:https does, so that a check an
        // embedder adds to tls.connect covers this hop too.
        dial: () {
          final net.NodeSocket socket = stream.addAbortSignal(
            signal,
            secure
                ? tls.connect({
                    'host': host,
                    'port': port,
                    if (net.isIP(host) == 0) 'servername': host,
                  })
                : net.connect(port, host),
          );
          return socket
            ..setNoDelay()
            ..once('connect', () => reached = true);
        },
      ),
    );
  } catch (err) {
    if (err is ConnectRefusedError) {
      throw _refusal(
        token != null
            ? err.statusLine.split(token).join('***')
            : err.statusLine,
        token != null,
      );
    }
    final code = err is NodeError ? err.code : null;
    final message = errorMessage(err);
    if (code != null && !_UNREACHABLE.hasMatch(code)) {
      throw ParentTunnelError(
        'could not connect to the parent proxy ($code)',
        false,
      );
    }
    if (reached) {
      throw ParentTunnelError(
        'the parent proxy did not open the tunnel (${code ?? message})',
        false,
      );
    }
    throw ParentTunnelError(
      isLoopbackName(host) || isLoopbackAddress(host)
          ? "can't reach the parent proxy on the machine that runs srt-proxy (${code ?? 'no answer'}). Check that it is running"
          : "can't reach your company's proxy (${code ?? 'no answer'}). Check your network or VPN",
      false,
    );
  }
}

ParentTunnelError _refusal(String statusLine, bool sentToken) {
  final status = RegExp(
    r'^HTTP\/1\.[01] ([ -~]{3,300})',
  ).firstMatch(statusLine)?.group(1);
  if (status != null && status.startsWith('407')) {
    return ParentTunnelError(
      sentToken
          ? "the parent proxy refused this machine's proxy token ($status). Signing in to the site won't help: ask whoever runs that proxy for a new token"
          : "the parent proxy asks for authentication ($status), and srt-proxy has no token for it. Signing in to the site won't help: ask whoever runs srt-proxy",
      true,
    );
  }
  final text =
      'the parent proxy refused the connection (${status ?? 'not HTTP'})';
  return status != null && status.startsWith('403')
      ? ParentTunnelError(
          "$text. Signing in to the site won't help",
          true,
          RegExp(r'^403 unlisted\b').hasMatch(status),
        )
      : ParentTunnelError(text, false);
}

/** Rejects with what is wrong with the file. Never quotes what it holds. */
Future<String> readToken(String path) async {
  Never bad(String problem) {
    throw ParentTunnelError("the parent proxy's token file $problem", false);
  }

  Never unreadable(Object err) =>
      bad("can't be read (${err is NodeError ? err.code : errorMessage(err)})");
  // Opening or reading a pipe could otherwise wait forever. Windows has no such flag.
  // Dart: through libc, which Windows lacks; there the file is read with
  // dart:io once it is known to be a regular file.
  if (Platform.isWindows) return _readTokenWindows(path, bad, unreadable);
  final flags = fs.constants.O_RDONLY | fs.constants.O_NONBLOCK;
  final int file;
  try {
    file = fs.openSync(path, flags);
  } catch (err) {
    unreadable(err);
  }
  try {
    if (!fs.fstatSync(file).isFile()) bad('is not a regular file');
    final String contents;
    try {
      contents = fs.readFileSync(file, 'latin1') as String;
    } catch (err) {
      unreadable(err);
    }
    final token = contents.trim();
    if (!RegExp(r'^[!-~]+$').hasMatch(token)) bad('does not hold one token');
    return token;
  } finally {
    fs.closeSync(file);
  }
}

Future<String> _readTokenWindows(
  String path,
  Never Function(String problem) bad,
  Never Function(Object err) unreadable,
) async {
  final String contents;
  try {
    if (!fs.statSync(path).isFile()) bad('is not a regular file');
    contents = fs.readFileSync(path, 'latin1') as String;
  } on ParentTunnelError {
    rethrow;
  } catch (err) {
    unreadable(err);
  }
  final token = contents.trim();
  if (!RegExp(r'^[!-~]+$').hasMatch(token)) bad('does not hold one token');
  return token;
}
