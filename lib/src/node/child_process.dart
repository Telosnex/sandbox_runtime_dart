// Node `child_process` compatibility: spawn, spawnSync, execSync and exec as
// the ported files use them. No upstream counterpart.
//
// On POSIX hosts children are launched with posix_spawnp through FFI, so the
// pid is known synchronously (as Node's `child.pid` is), a launch failure
// keeps its errno, and spawnSync can feed `input`, honour `timeout` and
// route `stdio` without a helper process. Windows falls back to dart:io and
// refuses the options dart:io cannot honour.
import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:io' as io;
import 'dart:isolate';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'buffer.dart';
import 'errno.dart';
import 'events.dart';
import 'net.dart' as net;
import 'process.dart' as process;

// --- libc bindings --------------------------------------------------------

final DynamicLibrary? _libc = io.Platform.isWindows
    ? null
    : DynamicLibrary.process();

typedef _SpawnpN =
    Int32 Function(
      Pointer<Int32>,
      Pointer<Utf8>,
      Pointer<Void>,
      Pointer<Void>,
      Pointer<Pointer<Utf8>>,
      Pointer<Pointer<Utf8>>,
    );
typedef _SpawnpD =
    int Function(
      Pointer<Int32>,
      Pointer<Utf8>,
      Pointer<Void>,
      Pointer<Void>,
      Pointer<Pointer<Utf8>>,
      Pointer<Pointer<Utf8>>,
    );
typedef _PtrN = Int32 Function(Pointer<Void>);
typedef _PtrD = int Function(Pointer<Void>);
typedef _PtrIntN = Int32 Function(Pointer<Void>, Int32);
typedef _PtrIntD = int Function(Pointer<Void>, int);
typedef _PtrShortN = Int32 Function(Pointer<Void>, Int16);
typedef _PtrIntIntN = Int32 Function(Pointer<Void>, Int32, Int32);
typedef _PtrIntIntD = int Function(Pointer<Void>, int, int);
typedef _AddOpenN =
    Int32 Function(Pointer<Void>, Int32, Pointer<Utf8>, Int32, Uint16);
typedef _AddOpenD = int Function(Pointer<Void>, int, Pointer<Utf8>, int, int);
typedef _PtrPtrN = Int32 Function(Pointer<Void>, Pointer<Void>);
typedef _PtrPtrD = int Function(Pointer<Void>, Pointer<Void>);
typedef _AddChdirN = Int32 Function(Pointer<Void>, Pointer<Utf8>);
typedef _AddChdirD = int Function(Pointer<Void>, Pointer<Utf8>);
typedef _PipeN = Int32 Function(Pointer<Int32>);
typedef _PipeD = int Function(Pointer<Int32>);
typedef _IntN = Int32 Function(Int32);
typedef _IntD = int Function(int);
typedef _RwN = IntPtr Function(Int32, Pointer<Uint8>, IntPtr);
typedef _RwD = int Function(int, Pointer<Uint8>, int);
typedef _PollN = Int32 Function(Pointer<Int32>, Uint32, Int32);
typedef _PollD = int Function(Pointer<Int32>, int, int);
typedef _WaitpidN = Int32 Function(Int32, Pointer<Int32>, Int32);
typedef _WaitpidD = int Function(int, Pointer<Int32>, int);
typedef _KillN = Int32 Function(Int32, Int32);
typedef _KillD = int Function(int, int);
typedef _FcntlN = Int32 Function(Int32, Int32, VarArgs<(Int32,)>);
typedef _FcntlD = int Function(int, int, int);

class _Libc {
  _Libc(DynamicLibrary l)
    : spawnp = l.lookupFunction<_SpawnpN, _SpawnpD>('posix_spawnp'),
      faInit = l.lookupFunction<_PtrN, _PtrD>('posix_spawn_file_actions_init'),
      faDestroy = l.lookupFunction<_PtrN, _PtrD>(
        'posix_spawn_file_actions_destroy',
      ),
      faDup2 = l.lookupFunction<_PtrIntIntN, _PtrIntIntD>(
        'posix_spawn_file_actions_adddup2',
      ),
      faClose = l.lookupFunction<_PtrIntN, _PtrIntD>(
        'posix_spawn_file_actions_addclose',
      ),
      faOpen = l.lookupFunction<_AddOpenN, _AddOpenD>(
        'posix_spawn_file_actions_addopen',
      ),
      attrInit = l.lookupFunction<_PtrN, _PtrD>('posix_spawnattr_init'),
      attrDestroy = l.lookupFunction<_PtrN, _PtrD>('posix_spawnattr_destroy'),
      attrFlags = l.lookupFunction<_PtrShortN, _PtrIntD>(
        'posix_spawnattr_setflags',
      ),
      attrSigDefault = l.lookupFunction<_PtrPtrN, _PtrPtrD>(
        'posix_spawnattr_setsigdefault',
      ),
      attrSigMask = l.lookupFunction<_PtrPtrN, _PtrPtrD>(
        'posix_spawnattr_setsigmask',
      ),
      sigfillset = l.lookupFunction<_PtrN, _PtrD>('sigfillset'),
      sigemptyset = l.lookupFunction<_PtrN, _PtrD>('sigemptyset'),
      pipe = l.lookupFunction<_PipeN, _PipeD>('pipe'),
      close = l.lookupFunction<_IntN, _IntD>('close'),
      read = l.lookupFunction<_RwN, _RwD>('read'),
      write = l.lookupFunction<_RwN, _RwD>('write'),
      poll = l.lookupFunction<_PollN, _PollD>('poll'),
      waitpid = l.lookupFunction<_WaitpidN, _WaitpidD>('waitpid'),
      kill = l.lookupFunction<_KillN, _KillD>('kill'),
      fcntl = l.lookupFunction<_FcntlN, _FcntlD>('fcntl'),
      errnoLocation = l
          .lookupFunction<Pointer<Int32> Function(), Pointer<Int32> Function()>(
            io.Platform.isMacOS ? '__error' : '__errno_location',
          ) {
    try {
      faChdir = l.lookupFunction<_AddChdirN, _AddChdirD>(
        'posix_spawn_file_actions_addchdir_np',
      );
    } on ArgumentError {
      faChdir = null;
    }
  }

  final _SpawnpD spawnp;
  final _PtrD faInit, faDestroy, attrInit, attrDestroy;
  final _PtrIntIntD faDup2;
  final _PtrIntD faClose, attrFlags;
  final _AddOpenD faOpen;
  late final _AddChdirD? faChdir;
  final _PtrPtrD attrSigDefault, attrSigMask;
  final _PtrD sigfillset, sigemptyset;
  final _PipeD pipe;
  final _IntD close;
  final _RwD read, write;
  final _PollD poll;
  final _WaitpidD waitpid;
  final _KillD kill;
  final _FcntlD fcntl;
  final Pointer<Int32> Function() errnoLocation;

  int get errno => errnoLocation().value;
}

final _Libc? _native = _libc == null ? null : _Libc(_libc!);

const _wnohang = 1;
const _pollIn = 0x1;
const _pollOut = 0x4;
const _pollErr = 0x8;
const _pollHup = 0x10;

// --- signals ----------------------------------------------------------------

const Map<String, int> _darwinSignals = {
  'SIGHUP': 1, 'SIGINT': 2, 'SIGQUIT': 3, 'SIGILL': 4, 'SIGTRAP': 5, //
  'SIGABRT': 6, 'SIGFPE': 8, 'SIGKILL': 9, 'SIGBUS': 10, 'SIGSEGV': 11,
  'SIGSYS': 12, 'SIGPIPE': 13, 'SIGALRM': 14, 'SIGTERM': 15, 'SIGURG': 16,
  'SIGSTOP': 17, 'SIGTSTP': 18, 'SIGCONT': 19, 'SIGCHLD': 20, 'SIGTTIN': 21,
  'SIGTTOU': 22, 'SIGIO': 23, 'SIGXCPU': 24, 'SIGXFSZ': 25,
  'SIGVTALRM': 26, 'SIGPROF': 27, 'SIGWINCH': 28, 'SIGINFO': 29,
  'SIGUSR1': 30, 'SIGUSR2': 31,
};

const Map<String, int> _linuxSignals = {
  'SIGHUP': 1, 'SIGINT': 2, 'SIGQUIT': 3, 'SIGILL': 4, 'SIGTRAP': 5, //
  'SIGABRT': 6, 'SIGBUS': 7, 'SIGFPE': 8, 'SIGKILL': 9, 'SIGUSR1': 10,
  'SIGSEGV': 11, 'SIGUSR2': 12, 'SIGPIPE': 13, 'SIGALRM': 14, 'SIGTERM': 15,
  'SIGSTKFLT': 16, 'SIGCHLD': 17, 'SIGCONT': 18, 'SIGSTOP': 19,
  'SIGTSTP': 20, 'SIGTTIN': 21, 'SIGTTOU': 22, 'SIGURG': 23, 'SIGXCPU': 24,
  'SIGXFSZ': 25, 'SIGVTALRM': 26, 'SIGPROF': 27, 'SIGWINCH': 28, 'SIGIO': 29,
  'SIGPWR': 30, 'SIGSYS': 31,
};

/// Node's `os.constants.signals` for the host.
Map<String, int> get signalNumbers =>
    io.Platform.isMacOS ? _darwinSignals : _linuxSignals;

/// The signal number for a Node signal name or number; throws Node's
/// ERR_UNKNOWN_SIGNAL otherwise.
int signalNumber(Object signal) {
  if (signal is int) return signal;
  final number = signalNumbers[signal];
  if (number == null) {
    throw NodeError('Unknown signal: $signal', code: 'ERR_UNKNOWN_SIGNAL');
  }
  return number;
}

String? signalName(int number) {
  for (final entry in signalNumbers.entries) {
    if (entry.value == number) return entry.key;
  }
  return null;
}

/// Send [signal] to [pid] with kill(2): Node's `process.kill`. Returns true;
/// a failure throws a Node error (`ESRCH`, `EPERM`).
bool killPid(int pid, [Object signal = 'SIGTERM']) {
  final native = _native;
  final number = signalNumber(signal);
  if (native == null) {
    if (!io.Process.killPid(pid)) {
      throw NodeError('kill ESRCH', code: 'ESRCH', syscall: 'kill');
    }
    return true;
  }
  if (native.kill(pid, number) != 0) {
    final code = codeForErrno(native.errno);
    throw NodeError('kill $code', code: code, syscall: 'kill');
  }
  return true;
}

// --- launching ----------------------------------------------------------------

class _Launched {
  _Launched(this.pid, this.fds, {this.statusFd = -1, this.kq = -1});
  final int pid;

  /// macOS: kqueue already watching [pid] for exit, or -1.
  final int kq;

  /// Linux spawn helper: pipe that delivers the exact wait status, or -1.
  final int statusFd;

  /// Parent ends of the stdio pipes, -1 where the slot is not 'pipe'.
  final List<int> fds;
}

class _LaunchError implements Exception {
  _LaunchError(this.code);
  final String code;
}

List<Object?> _stdioSpecs(Object? stdio) {
  if (stdio == null) return ['pipe', 'pipe', 'pipe'];
  if (stdio is String) return [stdio, stdio, stdio];
  final list = List<Object?>.of(stdio as List);
  while (list.length < 3) {
    list.add('pipe');
  }
  return list;
}

Map<String, String> _envFor(Map<String, Object?> options) {
  final env = options['env'];
  if (env == null) return process.env;
  return {
    for (final e in (env as Map).entries)
      if (e.value != null) '${e.key}': '${e.value}',
  };
}

// TELOSNEX DEVIATION: typed opt-in options for the Dart embedding API only.
// Upstream (Node-shaped) callers retain the existing launch behavior.
typedef _EmbeddingSpawn = ({bool newSession, String? helperPath});

_Launched _launch(
  _Libc n,
  String command,
  List<String> args,
  Map<String, Object?> options, [
  // TELOSNEX DEVIATION: pass embedding options separately from Node options.
  _EmbeddingSpawn? embedding,
]) {
  final shell = options['shell'];
  if (shell != null && shell != false) {
    // Node joins command and args with spaces and runs them through the shell.
    final line = [command, ...args].join(' ');
    command = shell is String ? shell : '/bin/sh';
    args = ['-c', line];
  }
  if (options['detached'] == true) {
    throw UnsupportedError('child_process detached is not supported');
  }
  // TELOSNEX DEVIATION: require a Linux helper for embedding. The fallback
  // may lose wait status to the VM, and on old libc it enumerates fds in the
  // multithreaded parent (which can race opens). Explicit paths take precedence.
  final String? embeddingHelper;
  if (embedding != null && io.Platform.isLinux) {
    final path = embedding.helperPath;
    embeddingHelper = path == null
        ? _spawnHelper()
        : io.File(path).absolute.path;
    if (embeddingHelper == null) {
      throw UnsupportedError(
        'spawnSafe on Linux requires srt-spawn (pass helperPath, set '
        'SRT_SPAWN_HELPER, or build it with tool/build_spawn_helper.dart)',
      );
    }
  } else {
    embeddingHelper = null;
  }
  final specs = _stdioSpecs(options['stdio']);
  final cwd = options['cwd'] as String?;
  final env = _envFor(options);
  final arena = Arena();
  final childEnds = <int>[];
  final parentEnds = List<int>.filled(specs.length, -1);
  // Sources are copied above every target slot, so a dup2 into a slot cannot
  // clobber a source that a later slot still needs.
  var low = specs.length;
  for (final spec in specs) {
    if (spec is int && spec >= low) low = spec + 1;
  }
  // F_DUPFD_CLOEXEC: 67 on macOS, 1030 on Linux.
  final dupCloexec = io.Platform.isMacOS ? 67 : 1030;
  int dupHigh(int fd) {
    final copy = n.fcntl(fd, dupCloexec, low);
    if (copy < 0) throw _LaunchError(codeForErrno(n.errno));
    childEnds.add(copy);
    return copy;
  }

  try {
    final actions = arena<Uint8>(512).cast<Void>();
    final attr = arena<Uint8>(512).cast<Void>();
    final sigset = arena<Uint8>(256).cast<Void>();
    n.faInit(actions);
    n.attrInit(attr);
    // macOS: POSIX_SPAWN_CLOEXEC_DEFAULT (0x4000) below makes everything
    // close-on-exec except what is explicitly dup2'd/inherited.
    final inheritNp = io.Platform.isMacOS
        ? _libc!.lookupFunction<
            Int32 Function(Pointer<Void>, Int32),
            int Function(Pointer<Void>, int)
          >('posix_spawn_file_actions_addinherit_np')
        : (Pointer<Void> a, int f) => 0;
    try {
      for (var i = 0; i < specs.length; i++) {
        final spec = specs[i] ?? 'pipe';
        if (spec == 'pipe' || spec == 'overlapped') {
          final fds = arena<Int32>(2);
          if (i < 3) {
            if (n.pipe(fds) != 0) throw _LaunchError(codeForErrno(n.errno));
          } else {
            final socketpair = _libc!
                .lookupFunction<
                  Int32 Function(Int32, Int32, Int32, Pointer<Int32>),
                  int Function(int, int, int, Pointer<Int32>)
                >('socketpair');
            if (socketpair(1, 1, 0, fds) != 0) {
              throw _LaunchError(codeForErrno(n.errno));
            }
          }
          final childEnd = i == 0 ? fds[0] : fds[1];
          final parentEnd = i == 0 ? fds[1] : fds[0];
          childEnds.add(childEnd);
          parentEnds[i] = parentEnd;
          // FD_CLOEXEC on the parent's end: no other child may inherit it.
          n.fcntl(parentEnd, 2, 1);
          n.fcntl(childEnd, 2, 1);
          // TELOSNEX DEVIATION: make embedding stdin nonblocking so writing
          // from an IOSink cannot block this isolate's output readers.
          if (embedding != null && i == 0) {
            final flags = n.fcntl(parentEnd, 3, 0); // F_GETFL
            final nonblock = io.Platform.isMacOS ? 0x4 : 0x800; // O_NONBLOCK
            if (flags < 0 || n.fcntl(parentEnd, 4, flags | nonblock) < 0) {
              throw _LaunchError(codeForErrno(n.errno));
            }
          }
          n.faDup2(actions, dupHigh(childEnd), i);
        } else if (spec == 'ignore') {
          n.faOpen(
            actions,
            i,
            '/dev/null'.toNativeUtf8(allocator: arena),
            i == 0 ? 0 : (i < 3 ? 1 : 2),
            0,
          );
        } else if (spec == 'inherit') {
          // The child keeps the parent's descriptor i.
          if (i >= 3) {
            n.faDup2(actions, dupHigh(i), i);
          } else if (io.Platform.isMacOS) {
            inheritNp(actions, i);
          }
        } else if (spec is int) {
          n.faDup2(actions, dupHigh(spec), i);
        } else {
          throw ArgumentError.value(spec, 'stdio[$i]');
        }
      }
      if (cwd != null) {
        final chdir = n.faChdir;
        if (chdir == null) {
          throw UnsupportedError(
            'child_process cwd needs posix_spawn_file_actions_addchdir_np',
          );
        }
        chdir(actions, cwd.toNativeUtf8(allocator: arena));
      }
      // Reset every signal disposition and the mask: the Dart VM ignores
      // SIGPIPE, and a child would otherwise inherit that.
      n.sigfillset(sigset);
      n.attrSigDefault(attr, sigset);
      n.sigemptyset(sigset);
      n.attrSigMask(attr, sigset);
      // macOS: POSIX_SPAWN_CLOEXEC_DEFAULT (0x4000), and
      // POSIX_SPAWN_START_SUSPENDED (0x0080) so the exit watch is in place
      // before the child can run and exit (see _ExitWatcher).
      // TELOSNEX DEVIATION: request POSIX_SPAWN_SETSID (0x0400) on macOS
      // for an opt-in embedding session. Linux does setsid in the helper's
      // child, so the pid returned to the caller is the group leader.
      final attrResult = n.attrFlags(
        attr,
        0x04 |
            0x08 |
            (io.Platform.isMacOS
                ? 0x4000 | 0x0080 | (embedding?.newSession == true ? 0x0400 : 0)
                : 0),
      );
      if (embedding != null && attrResult != 0) {
        throw _LaunchError(codeForErrno(attrResult));
      }

      final argv = arena<Pointer<Utf8>>(args.length + 2);
      argv[0] = ((options['argv0'] as String?) ?? command).toNativeUtf8(
        allocator: arena,
      );
      for (var i = 0; i < args.length; i++) {
        argv[i + 1] = args[i].toNativeUtf8(allocator: arena);
      }
      argv[args.length + 1] = nullptr;
      final entries = env.entries.toList();
      final envp = arena<Pointer<Utf8>>(entries.length + 1);
      for (var i = 0; i < entries.length; i++) {
        envp[i] = '${entries[i].key}=${entries[i].value}'.toNativeUtf8(
          allocator: arena,
        );
      }
      envp[entries.length] = nullptr;
      // posix_spawnp searches the PATH of the calling process; Node searches
      // the child's env PATH. Resolve against the child's PATH here.
      final file = _resolve(command, env['PATH']);
      final pid = arena<Int32>();
      var spawnFile = file;
      var spawnArgv = argv;
      var statusRead = -1, statusWrite = -1;
      // TELOSNEX DEVIATION: honor the embedding helperPath without changing
      // the cached default discovery or the helper-less paths for Node callers.
      final helper = embeddingHelper ?? _spawnHelper();
      if (helper == null && io.Platform.isLinux) {
        // Only the stdio slots reach the child, as in Node: the VM's own
        // descriptors are not all close-on-exec.
        try {
          _libc!.lookupFunction<
            Int32 Function(Pointer<Void>, Int32),
            int Function(Pointer<Void>, int)
          >('posix_spawn_file_actions_addclosefrom_np')(actions, specs.length);
        } on ArgumentError {
          // glibc < 2.34: explicitly close every other open descriptor.
          final fds = <int>[];
          try {
            for (final e in io.Directory('/proc/self/fd').listSync()) {
              final fd = int.tryParse(
                e.uri.pathSegments.lastWhere((s) => s.isNotEmpty),
              );
              if (fd != null && fd >= specs.length) fds.add(fd);
            }
          } on io.FileSystemException {
            throw _LaunchError(codeForErrno(24));
          }
          for (final fd in fds) {
            if (n.fcntl(fd, 1, 0) >= 0) n.faClose(actions, fd);
          }
        }
      }
      if (helper != null) {
        final st = arena<Int32>(2);
        final pipe2 = _libc!
            .lookupFunction<
              Int32 Function(Pointer<Int32>, Int32),
              int Function(Pointer<Int32>, int)
            >('pipe2');
        // O_CLOEXEC on both ends; only a >2 copy of the write end (F_DUPFD,
        // not close-on-exec) is inherited by the helper.
        if (pipe2(st, 0x80000) != 0) {
          throw _LaunchError(codeForErrno(n.errno));
        }
        statusRead = st[0];
        final dup = n.fcntl(st[1], 0, low);
        final dupErr = n.errno;
        n.close(st[1]);
        if (dup < 0) {
          n.close(statusRead);
          throw _LaunchError(codeForErrno(dupErr));
        }
        statusWrite = dup;
        final hargs = [
          helper,
          '$statusWrite:${specs.length}',
          // TELOSNEX DEVIATION: request setsid before exec. An older helper
          // sees the empty filename and fails instead of launching ungrouped.
          if (embedding?.newSession == true) ...['', '--setsid'],
          file,
          ...List.generate(args.length + 1, (i) => argv[i].toDartString()),
        ];
        spawnArgv = arena<Pointer<Utf8>>(hargs.length + 1);
        for (var i = 0; i < hargs.length; i++) {
          spawnArgv[i] = hargs[i].toNativeUtf8(allocator: arena);
        }
        spawnArgv[hargs.length] = nullptr;
        spawnFile = helper;
      }
      final rc = n.spawnp(
        pid,
        spawnFile.toNativeUtf8(allocator: arena),
        actions,
        attr,
        spawnArgv,
        envp,
      );
      if (statusWrite >= 0) n.close(statusWrite);
      if (rc != 0) {
        if (statusRead >= 0) n.close(statusRead);
        throw _LaunchError(codeForErrno(rc));
      }
      if (statusRead >= 0) {
        // The helper reports {pid, errno} once the command is exec'd.
        final msg = arena<Uint8>(8);
        int got;
        do {
          got = n.read(statusRead, msg, 8);
        } while (got < 0 && codeForErrno(n.errno) == 'EINTR');
        if (got != 8) {
          n.close(statusRead);
          throw _LaunchError('EIO');
        }
        final d = ByteData.sublistView(msg.asTypedList(8));
        final realPid = d.getInt32(0, Endian.host);
        final err = d.getInt32(4, Endian.host);
        if (err != 0) {
          n.close(statusRead);
          throw _LaunchError(codeForErrno(err));
        }
        return _Launched(realPid, List.of(parentEnds), statusFd: statusRead);
      }
      if (io.Platform.isMacOS) {
        // The child is suspended: watch it, then let it run.
        final kq = _ExitWatcher.watch(n, pid.value);
        n.kill(pid.value, signalNumber('SIGCONT'));
        return _Launched(pid.value, List.of(parentEnds), kq: kq);
      }
      return _Launched(pid.value, List.of(parentEnds));
    } finally {
      n.faDestroy(actions);
      n.attrDestroy(attr);
    }
  } on Object {
    for (final fd in parentEnds) {
      if (fd >= 0) n.close(fd);
    }
    rethrow;
  } finally {
    for (final end in childEnds) {
      n.close(end);
    }
    arena.releaseAll();
  }
}

String _resolve(String command, String? path) {
  if (command.contains('/') || path == null) return command;
  for (final dir in path.split(':')) {
    final candidate = '${dir.isEmpty ? '.' : dir}/$command';
    if (io.FileSystemEntity.isFileSync(candidate)) return candidate;
  }
  return command;
}

NodeError _spawnError(
  String syscall,
  String code,
  String command,
  List<String> args,
) {
  return NodeError(
    '$syscall $command $code',
    code: code,
    syscall: '$syscall $command',
    path: command,
  )..spawnargs = args;
}

/// Decoded `waitpid` status: (exit status, signal name).
(int?, String?) _decodeStatus(int status) {
  final signal = status & 0x7f;
  if (signal == 0) return ((status >> 8) & 0xff, null);
  return (null, signalName(signal) ?? '$signal');
}

// --- exit status --------------------------------------------------------------
//
// The Dart VM reaps children with waitpid(-1) while any dart:io Process is
// alive, and drops the status of a pid it did not start. On macOS the status
// is taken from kqueue (EVFILT_PROC, NOTE_EXITSTATUS), which sees the exit
// before anyone reaps. The child starts suspended and is resumed only after
// the kqueue watch is registered; otherwise a short child can exit, and be
// reaped by the VM, before the watch exists. On Linux a pidfd tells when the child exits, then
// waitpid reads the status; if the VM reaped it first the status is lost and
// the result fails closed (status null, error ECHILD).

typedef _KeventN =
    Int32 Function(
      Int32,
      Pointer<Uint8>,
      Int32,
      Pointer<Uint8>,
      Int32,
      Pointer<Int64>,
    );
typedef _KeventD =
    int Function(int, Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Int64>);
typedef _SyscallN = Long Function(Long, VarArgs<(Int32, Int32)>);
typedef _SyscallD = int Function(int, int, int);

/// Outcome of waiting: `exited` false means the wait timed out.
typedef _Exit = ({bool exited, int? status});

String? _helperPath;
bool _helperLooked = false;

/// The Linux spawn helper (tool/build_spawn_helper.dart), or null.
String? _spawnHelper() {
  if (!io.Platform.isLinux) return null;
  if (_helperLooked) return _helperPath;
  _helperLooked = true;
  final arch = process.arch;
  final candidates = <String>[];
  final env = io.Platform.environment['SRT_SPAWN_HELPER'];
  if (env != null) candidates.add(env);
  final cfg = io.Platform.packageConfig;
  if (cfg != null) {
    try {
      final cfgUri = cfg.startsWith('file:') ? Uri.parse(cfg) : Uri.file(cfg);
      final config =
          jsonDecode(io.File.fromUri(cfgUri).readAsStringSync()) as Map;
      for (final e in config['packages'] as List) {
        if ((e as Map)['name'] == 'sandbox_runtime') {
          final root = cfgUri.resolve(e['rootUri'] as String);
          candidates.add(
            '${root.toFilePath()}/vendor/spawn-helper/$arch/srt-spawn',
          );
        }
      }
    } on Object {
      // no package config helper
    }
  }
  for (final c in candidates) {
    if (io.File(c).existsSync()) return _helperPath = io.File(c).absolute.path;
  }
  return null;
}

class _ExitWatcher {
  _ExitWatcher(this._n, _Launched launched)
    : pid = launched.pid,
      _statusFd = launched.statusFd {
    if (io.Platform.isMacOS) {
      _fd = launched.kq;
    } else if (_statusFd < 0) {
      final syscall = _libc!.lookupFunction<_SyscallN, _SyscallD>('syscall');
      _fd = syscall(434, pid, 0); // pidfd_open
    }
  }

  final _Libc _n;
  final int pid;
  int _statusFd;
  int _fd = -1;
  _Exit? _done;

  static final _KeventD _kevent = _libc!.lookupFunction<_KeventN, _KeventD>(
    'kevent',
  );

  /// macOS: a kqueue that reports [pid]'s exit status, or -1 when [pid] is
  /// already gone from the process table (its status is then lost).
  static int watch(_Libc n, int pid) {
    final kq = _libc!.lookupFunction<Int32 Function(), int Function()>(
      'kqueue',
    )();
    if (kq < 0) return -1;
    final ev = calloc<Uint8>(32);
    try {
      _setKevent(ev, pid);
      if (_kevent(kq, ev, 1, nullptr, 0, nullptr) != 0) {
        n.close(kq);
        return -1;
      }
      return kq;
    } finally {
      calloc.free(ev);
    }
  }

  static void _setKevent(Pointer<Uint8> ev, int pid) {
    final d = ByteData.sublistView(ev.asTypedList(32));
    d.setUint64(0, pid, Endian.host);
    d.setInt16(8, -5, Endian.host); // EVFILT_PROC
    d.setUint16(10, 0x1 | 0x10, Endian.host); // EV_ADD | EV_ONESHOT
    d.setUint32(12, 0x80000000 | 0x04000000, Endian.host); // EXIT|EXITSTATUS
  }

  /// A descriptor that becomes readable when the child exits, or -1.
  int get pollFd {
    if (_done != null) return -1;
    if (io.Platform.isMacOS) return _fd;
    if (_statusFd >= 0) return _statusFd;
    return _fd;
  }

  /// Wait up to [timeoutMs] (-1: forever) for the child to exit.
  _Exit wait(int timeoutMs) {
    final done = _done;
    if (done != null) return done;
    if (io.Platform.isMacOS) {
      if (_fd < 0) return _finish(_reap());
      final ev = calloc<Uint8>(32);
      final ts = calloc<Int64>(2);
      try {
        ts[0] = timeoutMs ~/ 1000;
        ts[1] = (timeoutMs % 1000) * 1000000;
        int got;
        do {
          got = _kevent(_fd, nullptr, 0, ev, 1, timeoutMs < 0 ? nullptr : ts);
        } while (got < 0 && codeForErrno(_n.errno) == 'EINTR');
        if (got == 0) return (exited: false, status: null);
        final status = ByteData.sublistView(
          ev.asTypedList(32),
        ).getInt64(16, Endian.host);
        _reap();
        return _finish(status);
      } finally {
        calloc.free(ev);
        calloc.free(ts);
      }
    }
    if (_statusFd >= 0) return _waitHelper(timeoutMs);
    if (_fd >= 0) {
      final pfd = calloc<Int32>(2);
      try {
        pfd[0] = _fd;
        pfd[1] = _pollIn;
        int ready;
        do {
          ready = _n.poll(pfd, 1, timeoutMs);
        } while (ready < 0 && codeForErrno(_n.errno) == 'EINTR');
        if (ready == 0) return (exited: false, status: null);
      } finally {
        calloc.free(pfd);
      }
    }
    return _finish(_reap(blocking: _fd < 0));
  }

  _Exit _waitHelper(int timeoutMs) {
    final pfd = calloc<Int32>(2);
    final buf = calloc<Uint8>(4);
    try {
      pfd[0] = _statusFd;
      pfd[1] = _pollIn;
      int ready;
      do {
        ready = _n.poll(pfd, 1, timeoutMs);
      } while (ready < 0 && codeForErrno(_n.errno) == 'EINTR');
      if (ready == 0) return (exited: false, status: null);
      int got;
      do {
        got = _n.read(_statusFd, buf, 4);
      } while (got < 0 && codeForErrno(_n.errno) == 'EINTR');
      final status = got == 4
          ? ByteData.sublistView(buf.asTypedList(4)).getInt32(0, Endian.host)
          : null;
      _n.close(_statusFd);
      _statusFd = -1;
      return _done = (exited: true, status: status);
    } finally {
      calloc.free(pfd);
      calloc.free(buf);
    }
  }

  int? _reap({bool blocking = false}) {
    final status = calloc<Int32>();
    try {
      int r;
      do {
        r = _n.waitpid(pid, status, blocking ? 0 : _wnohang);
      } while (r < 0 && codeForErrno(_n.errno) == 'EINTR');
      return r == pid ? status.value : null;
    } finally {
      calloc.free(status);
    }
  }

  _Exit _finish(int? status) {
    if (_fd >= 0) _n.close(_fd);
    _fd = -1;
    return _done = (exited: true, status: status);
  }
}

// --- spawnSync -----------------------------------------------------------------

class SpawnSyncResult {
  SpawnSyncResult({
    required this.pid,
    required this.output,
    required this.stdout,
    required this.stderr,
    required this.status,
    this.signal,
    this.error,
  });
  final int pid;
  final List<Object?> output;

  /// A String with `encoding`, otherwise a [Buffer]; null when not piped.
  final Object? stdout;
  final Object? stderr;
  final int? status;
  final String? signal;
  final Object? error;
}

Object? _decodeOutput(List<int>? bytes, Object? encoding) {
  if (bytes == null) return null;
  if (encoding == null || encoding == 'buffer') {
    return Buffer.wrap(Uint8List.fromList(bytes));
  }
  return Buffer.wrap(Uint8List.fromList(bytes)).toString(encoding as String);
}

/// Node's `spawnSync(command, args, options)`. Options: `cwd`, `env`,
/// `input` (String or bytes, written to a piped stdin), `stdio`, `timeout`
/// (ms), `killSignal`, `encoding`, `maxBuffer`, `argv0`. A launch failure
/// or timeout is reported in `error`, never thrown. A variable so a test
/// can replace it.
SpawnSyncResult Function(
  String command, [
  List<String> args,
  Map<String, Object?> options,
])
spawnSync = _spawnSync;

SpawnSyncResult _spawnSync(
  String command, [
  List<String> args = const [],
  Map<String, Object?> options = const {},
]) {
  final native = _native;
  if (native == null) return _spawnSyncDartIo(command, args, options);
  final encoding = options['encoding'];
  final timeout = options['timeout'] as int?;
  final killSignal = signalNumber(options['killSignal'] ?? 'SIGTERM');
  final maxBuffer = (options['maxBuffer'] as int?) ?? 1024 * 1024;
  final input = options['input'];
  final inputBytes = input == null
      ? const <int>[]
      : input is List<int>
      ? input
      : utf8.encode(input.toString());

  _Launched launched;
  try {
    launched = _launch(native, command, args, options);
  } on _LaunchError catch (error) {
    return SpawnSyncResult(
      pid: 0,
      output: [null, null, null],
      stdout: null,
      stderr: null,
      status: null,
      error: _spawnError('spawnSync', error.code, command, args),
    );
  }

  final watcher = _ExitWatcher(native, launched);
  final fds = launched.fds;
  final outputs = <List<int>?>[
    null,
    for (var i = 1; i < fds.length; i++) fds[i] >= 0 ? <int>[] : null,
  ];
  var inputOffset = 0;
  if (fds[0] >= 0 && inputBytes.isEmpty) {
    native.close(fds[0]);
    fds[0] = -1;
  }
  final deadline = timeout != null && timeout > 0
      ? DateTime.now().add(Duration(milliseconds: timeout))
      : null;
  NodeError? error;
  var killed = false;
  final pollfds = calloc<Int32>(fds.length * 2);
  final chunk = calloc<Uint8>(65536);
  try {
    while (fds.any((fd) => fd >= 0)) {
      final active = <int>[];
      for (var i = 0; i < fds.length; i++) {
        if (fds[i] < 0) continue;
        pollfds[active.length * 2] = fds[i];
        // events (short) then revents (short) in the second int.
        pollfds[active.length * 2 + 1] = i == 0 ? _pollOut : _pollIn;
        active.add(i);
      }
      var wait = -1;
      if (deadline != null && !killed) {
        wait = deadline.difference(DateTime.now()).inMilliseconds;
        if (wait < 0) wait = 0;
      }
      final ready = native.poll(pollfds, active.length, wait);
      if (ready < 0) {
        if (codeForErrno(native.errno) == 'EINTR') continue;
        break;
      }
      if (ready == 0) {
        if (deadline != null && !killed) {
          native.kill(launched.pid, killSignal);
          killed = true;
          error = _spawnError('spawnSync', 'ETIMEDOUT', command, args);
        }
        continue;
      }
      for (var k = 0; k < active.length; k++) {
        final i = active[k];
        final revents = (pollfds[k * 2 + 1] >> 16) & 0xffff;
        if (revents == 0) continue;
        if (i == 0) {
          if (revents & (_pollErr | _pollHup) != 0) {
            native.close(fds[0]);
            fds[0] = -1;
            continue;
          }
          // POLLOUT guarantees room for PIPE_BUF (>= 512) bytes.
          final n = (inputBytes.length - inputOffset).clamp(0, 512);
          chunk.asTypedList(n).setRange(0, n, inputBytes, inputOffset);
          final written = native.write(fds[0], chunk, n);
          if (written > 0) inputOffset += written;
          if (written < 0 || inputOffset >= inputBytes.length) {
            native.close(fds[0]);
            fds[0] = -1;
          }
          continue;
        }
        final count = native.read(fds[i], chunk, 65536);
        if (count <= 0) {
          if (count < 0 && codeForErrno(native.errno) == 'EINTR') continue;
          native.close(fds[i]);
          fds[i] = -1;
          continue;
        }
        outputs[i]!.addAll(chunk.asTypedList(count));
        if (outputs[i]!.length > maxBuffer && !killed) {
          native.kill(launched.pid, killSignal);
          killed = true;
          error = _spawnError('spawnSync', 'ENOBUFS', command, args);
        }
      }
    }
  } finally {
    calloc.free(pollfds);
    calloc.free(chunk);
  }
  var remaining = -1;
  if (deadline != null && !killed) {
    remaining = deadline.difference(DateTime.now()).inMilliseconds;
    if (remaining < 0) remaining = 0;
  }
  var exit = watcher.wait(remaining);
  if (!exit.exited) {
    native.kill(launched.pid, killSignal);
    error = _spawnError('spawnSync', 'ETIMEDOUT', command, args);
    exit = watcher.wait(-1);
  }
  final stdout = _decodeOutput(outputs[1], encoding);
  final stderr = _decodeOutput(outputs[2], encoding);
  final raw = exit.status;
  final (code, signal) = raw == null ? (null, null) : _decodeStatus(raw);
  return SpawnSyncResult(
    pid: launched.pid,
    output: [
      null,
      stdout,
      stderr,
      for (var i = 3; i < outputs.length; i++)
        _decodeOutput(outputs[i], encoding),
    ],
    stdout: stdout,
    stderr: stderr,
    status: code,
    signal: signal,
    error:
        error ??
        (raw == null
            ? _spawnError('spawnSync', 'ECHILD', command, args)
            : null),
  );
}

SpawnSyncResult _spawnSyncDartIo(
  String command,
  List<String> args,
  Map<String, Object?> options,
) {
  if (options['timeout'] != null || options['input'] != null) {
    throw UnsupportedError(
      'spawnSync timeout/input need posix_spawn; not available on Windows',
    );
  }
  try {
    final result = io.Process.runSync(
      command,
      args,
      workingDirectory: options['cwd'] as String?,
      environment: options['env'] == null ? null : _envFor(options),
      includeParentEnvironment: options['env'] == null,
      stdoutEncoding: null,
      stderrEncoding: null,
    );
    final stdout = _decodeOutput(
      result.stdout as List<int>,
      options['encoding'],
    );
    final stderr = _decodeOutput(
      result.stderr as List<int>,
      options['encoding'],
    );
    return SpawnSyncResult(
      pid: result.pid,
      output: [null, stdout, stderr],
      stdout: stdout,
      stderr: stderr,
      status: result.exitCode,
    );
  } on io.ProcessException catch (e) {
    final code = e.errorCode == 2 ? 'ENOENT' : codeForErrno(e.errorCode);
    return SpawnSyncResult(
      pid: 0,
      output: [null, null, null],
      stdout: null,
      stderr: null,
      status: null,
      error: _spawnError('spawnSync', code, command, args),
    );
  }
}

/// The writable end of a child's piped stdin: Node's `write` and `end`.
/// Writes go straight to the pipe and block while it is full (dart:io cannot
/// open a pipe descriptor for asynchronous writing).
class ChildStdin {
  ChildStdin._(this._native, this._fd);
  final _Libc _native;
  int _fd;

  bool write(Object data) {
    if (_fd < 0) throw StateError('write after end');
    final bytes = data is List<int> ? data : utf8.encode(data.toString());
    final buffer = calloc<Uint8>(bytes.isEmpty ? 1 : bytes.length);
    try {
      buffer.asTypedList(bytes.length).setAll(0, bytes);
      var offset = 0;
      while (offset < bytes.length) {
        final n = _native.write(_fd, buffer + offset, bytes.length - offset);
        if (n < 0) {
          if (codeForErrno(_native.errno) == 'EINTR') continue;
          throw NodeError('write EPIPE', code: 'EPIPE', syscall: 'write');
        }
        offset += n;
      }
    } finally {
      calloc.free(buffer);
    }
    return true;
  }

  void end([Object? data]) {
    if (data != null) write(data);
    if (_fd >= 0) _native.close(_fd);
    _fd = -1;
  }

  void close() => end();
}

// TELOSNEX DEVIATION: adapt an embedding-only nonblocking pipe to an
// IOSink. This leaves Node's synchronous ChildStdin.write/end unchanged.
io.IOSink embeddingStdin(ChildStdin pipe) =>
    io.IOSink(_EmbeddingStdinConsumer(pipe));

class _EmbeddingStdinConsumer implements StreamConsumer<List<int>> {
  _EmbeddingStdinConsumer(this._pipe);
  final ChildStdin _pipe;

  @override
  Future<void> addStream(Stream<List<int>> stream) async {
    try {
      await for (final bytes in stream) {
        if (bytes.isEmpty) continue;
        final buf = calloc<Uint8>(bytes.length);
        try {
          buf.asTypedList(bytes.length).setAll(0, bytes);
          var offset = 0;
          while (offset < bytes.length) {
            final fd = _pipe._fd;
            if (fd < 0) throw StateError('Child stdin is closed');
            final written = _pipe._native.write(
              fd,
              buf + offset,
              bytes.length - offset,
            );
            if (written > 0) {
              offset += written;
            } else {
              final code = codeForErrno(_pipe._native.errno);
              if (code == 'EINTR') continue;
              if (code != 'EAGAIN') {
                throw NodeError('write $code', code: code, syscall: 'write');
              }
              await Future<void>.delayed(const Duration(milliseconds: 10));
            }
          }
        } finally {
          calloc.free(buf);
        }
      }
    } on Object {
      _pipe.end();
      rethrow;
    }
  }

  @override
  Future<void> close() async => _pipe.end();
}

/// The parent end of a 'pipe' stdio slot beyond 2: a socketpair end that is
/// a [net.NodeSocket] (a Duplex) and a [ChildStdin] (`write`, `end`).
class _ExtraStdio extends net.NodeSocket implements ChildStdin {
  _ExtraStdio._(this._native, int fd) : _fd = fd, super(fd: fd);
  @override
  final _Libc _native;
  @override
  int _fd;

  @override
  void close() => end();
}

// --- spawn ------------------------------------------------------------------------

/// Node's `ChildProcess`: an EventEmitter with 'error', 'spawn', 'exit'
/// (code, signal) and 'close' (code, signal) events. `pid` is null when the
/// launch failed; the 'error' event then follows asynchronously, as in Node.
class ChildProcess extends EventEmitter {
  ChildProcess._();

  int? pid;
  int? exitCode;
  String? signalCode;
  bool killed = false;
  ChildStdin? stdin;
  Stream<List<int>>? stdout;
  Stream<List<int>>? stderr;

  /// Node's `child.stdio`: stdin, stdout, stderr, then one entry per extra
  /// spawn stdio slot. Null where the slot is not 'pipe'; a [ChildStdin] for
  /// 'pipe' slots beyond 2, which is also a [net.NodeSocket].
  List<Object?> stdio = [null, null, null];
  io.Process? _dartIo;

  /// Node's `child.kill(signal)`: true when the signal was delivered.
  bool kill([Object signal = 'SIGTERM']) {
    final p = pid;
    if (p == null || exitCode != null || signalCode != null) return false;
    final native = _native;
    bool sent;
    if (native == null) {
      sent = _dartIo?.kill() ?? false;
    } else {
      sent = native.kill(p, signalNumber(signal)) == 0;
    }
    if (sent) killed = true;
    return sent;
  }

  void _exited(int? code, String? signal, List<Future<void>> streams) {
    exitCode = code;
    signalCode = signal;
    emit('exit', code, signal);
    unawaited(Future.wait(streams).then((_) => emit('close', code, signal)));
  }
}

/// Node's `spawn(command, args, options)`, with `cwd`, `env`, `stdio`.
ChildProcess spawn(
  String command, [
  List<String> args = const [],
  Map<String, Object?> options = const {},
]) => _spawn(command, args, options);

// TELOSNEX DEVIATION: the public embedding API uses the same implementation
// and wait watcher as Node spawn, with opt-in isolation/IO settings only.
ChildProcess spawnForEmbedding(
  String command,
  List<String> args,
  Map<String, Object?> options, {
  required bool newSession,
  required String? helperPath,
}) => _spawn(command, args, options, (
  newSession: newSession,
  helperPath: helperPath,
));

ChildProcess _spawn(
  String command,
  List<String> args,
  Map<String, Object?> options, [
  _EmbeddingSpawn? embedding,
]) {
  final child = ChildProcess._();
  final native = _native;
  if (native == null) {
    _spawnDartIo(child, command, args, options);
    return child;
  }
  _Launched launched;
  try {
    // TELOSNEX DEVIATION: only spawnForEmbedding supplies embedding settings.
    launched = _launch(native, command, args, options, embedding);
  } on _LaunchError catch (error) {
    final err = _spawnError('spawn', error.code, command, args);
    Timer.run(() {
      child.emit('error', err);
      child.emit('close', -2, null);
    });
    return child;
  }
  child.pid = launched.pid;
  final streams = <Future<void>>[];
  final fds = launched.fds;
  if (fds[0] >= 0) child.stdin = ChildStdin._(native, fds[0]);
  Stream<List<int>>? reader(int fd) {
    if (fd < 0) return null;
    final controller = StreamController<List<int>>.broadcast();
    final done = Completer<void>();
    streams.add(done.future);
    // TELOSNEX DEVIATION: read the pipe on the shared helper isolate, not
    // with File('/dev/fd/N').openRead(). openRead does blocking reads on the
    // dart:io thread pool, which DNS lookups and file I/O also use. Each
    // running child held one pool thread per output pipe until it wrote or
    // exited, so enough children starved the pool and stalled the app.
    _ExitReactor.instance.read(fd, controller.add, (errno) {
      native.close(fd);
      if (errno != null) {
        controller.addError(
          io.FileSystemException(
            'read failed',
            '/dev/fd/$fd',
            io.OSError('', errno),
          ),
        );
      }
      controller.close();
      done.complete();
    });
    return controller.stream;
  }

  child.stdout = reader(fds[1]);
  child.stderr = reader(fds[2]);
  child.stdio = [child.stdin, child.stdout, child.stderr];
  for (var i = 3; i < fds.length; i++) {
    if (fds[i] < 0) {
      child.stdio.add(null);
      continue;
    }
    final socket = _ExtraStdio._(native, fds[i]);
    final done = Completer<void>();
    streams.add(done.future);
    socket.on('close', (Object? _) {
      if (!done.isCompleted) done.complete();
    });
    child.stdio.add(socket);
  }
  Timer.run(() => child.emit('spawn'));
  final watcher = _ExitWatcher(native, launched);
  void exited(_Exit exit) {
    final raw = exit.status;
    if (raw == null) {
      child.emit('error', _spawnError('spawn', 'ECHILD', command, args));
    }
    final (code, signal) = raw == null ? (null, null) : _decodeStatus(raw);
    child._exited(code, signal, streams);
  }

  // TELOSNEX DEVIATION: wait for exit on a shared helper isolate, not with a
  // 10 ms timer per child. A timer per child costs a syscall per child every
  // 10 ms on the caller's isolate, which is the UI isolate of an app.
  _ExitReactor.instance.watch(watcher, exited);
  return child;
}

/// Reports child exits and child output to the spawning isolate.
///
/// A helper isolate blocks in `poll` on each child's exit descriptor: the
/// kqueue on macOS, the pidfd or helper status pipe on Linux. When one is
/// ready, the spawning isolate reads the status with [_ExitWatcher.wait].
/// A child without such a descriptor, or any child after the helper fails,
/// is checked with a timer every 10 ms.
///
/// The same helper polls each child's stdout and stderr pipe, reads it when
/// it is readable, and sends the bytes to the spawning isolate. After the
/// helper fails, a 10 ms timer on the spawning isolate polls the pipes.
/// No dart:io thread pool thread waits on a child.
///
/// The helper runs only while a child or one of its pipes is open: an
/// isolate blocked in native code keeps the Dart VM from exiting. While a
/// child runs, the spawning isolate stays alive, as a running child keeps
/// Node alive.
final class _ExitReactor {
  _ExitReactor._();

  static final instance = _ExitReactor._();

  final _pending = <int, _PendingExit>{};
  final _readers = <int, _PendingRead>{};
  _ExitHelper? _helper;

  _ExitHelper? _startHelper() =>
      _helper ??= _ExitHelper.start(_onReady, _onData, _onEnd, _onHelperFailed);

  void watch(_ExitWatcher watcher, void Function(_Exit) exited) {
    final fd = watcher.pollFd;
    if (fd < 0) {
      _poll(watcher, exited);
      return;
    }
    final helper = _startHelper();
    if (helper == null) {
      _poll(watcher, exited);
      return;
    }
    _pending[fd] = _PendingExit(watcher, exited);
    helper.add(fd);
  }

  /// Reads [fd] until end of file. [data] gets each chunk; [done] gets null
  /// at end of file, or the errno of a failed read. The caller closes [fd]
  /// in [done].
  void read(
    int fd,
    void Function(Uint8List) data,
    void Function(int? errno) done,
  ) {
    final reader = _PendingRead(data, done);
    final helper = _startHelper();
    if (helper == null) {
      _pollRead(fd, reader);
      return;
    }
    _readers[fd] = reader;
    helper.addReader(fd);
  }

  void _onData(int fd, Uint8List bytes) => _readers[fd]?.data(bytes);

  void _onEnd(int fd, int? errno) {
    final reader = _readers.remove(fd);
    if (reader == null) return;
    reader.done(errno);
    _stopIfIdle();
  }

  void _stopIfIdle() {
    if (_pending.isEmpty && _readers.isEmpty) _stop();
  }

  void _onReady(int fd) {
    final pending = _pending.remove(fd);
    if (pending == null) return;
    final exit = pending.watcher.wait(0);
    if (exit.exited) {
      pending.exited(exit);
    } else {
      // Ready without an exit status: check again with a timer.
      _poll(pending.watcher, pending.exited);
    }
    _stopIfIdle();
  }

  void _onHelperFailed() {
    final pending = List.of(_pending.values);
    final readers = Map.of(_readers);
    _pending.clear();
    _readers.clear();
    _stop();
    for (final entry in pending) {
      _poll(entry.watcher, entry.exited);
    }
    readers.forEach(_pollRead);
  }

  void _stop() {
    _helper?.stop();
    _helper = null;
  }

  static void _poll(_ExitWatcher watcher, void Function(_Exit) exited) {
    Timer.periodic(const Duration(milliseconds: 10), (timer) {
      final exit = watcher.wait(0);
      if (!exit.exited) return;
      timer.cancel();
      exited(exit);
    });
  }

  /// Fallback reader: polls [fd] every 10 ms on the spawning isolate and
  /// reads only when it is readable, so no read blocks.
  static void _pollRead(int fd, _PendingRead reader) {
    final n = _native!;
    final buf = calloc<Uint8>(_kReadChunk);
    final pfd = calloc<Int32>(2);
    void finish(int? errno) {
      calloc.free(buf);
      calloc.free(pfd);
      reader.done(errno);
    }

    Timer.periodic(const Duration(milliseconds: 10), (timer) {
      while (true) {
        final result = _readIfReady(n, fd, pfd, buf);
        if (result == null) return;
        if (result is Uint8List) {
          reader.data(result);
          continue;
        }
        timer.cancel();
        finish(result == 0 ? null : result as int);
        return;
      }
    });
  }
}

final class _PendingRead {
  _PendingRead(this.data, this.done);

  final void Function(Uint8List) data;
  final void Function(int? errno) done;
}

/// Bytes read from a child's pipe in one `read`.
const _kReadChunk = 65536;

/// One nonblocking read of [fd]: null when it is not readable yet, the bytes
/// read, 0 at end of file, or the errno of a failed read. [pfd] holds one
/// `struct pollfd`; [buf] holds [_kReadChunk] bytes.
Object? _readIfReady(_Libc n, int fd, Pointer<Int32> pfd, Pointer<Uint8> buf) {
  pfd[0] = fd;
  pfd[1] = _pollIn;
  final ready = n.poll(pfd, 1, 0);
  if (ready < 0) {
    final code = codeForErrno(n.errno);
    return code == 'EINTR' || code == 'EAGAIN' ? null : n.errno;
  }
  if (ready == 0) return null;
  final got = n.read(fd, buf, _kReadChunk);
  if (got > 0) return Uint8List.fromList(buf.asTypedList(got));
  if (got == 0) return 0;
  final code = codeForErrno(n.errno);
  return code == 'EINTR' || code == 'EAGAIN' ? null : n.errno;
}

final class _PendingExit {
  _PendingExit(this.watcher, this.exited);

  final _ExitWatcher watcher;
  final void Function(_Exit) exited;
}

/// The spawning isolate's handle to the helper isolate of [_ExitReactor].
///
/// Requests go to the helper as 8-byte writes to a pipe (a kind, then a
/// descriptor), which wake its `poll`; [_kStopHelper] stops it. A write of
/// at most PIPE_BUF bytes is atomic. For an exit descriptor, the helper
/// sends back the descriptor when it becomes ready, then forgets it. For an
/// output pipe, it sends each chunk it reads, then the end, then forgets
/// it. Either way the spawning isolate closes the descriptor.
final class _ExitHelper {
  _ExitHelper._(this._port, this._wakeWrite);

  final RawReceivePort _port;
  final int _wakeWrite;
  var _stopped = false;

  static _ExitHelper? start(
    void Function(int fd) onReady,
    void Function(int fd, Uint8List bytes) onData,
    void Function(int fd, int? errno) onEnd,
    void Function() onFailed,
  ) {
    final n = _native!;
    final ends = calloc<Int32>(2);
    try {
      if (n.pipe(ends) != 0) return null;
      final wakeRead = ends[0];
      final wakeWrite = ends[1];
      late final _ExitHelper helper;
      final port = RawReceivePort((Object? message) {
        if (helper._stopped) return;
        if (message is int) {
          onReady(message);
        } else if (message is List && message.length == 3) {
          // [kind, fd, payload] from the helper. The VM's error message for
          // onError is a 2-element list, so the length tells them apart.
          final fd = message[1] as int;
          if (message[0] == _kReplyData) {
            onData(
              fd,
              (message[2] as TransferableTypedData).materialize().asUint8List(),
            );
          } else {
            final errno = message[2] as int;
            onEnd(fd, errno == 0 ? null : errno);
          }
        } else {
          // An error list, or null when the helper isolate exits.
          helper.stop();
          onFailed();
        }
      }, 'sandbox_runtime child exit');
      helper = _ExitHelper._(port, wakeWrite);
      Isolate.spawn(
        _exitHelperMain,
        _ExitHelperStart(port.sendPort, wakeRead),
        onError: port.sendPort,
        onExit: port.sendPort,
        debugName: 'sandbox_runtime child exit',
        errorsAreFatal: true,
      ).then<void>(
        (_) {},
        onError: (Object _) {
          if (helper._stopped) return;
          helper.stop();
          onFailed();
        },
      );
      return helper;
    } finally {
      calloc.free(ends);
    }
  }

  void add(int fd) => _send(_kWatchExit, fd);

  void addReader(int fd) => _send(_kWatchRead, fd);

  void stop() {
    if (_stopped) return;
    _stopped = true;
    _send(_kStopHelper, -1);
    _native!.close(_wakeWrite);
    _port.close();
  }

  void _send(int kind, int fd) {
    final n = _native!;
    final buf = calloc<Uint8>(8);
    try {
      ByteData.sublistView(buf.asTypedList(8))
        ..setInt32(0, kind, Endian.host)
        ..setInt32(4, fd, Endian.host);
      int wrote;
      do {
        wrote = n.write(_wakeWrite, buf, 8);
      } while (wrote < 0 && codeForErrno(n.errno) == 'EINTR');
    } finally {
      calloc.free(buf);
    }
  }
}

/// Helper requests: watch an exit descriptor, read an output pipe, stop.
const _kWatchExit = 0;
const _kWatchRead = 1;
const _kStopHelper = 2;

/// Helper replies for an output pipe: a chunk, or the end (errno, 0 = EOF).
const _kReplyData = 0;
const _kReplyEnd = 1;

final class _ExitHelperStart {
  const _ExitHelperStart(this.port, this.wakeRead);

  final SendPort port;
  final int wakeRead;
}

/// How long the helper blocks in one `poll`. The helper returns to Dart
/// between calls, so it can be killed when the VM shuts down.
const _kExitHelperPollMs = 500;

void _exitHelperMain(_ExitHelperStart start) {
  final n = _native!;
  final wakeRead = start.wakeRead;
  // Exit descriptors, then output pipes, in poll order after the wake pipe.
  final exits = <int>[];
  final reads = <int>[];
  final wake = calloc<Uint8>(256);
  final data = calloc<Uint8>(_kReadChunk);
  var capacity = 16;
  var pfd = calloc<Int32>(2 * capacity);
  try {
    while (true) {
      final count = exits.length + reads.length + 1;
      if (count > capacity) {
        calloc.free(pfd);
        while (capacity < count) {
          capacity *= 2;
        }
        pfd = calloc<Int32>(2 * capacity);
      }
      // struct pollfd: int fd; short events; short revents.
      pfd[0] = wakeRead;
      pfd[1] = _pollIn;
      for (var i = 0; i < exits.length; i++) {
        pfd[2 * i + 2] = exits[i];
        pfd[2 * i + 3] = _pollIn;
      }
      final readBase = exits.length + 1;
      for (var i = 0; i < reads.length; i++) {
        pfd[2 * (readBase + i)] = reads[i];
        pfd[2 * (readBase + i) + 1] = _pollIn;
      }
      final ready = n.poll(pfd, count, _kExitHelperPollMs);
      if (ready < 0) {
        if (codeForErrno(n.errno) == 'EINTR') continue;
        throw StateError('poll failed: errno ${n.errno}');
      }
      if (ready == 0) continue;
      // Output first: a pipe is read before the exit is reported, which
      // keeps the order of the per-child dart:io reader.
      for (var i = reads.length - 1; i >= 0; i--) {
        if ((pfd[2 * (readBase + i) + 1] >> 16) & 0xffff == 0) continue;
        final fd = reads[i];
        final got = n.read(fd, data, _kReadChunk);
        if (got > 0) {
          start.port.send(<Object>[
            _kReplyData,
            fd,
            TransferableTypedData.fromList([
              Uint8List.fromList(data.asTypedList(got)),
            ]),
          ]);
          continue;
        }
        if (got < 0) {
          final code = codeForErrno(n.errno);
          if (code == 'EINTR' || code == 'EAGAIN') continue;
        }
        reads.removeAt(i);
        start.port.send(<Object>[_kReplyEnd, fd, got == 0 ? 0 : n.errno]);
      }
      for (var i = exits.length - 1; i >= 0; i--) {
        if ((pfd[2 * i + 3] >> 16) & 0xffff == 0) continue;
        start.port.send(exits.removeAt(i));
      }
      if ((pfd[1] >> 16) & 0xffff == 0) continue;
      final got = n.read(wakeRead, wake, 256);
      if (got < 0 && codeForErrno(n.errno) == 'EINTR') continue;
      // 0: the spawning isolate closed the pipe.
      if (got <= 0) return;
      // The wake pipe carries only 8-byte writes, and a pipe read returns
      // whole writes when the buffer holds whole writes.
      final values = ByteData.sublistView(wake.asTypedList(got));
      for (var offset = 0; offset + 8 <= got; offset += 8) {
        final kind = values.getInt32(offset, Endian.host);
        final fd = values.getInt32(offset + 4, Endian.host);
        if (kind == _kStopHelper) return;
        (kind == _kWatchRead ? reads : exits).add(fd);
      }
    }
  } finally {
    n.close(wakeRead);
    calloc.free(wake);
    calloc.free(data);
    calloc.free(pfd);
  }
}

void _spawnDartIo(
  ChildProcess child,
  String command,
  List<String> args,
  Map<String, Object?> options,
) {
  final specs = _stdioSpecs(options['stdio']);
  unawaited(() async {
    io.Process p;
    try {
      p = await io.Process.start(
        command,
        args,
        workingDirectory: options['cwd'] as String?,
        environment: options['env'] == null ? null : _envFor(options),
        includeParentEnvironment: options['env'] == null,
        mode: specs.every((s) => s == 'inherit')
            ? io.ProcessStartMode.inheritStdio
            : io.ProcessStartMode.normal,
      );
    } on io.ProcessException catch (e) {
      child.emit(
        'error',
        _spawnError(
          'spawn',
          e.errorCode == 2 ? 'ENOENT' : 'UNKNOWN',
          command,
          args,
        ),
      );
      return;
    }
    child._dartIo = p;
    child.pid = p.pid;
    child.emit('spawn');
    final code = await p.exitCode;
    child._exited(code, null, const []);
  }());
}

// --- execSync / exec --------------------------------------------------------------

/// Synchronously run a command and return stdout, matching the used part of
/// Node's `execSync` (`encoding: 'utf8'`, failures reported by throwing).
String execSync(String command, List<String> arguments, {Duration? timeout}) {
  final result = spawnSync(command, arguments, {
    'encoding': 'utf8',
    'stdio': ['ignore', 'pipe', 'pipe'],
    if (timeout != null) 'timeout': timeout.inMilliseconds,
  });
  final error = result.error;
  if (error != null) throw error;
  if (result.status != 0) {
    throw NodeError(
      'Command failed: $command ${arguments.join(' ')}\n${result.stderr}',
      code: 'ERR_CHILD_PROCESS',
    )..status = result.status;
  }
  return result.stdout as String;
}

/// Node's `execFileSync(file, args, options)`: runs [file] without a shell,
/// returns stdout (a String with `encoding`, else a [Buffer]); throws on
/// launch failure or non-zero exit with `status`, `stdout`, `stderr` set.
/// Options are those of [spawnSync]; stderr is piped unless `stdio` is given.
Object? execFileSync(
  String file, [
  List<String> args = const [],
  Map<String, Object?> options = const {},
]) {
  final result = spawnSync(file, args, {
    'stdio': ['pipe', 'pipe', 'pipe'],
    ...options,
  });
  final error = result.error;
  if (error != null) {
    if (error is NodeError) {
      error.status = result.status;
    }
    throw error;
  }
  if (result.status != 0 || result.signal != null) {
    final err = NodeError(
      'Command failed: ${[file, ...args].join(' ')}'
      '${result.stderr == null ? '' : '\n${result.stderr}'}',
      code: 'ERR_CHILD_PROCESS',
    )..status = result.status;
    throw err;
  }
  return result.stdout;
}

/// Asynchronously run a command and return stdout, or null on an exec error.
/// This is the callback-error behavior needed by Node's `exec` call site.
Future<String?> exec(
  String command,
  List<String> arguments, {
  required Duration timeout,
}) {
  final completer = Completer<String?>();
  final child = spawn(command, arguments, {
    'stdio': ['ignore', 'pipe', 'ignore'],
  });
  final out = <int>[];
  child.stdout?.listen(out.addAll);
  final timer = Timer(timeout, () => child.kill('SIGTERM'));
  child.on('error', (Object _) {
    timer.cancel();
    if (!completer.isCompleted) completer.complete(null);
  });
  child.on('close', (int? code, String? signal) {
    timer.cancel();
    if (!completer.isCompleted) {
      completer.complete(
        code == 0 ? utf8.decode(out, allowMalformed: true) : null,
      );
    }
  });
  return completer.future;
}

/// Former name of [ChildProcess], kept for callers not yet updated.
typedef NodeChildProcess = ChildProcess;
