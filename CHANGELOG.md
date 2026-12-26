## 1.1.2

- Linux: `srt-spawn` closes its copies of the command's stdio pipes after the
  command starts. It held them until the command exited, so a command that
  closed stdout did not cause EOF, and a write to a command that closed stdin
  did not fail with `EPIPE`.

## 1.1.1

Based on upstream main after v0.0.84 (`47408b1`).

- `srt-proxy --basic-credential-class <name...>` (upstream #926). The proxy
  sends credentials of these classes as `Authorization: Basic <value>`. The
  value must be the base64 of `user:password`.

## 1.1.0

Based on upstream v0.0.84 (`49abe53`).

- `srt-proxy --parent-proxy <url>` and `--parent-proxy-token-file <path>`
  (upstream #916). Every allowed TLS-terminated request goes through a
  CONNECT tunnel to the parent proxy, with no direct fallback.
- The Node shims now follow Node in more places:
  - The HTTP server aborts a pending request when the client ends its side.
  - A response with no length fails when its socket fails.
  - `NODE_EXTRA_CA_CERTS` is added to the default trusted roots.
  - `tls.connect` over a paused socket resumes it.

## 1.0.2

- A child's stdout and stderr are read on the helper isolate that watches
  child exits, not with `File('/dev/fd/N').openRead()`. `openRead` made a
  blocking read on a dart:io thread pool thread for each pipe of each
  running child. DNS lookups and file I/O use the same pool, so about 16
  idle children stalled them until the children wrote or exited. With 64
  idle children, a file read and a DNS lookup took 20 s (until the children
  exited) before, and under 10 ms now.

## 1.0.1

- Child exits are watched by one helper isolate that waits on every
  child's exit descriptor, not by a 10 ms timer per child. With 64 running
  children, the spawning isolate used ~10 ms of CPU instead of ~250 ms
  over 3 s, and an exit is reported in ~1 ms instead of up to 10 ms.

## 1.0.0

Based on Anthropic Sandbox Runtime v0.0.83 (`0bbebed`). From this release, the
package version is independent of the upstream version. The upstream version
is in the README and in each changelog entry.

New opt-in options for Dart apps that embed the sandbox. Each one differs from
upstream; without it, behavior is the same as upstream. `PORT_WORKLOG.md`
lists the details.

- `PartialSandboxRuntimeConfig.mandatoryDenyRoots`: apply the built-in
  protected paths to given folders, not only the process working directory.
- `spawnSafe` / `SafeProcess`: start a process that inherits only file
  descriptors 0, 1 and 2, optionally in a new session. Requires `srt-spawn`
  on Linux.
- `PartialSandboxRuntimeConfig.temporaryDirectory` and
  `omitDefaultWritablePaths`: a caller-owned temporary folder per command,
  without the shared default write paths.
- `SandboxInitializeOptions.registerProcessHandlers`: set to `false` to skip
  the SIGINT, SIGTERM and exit cleanup handlers. The embedder then calls
  `cleanupAfterCommand` and `reset`.
- `PartialSandboxRuntimeConfig.directNetwork`: direct IP network for one
  command on macOS and Linux, with the filesystem policy unchanged. Unix
  sockets keep the proxy-mode rules. On macOS, system TLS trust services are
  allowed. Windows rejects it.

## 0.0.85

- Shorten the package description, add a runnable sandbox example, and fix analyzer lints.

## 0.0.84

- Fix `execFileSync`/`spawnSync` on macOS sometimes failing with `ECHILD` when
  the child exited quickly. The child now starts suspended until its exit
  watch is registered.

## 0.0.83

- Port Anthropic Sandbox Runtime v0.0.83 to Dart.
- Support macOS and Linux sandbox backends and an injectable Windows MXC SDK adapter.
- Add public-repository CI, pub.dev publication and daily upstream checks.
