// Ported from sandbox-runtime src/sandbox/network-rules.ts @ 49abe53.
// ignore_for_file: constant_identifier_names, dangling_library_doc_comments
// ignore_for_file: slash_for_doc_comments, library_private_types_in_public_api

/**
 * The network's allowRead / allowWrite / askRead / askWrite / denyRead /
 * denyWrite lists: rules on requests, written as the filesystem's are.
 */

import 'dart:async';

import '../node/fetch.dart' as fetch;
import '../node/globals.dart' show Number, decodeURIComponent;
import '../node/url.dart' show URL;
import 'domain_pattern.dart' show matchesDomainPattern, splitDomainPatternPort;
import 'glob_pattern.dart' show denyGlobRegex, globToRegex;
import 'parent_proxy.dart' show canonicalizeHost;
import 'request_filter.dart' show RequestInfo;
import 'sandbox_utils.dart' show containsGlobChars, removeTrailingGlobSuffix;

/// Dart: TS `undefined` for a `when`, which may hold any value, null
/// included. A `when` that is absent is no condition; `when: null` is one.
class _Absent {
  const _Absent();
}

const _Absent _absent = _Absent();

/// `string | { path: string | string[]; when?: unknown }`: a String or a
/// [NetworkRuleEntry] without `unless`, `reason` and `yesLasts`.
typedef NetworkGrant = Object;

/// Upstream's `Entry`, the object form of [NetworkGrant] and
/// [NetworkRestriction]. `path` is `string | string[]`.
class NetworkRuleEntry {
  const NetworkRuleEntry({
    required this.path,
    Object? when = _absent,
    this.unless,
    this.reason,
    this.yesLasts,
  }) : _when = when;

  final Object path;
  final Object? _when;

  /// `string | { path?: string | string[]; when?: unknown }`: a String or a
  /// [NetworkRuleUnless].
  final List<Object>? unless;
  final String? reason;

  /// `'request' | 'session'`.
  final String? yesLasts;

  bool get hasWhen => !identical(_when, _absent);
  Object? get when => hasWhen ? _when : null;
}

/// An `unless` entry in its object form. `path` is `string | string[]`.
class NetworkRuleUnless {
  const NetworkRuleUnless({this.path, Object? when = _absent}) : _when = when;

  final Object? path;
  final Object? _when;

  bool get hasWhen => !identical(_when, _absent);
  Object? get when => hasWhen ? _when : null;
}

/// `string | Entry`: a String or a [NetworkRuleEntry].
typedef NetworkRestriction = Object;

class NetworkRuleLists {
  const NetworkRuleLists({
    this.allowRead,
    this.allowWrite,
    this.askRead,
    this.askWrite,
    this.denyRead,
    this.denyWrite,
  });

  final List<NetworkGrant>? allowRead;
  final List<NetworkGrant>? allowWrite;
  final List<NetworkRestriction>? askRead;
  final List<NetworkRestriction>? askWrite;
  final List<NetworkRestriction>? denyRead;
  final List<NetworkRestriction>? denyWrite;
}

class _Match {
  const _Match({this.paths, Object? when = _absent}) : _when = when;

  final List<RegExp>? paths;
  final Object? _when;

  bool get hasWhen => !identical(_when, _absent);
  Object? get when => hasWhen ? _when : null;
}

/** What an entry says of one host. No `paths` is every path. */
class HostRule extends _Match {
  const HostRule({
    super.paths,
    super.when,
    this.reason,
    this.yesLasts,
    this.only,
    required this.unless,
  });

  final String? reason;
  final String? yesLasts;

  /// `'reads' | 'writes'`.
  final String? only;
  final List<_Match> unless;
}

class HostRules {
  const HostRules({required this.allow, required this.ask, required this.deny});

  final List<HostRule> allow;
  final List<HostRule> ask;
  final List<HostRule> deny;
}

sealed class RuleVerdict {
  const RuleVerdict();

  /// `'allow' | 'unlisted' | 'ask' | 'deny'`.
  String get action;
}

/// `{ action: 'allow' | 'unlisted' }`.
class RuleVerdictAllow extends RuleVerdict {
  const RuleVerdictAllow(this.action);

  @override
  final String action;
}

class RuleVerdictAsk extends RuleVerdict {
  const RuleVerdictAsk(this.rules);

  @override
  String get action => 'ask';
  final List<HostRule> rules;
}

class RuleVerdictDeny extends RuleVerdict {
  const RuleVerdictDeny(this.reason);

  @override
  String get action => 'deny';
  final String reason;
}

/**
 * What a yes would cover: everything at an `address`, a `tunnel` that can't
 * be read, a request that the host's allow rules leave `unlisted`, or one
 * `request`. `method` is the one the rules judged: a read that hides a write is a POST.
 */
sealed class RuleQuestion {
  const RuleQuestion({
    required this.host,
    required this.port,
    required this.rules,
    required this.about,
  });

  final String host;
  final int port;
  final List<HostRule> rules;

  /// `'address' | 'tunnel'` ([RuleQuestionHost]) or `'unlisted' | 'request'`
  /// ([RuleQuestionRequest]).
  final String about;
}

/// `{ about: 'address' | 'tunnel' }`.
class RuleQuestionHost extends RuleQuestion {
  const RuleQuestionHost({
    required super.host,
    required super.port,
    required super.rules,
    required super.about,
  });
}

/// `{ about: 'unlisted' | 'request', request, method, path }`.
class RuleQuestionRequest extends RuleQuestion {
  const RuleQuestionRequest({
    required super.host,
    required super.port,
    required super.rules,
    required super.about,
    required this.request,
    required this.method,
    required this.path,
  });

  final fetch.Request request;
  final String method;
  final String path;
}

class RuleCallbacks {
  const RuleCallbacks({this.ask, this.holds});

  /** `true` allows. A string refuses, with that reason. Without it, nothing asked is allowed. */
  final FutureOr<Object> Function(RuleQuestion question)? ask;

  /** Whether a `when` holds. It is only asked once the path matches, and a throw refuses the request. */
  final FutureOr<bool> Function(Object? when, fetch.Request request)? holds;
}

class NetworkRules extends NetworkRuleLists {
  const NetworkRules({
    super.allowRead,
    super.allowWrite,
    super.askRead,
    super.askWrite,
    super.denyRead,
    super.denyWrite,
    this.ruleCallbacks,
  });

  final RuleCallbacks? ruleCallbacks;
}

const _DENIED = 'a network rule denies this';
const _ASKED = 'a network rule asks about this';

String hostOfRulePath(String path) {
  final slash = path.indexOf('/');
  return slash == -1 ? path : path.substring(0, slash);
}

bool hasNetworkRules(NetworkRuleLists lists) {
  return [
    lists.allowRead,
    lists.allowWrite,
    lists.askRead,
    lists.askWrite,
    lists.denyRead,
    lists.denyWrite,
  ].any((list) => list?.isNotEmpty ?? false);
}

/** As for files: a glob that grants matches exactly, and all else covers what is under it. */
RegExp _pathRegex(String path, bool grants) {
  final glob = removeTrailingGlobSuffix(path).replaceFirst(RegExp(r'/$'), '');
  final String source;
  if (!grants) {
    // Many servers route `/a.json` and `/a;b` as `/a`, and `a%2Fb` as one segment.
    final regex = globToRegex(glob);
    source =
        regex.substring(0, regex.length - 1).split('[^/]*').join('.*') +
        r'([/.;].*)?$';
  } else {
    source = containsGlobChars(glob) && glob == path
        ? globToRegex(glob)
        : denyGlobRegex(glob);
  }
  return RegExp(source, caseSensitive: false, dotAll: true);
}

/** A host that restricts takes `*` anywhere. With no `port`, an entry that names one still restricts, and grants nothing. */
HostRules rulesOnHost(NetworkRuleLists lists, String host, int? port) {
  final canonical = canonicalizeHost(host) ?? host;
  List<_Match> pathsOn(Object patterns, bool grants) {
    final paths =
        [
          ...(patterns is List
              ? patterns.cast<String>()
              : [patterns as String]),
        ].expand((pattern) {
          final named = hostOfRulePath(pattern);
          final entry = splitDomainPatternPort(named);
          return (entry.port == null ||
                      entry.port == port ||
                      (port == null && !grants)) &&
                  (grants || !entry.hostPattern.contains('*')
                      ? matchesDomainPattern(canonical, entry.hostPattern)
                      : RegExp(
                          globToRegex(entry.hostPattern),
                          caseSensitive: false,
                        ).hasMatch(canonical))
              ? [pattern.substring(named.length)]
              : const <String>[];
        }).toList();
    if (paths.isEmpty) return [];
    if (paths.contains('')) return [const _Match()];
    return [
      _Match(
        paths: paths.map((path) => _pathRegex(_decoded(path), grants)).toList(),
      ),
    ];
  }

  List<HostRule> on(
    List<NetworkRestriction>? list,
    bool grants, [
    String? only,
  ]) => (list ?? const <NetworkRestriction>[]).expand((each) {
    final rule = each is String
        ? NetworkRuleEntry(path: each)
        : each as NetworkRuleEntry;
    final unless = rule.unless ?? const <Object>[];
    return pathsOn(rule.path, grants).map(
      (paths) => HostRule(
        when: rule._when,
        reason: rule.reason,
        yesLasts: rule.yesLasts,
        paths: paths.paths,
        only: only,
        unless: unless.expand((left) {
          if (left is String) return pathsOn(left, true);
          left as NetworkRuleUnless;
          return (left.path != null
                  ? pathsOn(left.path!, true)
                  : const [_Match()])
              .map((match) => _Match(paths: match.paths, when: left._when));
        }).toList(),
      ),
    );
  }).toList();
  // A write gets an answer, so it reads too.
  return HostRules(
    allow: [
      ...on(lists.allowRead, true, 'reads'),
      ...on(lists.allowWrite, true),
    ],
    ask: [...on(lists.askRead, false), ...on(lists.askWrite, false, 'writes')],
    deny: [
      ...on(lists.denyRead, false),
      ...on(lists.denyWrite, false, 'writes'),
    ],
  );
}

bool isForWholeHost(HostRule rule) {
  return rule.only == null &&
      rule.paths == null &&
      !rule.hasWhen &&
      rule.unless.isEmpty;
}

/** Whether the host alone doesn't settle what may be sent to it. */
bool mustBeRead(HostRules rules) {
  return ![...rules.ask, ...rules.deny].every(isForWholeHost) ||
      (rules.allow.isNotEmpty && !rules.allow.any(isForWholeHost));
}

/** Decoded, so that `/%61` and `//a` are `/a`. What can't be decoded gets a NUL. */
String _decoded(String path) {
  return path
      .split('/')
      .map((segment) {
        try {
          return decodeURIComponent(segment);
        } catch (_) {
          return '\u0000$segment';
        }
      })
      .join('/')
      .replaceAll(RegExp(r'/{2,}'), '/');
}

bool _isRead(String method) {
  return method == 'GET' || method == 'HEAD';
}

bool _covers(_Match match, String? only, String method, String path) {
  return only != (_isRead(method) ? 'writes' : 'reads') &&
      (match.paths == null || match.paths!.any((each) => each.hasMatch(path)));
}

/** What the rules make of a request, past what they say of its whole host. A deny beats an ask, and an ask beats an allow. */
RuleVerdict verdictOnRequest(
  HostRules rules,
  String method,
  URL url,
  bool Function(Object? when) holds,
) {
  final path = _decoded(url.pathname);
  bool matches(_Match match) =>
      _covers(match, match is HostRule ? match.only : null, method, path) &&
      (!match.hasWhen || holds(match.when));
  List<HostRule> applying(List<HostRule> list) =>
      list.where((rule) => matches(rule) && !rule.unless.any(matches)).toList();
  try {
    final deny = applying(rules.deny);
    final ask = applying(
      rules.ask.where((rule) => !isForWholeHost(rule)).toList(),
    );
    final allow = applying(rules.allow);
    if (deny.isNotEmpty) return RuleVerdictDeny(deny[0].reason ?? _DENIED);
    if (ask.isNotEmpty) return RuleVerdictAsk(ask);
    return RuleVerdictAllow(
      allow.isNotEmpty || rules.allow.isEmpty ? 'allow' : 'unlisted',
    );
  } catch (_) {
    return const RuleVerdictDeny("a network rule's condition failed");
  }
}

Future<String?> _refusalUnlessYes(
  NetworkRules network,
  RuleQuestion question,
) async {
  final Object? answer = await network.ruleCallbacks?.ask?.call(question);
  if (answer == true) return null;
  return answer is String
      ? answer
      : question.about == 'unlisted'
      ? 'request is not on the allow list'
      : (question.rules.firstOrNull?.reason ?? _ASKED);
}

Future<String?> _refusalOfHost(
  NetworkRules network,
  HostRules hostRules,
  String host,
  int port,
) async {
  final denied = hostRules.deny.where(isForWholeHost).firstOrNull;
  if (denied != null) return denied.reason ?? _DENIED;
  final rules = hostRules.ask.where(isForWholeHost).toList();
  return rules.isNotEmpty
      ? _refusalUnlessYes(
          network,
          RuleQuestionHost(
            about: 'address',
            host: host,
            port: port,
            rules: rules,
          ),
        )
      : null;
}

/**
 * What the rules make of a connection: a refusal, `true` where they let it
 * in, and `undefined` where they leave it to the domain lists. `sight` is
 * whether its requests will be `read`, can't be as the proxy is set up
 * (`unread`), or are hidden by the client's own `tunnel`.
 */
/// Dart: returns a String (the refusal), `true`, or null for `undefined`.
/// `sight` is `'read' | 'unread' | 'tunnel'`.
Future<Object?> judgeConnection(
  NetworkRules network,
  String host,
  int port,
  String sight,
) async {
  final rules = rulesOnHost(network, host, port);
  final isHidden = sight != 'read' && mustBeRead(rules);
  if (sight == 'unread' && isHidden) {
    return 'a network rule has to read requests to this host, which needs network.tlsTerminate from the start, with this host left out of excludeDomains';
  }
  if (isHidden && rules.deny.isNotEmpty && !rules.deny.any(isForWholeHost)) {
    return 'a network rule has to read requests to this host, and this connection hides them';
  }
  final refusal =
      (await _refusalOfHost(network, rules, host, port)) ??
      (isHidden
          ? await _refusalUnlessYes(
              network,
              RuleQuestionHost(
                about: 'tunnel',
                host: host,
                port: port,
                rules: rules.ask,
              ),
            )
          : null);
  return refusal ??
      (rules.allow.isNotEmpty || rules.ask.any(isForWholeHost) ? true : null);
}

/** A GET can carry a body, or name another method. */
bool _hidesWrite(fetch.Headers headers) {
  // Headers.get gives null for a missing header, and Number(null) is 0.
  return Number(headers.get('content-length') ?? 0) != 0 ||
      headers.keys().any(
        (name) => RegExp(
          r'^(transfer-encoding|x.(http.)?method(.override)?)$',
        ).hasMatch(name),
      );
}

/** What the rules refuse a request with, if they do. */
Future<String?> refusalOfRequest(
  NetworkRules network,
  fetch.Request request, [
  RequestInfo? info,
]) async {
  final url = URL(request.url);
  final host = canonicalizeHost(url.hostname) ?? url.hostname;
  final port = int.parse(
    url.port.isNotEmpty ? url.port : (url.protocol == 'https:' ? '443' : '80'),
  );
  final rules = rulesOnHost(network, host, port);
  // Again, as the rules or a yes may have changed since the connection opened.
  final refusal = await _refusalOfHost(network, rules, host, port);
  if (refusal != null || !mustBeRead(rules)) return refusal;
  final path = _decoded(url.pathname);
  if (info?.requestTargetIsAmbiguous == true ||
      RegExp(
        r'(^|\/)\.\.?([/;]|$)|;.*\/|\\|%2[ef]|%5c|\p{Cc}',
        caseSensitive: false,
        dotAll: true,
        unicode: true,
      ).hasMatch(path)) {
    return "a server can read this path in more than one way; send it with no dot segments, backslashes, doubled leading slashes, control characters, escapes that aren't UTF-8 or `;` ahead of a slash";
  }
  final method = _isRead(request.method) && _hidesWrite(request.headers)
      ? 'POST'
      : request.method;
  final held = <Object?, bool?>{};
  for (final rule in [...rules.allow, ...rules.ask, ...rules.deny]) {
    if (!_covers(rule, rule.only, method, path)) continue;
    for (final match in <_Match>[rule, ...rule.unless]) {
      if (match.hasWhen &&
          _covers(match, match is HostRule ? match.only : null, method, path)) {
        bool? answer;
        try {
          answer = await network.ruleCallbacks?.holds?.call(
            match.when,
            request,
          );
        } catch (_) {
          answer = null;
        }
        held[match.when] = answer;
      }
    }
  }
  final verdict = verdictOnRequest(rules, method, url, (when) {
    final answer = held[when];
    if (answer == null) throw StateError('no answer');
    return answer;
  });
  if (verdict.action == 'allow') return null;
  if (verdict is RuleVerdictDeny) return verdict.reason;
  return _refusalUnlessYes(
    network,
    verdict is RuleVerdictAsk
        ? RuleQuestionRequest(
            host: host,
            port: port,
            request: request,
            method: method,
            path: path,
            about: 'request',
            rules: verdict.rules,
          )
        : RuleQuestionRequest(
            host: host,
            port: port,
            request: request,
            method: method,
            path: path,
            about: 'unlisted',
            rules: const [],
          ),
  );
}
