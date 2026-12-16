// JavaScript globals the port uses: parseInt, Number, Number.isInteger,
// decodeURIComponent, setTimeout, setInterval. No upstream counterpart; Node is the spec.
// ignore_for_file: non_constant_identifier_names
import 'dart:async';

// JS StrWhiteSpaceChar: WhiteSpace and LineTerminator.
final RegExp _jsSpace = RegExp(
  '[\t\n\v\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]',
);

String _trimStart(String s) {
  var i = 0;
  while (i < s.length && _jsSpace.hasMatch(s[i])) {
    i++;
  }
  return s.substring(i);
}

String _trim(String s) {
  final start = _trimStart(s);
  var end = start.length;
  while (end > 0 && _jsSpace.hasMatch(start[end - 1])) {
    end--;
  }
  return start.substring(0, end);
}

/// JS `parseInt(string, radix)`: leading whitespace and sign, then the
/// longest run of digits valid in [radix]; `NaN` when there is none.
num parseInt(String string, [int? radix]) {
  var s = _trimStart(string);
  var sign = 1;
  if (s.startsWith('-')) {
    sign = -1;
    s = s.substring(1);
  } else if (s.startsWith('+')) {
    s = s.substring(1);
  }
  var r = radix ?? 0;
  var stripPrefix = true;
  if (r != 0) {
    if (r < 2 || r > 36) return double.nan;
    if (r != 16) stripPrefix = false;
  } else {
    r = 10;
  }
  if (stripPrefix && (s.startsWith('0x') || s.startsWith('0X'))) {
    s = s.substring(2);
    r = 16;
  }
  var end = 0;
  while (end < s.length) {
    final d = int.tryParse(s[end], radix: 36);
    if (d == null || d >= r) break;
    end++;
  }
  if (end == 0) return double.nan;
  final digits = s.substring(0, end);
  final big = BigInt.parse(digits, radix: r);
  if (big.bitLength < 53) return sign * big.toInt();
  return sign * big.toDouble();
}

/// JS `Number(value)` for the values the port passes: `undefined`/`null`,
/// strings, numbers and booleans.
num Number(Object? value) {
  if (value == null) return double.nan; // undefined; Number(null) is 0
  if (value is num) return value;
  if (value is bool) return value ? 1 : 0;
  if (value is! String) {
    throw UnimplementedError('Number(${value.runtimeType})');
  }
  final s = _trim(value);
  if (s.isEmpty) return 0;
  final prefixed = RegExp(r'^0([xXoObB])([0-9a-zA-Z]+)$').firstMatch(s);
  if (prefixed != null) {
    final radix = switch (prefixed[1]!.toLowerCase()) {
      'x' => 16,
      'o' => 8,
      _ => 2,
    };
    final big = BigInt.tryParse(prefixed[2]!, radix: radix);
    if (big == null) return double.nan;
    return big.bitLength < 53 ? big.toInt() : big.toDouble();
  }
  if (RegExp(r'^[+-]?Infinity$').hasMatch(s)) {
    return s.startsWith('-') ? double.negativeInfinity : double.infinity;
  }
  if (!RegExp(r'^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$').hasMatch(s)) {
    return double.nan;
  }
  final d = double.parse(s);
  if (d == d.truncateToDouble() && d.abs() < 9007199254740992) {
    return d.toInt();
  }
  return d;
}

/// JS `decodeURIComponent(string)`. Throws [FormatException] where JS
/// throws URIError: a `%` without two hex digits after it, or escapes that
/// are not the UTF-8 of one code point (an overlong form or a surrogate
/// included). Unlike `Uri.decodeComponent`, text that is not ASCII passes.
String decodeURIComponent(String string) {
  const malformed = FormatException('URI malformed');
  final out = StringBuffer();
  final length = string.length;
  int hexDigit(int c) {
    if (c >= 0x30 && c <= 0x39) return c - 0x30;
    if (c >= 0x41 && c <= 0x46) return c - 0x37;
    if (c >= 0x61 && c <= 0x66) return c - 0x57;
    throw malformed;
  }

  int byteAt(int k) {
    if (k + 2 >= length || string.codeUnitAt(k) != 0x25) throw malformed;
    return hexDigit(string.codeUnitAt(k + 1)) * 16 +
        hexDigit(string.codeUnitAt(k + 2));
  }

  var start = 0;
  var k = 0;
  while (k < length) {
    if (string.codeUnitAt(k) != 0x25) {
      k++;
      continue;
    }
    out.write(string.substring(start, k));
    final first = byteAt(k);
    k += 3;
    if (first < 0x80) {
      out.writeCharCode(first);
    } else {
      final int n;
      final int least;
      var codePoint = 0;
      if (first & 0xE0 == 0xC0) {
        n = 2;
        least = 0x80;
        codePoint = first & 0x1F;
      } else if (first & 0xF0 == 0xE0) {
        n = 3;
        least = 0x800;
        codePoint = first & 0x0F;
      } else if (first & 0xF8 == 0xF0) {
        n = 4;
        least = 0x10000;
        codePoint = first & 0x07;
      } else {
        throw malformed;
      }
      for (var j = 1; j < n; j++) {
        final next = byteAt(k);
        if (next & 0xC0 != 0x80) throw malformed;
        codePoint = (codePoint << 6) | (next & 0x3F);
        k += 3;
      }
      if (codePoint < least ||
          codePoint > 0x10FFFF ||
          (codePoint >= 0xD800 && codePoint <= 0xDFFF)) {
        throw malformed;
      }
      out.writeCharCode(codePoint);
    }
    start = k;
  }
  out.write(string.substring(start));
  return out.toString();
}

/// JS `Number.isInteger(value)`.
bool NumberIsInteger(Object? value) =>
    value is int ||
    (value is double && value.isFinite && value == value.truncateToDouble());

/// Node's `Timeout`. Dart has no isolate-level unref: `unref()` is recorded
/// (see [unrefed]) but the timer still keeps the isolate alive.
class Timeout {
  Timeout._(this._timer);

  final Timer _timer;
  bool _unrefed = false;

  bool get unrefed => _unrefed;

  Timeout unref() {
    _unrefed = true;
    return this;
  }

  Timeout ref() {
    _unrefed = false;
    return this;
  }

  void close() => _timer.cancel();
}

/// Node's `setTimeout(callback, ms)`.
Timeout setTimeout(void Function() callback, int ms) =>
    Timeout._(Timer(Duration(milliseconds: ms < 1 ? 1 : ms), callback));

/// Node's `setInterval(callback, ms)`.
Timeout setInterval(void Function() callback, int ms) => Timeout._(
  Timer.periodic(Duration(milliseconds: ms < 1 ? 1 : ms), (_) => callback()),
);

/// Node's `clearTimeout` / `clearInterval`.
void clearTimeout(Timeout? timeout) => timeout?.close();
void clearInterval(Timeout? timeout) => timeout?.close();
