// L072-uri: uri.parse, uri.is_valid (Go's net/url). Its row is in DESIGN.md "Leaves".
//
// A byte-exact port of Go's url.Parse: fragment cut first, then scheme, query, an opaque part or an
// authority (userinfo validated; a bracketed host an IP literal with an optional %25 zone; http/https
// hosts no second colon before the ASCII-digit port) and the path. uri.parse answers the non-empty
// components among scheme (lowercased), hostname, port, path (decoded), raw_path (url.URL.RawPath, or
// the path itself when Go leaves it empty: a %21 stands as '!', a %2F stays escaped), raw_query (as
// written) and fragment (decoded); opaque part and userinfo are not components. Decoded bytes read as
// Go reads them, each invalid UTF-8 byte one U+FFFD. A failure is Go's url.Error text, the url quoted
// being the part before '#' but for a bad fragment escape. uri.is_valid is a non-empty string url.Parse accepts.

import { builtinError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';
import { quote } from '../core/text.js';
import { objectOf } from '../core/value.js';

const HEX = '0123456789ABCDEF';
/** The UTF-8 bytes of the well-formed string `text`. */
function utf8Bytes(text) {
  const bytes = [];
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp < 0x80) bytes.push(cp);
    else if (cp < 0x800) bytes.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    else if (cp < 0x10000) bytes.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    else bytes.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
  }
  return bytes;
}

// Go's utf8 acceptance ranges [first low, high, length, second low, high]: no overlong forms,
// no surrogates, nothing past U+10FFFF.
const RANGES = [[0xc2, 0xdf, 2, 0x80, 0xbf], [0xe0, 0xe0, 3, 0xa0, 0xbf], [0xe1, 0xec, 3, 0x80, 0xbf],
  [0xed, 0xed, 3, 0x80, 0x9f], [0xee, 0xef, 3, 0x80, 0xbf], [0xf0, 0xf0, 4, 0x90, 0xbf],
  [0xf1, 0xf3, 4, 0x80, 0xbf], [0xf4, 0xf4, 4, 0x80, 0x8f]];

// The length of the valid UTF-8 sequence at bytes[i], or 0.
function sequenceLength(bytes, i) {
  const range = RANGES.find(([lo, hi]) => bytes[i] >= lo && bytes[i] <= hi);
  if (range === undefined) return 0;
  const [, , size, secondLo, secondHi] = range;
  if (i + size > bytes.length || bytes[i + 1] < secondLo || bytes[i + 1] > secondHi) return 0;
  for (let k = 2; k < size; k++) if (bytes[i + k] < 0x80 || bytes[i + k] > 0xbf) return 0;
  return size;
}

// The code point at bytes[i] and its length, or [null, 1] for an invalid byte.
function decodeAt(bytes, i) {
  const size = bytes[i] < 0x80 ? 1 : sequenceLength(bytes, i);
  if (size === 0) return [null, 1];
  let cp = size === 1 ? bytes[i] : bytes[i] & (0x7f >> size);
  for (let k = 1; k < size; k++) cp = (cp << 6) | (bytes[i + k] & 0x3f);
  return [cp, size];
}

/** The string Go reads from `bytes`: valid UTF-8 as itself, each invalid byte one U+FFFD. */
function stringOfBytes(bytes) {
  let text = '';
  for (let i = 0; i < bytes.length;) {
    const [cp, size] = decodeAt(bytes, i);
    text += cp === null ? '�' : String.fromCodePoint(cp);
    i += size;
  }
  return text;
}

/** Go's strconv.Quote of the byte string `bytes`, which need not be valid UTF-8. */
function quoteBytes(bytes) {
  let out = '"';
  for (let i = 0; i < bytes.length;) {
    const [cp, size] = decodeAt(bytes, i);
    out += cp === null ? `\\x${HEX[bytes[i] >> 4]}${HEX[bytes[i] & 15]}`.toLowerCase()
      : quote(String.fromCodePoint(cp)).slice(1, -1);
    i += size;
  }
  return `${out}"`;
}

const isAlnum = (b) => (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a) || (b >= 0x30 && b <= 0x39);
const inSet = (set) => (b) => set.includes(String.fromCodePoint(b));
// Go's shouldEscape inverted. encodePath: the unreserved marks and $&+,/:;=@ stand, the other
// sub-delims !'()* are escaped. encodeHost/encodeZone: reg-name sub-delims, ':', the brackets of
// an IP literal, and even '<', '>' and '"' stand.
const pathStands = (b) => isAlnum(b) || inSet('-_.~$&+,/:;=@')(b);
const hostStands = (b) => isAlnum(b) || inSet("-_.~!$&'()*+,;=:[]<>\"")(b);
const hexValue = (b) => '0123456789abcdef'.indexOf(String.fromCodePoint(b).toLowerCase());

// The refusal Go's unescape gives the escape at bytes[i], or null. In a host a %-escape may only
// spell a non-ASCII byte or '%' itself (%25); in a zone, a space or a byte that stands in a host.
function escapeRefusal(bytes, i, mode) {
  const hi = i + 1 < bytes.length ? hexValue(bytes[i + 1]) : -1;
  const lo = i + 2 < bytes.length ? hexValue(bytes[i + 2]) : -1;
  const text = bytes.slice(i, i + 3);
  const isPercent = text[1] === 0x32 && text[2] === 0x35;
  if (hi < 0 || lo < 0) return `invalid URL escape ${quoteBytes(text)}`;
  if (mode === 'host' && hi < 8 && !isPercent) return `invalid URL escape ${quoteBytes(text)}`;
  const zoneBad = mode === 'zone' && !isPercent && ((hi << 4) | lo) !== 0x20 && !hostStands((hi << 4) | lo);
  return zoneBad ? `invalid URL escape ${quoteBytes(text)}` : null;
}

/** Go's unescape(text, mode): {bytes} decoded, or {error} with Go's reason. */
function unescape(text, mode) {
  const bytes = utf8Bytes(text);
  const out = [];
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b === 0x25) {
      const error = escapeRefusal(bytes, i, mode);
      if (error !== null) return { error };
      out.push((hexValue(bytes[i + 1]) << 4) | hexValue(bytes[i + 2]));
      i += 2;
    } else if ((mode === 'host' || mode === 'zone') && b < 0x80 && !hostStands(b)) {
      return { error: `invalid character ${quoteBytes([b])} in host name` };
    } else out.push(b);
  }
  return { bytes: out };
}

// Go's escape(path, encodePath) over the decoded path bytes: the path's default encoding.
const escapePath = (bytes) => bytes.map((b) => (pathStands(b)
  ? String.fromCodePoint(b) : `%${HEX[b >> 4]}${HEX[b & 15]}`)).join('');
const validOptionalPort = (port) => port === '' || /^:[0-9]*$/.test(port);
// netip.ParseAddr's refusal of a dotted quad, or null: no leading zeros, each octet at most 255.
function quadRefusal(text) {
  const parts = text.split('.');
  if (parts.length !== 4) return parts.length < 4 ? 'IPv4 address too short' : 'IPv4 address too long';
  for (const part of parts) {
    if (!/^[0-9]+$/.test(part)) return 'IPv4 field must have at least one digit';
    if (part.length > 1 && part[0] === '0') return 'IPv4 field has octet with leading zero';
    if (Number(part) > 0xff) return 'IPv4 field has value >255';
  }
  return null;
}

// netip.ParseAddr's refusal of an IPv6 address (zone cut), or null: groups of at most four hex
// digits, one '::' for at least one zero group, a trailing dotted quad counting as two.
function ipv6Refusal(text) {
  const halves = text.split('::');
  if (halves.length > 2) return 'multiple :: in address';
  let groups = 0;
  for (const [side, half] of halves.entries()) {
    const fields = half === '' ? [] : half.split(':');
    for (const [index, field] of fields.entries()) {
      const last = side === halves.length - 1 && index === fields.length - 1;
      if (!field.includes('.')) {
        if (!/^[0-9A-Fa-f]{1,4}$/.test(field)) return 'unable to parse IP';
        groups += 1;
      } else if (!last || quadRefusal(field) !== null) return quadRefusal(field) ?? 'unable to parse IP';
      else groups += 2;
    }
  }
  if (halves.length === 2) return groups < 8 ? null : 'IPv6 address too long';
  return groups === 8 ? null : 'IPv6 address too short';
}
// A bracketed host must be an IP literal: netip.ParseAddr of the decoded hostname, and not IPv4.
function ipLiteralRefusal(hostname) {
  const text = stringOfBytes(hostname);
  const percent = text.indexOf('%');
  const addr = percent < 0 ? text : text.slice(0, percent);
  const zone = percent < 0 ? null : text.slice(percent + 1);
  const refusal = (reason) => `invalid host: ParseAddr(${quoteBytes(hostname)}): ${reason}`;
  if (zone !== null && !/^[A-Za-z0-9\-._~]+$/.test(zone)) return refusal('unable to parse IP');
  if (!addr.includes(':')) {
    if (zone !== null) return refusal('zone identifier can only be used with IPv6');
    return quadRefusal(addr) === null ? 'invalid IP-literal' : refusal(quadRefusal(addr));
  }
  const reason = ipv6Refusal(addr);
  return reason === null ? null : refusal(reason);
}

function parseBracketedHost(host) {
  const close = host.lastIndexOf(']');
  if (close < 0) return { error: "missing ']' in host" };
  const colonPort = host.slice(close + 1);
  if (!validOptionalPort(colonPort)) return { error: `invalid port ${quote(colonPort)} after host` };
  const hostname = host.slice(1, close);
  const zone = hostname.indexOf('%25');
  const parts = zone < 0 ? [unescape(hostname, 'host')]
    : [unescape(hostname.slice(0, zone), 'host'), unescape(hostname.slice(zone), 'zone')];
  const bad = parts.find((p) => p.error !== undefined);
  if (bad !== undefined) return bad;
  const decoded = parts.flatMap((p) => p.bytes);
  const refusal = ipLiteralRefusal(decoded);
  if (refusal !== null) return { error: refusal };
  return { bytes: [0x5b, ...decoded, 0x5d, ...utf8Bytes(colonPort)] };
}

function parseHost(scheme, host) {
  const open = host.lastIndexOf('[');
  if (open > 0) return { error: 'invalid IP-literal' };
  if (open === 0) return parseBracketedHost(host);
  let colon = host.indexOf(':');
  if (colon !== -1) {
    const last = host.lastIndexOf(':');
    if (last !== colon && scheme !== 'http' && scheme !== 'https') colon = last;
    if (!validOptionalPort(host.slice(colon))) {
      return { error: `invalid port ${quote(host.slice(colon))} after host` };
    }
  }
  return unescape(host, 'host');
}
const validUserinfo = (s) => [...s].every((ch) => /^[A-Za-z0-9\-._:~!$&'()*+,;=%@]$/.test(ch));
// Go's parseAuthority: the host is parsed before the userinfo is checked, so a host error wins.
function parseAuthority(scheme, authority) {
  const at = authority.lastIndexOf('@');
  const host = parseHost(scheme, at < 0 ? authority : authority.slice(at + 1));
  if (host.error !== undefined || at < 0) return host;
  const userinfo = authority.slice(0, at);
  if (!validUserinfo(userinfo)) return { error: 'net/url: invalid userinfo' };
  const colon = userinfo.indexOf(':');
  const parts = colon < 0 ? [userinfo] : [userinfo.slice(0, colon), userinfo.slice(colon + 1)];
  const bad = parts.map((part) => unescape(part, 'user')).find((d) => d.error !== undefined);
  return bad ?? host;
}

function getScheme(text) {
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (/[A-Za-z]/.test(ch)) continue;
    if (/[0-9+\-.]/.test(ch) && i > 0) continue;
    if (ch !== ':') return { scheme: '', rest: text };
    if (i === 0) return { error: 'missing protocol scheme' };
    return { scheme: text.slice(0, i).toLowerCase(), rest: text.slice(i + 1) };
  }
  return { scheme: '', rest: text };
}

function parseBefore(text) {
  if ([...text].some((ch) => ch.codePointAt(0) < 0x20 || ch.codePointAt(0) === 0x7f)) {
    return { error: 'net/url: invalid control character in URL' };
  }
  const url = { scheme: '', host: [], path: [], rawPath: '', rawQuery: '' };
  if (text === '*') return { ...url, path: [0x2a] };
  const split = getScheme(text);
  if (split.error !== undefined) return split;
  url.scheme = split.scheme;
  let rest = split.rest;
  if (rest.endsWith('?') && rest.indexOf('?') === rest.length - 1) rest = rest.slice(0, -1);
  else if (rest.includes('?')) {
    [rest, url.rawQuery] = [rest.slice(0, rest.indexOf('?')), rest.slice(rest.indexOf('?') + 1)];
  }
  if (!rest.startsWith('/')) {
    if (url.scheme !== '') return url; // an opaque part: not a component, never unescaped
    if (rest.split('/')[0].includes(':')) return { error: 'first path segment in URL cannot contain colon' };
  }
  if ((url.scheme !== '' || !rest.startsWith('///')) && rest.startsWith('//')) {
    const slash = rest.indexOf('/', 2);
    const host = parseAuthority(url.scheme, slash < 0 ? rest.slice(2) : rest.slice(2, slash));
    if (host.error !== undefined) return host;
    url.host = host.bytes;
    rest = slash < 0 ? '' : rest.slice(slash);
  }
  const path = unescape(rest, 'path');
  if (path.error !== undefined) return path;
  url.path = path.bytes;
  if (escapePath(path.bytes) !== rest) url.rawPath = rest;
  return url;
}

/** Go's url.Parse: {url} with fragment bytes, or {error} with the whole url.Error text. */
function parseURL(text) {
  const hash = text.indexOf('#');
  const before = hash < 0 ? text : text.slice(0, hash);
  const url = parseBefore(before);
  if (url.error !== undefined) return { error: `parse ${quote(before)}: ${url.error}` };
  const frag = hash < 0 ? '' : text.slice(hash + 1);
  const decoded = frag === '' ? { bytes: [] } : unescape(frag, 'fragment');
  if (decoded.error !== undefined) return { error: `parse ${quote(text)}: ${decoded.error}` };
  url.fragment = decoded.bytes;
  return { url };
}

function hostnameAndPort(host) {
  let name = host;
  let port = [];
  const colon = host.lastIndexOf(0x3a);
  if (colon !== -1 && validOptionalPort(`:${stringOfBytes(host.slice(colon + 1))}`)) {
    name = host.slice(0, colon);
    port = host.slice(colon + 1);
  }
  if (name[0] === 0x5b && name[name.length - 1] === 0x5d) name = name.slice(1, -1);
  return [stringOfBytes(name), stringOfBytes(port)];
}
function parseBuiltin(args) {
  const text = operandOf('uri.parse', 1, args[0], 'string');
  const { url, error } = parseURL(text);
  if (error !== undefined) throw builtinError('uri.parse', error);
  const [hostname, port] = hostnameAndPort(url.host);
  const fields = [['scheme', url.scheme], ['hostname', hostname], ['port', port],
    ['path', stringOfBytes(url.path)], ['raw_path', url.rawPath || stringOfBytes(url.path)],
    ['raw_query', url.rawQuery], ['fragment', stringOfBytes(url.fragment)]];
  return objectOf(fields.filter(([, value]) => value !== ''));
}
defineBuiltin('uri.parse', { fn: parseBuiltin });
defineBuiltin('uri.is_valid', {
  fn: (args) => {
    const text = operandOf('uri.is_valid', 1, args[0], 'string');
    return text !== '' && parseURL(text).error === undefined;
  },
});
