// L082-cidr: net.cidr_is_valid, net.cidr_contains, net.cidr_intersects (Go's net.ParseCIDR and ParseIP). Its row is
// in DESIGN.md "Leaves".
//
// Parsing is Go's: an IPv4 octet is decimal with no leading zero, an IPv6 group is hex (leading zeros
// allowed, the value at most 0xffff) with at most one '::' standing for at least one zero group and an
// optional trailing dotted quad, and no zone. ParseCIDR cuts at the first '/'; the address decides the
// family (a dotted quad is IPv4, anything else that parses is IPv6, an IPv4-mapped form included), and
// the prefix length is decimal, leading zeros allowed, at most 32 or 128. Containment and intersection
// are Go's IPNet.Contains over the masked network address, which reads an IPv4-mapped network or
// address as IPv4: so ::ffff:10.0.0.0/104 contains 10.1.2.3 and intersects 10.0.0.0/8, while a subnet
// test first compares the mask sizes, so that same network does not contain the subnet 10.0.0.0/24,
// and ::/0 contains neither an IPv4 address nor an IPv4 subnet. A malformed operand fails with Go's
// `invalid CIDR address: <text>`.
//
// Exports for the leaves below: parseIP(text) is {bytes} (4 bytes for a dotted quad, 16 for IPv6) or
// null; parseCIDR(text) is {ip, bits} or null, ip a parseIP-shaped {bytes} of the masked network
// address (its length the family) and bits the prefix length.

import { builtinError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';

/** Go's parseIPv4: the 4 bytes, or null. */
function parseIPv4(text) {
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  const bytes = [];
  for (const part of parts) {
    if (!/^[0-9]+$/.test(part) || (part.length > 1 && part[0] === '0')) return null;
    const n = Number(part);
    if (n > 0xff) return null;
    bytes.push(n);
  }
  return bytes;
}

const hexDigit = (ch) => '0123456789abcdef'.indexOf(ch.toLowerCase());

// Go's xtoi at text[i]: {value, next}, or null when no hex digit stands there or the value overflows.
function xtoi(text, i) {
  let value = 0;
  let next = i;
  while (next < text.length && hexDigit(text[next]) >= 0) {
    value = value * 16 + hexDigit(text[next]);
    if (value > 0xffff) return null;
    next += 1;
  }
  return next === i ? null : { value, next };
}

// The trailing dotted quad of an IPv6 address at text[i], written into ip at j: the new j, or -1.
function trailingIPv4(text, i, ip, j, ellipsis) {
  if ((ellipsis < 0 && j !== 12) || j + 4 > 16) return -1;
  const quad = parseIPv4(text.slice(i));
  if (quad === null) return -1;
  ip.splice(j, 4, ...quad);
  return j + 4;
}

/** Go's parseIPv6 (no zone): the 16 bytes, or null. */
function parseIPv6(text) {
  const ip = new Array(16).fill(0);
  let ellipsis = -1;
  let i = 0;
  if (text.startsWith('::')) {
    ellipsis = 0;
    i = 2;
    if (i === text.length) return ip;
  }
  let j = 0;
  while (j < 16) {
    const group = xtoi(text, i);
    if (group === null) return null;
    if (text[group.next] === '.') {
      j = trailingIPv4(text, i, ip, j, ellipsis);
      if (j < 0) return null;
      i = text.length;
      break;
    }
    ip[j] = group.value >> 8;
    ip[j + 1] = group.value & 0xff;
    j += 2;
    i = group.next;
    if (i === text.length) break;
    if (text[i] !== ':' || i + 1 === text.length) return null;
    i += 1;
    if (text[i] === ':') {
      if (ellipsis >= 0) return null;
      ellipsis = j;
      i += 1;
      if (i === text.length) break;
    }
  }
  if (i !== text.length) return null;
  if (j < 16) {
    if (ellipsis < 0) return null;
    const shift = 16 - j;
    for (let k = j - 1; k >= ellipsis; k--) ip[k + shift] = ip[k];
    for (let k = ellipsis; k < ellipsis + shift; k++) ip[k] = 0;
  } else if (ellipsis >= 0) return null; // '::' must stand for at least one zero group
  return ip;
}

/** The address bytes of `text` as Go's ParseIP reads it (4 for a dotted quad, 16 for IPv6), or null. */
function parseIPBytes(text) {
  for (const ch of text) {
    if (ch === '.') return parseIPv4(text);
    if (ch === ':') return parseIPv6(text);
  }
  return null;
}

/** parseIP(text): the address of the IP `text` ({bytes}), or null. */
export function parseIP(text) {
  const bytes = parseIPBytes(text);
  return bytes === null ? null : { bytes };
}

// Go's ParseCIDR: {ip, ones, total, mask} with ip the masked network bytes, or null.
function parseCIDRNet(text) {
  const slash = text.indexOf('/');
  if (slash < 0) return null;
  const addr = text.slice(0, slash);
  const maskText = text.slice(slash + 1);
  const quad = parseIPv4(addr);
  const address = quad ?? parseIPv6(addr);
  if (address === null || !/^[0-9]+$/.test(maskText)) return null;
  const total = address.length * 8;
  const significant = maskText.replace(/^0+/, '');
  const ones = significant === '' ? 0 : Number(significant);
  if (significant.length > 3 || ones > total) return null;
  const mask = address.map((_, i) => {
    const bits = Math.min(8, Math.max(0, ones - i * 8));
    return bits === 0 ? 0 : (0xff << (8 - bits)) & 0xff;
  });
  return { ip: address.map((b, i) => b & mask[i]), ones, total, mask };
}

/** parseCIDR(text): the {ip, bits} prefix of the CIDR `text`, or null. */
export function parseCIDR(text) {
  const net = parseCIDRNet(text);
  return net === null ? null : { ip: { bytes: net.ip }, bits: net.ones };
}

// Go's IP.To4: the 4 bytes of an IPv4 or IPv4-mapped address, or null.
function to4(bytes) {
  if (bytes.length === 4) return bytes;
  const mapped = bytes.slice(0, 10).every((b) => b === 0) && bytes[10] === 0xff && bytes[11] === 0xff;
  return mapped ? bytes.slice(12) : null;
}

/** Go's (*IPNet).Contains(ip) for the network `net` and the address bytes `ip`. */
function netContains(net, ip) {
  let network = to4(net.ip);
  let mask = net.mask;
  if (network !== null) {
    if (mask.length === 16) mask = mask.slice(12);
  } else network = net.ip;
  const address = to4(ip) ?? ip;
  if (address.length !== network.length) return false;
  return network.every((b, i) => (b & mask[i]) === (address[i] & mask[i]));
}

function cidrOperand(name, pos, args) {
  const text = operandOf(name, pos, args[pos - 1], 'string');
  const net = parseCIDRNet(text);
  if (net === null) throw builtinError(name, `invalid CIDR address: ${text}`);
  return net;
}

function contains(args) {
  const name = 'net.cidr_contains';
  const net = cidrOperand(name, 1, args);
  const text = operandOf(name, 2, args[1], 'string');
  if (text.includes('/')) {
    const subnet = cidrOperand(name, 2, args);
    if (net.total !== subnet.total || net.ones > subnet.ones) return false;
    return netContains(net, subnet.ip);
  }
  const ip = parseIPBytes(text);
  if (ip === null) throw builtinError(name, `invalid CIDR address: ${text}`);
  return netContains(net, ip);
}

function intersects(args) {
  const name = 'net.cidr_intersects';
  const a = cidrOperand(name, 1, args);
  const b = cidrOperand(name, 2, args);
  return netContains(a, b.ip) || netContains(b, a.ip);
}

defineBuiltin('net.cidr_is_valid', {
  fn: (args) => parseCIDRNet(operandOf('net.cidr_is_valid', 1, args[0], 'string')) !== null,
});
defineBuiltin('net.cidr_contains', { fn: contains });
defineBuiltin('net.cidr_intersects', { fn: intersects });
