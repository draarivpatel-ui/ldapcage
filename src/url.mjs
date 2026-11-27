import { domainToASCII } from 'node:url';
import { LDAPCAGE_ERROR_CODES, LDAPCAGE_FINDING_CODES, LdapCageError } from './errors.mjs';
import { parseDn, auditDn } from './dn.mjs';
import { parseFilter, auditFilter } from './filter.mjs';
import { resolvePolicy } from './policy.mjs';
import { assertString, canonicalizeAttributeName, decodeUtf8, deepFreeze, hasBlockingFinding, hasControlOrBidi, isHexDigit, makeFinding, nullObject, pushFinding, validateAttributeDescription, validateAttributeType } from './util.mjs';

const URL_PARSER_LIMIT = 64 * 1024;
const LDAP_SCHEMES = new Set(['ldap', 'ldaps', 'ldapi']);

function urlSyntax(message, offset, detail) {
  return new LdapCageError(LDAPCAGE_ERROR_CODES.URL_SYNTAX, message, { offset, detail });
}

function percentDecodeBytes(text, offsetBase = 0) {
  const bytes = [];
  for (let index = 0; index < text.length; index += 1) {
    const character = text[index];
    if (character === '%') {
      if (index + 2 >= text.length || !isHexDigit(text[index + 1]) || !isHexDigit(text[index + 2])) {
        throw urlSyntax('percent escape must contain two hexadecimal digits', offsetBase + index);
      }
      bytes.push(Number.parseInt(text[index + 1] + text[index + 2], 16));
      index += 2;
      continue;
    }
    const codePoint = text.codePointAt(index);
    bytes.push(...Array.from(new TextEncoder().encode(String.fromCodePoint(codePoint))));
    if (codePoint > 0xffff) index += 1;
  }
  return bytes;
}

function percentDecodeText(text, offsetBase = 0) {
  const bytes = percentDecodeBytes(text, offsetBase);
  const decoded = decodeUtf8(bytes);
  if (!decoded.valid) throw urlSyntax('percent encoded data is not valid UTF-8', offsetBase);
  return decoded.value;
}

function parsePort(text, offset) {
  if (!/^\d+$/.test(text)) throw urlSyntax('URL port must contain only decimal digits', offset);
  const port = Number(text);
  if (!Number.isSafeInteger(port) || port > 65535) throw urlSyntax('URL port is outside the valid range', offset);
  return port;
}

function validatePercentEscapes(text, offsetBase) {
  for (let index = 0; index < text.length; index += 1) {
    if (text[index] !== '%') continue;
    if (index + 2 >= text.length || !isHexDigit(text[index + 1]) || !isHexDigit(text[index + 2])) {
      throw urlSyntax('percent escape must contain two hexadecimal digits', offsetBase + index);
    }
    index += 2;
  }
}

function parseAuthority(authority, offsetBase, scheme) {
  validatePercentEscapes(authority, offsetBase);
  const credentials = authority.includes('@');
  const hostport = credentials ? authority.slice(authority.lastIndexOf('@') + 1) : authority;
  let encodedHost = '';
  let port = null;
  let bracketed = false;
  if (hostport.startsWith('[')) {
    bracketed = true;
    const close = hostport.indexOf(']');
    if (close < 0) throw urlSyntax('IPv6 host literal is missing its closing bracket', offsetBase);
    encodedHost = hostport.slice(1, close);
    const remainder = hostport.slice(close + 1);
    if (remainder !== '') {
      if (!remainder.startsWith(':')) throw urlSyntax('unexpected data after an IPv6 host literal', offsetBase + close);
      port = parsePort(remainder.slice(1), offsetBase + close + 1);
    }
  } else {
    const colonCount = (hostport.match(/:/g) || []).length;
    if (colonCount > 1) throw urlSyntax('IPv6 literals in LDAP URLs must be enclosed in square brackets', offsetBase);
    if (colonCount === 1) {
      const split = hostport.lastIndexOf(':');
      encodedHost = hostport.slice(0, split);
      port = parsePort(hostport.slice(split + 1), offsetBase + split + 1);
    } else {
      encodedHost = hostport;
    }
  }
  if (scheme === 'ldapi' && bracketed) throw urlSyntax('ldapi socket paths must be percent encoded rather than bracketed IP literals', offsetBase);
  if (scheme !== 'ldapi' && encodedHost.includes('%')) throw urlSyntax('ldap and ldaps hosts must be literal DNS names or IP addresses rather than percent encoded data', offsetBase);
  const host = scheme === 'ldapi' ? percentDecodeText(encodedHost, offsetBase) : encodedHost;
  return { host, port, credentials, bracketed };
}

function parseOctal(text) {
  let value = 0n;
  for (const character of text) {
    if (character < '0' || character > '7') return null;
    value = value * 8n + BigInt(character.charCodeAt(0) - 48);
  }
  return value;
}

function parseInetNumberPart(part) {
  if (/^0x[0-9a-fA-F]+$/.test(part)) return { value: BigInt('0x' + part.slice(2)), numeric: true };
  if (/^\d+$/.test(part)) {
    if (part.length > 1 && part.startsWith('0')) {
      const octal = parseOctal(part);
      if (octal === null) return { value: null, numeric: true, invalid: true };
      return { value: octal, numeric: true };
    }
    return { value: BigInt(part), numeric: true };
  }
  return { value: null, numeric: false };
}

function parseIPv4Literal(host) {
  const parts = host.split('.');
  if (parts.length > 4 || parts.some((part) => part.length === 0)) return null;
  const values = [];
  let sawNumeric = false;
  let invalidNumeric = false;
  for (const part of parts) {
    const parsed = parseInetNumberPart(part);
    if (!parsed.numeric) return null;
    sawNumeric = true;
    if (parsed.invalid) invalidNumeric = true;
    values.push(parsed.value);
  }
  if (!sawNumeric) return null;
  if (invalidNumeric) return { ambiguous: true, value: null, canonical: null };
  const remainingBytes = 5 - parts.length;
  const lastMaximum = (1n << BigInt(remainingBytes * 8)) - 1n;
  for (let index = 0; index < parts.length - 1; index += 1) {
    if (values[index] > 255n) return { ambiguous: true, value: null, canonical: null };
  }
  if (values[values.length - 1] > lastMaximum) return { ambiguous: true, value: null, canonical: null };
  let value = 0n;
  for (let index = 0; index < parts.length - 1; index += 1) value += values[index] << BigInt(8 * (3 - index));
  value += values[values.length - 1];
  if (value > 0xffffffffn) return { ambiguous: true, value: null, canonical: null };
  const number = Number(value);
  const canonical = [
    Math.floor(number / 16777216) % 256,
    Math.floor(number / 65536) % 256,
    Math.floor(number / 256) % 256,
    number % 256
  ].join('.');
  return { ambiguous: false, value: number, canonical };
}

function parseDottedDecimalIPv4(text) {
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  const values = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const value = Number(part);
    if (value > 255) return null;
    values.push(value);
  }
  return values;
}

function parseIPv6GroupList(text) {
  if (text === '') return [];
  const pieces = text.split(':');
  if (pieces.some((piece) => piece === '')) return null;
  const groups = [];
  for (let index = 0; index < pieces.length; index += 1) {
    const piece = pieces[index];
    if (piece.includes('.')) {
      if (index !== pieces.length - 1) return null;
      const ipv4 = parseDottedDecimalIPv4(piece);
      if (ipv4 === null) return null;
      groups.push((ipv4[0] << 8) | ipv4[1], (ipv4[2] << 8) | ipv4[3]);
    } else {
      if (!/^[0-9a-fA-F]{1,4}$/.test(piece)) return null;
      groups.push(Number.parseInt(piece, 16));
    }
  }
  return groups;
}

function parseIPv6Literal(text) {
  if (text.includes('%')) return null;
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const left = parseIPv6GroupList(halves[0]);
  if (left === null) return null;
  if (halves.length === 1) return left.length === 8 ? left : null;
  const right = parseIPv6GroupList(halves[1]);
  if (right === null) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...Array.from({ length: missing }, () => 0), ...right];
}

function classifyIPv4(value) {
  if (value === 0xa9fea9fe) return { category: 'cloudMetadata', label: 'cloud instance metadata endpoint' };
  if (value === 0xa9feaa17) return { category: 'cloudMetadata', label: 'EKS Pod Identity credential endpoint' };
  const first = Math.floor(value / 16777216);
  const second = Math.floor(value / 65536) % 256;
  const third = Math.floor(value / 256) % 256;
  if (first === 127) return { category: 'loopback', label: 'IPv4 loopback address' };
  if (first === 10) return { category: 'private', label: 'RFC 1918 private address' };
  if (first === 172 && second >= 16 && second <= 31) return { category: 'private', label: 'RFC 1918 private address' };
  if (first === 192 && second === 168) return { category: 'private', label: 'RFC 1918 private address' };
  if (first === 169 && second === 254) return { category: 'linkLocal', label: 'IPv4 link-local address' };
  if (first === 100 && second >= 64 && second <= 127) return { category: 'nonGlobal', label: 'shared carrier grade NAT address' };
  if (first === 0) return { category: 'nonGlobal', label: 'unspecified or local network address' };
  if ((first === 192 && second === 0 && third === 2) || (first === 198 && (second === 18 || second === 19)) || (first === 198 && second === 51 && third === 100) || (first === 203 && second === 0 && third === 113)) {
    return { category: 'nonGlobal', label: 'documentation, benchmarking, or protocol reserved address' };
  }
  if (first >= 224) return { category: 'nonGlobal', label: 'multicast, reserved, or broadcast address' };
  return { category: 'public', label: 'public address' };
}

function ipv4FromGroups(left, right) {
  return left * 65536 + right;
}

function classifyIPv6(groups) {
  if (groups[0] === 0xfd00 && groups[1] === 0x0ec2 && groups.slice(2, 7).every((group) => group === 0) && groups[7] === 0x23) {
    return { category: 'cloudMetadata', label: 'EKS Pod Identity credential endpoint' };
  }
  const allZero = groups.every((group) => group === 0);
  if (allZero) return { category: 'nonGlobal', label: 'IPv6 unspecified address' };
  if (groups.slice(0, 7).every((group) => group === 0) && groups[7] === 1) return { category: 'loopback', label: 'IPv6 loopback address' };
  if (groups.slice(0, 5).every((group) => group === 0) && groups[5] === 0xffff) {
    const embedded = classifyIPv4(ipv4FromGroups(groups[6], groups[7]));
    return { category: embedded.category, label: 'IPv4-mapped IPv6 ' + embedded.label, embeddedIPv4: true };
  }
  if (groups.slice(0, 6).every((group) => group === 0)) {
    const embedded = classifyIPv4(ipv4FromGroups(groups[6], groups[7]));
    return { category: embedded.category, label: 'IPv4-compatible IPv6 ' + embedded.label, embeddedIPv4: true };
  }
  if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0) {
    const embedded = classifyIPv4(ipv4FromGroups(groups[6], groups[7]));
    return { category: embedded.category, label: 'NAT64 IPv4-embedded ' + embedded.label, embeddedIPv4: true };
  }
  if ((groups[0] & 0xfe00) === 0xfc00) return { category: 'private', label: 'IPv6 unique local address' };
  if ((groups[0] & 0xffc0) === 0xfe80) return { category: 'linkLocal', label: 'IPv6 link-local address' };
  if ((groups[0] & 0xff00) === 0xff00) return { category: 'nonGlobal', label: 'IPv6 multicast address' };
  if (groups[0] === 0x2001 && groups[1] === 0x0db8) return { category: 'nonGlobal', label: 'IPv6 documentation address' };
  if (groups[0] === 0x2002) return { category: 'nonGlobal', label: '6to4 transition address' };
  if (groups[0] === 0x2001 && groups[1] === 0x0000) return { category: 'nonGlobal', label: 'Teredo transition address' };
  return { category: 'public', label: 'public IPv6 address' };
}

function validDnsName(host) {
  if (host.length === 0 || host.length > 253) return false;
  const labels = host.split('.');
  for (const label of labels) {
    if (label.length === 0 || label.length > 63) return false;
    if (!/^[A-Za-z0-9-]+$/.test(label)) return false;
    if (label.startsWith('-') || label.endsWith('-')) return false;
  }
  return true;
}

function stripTrailingDots(host) {
  let output = host;
  while (output.endsWith('.')) output = output.slice(0, -1);
  return output;
}

function classifyHost(host, bracketed) {
  const original = stripTrailingDots(host.toLowerCase());
  let lower = original;
  let internationalized = false;
  if (!bracketed && !original.includes(':')) {
    const ascii = domainToASCII(original);
    if (ascii === '') return { category: 'invalid', label: 'invalid DNS host name', host: original };
    internationalized = ascii !== original;
    lower = ascii;
  }
  const originalIpv4 = bracketed || original.includes(':') ? null : parseIPv4Literal(original);
  if (originalIpv4 !== null) {
    if (originalIpv4.ambiguous) return { category: 'ambiguousNumeric', label: 'ambiguous numeric IPv4 encoding', host: original, literal: 'ipv4', internationalized: false };
    const classification = classifyIPv4(originalIpv4.value);
    return { ...classification, host: original, literal: 'ipv4', canonicalIPv4: originalIpv4.canonical, nonCanonicalIPv4: originalIpv4.canonical !== original, internationalized: false };
  }
  if (lower === 'localhost' || lower.endsWith('.localhost')) return { category: 'loopback', label: 'localhost host name', host: lower, internationalized };
  if (bracketed || lower.includes(':')) {
    const ipv6 = parseIPv6Literal(lower);
    if (ipv6 === null) return { category: 'invalid', label: 'invalid IPv6 literal', host: lower, internationalized };
    return { ...classifyIPv6(ipv6), host: lower, literal: 'ipv6', internationalized };
  }
  const ipv4 = parseIPv4Literal(lower);
  if (ipv4 !== null) {
    if (ipv4.ambiguous) return { category: 'ambiguousNumeric', label: 'ambiguous numeric IPv4 encoding', host: lower, literal: 'ipv4', internationalized };
    const classification = classifyIPv4(ipv4.value);
    return { ...classification, host: lower, literal: 'ipv4', canonicalIPv4: ipv4.canonical, nonCanonicalIPv4: ipv4.canonical !== lower, internationalized };
  }
  if (!validDnsName(lower)) return { category: 'invalid', label: 'invalid DNS host name', host: lower, internationalized };
  if (internationalized) return { category: 'internationalized', label: 'internationalized host name', host: lower, internationalized };
  return { category: 'hostname', label: 'DNS host name', host: lower, internationalized };
}

function parseExtensions(text, offsetBase) {
  if (text === '') return [];
  const output = [];
  for (const item of text.split(',')) {
    if (item === '') throw urlSyntax('LDAP URL extension list contains an empty entry', offsetBase);
    const critical = item.startsWith('!');
    const body = critical ? item.slice(1) : item;
    const equals = body.indexOf('=');
    const type = equals < 0 ? body : body.slice(0, equals);
    const value = equals < 0 ? null : body.slice(equals + 1);
    if (!validateAttributeType(type)) throw urlSyntax('LDAP URL extension type is invalid', offsetBase);
    output.push(Object.freeze({ critical, type, value }));
  }
  return output;
}

export function parseLdapUrl(url) {
  assertString(url, 'url');
  if (url.length > URL_PARSER_LIMIT) throw new LdapCageError(LDAPCAGE_ERROR_CODES.INPUT_TOO_LARGE, 'LDAP URL exceeds the parser input limit', { detail: { limit: URL_PARSER_LIMIT, length: url.length } });
  const schemeMatch = /^([A-Za-z][A-Za-z0-9+.-]*):\/\//.exec(url);
  if (schemeMatch === null) throw urlSyntax('LDAP URL must use an explicit scheme followed by ://', 0);
  const scheme = schemeMatch[1].toLowerCase();
  if (!LDAP_SCHEMES.has(scheme)) throw urlSyntax('URL scheme must be ldap, ldaps, or ldapi', 0);
  const authorityStart = schemeMatch[0].length;
  if (url.includes('#')) throw urlSyntax('LDAP URLs do not allow fragment components', url.indexOf('#'));
  let authorityEnd = url.length;
  for (const marker of ['/', '?']) {
    const index = url.indexOf(marker, authorityStart);
    if (index >= 0 && index < authorityEnd) authorityEnd = index;
  }
  const authorityText = url.slice(authorityStart, authorityEnd);
  const authority = parseAuthority(authorityText, authorityStart, scheme);
  const rest = url.slice(authorityEnd);
  if (rest.startsWith('?')) throw urlSyntax('LDAP URL query components require a slash before the question mark', authorityEnd);
  if (rest !== '' && !rest.startsWith('/')) throw urlSyntax('LDAP URL path must begin with a slash', authorityEnd);
  const pieces = rest === '' ? [''] : rest.split('?');
  if (pieces.length > 5) throw urlSyntax('LDAP URL contains too many question mark separated components', authorityEnd);
  const pathPart = pieces[0] === '' ? '' : pieces[0].slice(1);
  if (pieces[0] !== '' && !pieces[0].startsWith('/')) throw urlSyntax('LDAP URL path must begin with a slash', authorityEnd);
  const dn = percentDecodeText(pathPart, authorityEnd + 1);
  try {
    parseDn(dn);
  } catch (error) {
    if (error instanceof LdapCageError) throw urlSyntax('LDAP URL contains an invalid embedded distinguished name', authorityEnd + 1, { message: error.message, offset: error.offset });
    throw error;
  }

  const attributeText = pieces.length > 1 ? percentDecodeText(pieces[1], authorityEnd) : '';
  const attributes = attributeText === '' ? [] : attributeText.split(',');
  for (const attribute of attributes) {
    if (!validateAttributeDescription(attribute)) throw urlSyntax('LDAP URL attribute list contains an invalid attribute description', authorityEnd);
  }
  const canonicalAttributes = attributes.map((attribute) => canonicalizeAttributeName(attribute));
  const scope = pieces.length > 2 ? percentDecodeText(pieces[2], authorityEnd) : '';
  if (scope !== '' && scope !== 'base' && scope !== 'one' && scope !== 'sub') throw urlSyntax('LDAP URL scope must be base, one, or sub', authorityEnd);
  const filterText = pieces.length > 3 ? percentDecodeText(pieces[3], authorityEnd) : '';
  if (filterText !== '') {
    try {
      parseFilter(filterText);
    } catch (error) {
      if (error instanceof LdapCageError) throw urlSyntax('LDAP URL contains an invalid embedded search filter', authorityEnd, { message: error.message, offset: error.offset });
      throw error;
    }
  }
  const extensionText = pieces.length > 4 ? percentDecodeText(pieces[4], authorityEnd) : '';
  const extensions = parseExtensions(extensionText, authorityEnd);
  const hostInfo = scheme === 'ldapi'
    ? { category: 'localSocket', label: 'local socket endpoint', host: authority.host, internationalized: false }
    : classifyHost(authority.host, authority.bracketed);
  const result = nullObject();
  result.scheme = scheme;
  result.host = authority.host;
  result.port = authority.port;
  result.credentials = authority.credentials;
  result.hostInfo = hostInfo;
  result.dn = dn;
  result.attributes = Object.freeze(canonicalAttributes);
  result.scope = scope === '' ? null : scope;
  result.filter = filterText === '' ? null : filterText;
  result.extensions = Object.freeze(extensions);
  return deepFreeze(result);
}

function cloneWithComponent(finding, component) {
  return makeFinding(finding.code, finding.severity, finding.message, {
    offset: finding.offset,
    attribute: finding.attribute,
    component,
    detail: finding.detail
  });
}

function pushHostFinding(classification, policy, findings, state) {
  const category = classification.category;
  const add = (severity, message) => pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.URL_UNTRUSTED_HOST, severity, message, { detail: { category, host: classification.host } }), policy.maxFindings, state);
  if (category === 'cloudMetadata') {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.URL_CLOUD_METADATA, policy.allowCloudMetadata ? 'low' : 'critical', 'LDAP URL targets the cloud instance metadata service', { detail: { host: classification.host } }), policy.maxFindings, state);
    return;
  }
  if (category === 'loopback' && !policy.allowLoopbackHosts) add('high', 'LDAP URL targets a loopback host');
  else if (category === 'private' && !policy.allowPrivateHosts) add('high', 'LDAP URL targets a private network host');
  else if (category === 'linkLocal' && !policy.allowLinkLocalHosts) add('high', 'LDAP URL targets a link-local host');
  else if (category === 'nonGlobal') add('high', 'LDAP URL targets a non-global or reserved address');
  else if (category === 'ambiguousNumeric') add('high', 'LDAP URL host uses an ambiguous numeric IP encoding');
  else if (category === 'invalid') add('high', 'LDAP URL host is not a valid DNS name or IP literal');
  if (classification.nonCanonicalIPv4) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.URL_NUMERIC_HOST_ENCODING, 'medium', 'IPv4 host uses decimal, octal, hexadecimal, collapsed, or non-canonical encoding', { detail: { host: classification.host, canonical: classification.canonicalIPv4 } }), policy.maxFindings, state);
  }
  if (classification.embeddedIPv4) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.URL_NUMERIC_HOST_ENCODING, 'medium', 'IPv6 host embeds an IPv4 address', { detail: { host: classification.host } }), policy.maxFindings, state);
  }
  if (category === 'internationalized' || classification.internationalized) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.URL_INTERNATIONALIZED_HOST, 'medium', 'internationalized host names require explicit IDN review before use', { detail: { host: classification.host } }), policy.maxFindings, state);
  }
}

export function auditLdapUrl(url, policyInput) {
  const policy = resolvePolicy(policyInput);
  const findings = [];
  const state = { capped: false };
  if (typeof url !== 'string') {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.URL_SYNTAX, 'critical', 'LDAP URL must be a string'), policy.maxFindings, state);
    return finishUrlAudit(url, policy, findings, state, null);
  }
  if (url.length > policy.maxUrlLength) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.URL_TOO_LONG, 'high', 'LDAP URL length exceeds policy budget', { detail: { length: url.length, maximum: policy.maxUrlLength } }), policy.maxFindings, state);
  }
  if (hasControlOrBidi(url)) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.URL_CONTROL_CHARACTER, 'high', 'LDAP URL contains a control or bidirectional formatting character'), policy.maxFindings, state);
  }
  let parsed = null;
  try {
    parsed = parseLdapUrl(url);
  } catch (error) {
    if (!(error instanceof LdapCageError)) throw error;
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.URL_SYNTAX, 'critical', error.message, { offset: error.offset, detail: error.detail }), policy.maxFindings, state);
    return finishUrlAudit(url, policy, findings, state, null);
  }

  if (parsed.scheme === 'ldap' && !policy.allowCleartextLdap) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.URL_CLEARTEXT, 'high', 'cleartext ldap:// URLs expose bind credentials and directory data'), policy.maxFindings, state);
  }
  if (parsed.scheme === 'ldapi' && !policy.allowLdapi) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.URL_LDAPI_BLOCKED, 'critical', 'ldapi:// local socket URLs are blocked because they can reach host-local services'), policy.maxFindings, state);
  }
  if (parsed.credentials && !policy.allowCredentialsInUrl) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.URL_CREDENTIALS, 'critical', 'LDAP URL authority contains credential-like user information'), policy.maxFindings, state);
  }
  if (parsed.host === '' && !policy.allowMissingUrlHost) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.URL_HOST_MISSING, 'high', 'LDAP URL does not name a host'), policy.maxFindings, state);
  }
  if (parsed.extensions.length > 0 && !policy.allowUrlExtensions) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.URL_EXTENSION_DENIED, 'high', 'LDAP URL extensions are disabled by policy', { detail: { count: parsed.extensions.length } }), policy.maxFindings, state);
  }
  for (const extension of parsed.extensions) {
    if (extension.critical && !policy.allowCriticalUrlExtensions) {
      pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.URL_CRITICAL_EXTENSION_DENIED, 'high', 'critical LDAP URL extensions are blocked unless explicitly allowed because their semantics change the operation', { component: 'extension', detail: { type: extension.type } }), policy.maxFindings, state);
    }
    if ((extension.value !== null && hasControlOrBidi(extension.value)) || hasControlOrBidi(extension.type)) {
      pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.URL_CONTROL_CHARACTER, 'high', 'LDAP URL extension contains a control or bidirectional formatting character after percent decoding', { component: 'extension', detail: { type: extension.type } }), policy.maxFindings, state);
    }
  }
  if (parsed.attributes.length > policy.maxUrlAttributes) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.URL_TOO_MANY_ATTRIBUTES, 'high', 'LDAP URL requested attribute count exceeds policy budget', { detail: { count: parsed.attributes.length, maximum: policy.maxUrlAttributes } }), policy.maxFindings, state);
  }
  if (parsed.host !== '' && hasControlOrBidi(parsed.host)) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.URL_CONTROL_CHARACTER, 'high', 'LDAP URL host contains a control or bidirectional formatting character after percent decoding', { component: 'host' }), policy.maxFindings, state);
  }
  const defaultPort = parsed.scheme === 'ldap' ? 389 : parsed.scheme === 'ldaps' ? 636 : null;
  if (parsed.port !== null && defaultPort !== null && parsed.port !== defaultPort) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.URL_NONSTANDARD_PORT, 'low', 'LDAP URL uses a non-standard port that should be reviewed in SSRF-sensitive trust boundaries', { detail: { port: parsed.port, scheme: parsed.scheme } }), policy.maxFindings, state);
  }
  if (parsed.host !== '') pushHostFinding(parsed.hostInfo, policy, findings, state);

  const dnReport = auditDn(parsed.dn, policy);
  for (const finding of dnReport.findings) pushFinding(findings, cloneWithComponent(finding, 'dn'), policy.maxFindings, state);
  if (parsed.filter !== null) {
    const filterReport = auditFilter(parsed.filter, policy);
    for (const finding of filterReport.findings) pushFinding(findings, cloneWithComponent(finding, 'filter'), policy.maxFindings, state);
  }
  return finishUrlAudit(url, policy, findings, state, parsed);
}

function finishUrlAudit(url, policy, findings, state, parsed) {
  const result = nullObject();
  result.safe = !hasBlockingFinding(findings);
  result.findings = Object.freeze(findings);
  result.metrics = parsed === null ? Object.freeze({ length: typeof url === 'string' ? url.length : 0, attributes: 0, extensions: 0, hasExplicitFilter: false }) : Object.freeze({
    length: url.length,
    attributes: parsed.attributes.length,
    extensions: parsed.extensions.length,
    hasExplicitFilter: parsed.filter !== null,
    hostCategory: parsed.hostInfo.category,
    scheme: parsed.scheme
  });
  result.url = parsed === null ? null : Object.freeze({
    scheme: parsed.scheme,
    host: parsed.host,
    port: parsed.port,
    dn: parsed.dn,
    attributes: parsed.attributes,
    scope: parsed.scope,
    hasExplicitFilter: parsed.filter !== null,
    extensions: parsed.extensions
  });
  result.policy = policy.name;
  result.stats = Object.freeze({ findingsTotal: findings.length, findingsCapped: state.capped });
  return deepFreeze(result);
}

function firstBlockingFinding(report) {
  return report.findings.find((finding) => finding.severity === 'critical' || finding.severity === 'high') || null;
}

export function validateLdapUrl(url, policyInput) {
  parseLdapUrl(url);
  const report = auditLdapUrl(url, policyInput);
  const blocking = firstBlockingFinding(report);
  if (blocking !== null) throw new LdapCageError(LDAPCAGE_ERROR_CODES.URL_UNSAFE, blocking.message, { offset: blocking.offset, detail: blocking });
  return true;
}

export function isSafeLdapUrl(url, policyInput) {
  try {
    return auditLdapUrl(url, policyInput).safe;
  } catch {
    return false;
  }
}
