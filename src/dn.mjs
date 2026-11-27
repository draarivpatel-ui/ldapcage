import { LDAPCAGE_ERROR_CODES, LDAPCAGE_FINDING_CODES, LdapCageError } from './errors.mjs';
import { resolvePolicy } from './policy.mjs';
import { assertString, attributeSecurityBaseName, attributeSecurityKeys, bytesToHex, canonicalizeAttributeType, decodeUtf8, deepFreeze, hasBlockingFinding, hasControlOrBidi, isHexDigit, isPrototypePollutionName, makeFinding, normalizeScalar, nullObject, pushFinding, stringToBytes, validateAttributeType } from './util.mjs';

const PARSER_INPUT_LIMIT = 1024 * 1024;
const ESCAPABLE_DN_CHARACTERS = new Set([' ', '"', '\\', '+', ',', ';', '<', '>', '=', '#']);

function dnSyntax(message, offset, detail) {
  return new LdapCageError(LDAPCAGE_ERROR_CODES.DN_SYNTAX, message, { offset, detail });
}

function validateDnInput(dn) {
  assertString(dn, 'dn');
  if (dn.length > PARSER_INPUT_LIMIT) {
    throw new LdapCageError(LDAPCAGE_ERROR_CODES.INPUT_TOO_LARGE, 'distinguished name exceeds the parser input limit', { detail: { limit: PARSER_INPUT_LIMIT, length: dn.length } });
  }
}

function readAttributeType(dn, position) {
  const start = position.index;
  while (position.index < dn.length && dn[position.index] !== '=') {
    const character = dn[position.index];
    if (character === ',' || character === '+') throw dnSyntax('relative distinguished name is missing an equals sign', start);
    position.index += 1;
  }
  if (position.index >= dn.length) throw dnSyntax('attribute type is missing an equals sign', start);
  if (position.index === start) throw dnSyntax('attribute type is empty', start);
  const attribute = dn.slice(start, position.index);
  if (!validateAttributeType(attribute)) throw dnSyntax('attribute type is not a valid descriptor or numeric OID', start);
  position.index += 1;
  return { attribute, attributeKey: canonicalizeAttributeType(attribute) };
}

function readHexValue(dn, position, valueStart) {
  let index = position.index + 1;
  while (index < dn.length && dn[index] !== ',' && dn[index] !== '+') {
    if (!isHexDigit(dn[index])) throw dnSyntax('BER hexadecimal DN value contains a non-hexadecimal character', index);
    index += 1;
  }
  const digits = dn.slice(position.index + 1, index);
  if (digits.length === 0 || digits.length % 2 !== 0) throw dnSyntax('BER hexadecimal DN value must contain an even non-zero number of digits', valueStart);
  const bytes = [];
  for (let cursor = 0; cursor < digits.length; cursor += 2) bytes.push(Number.parseInt(digits.slice(cursor, cursor + 2), 16));
  position.index = index;
  return { bytes, hexValue: true, lastDirectSpace: false, units: 1 };
}

function readDnValue(dn, position) {
  const valueStart = position.index;
  if (position.index < dn.length && dn[position.index] === '#') {
    const hex = readHexValue(dn, position, valueStart);
    return { ...hex, rawValue: dn.slice(valueStart, position.index) };
  }
  const bytes = [];
  let units = 0;
  let lastDirectSpace = false;
  for (;;) {
    if (position.index >= dn.length) break;
    const character = dn[position.index];
    if (character === ',' || character === '+') break;
    if (character === '\\') {
      if (position.index + 1 >= dn.length) throw dnSyntax('DN value ends after a backslash', position.index);
      const first = dn[position.index + 1];
      const second = position.index + 2 < dn.length ? dn[position.index + 2] : '';
      if (second !== '' && isHexDigit(first) && isHexDigit(second)) {
        bytes.push(Number.parseInt(first + second, 16));
        position.index += 3;
      } else if (ESCAPABLE_DN_CHARACTERS.has(first)) {
        bytes.push(first.charCodeAt(0));
        position.index += 2;
      } else {
        throw dnSyntax('DN value contains an invalid backslash escape', position.index);
      }
      units += 1;
      lastDirectSpace = false;
      continue;
    }
    const codePoint = dn.codePointAt(position.index);
    if (codePoint === 0) {
      throw dnSyntax('DN value contains an unescaped NUL character', position.index);
    }
    if (character === '"' || character === ';' || character === '<' || character === '>') {
      throw dnSyntax('special DN character must be escaped in a value', position.index);
    }
    if (units === 0 && character === ' ') throw dnSyntax('leading spaces in DN values must be escaped', position.index);
    const text = String.fromCodePoint(codePoint);
    bytes.push(...stringToBytes(text));
    position.index += codePoint > 0xffff ? 2 : 1;
    units += 1;
    lastDirectSpace = character === ' ';
  }
  if (lastDirectSpace) throw dnSyntax('trailing spaces in DN values must be escaped', position.index - 1);
  return { bytes, hexValue: false, lastDirectSpace, units, rawValue: dn.slice(valueStart, position.index) };
}

function parseAtv(dn, position) {
  const start = position.index;
  const attributeInfo = readAttributeType(dn, position);
  const valueStart = position.index;
  const value = readDnValue(dn, position);
  const decoded = decodeUtf8(value.bytes);
  return {
    attribute: attributeInfo.attribute,
    attributeKey: attributeInfo.attributeKey,
    rawValue: value.rawValue,
    value: decoded.value,
    validUtf8: decoded.valid,
    valueBytes: Object.freeze(value.bytes),
    valueHex: bytesToHex(value.bytes),
    hexValue: value.hexValue,
    start,
    valueStart,
    end: position.index
  };
}

function parseRdn(dn, position) {
  const start = position.index;
  const components = [];
  const seen = new Set();
  for (;;) {
    const component = parseAtv(dn, position);
    if (seen.has(component.attributeKey)) throw dnSyntax('multi-valued RDN cannot contain the same attribute type twice', component.start);
    seen.add(component.attributeKey);
    components.push(component);
    if (position.index < dn.length && dn[position.index] === '+') {
      position.index += 1;
      if (position.index >= dn.length || dn[position.index] === ',' || dn[position.index] === '+') throw dnSyntax('plus sign must be followed by another attribute type and value', position.index);
      continue;
    }
    break;
  }
  return { type: 'rdn', components: Object.freeze(components), start, end: position.index };
}

function canonicalByteValue(bytes) {
  let output = '';
  for (let index = 0; index < bytes.length; index += 1) {
    const byte = bytes[index];
    const leading = index === 0;
    const trailing = index === bytes.length - 1;
    if (byte === 0 || byte < 0x20 || byte >= 0x7f) {
      output += '\\' + byte.toString(16).toUpperCase().padStart(2, '0');
      continue;
    }
    const character = String.fromCharCode(byte);
    if (character === ',' || character === '+' || character === '"' || character === '\\' || character === '<' || character === '>' || character === ';' || character === '=') {
      output += '\\' + character;
    } else if (character === ' ' && (leading || trailing)) {
      output += '\\ ';
    } else if (character === '#' && leading) {
      output += '\\#';
    } else {
      output += character;
    }
  }
  return output;
}

function canonicalRdn(rdn) {
  return rdn.components
    .map((component) => ({ key: component.attributeKey, hex: component.valueHex, bytes: component.valueBytes, hexValue: component.hexValue }))
    .sort((left, right) => (left.key + '=' + left.hex).localeCompare(right.key + '=' + right.hex))
    .map((component) => component.key + '=' + (component.hexValue ? '#' + component.hex.toUpperCase() : canonicalByteValue(component.bytes)))
    .join('+');
}

function canonicalDn(rdns) {
  return rdns.map(canonicalRdn).join(',');
}

export function parseDn(dn) {
  validateDnInput(dn);
  if (dn.length === 0) {
    return deepFreeze({ dn, rdns: Object.freeze([]), canonical: '', metrics: Object.freeze({ length: 0, rdnCount: 0, multiValuedRdns: 0, maxComponents: 0, hexValues: 0 }) });
  }
  const position = { index: 0 };
  const rdns = [];
  while (position.index < dn.length) {
    if (dn[position.index] === ',') throw dnSyntax('distinguished name contains an empty RDN', position.index);
    const rdn = parseRdn(dn, position);
    rdns.push(rdn);
    if (position.index === dn.length) break;
    if (dn[position.index] !== ',') throw dnSyntax('RDN must end at a comma or at the end of the distinguished name', position.index);
    position.index += 1;
    if (position.index === dn.length) throw dnSyntax('distinguished name cannot end with a comma', position.index - 1);
  }
  let multiValuedRdns = 0;
  let maxComponents = 0;
  let hexValues = 0;
  for (const rdn of rdns) {
    if (rdn.components.length > 1) multiValuedRdns += 1;
    if (rdn.components.length > maxComponents) maxComponents = rdn.components.length;
    for (const component of rdn.components) if (component.hexValue) hexValues += 1;
  }
  const metrics = Object.freeze({ length: dn.length, rdnCount: rdns.length, multiValuedRdns, maxComponents, hexValues });
  return deepFreeze({ dn, rdns: Object.freeze(rdns), canonical: canonicalDn(rdns), metrics });
}

export function escapeDnValue(value) {
  assertString(value, 'value');
  return canonicalByteValue(stringToBytes(value));
}

function componentKey(component) {
  return component.attributeKey + '=' + (component.hexValue ? 'ber:' : 'string:') + component.valueHex;
}

function rdnEquals(left, right) {
  if (left.components.length !== right.components.length) return false;
  const leftKeys = left.components.map(componentKey).sort();
  const rightKeys = right.components.map(componentKey).sort();
  for (let index = 0; index < leftKeys.length; index += 1) {
    if (leftKeys[index] !== rightKeys[index]) return false;
  }
  return true;
}

export function isDnWithinBase(dn, baseDn) {
  try {
    const child = parseDn(dn);
    const base = parseDn(baseDn);
    if (base.rdns.length > child.rdns.length) return false;
    const offset = child.rdns.length - base.rdns.length;
    for (let index = 0; index < base.rdns.length; index += 1) {
      if (!rdnEquals(child.rdns[offset + index], base.rdns[index])) return false;
    }
    return true;
  } catch {
    return false;
  }
}

function addPolicySet(policy, key) {
  return new Set(policy[key] === null ? [] : policy[key]);
}

function auditDnAttributes(parsed, policy, findings, state) {
  const denied = addPolicySet(policy, 'deniedAttributes');
  const allowed = policy.allowedAttributes === null ? null : addPolicySet(policy, 'allowedAttributes');
  const sensitive = addPolicySet(policy, 'sensitiveAttributes');
  for (const rdn of parsed.rdns) {
    for (const component of rdn.components) {
      const keys = attributeSecurityKeys(component.attribute);
      const base = attributeSecurityBaseName(component.attribute);
      const matches = (set) => keys.some((key) => set.has(key));
      if (isPrototypePollutionName(base)) {
        pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.DN_PROTOTYPE_POLLUTION_ATTRIBUTE, 'critical', 'DN attribute name can mutate object prototypes or object methods in downstream JavaScript code', { offset: component.start, attribute: component.attribute }), policy.maxFindings, state);
      }
      if (matches(denied)) {
        pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.DN_ATTRIBUTE_DENIED, 'critical', 'DN attribute is denied by policy', { offset: component.start, attribute: component.attribute }), policy.maxFindings, state);
      }
      if (allowed !== null && !matches(allowed)) {
        pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.DN_ATTRIBUTE_NOT_ALLOWED, 'high', 'DN attribute is not in the policy allowlist', { offset: component.start, attribute: component.attribute }), policy.maxFindings, state);
      }
      if (matches(sensitive)) {
        pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.DN_SENSITIVE_ATTRIBUTE, policy.blockSensitiveAttributes ? 'high' : 'medium', 'DN attribute refers to a password, secret, token, or key attribute', { offset: component.start, attribute: component.attribute }), policy.maxFindings, state);
      }
      if (component.valueBytes.includes(0)) {
        pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.DN_NUL_BYTE, 'critical', 'DN value contains a NUL byte', { offset: component.valueStart, attribute: component.attribute }), policy.maxFindings, state);
      }
      if ((component.value !== null && hasControlOrBidi(component.value)) || !component.validUtf8) {
        pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.DN_CONTROL_CHARACTER, 'high', 'DN value contains a control character, bidirectional formatting character, or invalid UTF-8', { offset: component.valueStart, attribute: component.attribute }), policy.maxFindings, state);
      }
      if (component.rawValue.length > policy.maxDnValueLength) {
        pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.DN_VALUE_TOO_LONG, 'high', 'DN value length exceeds policy budget', { offset: component.valueStart, attribute: component.attribute, detail: { length: component.rawValue.length, maximum: policy.maxDnValueLength } }), policy.maxFindings, state);
      }
    }
  }
}

export function auditDn(dn, policyInput) {
  const policy = resolvePolicy(policyInput);
  const findings = [];
  const state = { capped: false };
  let parsed = null;
  if (typeof dn === 'string' && /(?:^|[,+])__proto__=/i.test(dn)) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.DN_PROTOTYPE_POLLUTION_ATTRIBUTE, 'critical', 'DN attribute name can mutate object prototypes in downstream JavaScript code', { attribute: '__proto__' }), policy.maxFindings, state);
  }
  try {
    parsed = parseDn(dn);
  } catch (error) {
    if (!(error instanceof LdapCageError)) throw error;
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.DN_SYNTAX, 'critical', error.message, { offset: error.offset }), policy.maxFindings, state);
    return finishDnAudit(dn, policy, findings, state, null);
  }
  const metrics = parsed.metrics;
  if (metrics.length > policy.maxDnLength) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.DN_TOO_LONG, 'high', 'distinguished name length exceeds policy budget', { detail: { length: metrics.length, maximum: policy.maxDnLength } }), policy.maxFindings, state);
  }
  if (metrics.rdnCount > policy.maxDnRdns) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.DN_TOO_MANY_RDNS, 'high', 'distinguished name RDN count exceeds policy budget', { detail: { rdnCount: metrics.rdnCount, maximum: policy.maxDnRdns } }), policy.maxFindings, state);
  }
  if (metrics.multiValuedRdns > policy.maxDnMultiValued) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.DN_TOO_MANY_MULTIVALUED, 'high', 'too many multi-valued RDNs in distinguished name', { detail: { count: metrics.multiValuedRdns, maximum: policy.maxDnMultiValued } }), policy.maxFindings, state);
  }
  if (metrics.multiValuedRdns > 0) {
    const severity = policy.allowMultiValuedRdn ? 'low' : 'high';
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.DN_MULTIVALUED_RDN, severity, 'multi-valued RDNs are valid but must be compared as unordered sets', { detail: { count: metrics.multiValuedRdns } }), policy.maxFindings, state);
  }
  auditDnAttributes(parsed, policy, findings, state);
  if (policy.baseDn !== null) {
    if (!isDnWithinBase(dn, policy.baseDn)) {
      pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.DN_OUTSIDE_BASE, 'critical', 'distinguished name is outside the configured base subtree', { detail: { baseDn: policy.baseDn } }), policy.maxFindings, state);
    }
  }
  return finishDnAudit(dn, policy, findings, state, parsed);
}

function finishDnAudit(dn, policy, findings, state, parsed) {
  const result = nullObject();
  result.safe = !hasBlockingFinding(findings);
  result.findings = Object.freeze(findings);
  result.metrics = parsed === null ? Object.freeze({ length: dn.length, rdnCount: 0, multiValuedRdns: 0, maxComponents: 0, hexValues: 0 }) : parsed.metrics;
  result.policy = policy.name;
  result.stats = Object.freeze({ findingsTotal: findings.length, findingsCapped: state.capped });
  return deepFreeze(result);
}

function firstBlockingFinding(report) {
  return report.findings.find((finding) => finding.severity === 'critical' || finding.severity === 'high') || null;
}

export function validateDn(dn, policyInput) {
  parseDn(dn);
  const report = auditDn(dn, policyInput);
  const blocking = firstBlockingFinding(report);
  if (blocking !== null) {
    throw new LdapCageError(LDAPCAGE_ERROR_CODES.DN_UNSAFE, blocking.message, { offset: blocking.offset, detail: blocking });
  }
  return true;
}

export function isSafeDn(dn, policyInput) {
  try {
    return auditDn(dn, policyInput).safe;
  } catch {
    return false;
  }
}

function normalizeComponentInput(component, index) {
  if (!component || typeof component !== 'object' || Array.isArray(component)) {
    throw new LdapCageError(LDAPCAGE_ERROR_CODES.DN_SYNTAX, 'RDN component must be an attribute and value object', { detail: { index } });
  }
  if (typeof component.attribute === 'string' && Object.hasOwn(component, 'value')) {
    return [[component.attribute, component.value]];
  }
  return Object.entries(component);
}

function normalizeRdnInput(entry, index) {
  const pairs = [];
  if (Array.isArray(entry)) {
    for (const component of entry) pairs.push(...normalizeComponentInput(component, index));
  } else {
    pairs.push(...normalizeComponentInput(entry, index));
  }
  if (pairs.length === 0) throw new LdapCageError(LDAPCAGE_ERROR_CODES.DN_SYNTAX, 'RDN must contain at least one attribute value pair', { detail: { index } });
  const seen = new Set();
  const output = [];
  for (const [attribute, rawValue] of pairs) {
    if (!validateAttributeType(attribute)) throw new LdapCageError(LDAPCAGE_ERROR_CODES.DN_SYNTAX, 'RDN attribute type is invalid', { detail: { attribute } });
    const key = canonicalizeAttributeType(attribute);
    if (isPrototypePollutionName(key)) throw new LdapCageError(LDAPCAGE_ERROR_CODES.DN_SYNTAX, 'RDN attribute type is unsafe', { detail: { attribute } });
    if (seen.has(key)) throw new LdapCageError(LDAPCAGE_ERROR_CODES.DN_SYNTAX, 'multi-valued RDN cannot repeat an attribute type', { detail: { attribute } });
    seen.add(key);
    const value = normalizeScalar(rawValue, 'DN value');
    if (value.length === 0) throw new LdapCageError(LDAPCAGE_ERROR_CODES.DN_SYNTAX, 'DN values cannot be empty when using buildDn', { detail: { attribute } });
    output.push(key + '=' + escapeDnValue(value));
  }
  return output.sort().join('+');
}

export function buildDn(rdns, baseDn = '') {
  if (!Array.isArray(rdns)) throw new LdapCageError(LDAPCAGE_ERROR_CODES.DN_SYNTAX, 'buildDn requires an array of RDN objects');
  const parts = rdns.map((entry, index) => normalizeRdnInput(entry, index));
  let base = '';
  if (baseDn !== '') {
    try {
      base = parseDn(baseDn).canonical;
    } catch (error) {
      if (error instanceof LdapCageError) throw error;
      throw new LdapCageError(LDAPCAGE_ERROR_CODES.DN_SYNTAX, 'base DN is invalid');
    }
  }
  if (base !== '') parts.push(base);
  const output = parts.join(',');
  parseDn(output);
  return output;
}
