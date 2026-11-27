export function nullObject() {
  return Object.create(null);
}

export function deepFreeze(value) {
  if (value === null || (typeof value !== 'object' && typeof value !== 'function')) return value;
  const seen = new Set();
  const objects = [];
  const stack = [value];
  while (stack.length > 0) {
    const current = stack.pop();
    if (current === null || (typeof current !== 'object' && typeof current !== 'function')) continue;
    if (seen.has(current)) continue;
    seen.add(current);
    objects.push(current);
    if (current instanceof Uint8Array) continue;
    for (const key of Object.keys(current)) stack.push(current[key]);
  }
  for (let index = objects.length - 1; index >= 0; index -= 1) Object.freeze(objects[index]);
  return value;
}

export function assertString(value, name) {
  if (typeof value !== 'string') {
    const error = new TypeError(name + ' must be a string');
    error.code = 'LDAPCAGE_INPUT_TYPE';
    throw error;
  }
}

export function stringToBytes(value) {
  return Array.from(new TextEncoder().encode(value));
}

export function bytesToHex(bytes) {
  let out = '';
  for (const byte of bytes) out += byte.toString(16).padStart(2, '0');
  return out;
}

export function decodeUtf8(bytes) {
  try {
    return { valid: true, value: new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(bytes)) };
  } catch {
    return { valid: false, value: null };
  }
}

export function isHexDigit(character) {
  return (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f') || (character >= 'A' && character <= 'F');
}

function stripLeadingZeros(text) {
  const stripped = text.replace(/^0+/, '');
  return stripped === '' ? '0' : stripped;
}

export function canonicalizeNumericOid(oid) {
  if (!/^\d+(?:\.\d+)*$/.test(oid)) return null;
  const parts = oid.split('.').map(stripLeadingZeros);
  if (parts.length < 2) return null;
  if (!/^\d+$/.test(parts[0]) || Number(parts[0]) > 2) return null;
  if ((parts[0] === '0' || parts[0] === '1') && Number(parts[1]) > 39) return null;
  for (const part of parts) {
    if (part.length > 30) return null;
  }
  return parts.join('.');
}

export function isNumericOid(text) {
  return canonicalizeNumericOid(text) !== null;
}

export function validateAttributeType(name) {
  if (typeof name !== 'string' || name.length === 0 || name.length > 256) return false;
  if (/^\d/.test(name)) return canonicalizeNumericOid(name) !== null;
  return /^[A-Za-z][A-Za-z0-9-]*$/.test(name);
}

export function validateAttributeDescription(name) {
  if (typeof name !== 'string' || name.length === 0 || name.length > 512) return false;
  const parts = name.split(';');
  if (!validateAttributeType(parts[0])) return false;
  for (let index = 1; index < parts.length; index += 1) {
    if (!/^[A-Za-z0-9][A-Za-z0-9-]*$/.test(parts[index])) return false;
  }
  return true;
}

export function canonicalizeAttributeType(name) {
  if (!validateAttributeType(name)) return null;
  if (/^\d/.test(name)) return canonicalizeNumericOid(name);
  return name.toLowerCase();
}

export function canonicalizeAttributeName(name) {
  if (!validateAttributeDescription(name)) return null;
  const parts = name.split(';');
  const base = canonicalizeAttributeType(parts[0]);
  if (base === null) return null;
  if (parts.length === 1) return base;
  return base + ';' + parts.slice(1).map((part) => part.toLowerCase()).join(';');
}

export function attributeBaseName(name) {
  const canonical = canonicalizeAttributeName(name);
  if (canonical === null) return null;
  return canonical.split(';')[0];
}

const ATTRIBUTE_OID_ALIASES = Object.freeze(Object.assign(nullObject(), {
  '2.5.4.0': 'objectclass',
  '2.5.4.3': 'cn',
  '2.5.4.35': 'userpassword',
  '2.5.4.49': 'distinguishedname',
  '0.9.2342.19200300.100.1.1': 'uid',
  '0.9.2342.19200300.100.1.3': 'mail',
  '0.9.2342.19200300.100.1.25': 'dc',
  '1.2.840.113556.1.2.102': 'memberof',
  '1.2.840.113556.1.4.90': 'unicodepwd',
  '1.2.840.113556.1.4.221': 'samaccountname',
  '1.2.840.113556.1.4.656': 'userprincipalname'
}));

const ATTRIBUTE_ALIAS_TO_OID = Object.freeze(Object.assign(nullObject(), Object.fromEntries(Object.entries(ATTRIBUTE_OID_ALIASES).map(([oid, name]) => [name, oid]))));

export function attributeSecurityBaseName(name) {
  const base = attributeBaseName(name);
  if (base === null) return null;
  return ATTRIBUTE_OID_ALIASES[base] || base;
}

export function attributeSecurityKeys(name) {
  const canonical = canonicalizeAttributeName(name);
  if (canonical === null) return [];
  const parts = canonical.split(';');
  const base = parts[0];
  const optionSuffix = parts.length > 1 ? ';' + parts.slice(1).join(';') : '';
  const keys = new Set([canonical, base]);
  const descriptor = ATTRIBUTE_OID_ALIASES[base];
  if (descriptor !== undefined) {
    keys.add(descriptor);
    if (optionSuffix !== '') keys.add(descriptor + optionSuffix);
  }
  const oid = ATTRIBUTE_ALIAS_TO_OID[base];
  if (oid !== undefined) {
    keys.add(oid);
    if (optionSuffix !== '') keys.add(oid + optionSuffix);
  }
  return [...keys];
}

export function validateMatchingRule(name) {
  return validateAttributeType(name);
}

export function canonicalizeMatchingRule(name) {
  return canonicalizeAttributeType(name);
}

export function isPrototypePollutionName(name) {
  const lower = String(name).toLowerCase();
  return lower === '__proto__' || lower === 'constructor' || lower === 'prototype' || lower === 'tostring' || lower === 'valueof';
}

export function controlOrBidiCodePoint(character) {
  const code = character.codePointAt(0);
  if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) return true;
  if (code === 0x061c || code === 0x200e || code === 0x200f) return true;
  if (code >= 0x202a && code <= 0x202e) return true;
  if (code >= 0x2066 && code <= 0x2069) return true;
  return false;
}

export function hasControlOrBidi(value) {
  for (const character of String(value)) {
    if (controlOrBidiCodePoint(character)) return true;
  }
  return false;
}

export function normalizeScalar(value, name) {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (typeof value === 'bigint') return String(value);
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  throw new TypeError(name + ' must be a string, finite number, bigint, or boolean');
}

export function makeFinding(code, severity, message, options = {}) {
  const finding = nullObject();
  finding.code = code;
  finding.severity = severity;
  finding.message = message;
  if (typeof options.offset === 'number') finding.offset = options.offset;
  if (typeof options.attribute === 'string') finding.attribute = options.attribute;
  if (typeof options.component === 'string') finding.component = options.component;
  if (options.detail !== undefined) finding.detail = deepFreeze(options.detail);
  return Object.freeze(finding);
}

export function hasBlockingFinding(findings) {
  return findings.some((finding) => finding.severity === 'critical' || finding.severity === 'high');
}

export function pushFinding(findings, finding, maxFindings, state) {
  if (findings.length < maxFindings) {
    findings.push(finding);
    return;
  }
  if (!state.capped) {
    state.capped = true;
    findings.push(makeFinding('LDAPCAGE_FINDINGS_CAP', 'high', 'finding budget was reached; later findings were suppressed'));
  }
}
