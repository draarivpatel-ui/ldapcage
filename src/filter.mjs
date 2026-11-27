import { LDAPCAGE_ERROR_CODES, LDAPCAGE_FINDING_CODES, SEVERITY, LdapCageError } from './errors.mjs';
import { resolvePolicy } from './policy.mjs';
import { assertString, attributeSecurityBaseName, attributeSecurityKeys, canonicalizeAttributeName, canonicalizeMatchingRule, controlOrBidiCodePoint, decodeUtf8, deepFreeze, hasBlockingFinding, hasControlOrBidi, isHexDigit, isPrototypePollutionName, makeFinding, normalizeScalar, nullObject, pushFinding, stringToBytes, validateAttributeDescription, validateMatchingRule } from './util.mjs';

const PARSER_INPUT_LIMIT = 1024 * 1024;
const USER_IDENTIFIER_ATTRIBUTES = new Set(['uid', 'samaccountname', 'userprincipalname', 'mail', 'cn', 'dn', 'distinguishedname', 'employeeid', 'userid']);

function filterSyntax(message, offset, detail) {
  return new LdapCageError(LDAPCAGE_ERROR_CODES.FILTER_SYNTAX, message, { offset, detail });
}

function validateFilterInput(filter) {
  assertString(filter, 'filter');
  if (filter.length > PARSER_INPUT_LIMIT) {
    throw new LdapCageError(LDAPCAGE_ERROR_CODES.INPUT_TOO_LARGE, 'filter exceeds the parser input limit', { detail: { limit: PARSER_INPUT_LIMIT, length: filter.length } });
  }
}

function hexByte(text, index) {
  return Number.parseInt(text[index] + text[index + 1], 16);
}

function decodeAssertionRaw(raw) {
  const bytes = [];
  let index = 0;
  while (index < raw.length) {
    const character = raw[index];
    if (character === '\\') {
      bytes.push(hexByte(raw, index + 1));
      index += 3;
      continue;
    }
    const codePoint = raw.codePointAt(index);
    const text = String.fromCodePoint(codePoint);
    bytes.push(...stringToBytes(text));
    index += codePoint > 0xffff ? 2 : 1;
  }
  const decoded = decodeUtf8(bytes);
  return { bytes, validUtf8: decoded.valid, value: decoded.value };
}

function validateRawEscapes(text, absoluteOffset) {
  for (let index = 0; index < text.length; index += 1) {
    if (text[index] !== '\\') continue;
    if (index + 2 >= text.length || !isHexDigit(text[index + 1]) || !isHexDigit(text[index + 2])) {
      throw filterSyntax('backslash in a filter value must be followed by two hexadecimal digits', absoluteOffset + index);
    }
    index += 2;
  }
}

function findItemEnd(filter, position) {
  let index = position;
  while (index < filter.length) {
    const character = filter[index];
    if (character === '\\') {
      if (index + 2 >= filter.length || !isHexDigit(filter[index + 1]) || !isHexDigit(filter[index + 2])) {
        throw filterSyntax('backslash in a filter value must be followed by two hexadecimal digits', index);
      }
      index += 3;
      continue;
    }
    if (character === '(') throw filterSyntax('unescaped opening parenthesis inside a filter item', index);
    if (character === ')') return index;
    if (character === '\0') throw filterSyntax('NUL must be encoded as the hexadecimal escape \\00', index);
    index += 1;
  }
  throw filterSyntax('filter item is missing its closing parenthesis', position);
}

function parseExtensiblePrefix(prefix, absoluteOffset) {
  if (!prefix.endsWith(':')) throw filterSyntax('extensible match is missing its final colon', absoluteOffset);
  const body = prefix.slice(0, -1);
  const parts = body.split(':');
  let attribute = null;
  let dnAttributes = false;
  let matchingRule = null;

  if (parts[0] !== '') {
    if (parts.length < 1 || parts.length > 3) throw filterSyntax('extensible match has too many colon separated parts', absoluteOffset);
    attribute = parts[0];
    if (!validateAttributeDescription(attribute)) throw filterSyntax('extensible match attribute name is invalid', absoluteOffset);
    if (parts.length >= 2) {
      if (parts[1] === 'dn' || parts[1] === 'DN') {
        dnAttributes = true;
        if (parts.length === 3) matchingRule = parts[2];
      } else {
        if (parts.length !== 2) throw filterSyntax('extensible match DN marker is in the wrong position', absoluteOffset);
        matchingRule = parts[1];
      }
    }
  } else {
    if (parts.length === 2 && parts[1] !== 'dn' && parts[1] !== 'DN') {
      matchingRule = parts[1];
    } else if (parts.length === 3 && (parts[1] === 'dn' || parts[1] === 'DN')) {
      dnAttributes = true;
      matchingRule = parts[2];
    } else {
      throw filterSyntax('extensible match without an attribute requires a matching rule', absoluteOffset);
    }
    if (!matchingRule) throw filterSyntax('extensible match without an attribute requires a matching rule', absoluteOffset);
  }

  if (matchingRule !== null && (matchingRule.length === 0 || !validateMatchingRule(matchingRule))) {
    throw filterSyntax('extensible match matching rule is invalid', absoluteOffset);
  }
  if (parts.some((part, index) => index !== 0 && part !== 'dn' && part !== 'DN' && part === '')) {
    throw filterSyntax('extensible match contains an empty colon separated part', absoluteOffset);
  }
  return {
    attribute,
    attributeKey: attribute === null ? null : canonicalizeAttributeName(attribute),
    dnAttributes,
    matchingRule,
    matchingRuleKey: matchingRule === null ? null : canonicalizeMatchingRule(matchingRule)
  };
}

function decodeSubstringParts(parts, absoluteOffset) {
  const decodedParts = [];
  for (const part of parts) {
    validateRawEscapes(part, absoluteOffset);
    decodedParts.push(decodeAssertionRaw(part));
  }
  return decodedParts;
}

function parseItemContent(filter, start, end) {
  const text = filter.slice(start, end);
  if (text.length === 0) throw filterSyntax('empty filter item', start);
  const equalsIndex = text.indexOf('=');
  if (equalsIndex < 0) throw filterSyntax('filter item is missing an equality or match operator', start);
  const beforeEquals = text.slice(0, equalsIndex);

  if (beforeEquals.includes(':')) {
    if (!beforeEquals.endsWith(':')) throw filterSyntax('colon is only valid in extensible match syntax', start);
    const extensible = parseExtensiblePrefix(beforeEquals, start);
    const rawValue = text.slice(equalsIndex + 1);
    validateRawEscapes(rawValue, start + equalsIndex + 1);
    const decoded = decodeAssertionRaw(rawValue);
    return {
      type: 'extensible',
      attribute: extensible.attribute,
      attributeKey: extensible.attributeKey,
      dnAttributes: extensible.dnAttributes,
      matchingRule: extensible.matchingRule,
      matchingRuleKey: extensible.matchingRuleKey,
      rawValue,
      value: decoded.value,
      validUtf8: decoded.validUtf8,
      valueBytes: Object.freeze(decoded.bytes),
      valueStart: start + equalsIndex + 1,
      valueEnd: end,
      start: start - 1,
      end: end + 1
    };
  }

  let operator = '=';
  let attribute = beforeEquals;
  if (beforeEquals.endsWith('~')) {
    operator = '~=';
    attribute = beforeEquals.slice(0, -1);
  } else if (beforeEquals.endsWith('>')) {
    operator = '>=';
    attribute = beforeEquals.slice(0, -1);
  } else if (beforeEquals.endsWith('<')) {
    operator = '<=';
    attribute = beforeEquals.slice(0, -1);
  }
  if (attribute.length === 0) throw filterSyntax('filter item is missing an attribute name', start);
  if (!validateAttributeDescription(attribute)) throw filterSyntax('filter attribute name is invalid', start);
  const attributeKey = canonicalizeAttributeName(attribute);
  const valueStart = start + equalsIndex + 1;
  const rawValue = text.slice(equalsIndex + 1);
  validateRawEscapes(rawValue, valueStart);

  if (operator === '=' && rawValue === '*') {
    return {
      type: 'presence',
      attribute,
      attributeKey,
      operator,
      rawValue,
      value: '*',
      validUtf8: true,
      valueBytes: Object.freeze([42]),
      valueStart,
      valueEnd: end,
      wildcardCount: 1,
      start: start - 1,
      end: end + 1
    };
  }

  if (operator === '=' && rawValue.includes('*')) {
    const pieces = rawValue.split('*');
    const decodedPieces = decodeSubstringParts(pieces, valueStart);
    const initial = pieces[0] === '' ? null : pieces[0];
    const final = pieces[pieces.length - 1] === '' ? null : pieces[pieces.length - 1];
    const any = pieces.slice(1, -1).filter((part) => part !== '');
    return {
      type: 'substring',
      attribute,
      attributeKey,
      operator,
      rawValue,
      initial,
      middle: Object.freeze(any),
      final,
      decodedPieces: Object.freeze(decodedPieces),
      value: decodedPieces.map((part) => part.value === null ? '' : part.value).join(''),
      validUtf8: decodedPieces.every((part) => part.validUtf8),
      valueBytes: Object.freeze(decodedPieces.flatMap((part) => part.bytes)),
      valueStart,
      valueEnd: end,
      wildcardCount: pieces.length - 1,
      start: start - 1,
      end: end + 1
    };
  }

  const decoded = decodeAssertionRaw(rawValue);
  const type = operator === '=' ? 'equality' : operator === '~=' ? 'approximate' : operator === '>=' ? 'greaterOrEqual' : 'lessOrEqual';
  return {
    type,
    attribute,
    attributeKey,
    operator,
    rawValue,
    value: decoded.value,
    validUtf8: decoded.validUtf8,
    valueBytes: Object.freeze(decoded.bytes),
    valueStart,
    valueEnd: end,
    wildcardCount: 0,
    start: start - 1,
    end: end + 1
  };
}

function completeLogicalNode(frame, end) {
  if ((frame.type === 'and' || frame.type === 'or') && frame.children.length === 0) {
    throw filterSyntax('logical filter requires at least one child filter', frame.start);
  }
  return {
    type: frame.type,
    children: Object.freeze(frame.children),
    start: frame.start,
    end: end + 1
  };
}

export function parseFilter(filter) {
  validateFilterInput(filter);
  if (filter.length === 0) throw filterSyntax('filter is empty', 0);
  const position = { index: 0 };
  const stack = [];
  let root = null;

  function attachCompleted(node) {
    let completed = node;
    for (;;) {
      if (stack.length === 0) {
        if (root !== null) throw filterSyntax('filter contains more than one root expression', completed.start);
        root = completed;
        return;
      }
      const frame = stack[stack.length - 1];
      if (frame.type === 'not') {
        frame.children.push(completed);
        if (position.index >= filter.length || filter[position.index] !== ')') {
          throw filterSyntax('negation filter must contain exactly one child filter', frame.start);
        }
        position.index += 1;
        stack.pop();
        completed = completeLogicalNode(frame, position.index - 1);
        continue;
      }
      frame.children.push(completed);
      if (position.index < filter.length && filter[position.index] === '(') return;
      if (position.index < filter.length && filter[position.index] === ')') {
        position.index += 1;
        stack.pop();
        completed = completeLogicalNode(frame, position.index - 1);
        continue;
      }
      throw filterSyntax('logical filter child must be a complete parenthesized filter', position.index);
    }
  }

  while (position.index < filter.length) {
    if (filter[position.index] !== '(') throw filterSyntax('expected an opening parenthesis', position.index);
    const open = position.index;
    position.index += 1;
    if (position.index >= filter.length) throw filterSyntax('filter ends after an opening parenthesis', open);
    const operator = filter[position.index];
    if (operator === '&' || operator === '|') {
      stack.push({ type: operator === '&' ? 'and' : 'or', children: [], start: open });
      position.index += 1;
      if (position.index >= filter.length || filter[position.index] !== '(') {
        throw filterSyntax('logical operator must be followed by a parenthesized child filter', position.index);
      }
      continue;
    }
    if (operator === '!') {
      stack.push({ type: 'not', children: [], start: open });
      position.index += 1;
      if (position.index >= filter.length || filter[position.index] !== '(') {
        throw filterSyntax('negation operator must be followed by one parenthesized child filter', position.index);
      }
      continue;
    }
    const itemStart = position.index;
    const itemEnd = findItemEnd(filter, itemStart);
    const item = parseItemContent(filter, itemStart, itemEnd);
    position.index = itemEnd + 1;
    attachCompleted(item);
  }

  if (stack.length !== 0) throw filterSyntax('filter has unclosed parentheses', stack[stack.length - 1].start);
  if (root === null) throw filterSyntax('filter is empty', 0);

  const metrics = {
    length: filter.length,
    depth: 0,
    clauses: 0,
    wildcards: 0,
    extensibleMatches: 0,
    presenceFilters: 0,
    substringFilters: 0,
    comparisons: 0
  };
  const work = [{ node: root, depth: 1 }];
  while (work.length > 0) {
    const item = work.pop();
    if (item.depth > metrics.depth) metrics.depth = item.depth;
    const node = item.node;
    if (node.type === 'and' || node.type === 'or' || node.type === 'not') {
      for (const child of node.children) work.push({ node: child, depth: item.depth + 1 });
      continue;
    }
    metrics.clauses += 1;
    if (node.type === 'extensible') metrics.extensibleMatches += 1;
    else if (node.type === 'presence') metrics.presenceFilters += 1;
    else if (node.type === 'substring') metrics.substringFilters += 1;
    else metrics.comparisons += 1;
    metrics.wildcards += node.wildcardCount || 0;
  }

  return deepFreeze({ source: filter, root, metrics });
}

export function escapeFilterBytes(bytes) {
  if (!Array.isArray(bytes) && !(bytes instanceof Uint8Array)) throw new TypeError('bytes must be an array of byte values or a Uint8Array');
  let output = '';
  for (const byte of bytes) {
    if (!Number.isInteger(byte) || byte < 0 || byte > 255) throw new TypeError('bytes must contain only integers from 0 through 255');
    const mandatory = byte === 0 || byte === 0x28 || byte === 0x29 || byte === 0x2a || byte === 0x5c;
    const unsafe = byte < 0x20 || byte >= 0x7f;
    if (mandatory || unsafe) output += '\\' + byte.toString(16).toUpperCase().padStart(2, '0');
    else output += String.fromCharCode(byte);
  }
  return output;
}

export function escapeFilterValue(value) {
  assertString(value, 'value');
  return escapeFilterBytes(stringToBytes(value));
}

function sentinelValueRanges(root) {
  const ranges = [];
  const stack = [root];
  while (stack.length > 0) {
    const node = stack.pop();
    if (node.type === 'and' || node.type === 'or' || node.type === 'not') {
      for (const child of node.children) stack.push(child);
    } else {
      ranges.push([node.valueStart, node.valueEnd]);
    }
  }
  return ranges;
}

function renderParameterizedFilter(parts, values, origin) {
  if (!Array.isArray(parts) || parts.length !== values.length + 1) {
    throw new LdapCageError(LDAPCAGE_ERROR_CODES.FILTER_TEMPLATE, origin + ' template parts and values do not line up');
  }
  for (const part of parts) assertString(part, 'template part');
  const sentinels = [];
  let suffix = '';
  for (;;) {
    let collision = false;
    for (let index = 0; index < values.length; index += 1) {
      const sentinel = 'xldapcageparameter' + index + suffix + 'x';
      if (parts.some((part) => part.includes(sentinel))) collision = true;
    }
    if (!collision) break;
    suffix += 'x';
  }
  for (let index = 0; index < values.length; index += 1) sentinels.push('xldapcageparameter' + index + suffix + 'x');

  let candidate = parts[0];
  for (let index = 0; index < values.length; index += 1) candidate += sentinels[index] + parts[index + 1];
  let parsed;
  try {
    parsed = parseFilter(candidate);
  } catch (error) {
    if (error instanceof LdapCageError) {
      throw new LdapCageError(LDAPCAGE_ERROR_CODES.FILTER_TEMPLATE, origin + ' template does not form a valid RFC 4515 filter before values are inserted', { detail: { message: error.message, offset: error.offset } });
    }
    throw error;
  }
  const ranges = sentinelValueRanges(parsed.root);
  for (const sentinel of sentinels) {
    const first = candidate.indexOf(sentinel);
    const last = candidate.lastIndexOf(sentinel);
    const inValue = ranges.some(([start, end]) => first >= start && first + sentinel.length <= end);
    if (first < 0 || first !== last || !inValue) {
      throw new LdapCageError(LDAPCAGE_ERROR_CODES.FILTER_TEMPLATE, origin + ' interpolation is outside an assertion value position', { offset: first < 0 ? 0 : first });
    }
  }

  let output = parts[0];
  for (let index = 0; index < values.length; index += 1) {
    output += escapeFilterValue(normalizeScalar(values[index], origin + ' value ' + index));
    output += parts[index + 1];
  }
  parseFilter(output);
  return output;
}

export function ldapFilter(strings, ...values) {
  if (!Array.isArray(strings)) throw new LdapCageError(LDAPCAGE_ERROR_CODES.FILTER_TEMPLATE, 'ldapFilter must be used as a tagged template');
  return renderParameterizedFilter([...strings], values, 'ldapFilter');
}

export function buildFilter(template, params) {
  assertString(template, 'template');
  if (!params || typeof params !== 'object') throw new LdapCageError(LDAPCAGE_ERROR_CODES.FILTER_TEMPLATE, 'buildFilter requires a parameter object');
  const parts = [];
  const names = [];
  let cursor = 0;
  while (cursor < template.length) {
    const open = template.indexOf('{', cursor);
    const closeBeforeOpen = template.indexOf('}', cursor);
    if (closeBeforeOpen >= 0 && (open < 0 || closeBeforeOpen < open)) {
      throw new LdapCageError(LDAPCAGE_ERROR_CODES.FILTER_TEMPLATE, 'buildFilter template contains an unmatched closing brace', { offset: closeBeforeOpen });
    }
    if (open < 0) {
      parts.push(template.slice(cursor));
      break;
    }
    const close = template.indexOf('}', open + 1);
    if (close < 0) throw new LdapCageError(LDAPCAGE_ERROR_CODES.FILTER_TEMPLATE, 'buildFilter template contains an unmatched opening brace', { offset: open });
    const name = template.slice(open + 1, close);
    if (!/^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(name)) throw new LdapCageError(LDAPCAGE_ERROR_CODES.FILTER_TEMPLATE, 'buildFilter placeholder names must be alphanumeric with underscores', { offset: open });
    parts.push(template.slice(cursor, open));
    names.push(name);
    cursor = close + 1;
    if (cursor === template.length) {
      parts.push('');
      break;
    }
  }
  if (parts.length === 0) parts.push(template);
  if (names.length === 0) {
    parseFilter(template);
    return template;
  }
  const values = [];
  const seen = new Set();
  for (const name of names) {
    if (!Object.hasOwn(params, name)) throw new LdapCageError(LDAPCAGE_ERROR_CODES.FILTER_TEMPLATE, 'buildFilter parameter is missing', { detail: { name } });
    values.push(params[name]);
    seen.add(name);
  }
  for (const key of Object.keys(params)) {
    if (!seen.has(key)) throw new LdapCageError(LDAPCAGE_ERROR_CODES.FILTER_TEMPLATE, 'buildFilter parameter is not used by the template', { detail: { name: key } });
  }
  return renderParameterizedFilter(parts, values, 'buildFilter');
}

function addPolicySet(policy, key) {
  return new Set(policy[key] === null ? [] : policy[key]);
}

function auditAttributes(node, policy, findings, state) {
  const attribute = node.attribute;
  if (attribute === null || attribute === undefined) return;
  const keys = attributeSecurityKeys(attribute);
  const base = attributeSecurityBaseName(attribute);
  const matches = (set) => keys.some((key) => set.has(key));
  if (isPrototypePollutionName(base)) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_PROTOTYPE_POLLUTION_ATTRIBUTE, 'critical', 'attribute name can mutate object prototypes or object methods in downstream JavaScript code', { offset: node.start, attribute }), policy.maxFindings, state);
  }
  const denied = addPolicySet(policy, 'deniedAttributes');
  const allowed = policy.allowedAttributes === null ? null : addPolicySet(policy, 'allowedAttributes');
  if (matches(denied)) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_ATTRIBUTE_DENIED, 'critical', 'attribute is denied by policy', { offset: node.start, attribute }), policy.maxFindings, state);
  }
  if (allowed !== null && !matches(allowed)) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_ATTRIBUTE_NOT_ALLOWED, 'high', 'attribute is not in the policy allowlist', { offset: node.start, attribute }), policy.maxFindings, state);
  }
  const sensitive = addPolicySet(policy, 'sensitiveAttributes');
  if (matches(sensitive)) {
    let severity = policy.blockSensitiveAttributes ? 'high' : 'medium';
    if (node.type === 'presence') severity = 'critical';
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_SENSITIVE_ATTRIBUTE, severity, 'filter references a password, secret, token, or key attribute', { offset: node.start, attribute }), policy.maxFindings, state);
  }
}

function valueHasNul(node) {
  if (node.valueBytes && node.valueBytes.includes(0)) return true;
  return node.rawValue.includes('\0');
}

function auditValueSafety(node, policy, findings, state) {
  if (valueHasNul(node)) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_NUL_BYTE, 'critical', 'filter assertion contains a NUL byte', { offset: node.valueStart, attribute: node.attribute || undefined }), policy.maxFindings, state);
  }
  if (node.value !== null && node.value !== undefined && hasControlOrBidi(node.value)) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_CONTROL_CHARACTER, 'medium', 'filter assertion contains a control or bidirectional formatting character', { offset: node.valueStart, attribute: node.attribute || undefined }), policy.maxFindings, state);
  } else if (!node.validUtf8) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_CONTROL_CHARACTER, 'medium', 'filter assertion is not valid UTF-8 and may be interpreted inconsistently', { offset: node.valueStart, attribute: node.attribute || undefined }), policy.maxFindings, state);
  }
}

function decodedPieceLength(part) {
  if (part.validUtf8 && part.value !== null) return Array.from(part.value).length;
  return part.bytes.length;
}

function auditWildcardUse(node, policy, findings, state) {
  if (node.type === 'presence') {
    const base = attributeSecurityBaseName(node.attribute);
    if (base === 'objectclass') {
      pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_TAUTOLOGY, policy.blockTautologies ? 'critical' : 'medium', 'objectClass presence is a directory-wide tautology', { offset: node.start, attribute: node.attribute }), policy.maxFindings, state);
    } else if (USER_IDENTIFIER_ATTRIBUTES.has(base)) {
      const severity = policy.blockWildcardOnly ? 'high' : 'medium';
      pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_WILDCARD_ONLY, severity, 'presence-only identity filter can be used as wildcard-only authentication or account enumeration', { offset: node.start, attribute: node.attribute }), policy.maxFindings, state);
    }
    return;
  }
  if (node.type !== 'substring') return;
  const wildcardCount = node.wildcardCount || 0;
  const leading = node.rawValue.startsWith('*');
  if (leading && !policy.allowLeadingWildcard) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_LEADING_WILDCARD, 'high', 'leading wildcard disables normal LDAP index use and is a common blind extraction primitive', { offset: node.valueStart, attribute: node.attribute }), policy.maxFindings, state);
  }
  const pieces = node.decodedPieces.filter((part) => part.bytes.length > 0);
  const shortPieces = pieces.filter((part) => decodedPieceLength(part) <= 2).length;
  const sensitive = addPolicySet(policy, 'sensitiveAttributes');
  const sensitiveTarget = attributeSecurityKeys(node.attribute).some((key) => sensitive.has(key));
  if ((wildcardCount >= 2 && shortPieces >= 2) || (sensitiveTarget && wildcardCount > 0)) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_BLIND_EXFILTRATION, sensitiveTarget ? 'critical' : 'high', 'substring wildcard pattern resembles incremental blind LDAP exfiltration', { offset: node.valueStart, attribute: node.attribute }), policy.maxFindings, state);
  }
}

function auditExtensible(node, policy, findings, state) {
  if (node.attributeKey === null) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_EXTENSIBLE_MATCH_NO_ATTRIBUTE, 'high', 'attribute-less extensible match can search every attribute and bypasses attribute allowlists', { offset: node.start, detail: { matchingRule: node.matchingRuleKey || undefined } }), policy.maxFindings, state);
  }
  if (!policy.allowExtensibleMatch) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_EXTENSIBLE_MATCH_DENIED, 'high', 'extensible match is disabled by policy', { offset: node.start, attribute: node.attribute || undefined }), policy.maxFindings, state);
  }
  if (node.dnAttributes && !policy.allowDnAttributes) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_DN_MATCHING_DENIED, 'high', ':dn: extensible matching is disabled by policy', { offset: node.start, attribute: node.attribute || undefined }), policy.maxFindings, state);
  }
  if (node.matchingRuleKey) {
    const deniedRules = new Set(policy.deniedMatchingRules);
    const allowedRules = policy.allowedMatchingRules === null ? null : new Set(policy.allowedMatchingRules);
    if (deniedRules.has(node.matchingRuleKey)) {
      pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_DANGEROUS_MATCHING_RULE, 'high', 'matching rule is denied because it can cause directory-wide chain evaluation or excessive work', { offset: node.start, detail: { matchingRule: node.matchingRuleKey } }), policy.maxFindings, state);
    }
    if (allowedRules !== null && !allowedRules.has(node.matchingRuleKey)) {
      pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_MATCHING_RULE_NOT_ALLOWED, 'high', 'matching rule is not in the policy allowlist', { offset: node.start, detail: { matchingRule: node.matchingRuleKey } }), policy.maxFindings, state);
    }
  }
}

function nodeIsPresence(node) {
  return node && node.type === 'presence';
}

function bytesEqual(left, right) {
  if (left.length !== right.length) return false;
  for (let index = 0; index < left.length; index += 1) {
    if (left[index] !== right[index]) return false;
  }
  return true;
}

function sameAssertionNode(left, right) {
  if (!left || !right || left.type !== right.type) return false;
  if (left.type === 'and' || left.type === 'or' || left.type === 'not') return false;
  if (left.attributeKey !== right.attributeKey || left.operator !== right.operator) return false;
  if (left.type === 'extensible') {
    if (left.dnAttributes !== right.dnAttributes || left.matchingRuleKey !== right.matchingRuleKey) return false;
  }
  if (left.type === 'substring') {
    if (left.wildcardCount !== right.wildcardCount || left.decodedPieces.length !== right.decodedPieces.length) return false;
    for (let index = 0; index < left.decodedPieces.length; index += 1) {
      if (!bytesEqual(left.decodedPieces[index].bytes, right.decodedPieces[index].bytes)) return false;
    }
    return true;
  }
  return bytesEqual(left.valueBytes, right.valueBytes);
}

function auditLogicalShapes(node, policy, findings, state) {
  if (!policy.blockTautologies) return;
  if (node.type === 'or') {
    const objectClassPresence = node.children.some((child) => nodeIsPresence(child) && attributeSecurityBaseName(child.attribute) === 'objectclass');
    if (objectClassPresence) {
      pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_TAUTOLOGY, 'critical', 'OR branch contains an objectClass presence tautology', { offset: node.start }), policy.maxFindings, state);
    }
    const presenceCount = node.children.filter(nodeIsPresence).length;
    if (presenceCount > 0) {
      pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_OR_BROADENS_SCOPE, presenceCount === node.children.length ? 'high' : 'medium', 'OR expression with a presence branch broadens the result set', { offset: node.start }), policy.maxFindings, state);
    }
    let hasNegatedBranch = false;
    let hasExactComplement = false;
    for (const child of node.children) {
      if (child.type !== 'not' || child.children.length !== 1) continue;
      hasNegatedBranch = true;
      const operand = child.children[0];
      if (node.children.some((other) => other !== child && sameAssertionNode(other, operand))) hasExactComplement = true;
    }
    if (hasExactComplement) {
      pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_TAUTOLOGY, 'critical', 'OR expression contains an assertion and its exact negation', { offset: node.start }), policy.maxFindings, state);
    }
    if (hasNegatedBranch) {
      pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_OR_BROADENS_SCOPE, 'high', 'OR expression with a negated branch broadens the result set and is a common authentication bypass shape', { offset: node.start }), policy.maxFindings, state);
    }
  }
  if (node.type === 'not' && node.children.length === 1) {
    const child = node.children[0];
    if (nodeIsPresence(child) && attributeSecurityBaseName(child.attribute) === 'objectclass') {
      pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_NEGATED_TAUTOLOGY, 'high', 'negated objectClass presence is a negated tautology and usually indicates injected or generated filter logic', { offset: node.start }), policy.maxFindings, state);
    }
  }
}

export function auditFilter(filter, policyInput) {
  const policy = resolvePolicy(policyInput);
  const findings = [];
  const state = { capped: false };
  let parsed = null;
  if (typeof filter === 'string' && /(?:^|[(&|!])__proto__=/i.test(filter)) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_PROTOTYPE_POLLUTION_ATTRIBUTE, 'critical', 'attribute name can mutate object prototypes in downstream JavaScript code', { attribute: '__proto__' }), policy.maxFindings, state);
  }
  if (typeof filter === 'string' && filter.includes('\0')) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_NUL_BYTE, 'critical', 'filter assertion contains a NUL byte'), policy.maxFindings, state);
  }
  try {
    parsed = parseFilter(filter);
  } catch (error) {
    if (!(error instanceof LdapCageError)) throw error;
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_SYNTAX, 'critical', error.message, { offset: error.offset }), policy.maxFindings, state);
    return finishFilterAudit(filter, policy, findings, state, null);
  }
  const metrics = parsed.metrics;
  if (metrics.length > policy.maxFilterLength) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_TOO_LONG, 'high', 'filter length exceeds policy budget', { detail: { length: metrics.length, maximum: policy.maxFilterLength } }), policy.maxFindings, state);
  }
  if (metrics.depth > policy.maxFilterDepth) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_TOO_DEEP, 'high', 'filter nesting depth exceeds policy budget', { detail: { depth: metrics.depth, maximum: policy.maxFilterDepth } }), policy.maxFindings, state);
  }
  if (metrics.clauses > policy.maxFilterClauses) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_TOO_MANY_CLAUSES, 'high', 'filter clause count exceeds policy budget', { detail: { clauses: metrics.clauses, maximum: policy.maxFilterClauses } }), policy.maxFindings, state);
  }
  if (metrics.wildcards > policy.maxFilterWildcards) {
    pushFinding(findings, makeFinding(LDAPCAGE_FINDING_CODES.FILTER_TOO_MANY_WILDCARDS, 'high', 'filter wildcard count exceeds policy budget', { detail: { wildcards: metrics.wildcards, maximum: policy.maxFilterWildcards } }), policy.maxFindings, state);
  }

  const work = [parsed.root];
  while (work.length > 0) {
    const node = work.pop();
    if (node.type === 'and' || node.type === 'or' || node.type === 'not') {
      auditLogicalShapes(node, policy, findings, state);
      for (const child of node.children) work.push(child);
      continue;
    }
    auditAttributes(node, policy, findings, state);
    auditValueSafety(node, policy, findings, state);
    auditWildcardUse(node, policy, findings, state);
    if (node.type === 'extensible') auditExtensible(node, policy, findings, state);
  }
  return finishFilterAudit(filter, policy, findings, state, parsed);
}

function finishFilterAudit(filter, policy, findings, state, parsed) {
  const result = nullObject();
  result.safe = !hasBlockingFinding(findings);
  result.findings = Object.freeze(findings);
  result.metrics = parsed === null ? Object.freeze({ length: filter.length, depth: 0, clauses: 0, wildcards: 0, extensibleMatches: 0, presenceFilters: 0, substringFilters: 0, comparisons: 0 }) : parsed.metrics;
  result.policy = policy.name;
  result.stats = Object.freeze({ findingsTotal: findings.length, findingsCapped: state.capped });
  return deepFreeze(result);
}

function firstBlockingFinding(report) {
  return report.findings.find((finding) => finding.severity === 'critical' || finding.severity === 'high') || null;
}

export function validateFilter(filter, policyInput) {
  parseFilter(filter);
  const report = auditFilter(filter, policyInput);
  const blocking = firstBlockingFinding(report);
  if (blocking !== null) {
    throw new LdapCageError(LDAPCAGE_ERROR_CODES.FILTER_UNSAFE, blocking.message, { offset: blocking.offset, detail: blocking });
  }
  return true;
}

export function assertSafeFilter(filter, policyInput) {
  return validateFilter(filter, policyInput);
}

export function isSafeFilter(filter, policyInput) {
  try {
    return auditFilter(filter, policyInput).safe;
  } catch {
    return false;
  }
}
