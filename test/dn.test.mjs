import test from 'node:test';
import assert from 'node:assert/strict';
import {
  escapeDnValue,
  parseDn,
  auditDn,
  validateDn,
  isSafeDn,
  isDnWithinBase,
  buildDn,
  createPolicy
} from '../src/index.mjs';
import { hasFinding } from './helpers.mjs';

const validDns = [
  '',
  'dc=com',
  'cn=,dc=x',
  'dc=example,dc=com',
  'uid=alice,ou=users,dc=example,dc=com',
  'cn=Alice Smith,dc=example',
  'cn=a\\,b,dc=x',
  'cn=a\\+b,dc=x',
  'cn=a\\"b,dc=x',
  'cn=a\\\\b,dc=x',
  'cn=a\\<b,dc=x',
  'cn=a\\>b,dc=x',
  'cn=a\\;b,dc=x',
  'cn=a\\=b,dc=x',
  'cn=\\ leading,dc=x',
  'cn=trailing\\ ,dc=x',
  'cn=\\#hash,dc=x',
  'cn=a#hash,dc=x',
  'cn=Alice\\2C Bob,dc=x',
  'cn=Alice\\2c Bob,dc=x',
  'cn=Alice\\20 Bob,dc=x',
  'cn=a=b,dc=x',
  'cn=é,dc=x',
  'cn=😀,dc=x',
  'cn=#04024869,dc=x',
  'cn=a+uid=b,dc=x',
  'uid=b+cn=a,dc=x',
  'cn=a+uid=b+ou=c,dc=x',
  '1.2.840.113556.1.4.1=value,dc=x',
  'CN=Alice,DC=Example',
  'cn=a\\00b,dc=x'
];
for (const dn of validDns) {
  test('valid DN parses ' + JSON.stringify(dn), () => {
    const parsed = parseDn(dn);
    assert.equal(typeof parsed.canonical, 'string');
    assert.equal(parsed.metrics.length, dn.length);
  });
}

test('root DN has zero RDNs', () => {
  const parsed = parseDn('');
  assert.equal(parsed.rdns.length, 0);
  assert.equal(parsed.canonical, '');
});

test('simple DN component values are decoded', () => {
  const parsed = parseDn('uid=alice,ou=users,dc=example,dc=com');
  assert.equal(parsed.rdns.length, 4);
  assert.equal(parsed.rdns[0].components[0].value, 'alice');
  assert.equal(parsed.rdns[3].components[0].attributeKey, 'dc');
});

test('multi-valued RDN preserves both components', () => {
  const parsed = parseDn('cn=a+uid=b,dc=x');
  assert.equal(parsed.rdns[0].components.length, 2);
  assert.equal(parsed.metrics.multiValuedRdns, 1);
  assert.equal(parsed.metrics.maxComponents, 2);
});

test('multi-valued RDN canonical order is deterministic', () => {
  const left = parseDn('uid=b+cn=a,dc=x').canonical;
  const right = parseDn('cn=a+uid=b,dc=x').canonical;
  assert.equal(left, right);
});

test('hex escaped comma becomes value data', () => {
  const parsed = parseDn('cn=Alice\\2C Bob,dc=x');
  assert.equal(parsed.rdns[0].components[0].value, 'Alice, Bob');
  assert.equal(parsed.rdns.length, 2);
});

test('backslash escaped comma is value data and later equals is valid data', () => {
  const parsed = parseDn('cn=a\\,dc=x');
  assert.equal(parsed.rdns.length, 1);
  assert.equal(parsed.rdns[0].components[0].value, 'a,dc=x');
});

test('BER hexadecimal value is decoded as bytes', () => {
  const parsed = parseDn('cn=#04024869,dc=x');
  const component = parsed.rdns[0].components[0];
  assert.equal(component.hexValue, true);
  assert.deepEqual([...component.valueBytes], [4, 2, 72, 105]);
  assert.equal(parsed.metrics.hexValues, 1);
});

test('numeric OID attribute type is canonicalized', () => {
  const parsed = parseDn('01.02.003=value,dc=x');
  assert.equal(parsed.rdns[0].components[0].attributeKey, '1.2.3');
});

test('attribute type normalization is case insensitive', () => {
  const parsed = parseDn('CN=Alice,DC=Example');
  assert.equal(parsed.rdns[0].components[0].attributeKey, 'cn');
  assert.equal(parsed.rdns[1].components[0].attributeKey, 'dc');
});

const invalidDns = [
  'cn= leading,dc=x',
  'cn=trailing ,dc=x',
  'cn=a,b',
  'cn=a+b',
  'cn=a"b,dc=x',
  'cn=a;b,dc=x',
  'cn=a<b,dc=x',
  'cn=a>b,dc=x',
  'cn=a\\q,dc=x',
  'cn,dc=x',
  '=x,dc=x',
  'cn=x,,dc=x',
  'cn=x,',
  ',cn=x',
  'cn=x+',
  'cn=x+,dc=x',
  'cn=x++uid=y',
  'cn=x+cn=y,dc=x',
  'cn=x+CN=y,dc=x',
  'cn=x\0y,dc=x',
  'cn_=x,dc=x',
  '3.2.1=x',
  '1.40.1=x',
  '01=x',
  'cn=#,dc=x',
  'cn=#0,dc=x',
  'cn=#0x,dc=x',
  'cn=#00zz,dc=x'
];
for (const dn of invalidDns) {
  test('invalid DN rejected ' + JSON.stringify(dn), () => {
    assert.throws(() => parseDn(dn), { code: 'LDAPCAGE_DN_SYNTAX' });
  });
}

test('parseDn rejects non string input', () => {
  assert.throws(() => parseDn(null), TypeError);
});

test('parseDn input limit is enforced', () => {
  const huge = 'cn=' + 'a'.repeat(1024 * 1024);
  assert.throws(() => parseDn(huge), { code: 'LDAPCAGE_INPUT_TOO_LARGE' });
});

test('escapeDnValue escapes leading and trailing spaces', () => {
  assert.equal(escapeDnValue(' alice '), '\\ alice\\ ');
});

test('escapeDnValue escapes leading hash', () => {
  assert.equal(escapeDnValue('#hex'), '\\#hex');
});

test('escapeDnValue does not escape interior hash', () => {
  assert.equal(escapeDnValue('a#b'), 'a#b');
});

test('escapeDnValue escapes all required printable specials', () => {
  assert.equal(escapeDnValue(',+"\\<>;='), '\\,\\+\\"\\\\\\<\\>\\;\\=');
});

test('escapeDnValue escapes NUL and control bytes as hexadecimal', () => {
  assert.equal(escapeDnValue('a\0\nb'), 'a\\00\\0Ab');
});

test('escapeDnValue escapes non ASCII as UTF-8 hexadecimal', () => {
  assert.equal(escapeDnValue('é'), '\\C3\\A9');
});

test('escapeDnValue escapes astral Unicode as UTF-8 hexadecimal', () => {
  assert.equal(escapeDnValue('😀'), '\\F0\\9F\\98\\80');
});

test('escaped DN values round trip through parseDn', () => {
  const inputs = [' alice ', '#hash', 'a,b', 'a+b', 'a=b', 'a"b', 'a;b', 'a<b', 'a>b', 'é'];
  for (const input of inputs) {
    const parsed = parseDn('cn=' + escapeDnValue(input) + ',dc=x');
    assert.equal(parsed.rdns[0].components[0].value, input);
  }
});

const containmentCases = [
  ['uid=a,ou=users,dc=example,dc=com', 'ou=users,dc=example,dc=com', true],
  ['ou=users,dc=example,dc=com', 'ou=users,dc=example,dc=com', true],
  ['uid=a,ou=admins,dc=example,dc=com', 'ou=users,dc=example,dc=com', false],
  ['uid=a,ou=users,dc=example,dc=com', 'ou=admins,dc=example,dc=com', false],
  ['uid=a,dc=example,dc=com', 'ou=users,dc=example,dc=com', false],
  ['uid=a,ou=users,dc=example,dc=com', 'dc=example,dc=com', true],
  ['uid=a,ou=users,dc=example,dc=com', '', true],
  ['', '', true],
  ['uid=a,dc=x', '', true],
  ['', 'dc=x', false],
  ['cn=a+uid=b,ou=users,dc=x', 'ou=users,dc=x', true],
  ['cn=a+uid=b,dc=x', 'uid=b,dc=x', false],
  ['uid=b+cn=a,dc=x', 'cn=a+uid=b,dc=x', true],
  ['cn=a,dc=x', 'CN=a,DC=x', true],
  ['cn=a,dc=x', 'cn=A,dc=x', false],
  ['cn=\\ a,dc=x', 'cn=a,dc=x', false],
  ['cn=a\\ ,dc=x', 'cn=a,dc=x', false],
  ['cn=a\\2Cdc=x', 'cn=a,dc=x', false],
  ['uid=a,ou=usersx,dc=x', 'ou=users,dc=x', false],
  ['uid=a,xou=users,dc=x', 'ou=users,dc=x', false],
  ['uid=a,ou=users,dc=x,dc=com', 'ou=users,dc=x', false],
  ['uid=a,cn=part+ou=users,dc=x', 'ou=users,dc=x', false],
  ['uid=a,cn=part+ou=users,dc=x', 'cn=part+ou=users,dc=x', true],
  ['uid=a,1.2.003=x', '01.02.003=x', true],
  ['bad dn', 'dc=x', false],
  ['uid=a,dc=x', 'bad dn', false]
];
for (const [dn, base, expected] of containmentCases) {
  test('subtree containment ' + JSON.stringify(dn) + ' within ' + JSON.stringify(base), () => {
    assert.equal(isDnWithinBase(dn, base), expected);
  });
}

test('buildDn escapes commas in values', () => {
  assert.equal(buildDn([{ uid: 'a,b' }], 'dc=x'), 'uid=a\\,b,dc=x');
});

test('buildDn escapes plus signs in values', () => {
  assert.equal(buildDn([{ uid: 'a+b' }], 'dc=x'), 'uid=a\\+b,dc=x');
});

test('buildDn escapes injected RDN syntax', () => {
  const dn = buildDn([{ uid: 'a,ou=admins,dc=x' }], 'ou=users,dc=x');
  assert.equal(dn, 'uid=a\\,ou\\=admins\\,dc\\=x,ou=users,dc=x');
  assert.equal(isDnWithinBase(dn, 'ou=users,dc=x'), true);
});

test('buildDn escapes multi-valued separator smuggling', () => {
  const dn = buildDn([{ uid: 'a+cn=admin' }], 'dc=x');
  assert.equal(parseDn(dn).rdns[0].components.length, 1);
});

test('buildDn supports object map input', () => {
  assert.equal(buildDn([{ uid: 'alice' }, { ou: 'users' }], 'dc=x'), 'uid=alice,ou=users,dc=x');
});

test('buildDn supports attribute value object input', () => {
  assert.equal(buildDn([{ attribute: 'uid', value: 'alice' }], 'dc=x'), 'uid=alice,dc=x');
});

test('buildDn supports multi-valued RDN arrays', () => {
  const dn = buildDn([[{ attribute: 'cn', value: 'alice' }, { attribute: 'uid', value: 'a123' }]], 'dc=x');
  assert.equal(parseDn(dn).metrics.multiValuedRdns, 1);
  assert.equal(isDnWithinBase(dn, 'dc=x'), true);
});

test('buildDn accepts numbers and booleans as scalar values', () => {
  const dn = buildDn([{ uidNumber: 1000 }, { enabled: true }], 'dc=x');
  assert.equal(dn, 'uidnumber=1000,enabled=true,dc=x');
});

test('buildDn rejects empty values', () => {
  assert.throws(() => buildDn([{ uid: '' }], 'dc=x'), { code: 'LDAPCAGE_DN_SYNTAX' });
});

test('buildDn rejects invalid attributes', () => {
  assert.throws(() => buildDn([{ 'bad attr': 'x' }], 'dc=x'), { code: 'LDAPCAGE_DN_SYNTAX' });
});

test('buildDn rejects prototype pollution attributes', () => {
  const input = Object.create(null);
  input.constructor = 'x';
  assert.throws(() => buildDn([input], 'dc=x'), { code: 'LDAPCAGE_DN_SYNTAX' });
});

test('buildDn rejects repeated attributes in one multi-valued RDN', () => {
  assert.throws(() => buildDn([[{ attribute: 'cn', value: 'a' }, { attribute: 'CN', value: 'b' }]], 'dc=x'), { code: 'LDAPCAGE_DN_SYNTAX' });
});

test('buildDn validates base DN syntax', () => {
  assert.throws(() => buildDn([{ uid: 'a' }], 'bad dn'), { code: 'LDAPCAGE_DN_SYNTAX' });
});

test('ordinary DN audit is safe', () => {
  const report = auditDn('uid=alice,ou=users,dc=example,dc=com');
  assert.equal(report.safe, true);
  assert.deepEqual(report.findings, []);
});

test('malformed DN audit returns critical syntax finding', () => {
  const report = auditDn('cn=bad,');
  assert.equal(report.safe, false);
  assert.equal(report.findings[0].code, 'LDAPCAGE_DN_SYNTAX');
});

test('multi-valued RDN is advisory when allowed', () => {
  const report = auditDn('cn=a+uid=b,dc=x');
  assert.equal(report.safe, true);
  assert.equal(hasFinding(report, 'LDAPCAGE_DN_MULTIVALUED_RDN'), true);
});

test('auth policy blocks multi-valued RDNs', () => {
  const report = auditDn('cn=a+uid=b,dc=x', 'auth');
  assert.equal(report.safe, false);
  const finding = report.findings.find((item) => item.code === 'LDAPCAGE_DN_MULTIVALUED_RDN');
  assert.equal(finding.severity, 'high');
});

test('escaped NUL in DN is critical', () => {
  const report = auditDn('cn=a\\00b,dc=x');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_DN_NUL_BYTE'), true);
});

test('escaped bidi control in DN is high', () => {
  const report = auditDn('cn=a\\E2\\80\\AEb,dc=x');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_DN_CONTROL_CHARACTER'), true);
});

test('DN length budget is enforced', () => {
  const policy = createPolicy({ maxDnLength: 12 });
  const report = auditDn('uid=alice,dc=x', policy);
  assert.equal(hasFinding(report, 'LDAPCAGE_DN_TOO_LONG'), true);
});

test('DN RDN count budget is enforced', () => {
  const policy = createPolicy({ maxDnRdns: 2 });
  const report = auditDn('uid=a,ou=b,dc=c', policy);
  assert.equal(hasFinding(report, 'LDAPCAGE_DN_TOO_MANY_RDNS'), true);
});

test('DN multi-valued count budget is enforced', () => {
  const policy = createPolicy({ maxDnMultiValued: 0 });
  const report = auditDn('cn=a+uid=b,dc=x', policy);
  assert.equal(hasFinding(report, 'LDAPCAGE_DN_TOO_MANY_MULTIVALUED'), true);
});

test('DN value length budget is enforced', () => {
  const policy = createPolicy({ maxDnValueLength: 2 });
  const report = auditDn('uid=alice,dc=x', policy);
  assert.equal(hasFinding(report, 'LDAPCAGE_DN_VALUE_TOO_LONG'), true);
});

test('DN attribute allowlist is enforced', () => {
  const policy = createPolicy({ allowedAttributes: ['uid', 'dc'] });
  const report = auditDn('uid=a,ou=b,dc=x', policy);
  assert.equal(hasFinding(report, 'LDAPCAGE_DN_ATTRIBUTE_NOT_ALLOWED'), true);
});

test('DN attribute denylist is enforced', () => {
  const policy = createPolicy({ deniedAttributes: ['ou'] });
  const report = auditDn('uid=a,ou=b,dc=x', policy);
  assert.equal(hasFinding(report, 'LDAPCAGE_DN_ATTRIBUTE_DENIED'), true);
});

for (const attribute of ['constructor', 'prototype']) {
  test('prototype pollution DN attribute is critical: ' + attribute, () => {
    const report = auditDn(attribute + '=x,dc=x');
    assert.equal(report.safe, false);
    assert.equal(hasFinding(report, 'LDAPCAGE_DN_PROTOTYPE_POLLUTION_ATTRIBUTE'), true);
  });
}

test('underscore proto DN input receives explicit protection finding even though invalid RFC syntax', () => {
  const report = auditDn('__proto__=x,dc=x');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_DN_PROTOTYPE_POLLUTION_ATTRIBUTE'), true);
});

test('base DN policy catches traversal outside subtree', () => {
  const policy = createPolicy({ baseDn: 'ou=users,dc=example,dc=com' });
  const report = auditDn('uid=a,ou=admins,dc=example,dc=com', policy);
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_DN_OUTSIDE_BASE'), true);
});

test('base DN policy accepts subtree children', () => {
  const policy = createPolicy({ baseDn: 'ou=users,dc=example,dc=com' });
  const report = auditDn('uid=a,ou=users,dc=example,dc=com', policy);
  assert.equal(hasFinding(report, 'LDAPCAGE_DN_OUTSIDE_BASE'), false);
});

test('validateDn returns true for safe input', () => {
  assert.equal(validateDn('uid=alice,dc=x'), true);
});

test('validateDn throws typed unsafe error', () => {
  assert.throws(() => validateDn('cn=a\\00b,dc=x'), { code: 'LDAPCAGE_DN_UNSAFE' });
});

test('isSafeDn returns booleans without throwing', () => {
  assert.equal(isSafeDn('uid=alice,dc=x'), true);
  assert.equal(isSafeDn('cn=a\\00b,dc=x'), false);
  assert.equal(isSafeDn('bad dn'), false);
});

test('DN audit output is deeply frozen', () => {
  const report = auditDn('uid=a,dc=x');
  assert.equal(Object.isFrozen(report), true);
  assert.equal(Object.isFrozen(report.findings), true);
  assert.equal(Object.isFrozen(report.metrics), true);
});

test('numeric userPassword OID in DN is denied and treated as sensitive', () => {
  const report = auditDn('2.5.4.35=x,dc=x', 'strict');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_DN_ATTRIBUTE_DENIED'), true);
  assert.equal(hasFinding(report, 'LDAPCAGE_DN_SENSITIVE_ATTRIBUTE'), true);
});

test('numeric OID denylist entry covers the descriptor alias in DN audit', () => {
  const policy = createPolicy({ deniedAttributes: ['2.5.4.35'] });
  const report = auditDn('userPassword=x,dc=x', policy);
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_DN_ATTRIBUTE_DENIED'), true);
});

test('BER hexadecimal DN form remains distinct in canonical output', () => {
  const parsed = parseDn('cn=#4869,dc=x');
  assert.equal(parsed.canonical, 'cn=#4869,dc=x');
  const ber = parseDn('cn=#04024869,dc=x');
  assert.equal(ber.canonical, 'cn=#04024869,dc=x');
});

test('BER hexadecimal DN form never equals a string form in containment', () => {
  assert.equal(isDnWithinBase('uid=a,cn=#4869,dc=x', 'cn=Hi,dc=x'), false);
  assert.equal(isDnWithinBase('uid=a,cn=#4869,dc=x', 'cn=#4869,dc=x'), true);
  assert.equal(isDnWithinBase('uid=a,cn=#04024869,dc=x', 'cn=Hi,dc=x'), false);
});

for (const attribute of ['toString', 'valueOf']) {
  test('special object method DN attribute is critical: ' + attribute, () => {
    const report = auditDn(attribute + '=x,dc=x');
    assert.equal(report.safe, false);
    assert.equal(hasFinding(report, 'LDAPCAGE_DN_PROTOTYPE_POLLUTION_ATTRIBUTE'), true);
  });
}
