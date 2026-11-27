import test from 'node:test';
import assert from 'node:assert/strict';
import {
  auditFilter,
  validateFilter,
  assertSafeFilter,
  isSafeFilter,
  createPolicy,
  getPolicy,
  LDAPCAGE_SENSITIVE_ATTRIBUTES
} from '../src/index.mjs';
import { findingCodes, hasFinding, nestedFilter, wideFilter, repeatedWildcardFilter } from './helpers.mjs';

test('ordinary equality filter is safe under auth policy', () => {
  const report = auditFilter('(uid=alice)', 'auth');
  assert.equal(report.safe, true);
  assert.deepEqual(report.findings, []);
});

test('compound authentication equality filter is safe under auth policy', () => {
  const report = auditFilter('(&(uid=alice)(objectClass=person))', 'auth');
  assert.equal(report.safe, true);
});

test('malformed filter audit returns a critical syntax finding', () => {
  const report = auditFilter('(&(uid=x)');
  assert.equal(report.safe, false);
  assert.equal(report.findings[0].code, 'LDAPCAGE_FILTER_SYNTAX');
  assert.equal(report.findings[0].severity, 'critical');
});

test('uid presence is blocked as wildcard only identity logic', () => {
  const report = auditFilter('(uid=*)', 'auth');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_WILDCARD_ONLY'), true);
});

test('mail presence is blocked as wildcard only identity logic', () => {
  const report = auditFilter('(mail=*)', 'auth');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_WILDCARD_ONLY'), true);
});

test('objectClass presence is a tautology', () => {
  const report = auditFilter('(objectClass=*)');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_TAUTOLOGY'), true);
});

test('classic OR auth bypass injection shape is critical', () => {
  const report = auditFilter('(|(uid=*)(objectClass=*))', 'auth');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_TAUTOLOGY'), true);
  assert.equal(report.findings.some((finding) => finding.severity === 'critical'), true);
});

test('OR with one presence branch broadens scope', () => {
  const report = auditFilter('(|(uid=alice)(cn=*))', 'search');
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_OR_BROADENS_SCOPE'), true);
});

test('OR made only of presence branches is high severity', () => {
  const report = auditFilter('(|(uid=*)(mail=*))', 'auth');
  const finding = report.findings.find((item) => item.code === 'LDAPCAGE_FILTER_OR_BROADENS_SCOPE');
  assert.equal(finding.severity, 'high');
});

test('negated objectClass presence is detected', () => {
  const report = auditFilter('(!(objectClass=*))');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_NEGATED_TAUTOLOGY'), true);
});

test('leading wildcard is blocked by strict policy', () => {
  const report = auditFilter('(cn=*smith)', 'strict');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_LEADING_WILDCARD'), true);
});

test('directory policy can permit a simple leading wildcard', () => {
  const report = auditFilter('(cn=*smith)', 'directory');
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_LEADING_WILDCARD'), false);
  assert.equal(report.safe, true);
});

test('short substring probe pattern is blind exfiltration', () => {
  const report = auditFilter('(cn=*a*b*)', 'directory');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_BLIND_EXFILTRATION'), true);
});

test('many short substring probes are blind exfiltration', () => {
  const report = auditFilter('(uid=*a*b*c*d*)', 'search');
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_BLIND_EXFILTRATION'), true);
});

for (const attribute of LDAPCAGE_SENSITIVE_ATTRIBUTES) {
  test('sensitive attribute presence is critical: ' + attribute, () => {
    const report = auditFilter('(' + attribute + '=*)', 'search');
    assert.equal(report.safe, false);
    const finding = report.findings.find((item) => item.code === 'LDAPCAGE_FILTER_SENSITIVE_ATTRIBUTE');
    assert.equal(finding.severity, 'critical');
  });
}

for (const attribute of ['userPassword', 'unicodePwd', 'ntHash', 'token']) {
  test('sensitive attribute equality is reported: ' + attribute, () => {
    const report = auditFilter('(' + attribute + '=x)', 'search');
    assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_SENSITIVE_ATTRIBUTE'), true);
  });
}

test('strict policy denies userPassword entirely', () => {
  const report = auditFilter('(userPassword=x)', 'strict');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_ATTRIBUTE_DENIED'), true);
});

test('denied attribute list is enforced case insensitively', () => {
  const policy = createPolicy({ deniedAttributes: ['CN'] });
  const report = auditFilter('(cn=alice)', policy);
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_ATTRIBUTE_DENIED'), true);
});

test('denied attribute list is enforced for numeric OID canonical form', () => {
  const policy = createPolicy({ deniedAttributes: ['1.2.3'] });
  const report = auditFilter('(01.02.003=x)', policy);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_ATTRIBUTE_DENIED'), true);
});

test('attribute allowlist permits listed attributes', () => {
  const policy = createPolicy({ allowedAttributes: ['uid', 'mail'], deniedAttributes: [] });
  const report = auditFilter('(uid=alice)', policy);
  assert.equal(report.safe, true);
});

test('attribute allowlist blocks unlisted attributes', () => {
  const policy = createPolicy({ allowedAttributes: ['uid'], deniedAttributes: [] });
  const report = auditFilter('(mail=a@example.com)', policy);
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_ATTRIBUTE_NOT_ALLOWED'), true);
});

test('attribute allowlist matches base attribute for optioned attributes', () => {
  const policy = createPolicy({ allowedAttributes: ['cn'], deniedAttributes: [] });
  const report = auditFilter('(cn;lang-en=alice)', policy);
  assert.equal(report.safe, true);
});

for (const attribute of ['__proto__', 'constructor', 'prototype']) {
  test('prototype pollution attribute is critical: ' + attribute, () => {
    const report = auditFilter('(' + attribute + '=x)');
    assert.equal(report.safe, false);
    assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_PROTOTYPE_POLLUTION_ATTRIBUTE'), true);
    assert.equal(report.findings[0].severity, 'critical');
  });
}

test('extensible match is denied in strict policy', () => {
  const report = auditFilter('(cn:caseExactMatch:=alice)', 'strict');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_EXTENSIBLE_MATCH_DENIED'), true);
});

test('directory policy permits ordinary extensible match', () => {
  const report = auditFilter('(cn:caseExactMatch:=alice)', 'directory');
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_EXTENSIBLE_MATCH_DENIED'), false);
  assert.equal(report.safe, true);
});

test(':dn: matching is denied in strict policy', () => {
  const report = auditFilter('(memberOf:dn:caseExactMatch:=cn=a,dc=x)', 'strict');
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_DN_MATCHING_DENIED'), true);
});

test('in-chain matching rule is denied by default', () => {
  const policy = createPolicy({ allowExtensibleMatch: true, allowDnAttributes: true });
  const report = auditFilter('(memberOf:dn:1.2.840.113556.1.4.1941:=cn=a,dc=x)', policy);
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_DANGEROUS_MATCHING_RULE'), true);
});

test('in-chain matching rule can be explicitly allowed', () => {
  const policy = createPolicy({ allowExtensibleMatch: true, allowDnAttributes: true, deniedMatchingRules: [] });
  const report = auditFilter('(memberOf:dn:1.2.840.113556.1.4.1941:=cn=a,dc=x)', policy);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_DANGEROUS_MATCHING_RULE'), false);
  assert.equal(report.safe, true);
});

test('matching rule allowlist blocks unlisted rules', () => {
  const policy = createPolicy({ allowExtensibleMatch: true, allowedMatchingRules: ['caseExactMatch'] });
  const report = auditFilter('(cn:caseIgnoreMatch:=alice)', policy);
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_MATCHING_RULE_NOT_ALLOWED'), true);
});

test('matching rule allowlist permits listed rules case insensitively', () => {
  const policy = createPolicy({ allowExtensibleMatch: true, allowedMatchingRules: ['caseExactMatch'] });
  const report = auditFilter('(cn:CaseExactMatch:=alice)', policy);
  assert.equal(report.safe, true);
});

test('escaped NUL byte is critical', () => {
  const report = auditFilter('(cn=a\\00b)');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_NUL_BYTE'), true);
});

test('direct NUL byte is critical', () => {
  const report = auditFilter('(cn=a\0b)');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_NUL_BYTE'), true);
});

test('escaped newline is a medium control finding and does not block by itself', () => {
  const report = auditFilter('(cn=a\\0Ab)');
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_CONTROL_CHARACTER'), true);
  assert.equal(report.safe, true);
});

test('invalid UTF-8 assertion is a medium finding', () => {
  const report = auditFilter('(cn=\\FF)');
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_CONTROL_CHARACTER'), true);
  assert.equal(report.safe, true);
});

test('bidi override in assertion is reported', () => {
  const report = auditFilter('(cn=alice\u202e)');
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_CONTROL_CHARACTER'), true);
});

test('filter length budget is enforced', () => {
  const policy = createPolicy({ maxFilterLength: 10 });
  const report = auditFilter('(uid=alice)', policy);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_TOO_LONG'), true);
  assert.equal(report.safe, false);
});

test('filter depth budget is enforced', () => {
  const policy = createPolicy({ maxFilterDepth: 3 });
  const report = auditFilter(nestedFilter(4), policy);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_TOO_DEEP'), true);
});

test('filter clause budget is enforced', () => {
  const policy = createPolicy({ maxFilterClauses: 3 });
  const report = auditFilter(wideFilter(4), policy);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_TOO_MANY_CLAUSES'), true);
});

test('filter wildcard budget is enforced', () => {
  const policy = createPolicy({ maxFilterWildcards: 2, allowLeadingWildcard: true });
  const report = auditFilter(repeatedWildcardFilter(4), policy);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_TOO_MANY_WILDCARDS'), true);
});

test('auth preset is stricter than search preset', () => {
  const auth = getPolicy('auth');
  const search = getPolicy('search');
  assert.equal(auth.maxFilterClauses < search.maxFilterClauses, true);
  assert.equal(auth.maxFilterDepth < search.maxFilterDepth, true);
});

test('validateFilter returns true for a safe filter', () => {
  assert.equal(validateFilter('(uid=alice)', 'auth'), true);
});

test('validateFilter throws typed unsafe error', () => {
  assert.throws(() => validateFilter('(uid=*)', 'auth'), { code: 'LDAPCAGE_FILTER_UNSAFE' });
});

test('validateFilter preserves syntax error type', () => {
  assert.throws(() => validateFilter('(&(uid=x)'), { code: 'LDAPCAGE_FILTER_SYNTAX' });
});

test('assertSafeFilter is an alias style validation API', () => {
  assert.equal(assertSafeFilter('(uid=alice)', 'auth'), true);
  assert.throws(() => assertSafeFilter('(objectClass=*)'), { code: 'LDAPCAGE_FILTER_UNSAFE' });
});

test('isSafeFilter returns booleans without throwing', () => {
  assert.equal(isSafeFilter('(uid=alice)', 'auth'), true);
  assert.equal(isSafeFilter('(uid=*)', 'auth'), false);
  assert.equal(isSafeFilter('not a filter'), false);
});

test('finding includes offset and attribute fields', () => {
  const report = auditFilter('(uid=*)');
  const finding = report.findings.find((item) => item.code === 'LDAPCAGE_FILTER_WILDCARD_ONLY');
  assert.equal(typeof finding.offset, 'number');
  assert.equal(finding.attribute, 'uid');
});

test('audit result is deeply frozen', () => {
  const report = auditFilter('(uid=alice)');
  assert.equal(Object.isFrozen(report), true);
  assert.equal(Object.isFrozen(report.findings), true);
  assert.equal(Object.isFrozen(report.metrics), true);
  assert.throws(() => { report.safe = false; }, TypeError);
});

test('findings cap is deterministic', () => {
  const policy = createPolicy({ maxFindings: 2 });
  const report = auditFilter('(|(uid=*)(objectClass=*)(constructor=*))', policy);
  assert.equal(report.stats.findingsCapped, true);
  assert.equal(hasFinding(report, 'LDAPCAGE_FINDINGS_CAP'), true);
  assert.equal(report.findings.length <= 3, true);
});

test('finding codes all use the LDAPCAGE prefix', () => {
  const samples = [
    auditFilter('(uid=*)'),
    auditFilter('(objectClass=*)'),
    auditFilter('(constructor=x)'),
    auditFilter('bad')
  ];
  for (const report of samples) {
    for (const finding of report.findings) assert.equal(finding.code.startsWith('LDAPCAGE_'), true);
  }
});

test('report exposes policy name', () => {
  assert.equal(auditFilter('(uid=x)', 'auth').policy, 'auth');
  assert.equal(auditFilter('(uid=x)', 'search').policy, 'search');
});

test('metrics are exposed for a complex filter', () => {
  const report = auditFilter('(&(|(uid=a)(cn=b))(mail=c)(memberOf:caseExactMatch:=d))');
  assert.equal(report.metrics.depth, 3);
  assert.equal(report.metrics.clauses, 4);
  assert.equal(report.metrics.extensibleMatches, 1);
});

test('finding code list is stable for the classic injection shape', () => {
  const codes = findingCodes(auditFilter('(|(uid=*)(objectClass=*))'));
  assert.equal(codes.includes('LDAPCAGE_FILTER_TAUTOLOGY'), true);
  assert.equal(codes.includes('LDAPCAGE_FILTER_WILDCARD_ONLY'), true);
  assert.equal(codes.includes('LDAPCAGE_FILTER_OR_BROADENS_SCOPE'), true);
});

test('numeric userPassword OID is denied and treated as sensitive', () => {
  const equality = auditFilter('(2.5.4.35=x)', 'strict');
  assert.equal(equality.safe, false);
  assert.equal(hasFinding(equality, 'LDAPCAGE_FILTER_ATTRIBUTE_DENIED'), true);
  assert.equal(hasFinding(equality, 'LDAPCAGE_FILTER_SENSITIVE_ATTRIBUTE'), true);
  const presence = auditFilter('(2.5.4.35=*)', 'strict');
  assert.equal(presence.safe, false);
  assert.equal(presence.findings.find((item) => item.code === 'LDAPCAGE_FILTER_SENSITIVE_ATTRIBUTE').severity, 'critical');
});

test('numeric objectClass OID presence is a tautology', () => {
  const report = auditFilter('(2.5.4.0=*)', 'strict');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_TAUTOLOGY'), true);
});

test('numeric uid OID presence is wildcard-only identity logic', () => {
  const report = auditFilter('(0.9.2342.19200300.100.1.1=*)', 'auth');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_WILDCARD_ONLY'), true);
});

test('numeric OID denylist entry also covers the descriptor alias', () => {
  const policy = createPolicy({ deniedAttributes: ['2.5.4.35'] });
  const report = auditFilter('(userPassword=x)', policy);
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_ATTRIBUTE_DENIED'), true);
});

test('descriptor denylist entry also covers the numeric OID alias', () => {
  const policy = createPolicy({ deniedAttributes: ['userPassword'] });
  const report = auditFilter('(2.5.4.35=x)', policy);
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_ATTRIBUTE_DENIED'), true);
});

test('hex escapes cannot hide short substring blind exfiltration atoms', () => {
  const report = auditFilter('(uid=*\\61*\\62*\\63*)', 'directory');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_BLIND_EXFILTRATION'), true);
});

test('attribute-less extensible match is blocked even when extensible matching is enabled', () => {
  const policy = createPolicy({ allowExtensibleMatch: true, deniedAttributes: [], allowedAttributes: ['uid'] });
  const report = auditFilter('(:caseExactMatch:=secret)', policy);
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_EXTENSIBLE_MATCH_NO_ATTRIBUTE'), true);
});

test('attribute-less extensible match is blocked in directory policy', () => {
  const report = auditFilter('(:caseExactMatch:=secret)', 'directory');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_EXTENSIBLE_MATCH_NO_ATTRIBUTE'), true);
});

for (const attribute of ['toString', 'valueOf']) {
  test('special object method attribute is critical: ' + attribute, () => {
    const report = auditFilter('(' + attribute + '=x)');
    assert.equal(report.safe, false);
    assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_PROTOTYPE_POLLUTION_ATTRIBUTE'), true);
  });
}

test('OR with a negated branch is blocked as a broad authentication shape', () => {
  const report = auditFilter('(|(uid=a)(!(uid=b)))', 'auth');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_OR_BROADENS_SCOPE'), true);
});

test('OR with an exact positive and negated assertion is a tautology', () => {
  const report = auditFilter('(|(uid=a)(!(uid=a)))', 'auth');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_TAUTOLOGY'), true);
});

test('hex escaping does not defeat exact complement detection', () => {
  const report = auditFilter('(|(uid=\\61)(!(uid=a)))', 'auth');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_FILTER_TAUTOLOGY'), true);
});
