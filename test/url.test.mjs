import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseLdapUrl,
  auditLdapUrl,
  validateLdapUrl,
  isSafeLdapUrl,
  createPolicy
} from '../src/index.mjs';
import { hasFinding } from './helpers.mjs';

const validUrls = [
  'ldaps://example.com',
  'ldaps://example.com/',
  'ldaps://example.com/dc=x',
  'ldaps://example.com:636/dc=x',
  'ldaps://directory.example.com/ou=users,dc=example,dc=com',
  'ldaps://example.com/dc=x?cn,mail?sub?(uid=alice)',
  'ldaps://example.com/dc=x??sub?(uid=alice)',
  'ldaps://example.com/dc=x?cn?one',
  'ldaps://example.com/dc=x???',
  'ldaps://example.com/dc=x?cn,mail?base',
  'ldaps://example.com/%64%63=x',
  'ldaps://example.com/cn=a%5C2Cb,dc=x??sub?(uid=a%5C2Ab)',
  'ldaps://example.com/dc=x?cn;lang-en?sub',
  'ldaps://example.com/dc=x??sub?(uid=alice)?1.2.3',
  'ldaps://example.com/dc=x??sub?(uid=alice)?!1.2.3=value',
  'ldap://example.com/dc=x',
  'ldapi://%2Fvar%2Frun%2Fslapd/dc=x',
  'ldaps://[2001:4860:4860::8888]/dc=x',
  'ldaps://8.8.8.8/dc=x',
  'ldaps://directory/dc=x'
];
for (const url of validUrls) {
  test('valid LDAP URL parses ' + url, () => {
    const parsed = parseLdapUrl(url);
    assert.equal(typeof parsed.host, 'string');
    assert.equal(typeof parsed.dn, 'string');
  });
}

test('URL parser extracts scheme host port DN attributes scope filter and extensions', () => {
  const parsed = parseLdapUrl('ldaps://example.com:636/ou=users,dc=x?cn,mail?sub?(uid=alice)?!1.2.3=value');
  assert.equal(parsed.scheme, 'ldaps');
  assert.equal(parsed.host, 'example.com');
  assert.equal(parsed.port, 636);
  assert.equal(parsed.dn, 'ou=users,dc=x');
  assert.deepEqual([...parsed.attributes], ['cn', 'mail']);
  assert.equal(parsed.scope, 'sub');
  assert.equal(parsed.filter, '(uid=alice)');
  assert.equal(parsed.extensions[0].critical, true);
  assert.equal(parsed.extensions[0].type, '1.2.3');
  assert.equal(parsed.extensions[0].value, 'value');
});

test('empty URL path means the root DN', () => {
  const parsed = parseLdapUrl('ldaps://example.com');
  assert.equal(parsed.dn, '');
  assert.equal(parsed.filter, null);
});

test('percent encoded hex escape remains a DN escaped comma', () => {
  const parsed = parseLdapUrl('ldaps://example.com/cn=a%5C2Cb,dc=x');
  assert.equal(parsed.dn, 'cn=a\\2Cb,dc=x');
});

test('safe public ldaps URL audit has no findings', () => {
  const report = auditLdapUrl('ldaps://directory.example.com/ou=users,dc=x?cn?sub?(uid=alice)');
  assert.equal(report.safe, true);
  assert.deepEqual(report.findings, []);
});

const invalidUrls = [
  'http://example.com/dc=x',
  'example.com/dc=x',
  'ldaps:/example.com/dc=x',
  'ldaps://example.com/dc=x#fragment',
  'ldaps://example.com:abc/dc=x',
  'ldaps://example.com:65536/dc=x',
  'ldaps://example.com:/dc=x',
  'ldaps://2001:db8::1/dc=x',
  'ldaps://[2001:db8::1/dc=x',
  'ldaps://example.com/dc=x% ',
  'ldaps://example.com/dc=x%zz',
  'ldaps://example.com/cn=%FF,dc=x',
  'ldaps://example.com/cn=bad ,dc=x',
  'ldaps://example.com/dc=x??UPPER?(uid=x)',
  'ldaps://example.com/dc=x??sub?(uid=x',
  'ldaps://example.com/dc=x?bad attr?sub',
  'ldaps://example.com/dc=x?cn?sub?(uid=x)?=value',
  'ldaps://example.com/dc=x?cn?sub?(uid=x)?1.2.3?extra',
  'ldap://example.com?cn?sub'
];
for (const url of invalidUrls) {
  test('invalid LDAP URL rejected ' + url, () => {
    assert.throws(() => parseLdapUrl(url), { code: 'LDAPCAGE_URL_SYNTAX' });
  });
}

test('cleartext ldap scheme is blocked by strict policy', () => {
  const report = auditLdapUrl('ldap://directory.example.com/dc=x');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_CLEARTEXT'), true);
});

test('cleartext ldap scheme can be explicitly allowed for a public host', () => {
  const policy = createPolicy({ allowCleartextLdap: true });
  const report = auditLdapUrl('ldap://directory.example.com/dc=x', policy);
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_CLEARTEXT'), false);
  assert.equal(report.safe, true);
});

test('ldapi scheme is blocked as local socket access', () => {
  const report = auditLdapUrl('ldapi://%2Fvar%2Frun%2Fslapd/dc=x');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_LDAPI_BLOCKED'), true);
});

test('ldapi can be explicitly allowed when host policy also permits it', () => {
  const policy = createPolicy({ allowLdapi: true, allowMissingUrlHost: true });
  const report = auditLdapUrl('ldapi:///dc=x', policy);
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_LDAPI_BLOCKED'), false);
});

test('credential-like user information is critical', () => {
  const report = auditLdapUrl('ldaps://user:pass@example.com/dc=x');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_CREDENTIALS'), true);
});

test('missing host is blocked by default', () => {
  const report = auditLdapUrl('ldaps:///dc=x');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_HOST_MISSING'), true);
});

const loopbackHosts = [
  '127.0.0.1',
  '127.1',
  '2130706433',
  '0x7f000001',
  '0177.0.0.1',
  'localhost',
  'localhost.',
  'service.localhost',
  '[::1]',
  '[::ffff:127.0.0.1]',
  '[::ffff:7f00:1]',
  '[64:ff9b::7f00:1]'
];
for (const host of loopbackHosts) {
  test('loopback target blocked ' + host, () => {
    const report = auditLdapUrl('ldaps://' + host + '/dc=x');
    assert.equal(report.safe, false);
    assert.equal(hasFinding(report, 'LDAPCAGE_URL_UNTRUSTED_HOST'), true);
  });
}

const privateHosts = [
  '10.0.0.1',
  '10.255.255.255',
  '172.16.0.1',
  '172.31.255.255',
  '192.168.0.1',
  '192.168.255.255',
  '[fc00::1]',
  '[fd00::1]'
];
for (const host of privateHosts) {
  test('private network target blocked ' + host, () => {
    const report = auditLdapUrl('ldaps://' + host + '/dc=x');
    assert.equal(report.safe, false);
    assert.equal(hasFinding(report, 'LDAPCAGE_URL_UNTRUSTED_HOST'), true);
  });
}

const linkLocalHosts = [
  '169.254.0.1',
  '169.254.255.254',
  '[fe80::1]',
  '[fe90::1]'
];
for (const host of linkLocalHosts) {
  test('link-local target blocked ' + host, () => {
    const report = auditLdapUrl('ldaps://' + host + '/dc=x');
    assert.equal(report.safe, false);
    assert.equal(hasFinding(report, 'LDAPCAGE_URL_UNTRUSTED_HOST'), true);
  });
}

const cloudHosts = [
  '169.254.169.254',
  '2852039166',
  '0xa9fea9fe',
  '[::ffff:169.254.169.254]'
];
for (const host of cloudHosts) {
  test('cloud metadata target blocked ' + host, () => {
    const report = auditLdapUrl('ldaps://' + host + '/dc=x');
    assert.equal(report.safe, false);
    assert.equal(hasFinding(report, 'LDAPCAGE_URL_CLOUD_METADATA'), true);
  });
}

const nonGlobalHosts = [
  '0.0.0.0',
  '192.0.2.1',
  '198.51.100.1',
  '203.0.113.1',
  '224.0.0.1',
  '255.255.255.255',
  '[::]',
  '[ff02::1]',
  '[2001:db8::1]'
];
for (const host of nonGlobalHosts) {
  test('non-global target blocked ' + host, () => {
    const report = auditLdapUrl('ldaps://' + host + '/dc=x');
    assert.equal(report.safe, false);
    assert.equal(hasFinding(report, 'LDAPCAGE_URL_UNTRUSTED_HOST'), true);
  });
}

test('public IPv4 literal is not blocked', () => {
  const report = auditLdapUrl('ldaps://8.8.8.8/dc=x');
  assert.equal(report.safe, true);
});

test('public IPv6 literal is not blocked', () => {
  const report = auditLdapUrl('ldaps://[2001:4860:4860::8888]/dc=x');
  assert.equal(report.safe, true);
});

test('collapsed decimal IPv4 encoding is separately reported', () => {
  const report = auditLdapUrl('ldaps://2130706433/dc=x');
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_NUMERIC_HOST_ENCODING'), true);
});

test('hexadecimal IPv4 encoding is separately reported', () => {
  const report = auditLdapUrl('ldaps://0x7f000001/dc=x');
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_NUMERIC_HOST_ENCODING'), true);
});

test('octal IPv4 encoding is separately reported', () => {
  const report = auditLdapUrl('ldaps://0177.0.0.1/dc=x');
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_NUMERIC_HOST_ENCODING'), true);
});

test('IPv4-mapped IPv6 encoding is separately reported', () => {
  const report = auditLdapUrl('ldaps://[::ffff:127.0.0.1]/dc=x');
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_NUMERIC_HOST_ENCODING'), true);
});

test('ambiguous octal numeric host is blocked', () => {
  const report = auditLdapUrl('ldaps://09/dc=x');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_UNTRUSTED_HOST'), true);
});

test('private host can be explicitly allowed', () => {
  const policy = createPolicy({ allowPrivateHosts: true });
  const report = auditLdapUrl('ldaps://192.168.1.10/dc=x', policy);
  assert.equal(report.safe, true);
});

test('loopback host can be explicitly allowed', () => {
  const policy = createPolicy({ allowLoopbackHosts: true });
  const report = auditLdapUrl('ldaps://127.0.0.1/dc=x', policy);
  assert.equal(report.safe, true);
});

test('link-local host can be explicitly allowed but cloud metadata remains separate', () => {
  const policy = createPolicy({ allowLinkLocalHosts: true });
  const report = auditLdapUrl('ldaps://169.254.1.10/dc=x', policy);
  assert.equal(report.safe, true);
});

test('cloud metadata requires its own explicit allowance', () => {
  const policy = createPolicy({ allowLinkLocalHosts: true });
  const report = auditLdapUrl('ldaps://169.254.169.254/dc=x', policy);
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_CLOUD_METADATA'), true);
});

test('bidi character in URL is high severity', () => {
  const report = auditLdapUrl('ldaps://example.com/dc=x\u202e');
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_CONTROL_CHARACTER'), true);
});

test('control character in URL is reported', () => {
  const report = auditLdapUrl('ldaps://example.com/dc=x\n');
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_CONTROL_CHARACTER'), true);
});

test('internationalized host is flagged as advisory', () => {
  const report = auditLdapUrl('ldaps://exämple.com/dc=x');
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_INTERNATIONALIZED_HOST'), true);
  assert.equal(report.safe, true);
});

test('fullwidth digit loopback encoding is blocked after IDNA normalization', () => {
  const report = auditLdapUrl('ldaps://１２７.0.0.1/dc=x');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_UNTRUSTED_HOST'), true);
});

test('circled localhost encoding is blocked after IDNA normalization', () => {
  const report = auditLdapUrl('ldaps://ⓛⓞⓒⓐⓛhost/dc=x');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_UNTRUSTED_HOST'), true);
});

test('URL length budget is enforced', () => {
  const policy = createPolicy({ maxUrlLength: 20 });
  const report = auditLdapUrl('ldaps://example.com/dc=x', policy);
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_TOO_LONG'), true);
});

test('URL extensions are denied by strict policy', () => {
  const report = auditLdapUrl('ldaps://example.com/dc=x??sub?(uid=x)?1.2.3');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_EXTENSION_DENIED'), true);
});

test('URL extensions can be allowed in directory policy', () => {
  const report = auditLdapUrl('ldaps://example.com/dc=x??sub?(uid=x)?1.2.3', 'directory');
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_EXTENSION_DENIED'), false);
});

test('URL requested attribute budget is enforced', () => {
  const policy = createPolicy({ maxUrlAttributes: 1 });
  const report = auditLdapUrl('ldaps://example.com/dc=x?cn,mail?sub', policy);
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_TOO_MANY_ATTRIBUTES'), true);
});

test('embedded wildcard-only filter is audited', () => {
  const report = auditLdapUrl('ldaps://example.com/dc=x??sub?(uid=*)');
  assert.equal(report.safe, false);
  assert.equal(report.findings.some((finding) => finding.component === 'filter' && finding.code === 'LDAPCAGE_FILTER_WILDCARD_ONLY'), true);
});

test('embedded objectClass tautology filter is audited', () => {
  const report = auditLdapUrl('ldaps://example.com/dc=x??sub?(objectClass=*)');
  assert.equal(report.safe, false);
  assert.equal(report.findings.some((finding) => finding.component === 'filter' && finding.code === 'LDAPCAGE_FILTER_TAUTOLOGY'), true);
});

test('embedded sensitive DN attribute is audited', () => {
  const report = auditLdapUrl('ldaps://example.com/userPassword=x,dc=x');
  assert.equal(report.safe, false);
  assert.equal(report.findings.some((finding) => finding.component === 'dn'), true);
});

test('URL without an explicit filter does not manufacture a default tautology finding', () => {
  const report = auditLdapUrl('ldaps://example.com/dc=x');
  assert.equal(report.safe, true);
  assert.equal(report.findings.some((finding) => finding.component === 'filter'), false);
});

test('validateLdapUrl returns true for safe URL', () => {
  assert.equal(validateLdapUrl('ldaps://example.com/dc=x'), true);
});

test('validateLdapUrl throws typed unsafe error', () => {
  assert.throws(() => validateLdapUrl('ldap://127.0.0.1/dc=x'), { code: 'LDAPCAGE_URL_UNSAFE' });
});

test('validateLdapUrl preserves syntax error type', () => {
  assert.throws(() => validateLdapUrl('http://example.com/dc=x'), { code: 'LDAPCAGE_URL_SYNTAX' });
});

test('isSafeLdapUrl returns booleans without throwing', () => {
  assert.equal(isSafeLdapUrl('ldaps://example.com/dc=x'), true);
  assert.equal(isSafeLdapUrl('ldap://127.0.0.1/dc=x'), false);
  assert.equal(isSafeLdapUrl('not a url'), false);
});

test('URL audit result is deeply frozen', () => {
  const report = auditLdapUrl('ldaps://example.com/dc=x');
  assert.equal(Object.isFrozen(report), true);
  assert.equal(Object.isFrozen(report.findings), true);
  assert.equal(Object.isFrozen(report.metrics), true);
  assert.equal(Object.isFrozen(report.url), true);
});

test('URL summary does not include credential user information', () => {
  const report = auditLdapUrl('ldaps://user:pass@example.com/dc=x');
  assert.equal(JSON.stringify(report.url).includes('user'), false);
  assert.equal(JSON.stringify(report.url).includes('pass'), false);
});

test('valid percent encoded ldapi socket path can be explicitly allowed', () => {
  const policy = createPolicy({ allowLdapi: true });
  const report = auditLdapUrl('ldapi://%2Fvar%2Frun%2Fslapd/dc=x', policy);
  assert.equal(report.safe, true);
  assert.deepEqual(report.findings, []);
});

test('EKS IPv4 Pod Identity endpoint remains blocked when link-local hosts are allowed', () => {
  const policy = createPolicy({ allowLinkLocalHosts: true });
  const report = auditLdapUrl('ldaps://169.254.170.23/dc=x', policy);
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_CLOUD_METADATA'), true);
});

test('EKS IPv6 Pod Identity endpoint remains blocked when private hosts are allowed', () => {
  const policy = createPolicy({ allowPrivateHosts: true });
  const report = auditLdapUrl('ldaps://[fd00:ec2::23]/dc=x', policy);
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_CLOUD_METADATA'), true);
});

test('EKS IPv4 Pod Identity endpoint is blocked through IPv4-mapped IPv6', () => {
  const report = auditLdapUrl('ldaps://[::ffff:169.254.170.23]/dc=x');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_CLOUD_METADATA'), true);
});

test('percent encoded host delimiters are rejected instead of reparsed as host structure', () => {
  assert.throws(() => parseLdapUrl('ldaps://example.com%3a636/dc=x'), { code: 'LDAPCAGE_URL_SYNTAX' });
  const report = auditLdapUrl('ldaps://example.com%3a636/dc=x');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_SYNTAX'), true);
});

test('percent encoded newline in an extension value is blocked after decoding', () => {
  const report = auditLdapUrl('ldaps://example.com/dc=x??sub?(uid=x)?1.2.3=a%0Ab', 'directory');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_CONTROL_CHARACTER'), true);
});

test('critical extension is blocked even when ordinary extensions are allowed', () => {
  const report = auditLdapUrl('ldaps://example.com/dc=x??sub?(uid=x)?!2.5.4.0=x', 'directory');
  assert.equal(report.safe, false);
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_CRITICAL_EXTENSION_DENIED'), true);
});

test('critical extension can be explicitly allowed', () => {
  const policy = createPolicy({ name: 'directory', allowCriticalUrlExtensions: true });
  const report = auditLdapUrl('ldaps://example.com/dc=x??sub?(uid=x)?!2.5.4.0=x', policy);
  assert.equal(hasFinding(report, 'LDAPCAGE_URL_CRITICAL_EXTENSION_DENIED'), false);
  assert.equal(report.safe, true);
});

test('non-standard ldap and ldaps ports are advisory but not blocking', () => {
  const ldapsReport = auditLdapUrl('ldaps://example.com:443/dc=x');
  assert.equal(hasFinding(ldapsReport, 'LDAPCAGE_URL_NONSTANDARD_PORT'), true);
  assert.equal(ldapsReport.safe, true);
  const ldapReport = auditLdapUrl('ldap://example.com:1389/dc=x', createPolicy({ allowCleartextLdap: true }));
  assert.equal(hasFinding(ldapReport, 'LDAPCAGE_URL_NONSTANDARD_PORT'), true);
});
