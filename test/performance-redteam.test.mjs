import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseFilter,
  auditFilter,
  parseDn,
  auditDn,
  auditLdapUrl,
  isDnWithinBase,
  escapeFilterValue,
  ldapFilter,
  buildDn
} from '../src/index.mjs';
import { nestedFilter, wideFilter } from './helpers.mjs';

test('50k deep nested filter parses without recursive stack use', () => {
  const filter = nestedFilter(49999);
  const parsed = parseFilter(filter);
  assert.equal(parsed.metrics.depth, 50000);
  assert.equal(parsed.metrics.clauses, 1);
});

test('50k deep nested filter audit completes iteratively', () => {
  const filter = nestedFilter(49999);
  const report = auditFilter(filter);
  assert.equal(report.metrics.depth, 50000);
  assert.equal(report.safe, false);
  assert.equal(report.findings.some((finding) => finding.code === 'LDAPCAGE_FILTER_TOO_DEEP'), true);
});

test('50k deep parser output can be frozen without stack overflow', () => {
  const parsed = parseFilter(nestedFilter(49999));
  assert.equal(Object.isFrozen(parsed), true);
  assert.equal(Object.isFrozen(parsed.root), true);
});

test('10k wide clause filter parses iteratively', () => {
  const parsed = parseFilter(wideFilter(10000));
  assert.equal(parsed.metrics.clauses, 10000);
  assert.equal(parsed.metrics.depth, 2);
});

test('10k wide clause audit reports the clause budget without recursion', () => {
  const report = auditFilter(wideFilter(10000));
  assert.equal(report.metrics.clauses, 10000);
  assert.equal(report.findings.some((finding) => finding.code === 'LDAPCAGE_FILTER_TOO_MANY_CLAUSES'), true);
});

test('long assertion value parses deterministically', () => {
  const value = 'a'.repeat(100000);
  const parsed = parseFilter('(cn=' + value + ')');
  assert.equal(parsed.root.value.length, 100000);
});

test('many hexadecimal escapes parse deterministically', () => {
  const raw = '\\41'.repeat(20000);
  const parsed = parseFilter('(cn=' + raw + ')');
  assert.equal(parsed.root.value.length, 20000);
});

test('long DN with 1000 RDNs parses iteratively', () => {
  const dn = 'uid=a,' + 'ou=x,'.repeat(999) + 'dc=x';
  const parsed = parseDn(dn);
  assert.equal(parsed.metrics.rdnCount, 1001);
});

test('long DN audit completes iteratively', () => {
  const dn = 'uid=a,' + 'ou=x,'.repeat(999) + 'dc=x';
  const report = auditDn(dn);
  assert.equal(report.metrics.rdnCount, 1001);
  assert.equal(report.findings.some((finding) => finding.code === 'LDAPCAGE_DN_TOO_MANY_RDNS'), true);
});

test('deep DN containment compares suffix rather than string prefix', () => {
  const base = 'ou=x,'.repeat(20) + 'dc=x';
  const child = 'uid=a,' + base;
  assert.equal(isDnWithinBase(child, base), true);
  const sibling = 'uid=a,' + 'ou=y,'.repeat(20) + 'dc=x';
  assert.equal(isDnWithinBase(sibling, base), false);
});

test('large escaping workload remains deterministic', () => {
  const input = 'é*()\\'.repeat(10000);
  const escaped = escapeFilterValue(input);
  const reparsed = parseFilter('(cn=' + escaped + ')');
  assert.equal(reparsed.root.value, input);
});

test('template construction cannot be used as a raw filter oracle', () => {
  const hostile = '(objectClass=*)';
  const filter = ldapFilter`(&(uid=${hostile})(objectClass=person))`;
  assert.equal(filter.includes('(objectClass=*)(objectClass'), false);
  assert.equal(parseFilter(filter).metrics.clauses, 2);
});

test('DN builder prevents comma injection even across long input', () => {
  const hostile = 'a,ou=admins,dc=x'.repeat(100);
  const dn = buildDn([{ uid: hostile }], 'ou=users,dc=x');
  assert.equal(isDnWithinBase(dn, 'ou=users,dc=x'), true);
  assert.equal(parseDn(dn).rdns.length, 3);
});

test('large numeric host variant is classified without regex backtracking', () => {
  const report = auditLdapUrl('ldaps://' + '9'.repeat(64) + '/dc=x');
  assert.equal(report.safe, false);
});

test('many URL attributes are bounded by policy and parser remains linear', () => {
  const attributes = Array.from({ length: 1000 }, (_, index) => 'a' + index).join(',');
  const report = auditLdapUrl('ldaps://example.com/dc=x?' + attributes + '?sub');
  assert.equal(report.metrics.attributes, 1000);
  assert.equal(report.findings.some((finding) => finding.code === 'LDAPCAGE_URL_TOO_MANY_ATTRIBUTES'), true);
});
