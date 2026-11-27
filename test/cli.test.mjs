import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const bin = path.join(root, 'bin', 'ldapcage.mjs');

function run(args, options = {}) {
  return spawnSync(process.execPath, [bin, ...args], { encoding: 'utf8', ...options });
}

test('audit-filter safe input exits zero', () => {
  const result = run(['audit-filter', '(uid=alice)', '--policy', 'auth']);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /^safe\n/);
});

test('audit-filter unsafe input exits one', () => {
  const result = run(['audit-filter', '(uid=*)', '--policy', 'auth']);
  assert.equal(result.status, 1);
  assert.match(result.stdout, /^unsafe\n/);
  assert.match(result.stdout, /LDAPCAGE_FILTER_WILDCARD_ONLY/);
});

test('audit-filter malformed input exits one rather than crashing', () => {
  const result = run(['audit-filter', '(&(uid=x)']);
  assert.equal(result.status, 1);
  assert.match(result.stdout, /LDAPCAGE_FILTER_SYNTAX/);
});

test('audit-filter JSON output is parseable', () => {
  const result = run(['audit-filter', '(uid=alice)', '--json']);
  assert.equal(result.status, 0);
  const report = JSON.parse(result.stdout);
  assert.equal(report.safe, true);
  assert.equal(report.metrics.clauses, 1);
});

test('audit-filter JSON output reports findings', () => {
  const result = run(['audit-filter', '(uid=*)', '--json']);
  assert.equal(result.status, 1);
  const report = JSON.parse(result.stdout);
  assert.equal(report.safe, false);
  assert.equal(report.findings.some((finding) => finding.code === 'LDAPCAGE_FILTER_WILDCARD_ONLY'), true);
});

test('audit-filter accepts equals style policy option', () => {
  const result = run(['audit-filter', '(uid=alice)', '--policy=auth']);
  assert.equal(result.status, 0);
});

test('audit-filter rejects unknown policy', () => {
  const result = run(['audit-filter', '(uid=alice)', '--policy', 'missing']);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /unknown LDAP policy preset/);
});

test('audit-filter reads standard input with hyphen', () => {
  const result = run(['audit-filter', '-', '--json'], { input: '(uid=alice)\n' });
  assert.equal(result.status, 0);
  assert.equal(JSON.parse(result.stdout).safe, true);
});

test('audit-dn safe input exits zero', () => {
  const result = run(['audit-dn', 'uid=alice,ou=users,dc=example,dc=com']);
  assert.equal(result.status, 0);
});

test('audit-dn unsafe input exits one', () => {
  const result = run(['audit-dn', 'cn=a\\00b,dc=x']);
  assert.equal(result.status, 1);
  assert.match(result.stdout, /LDAPCAGE_DN_NUL_BYTE/);
});

test('audit-dn JSON output is parseable', () => {
  const result = run(['audit-dn', 'uid=alice,dc=x', '--json']);
  assert.equal(result.status, 0);
  assert.equal(JSON.parse(result.stdout).metrics.rdnCount, 2);
});

test('audit-url safe input exits zero', () => {
  const result = run(['audit-url', 'ldaps://example.com/dc=x']);
  assert.equal(result.status, 0);
});

test('audit-url cleartext input exits one', () => {
  const result = run(['audit-url', 'ldap://example.com/dc=x']);
  assert.equal(result.status, 1);
  assert.match(result.stdout, /LDAPCAGE_URL_CLEARTEXT/);
});

test('audit-url loopback input exits one', () => {
  const result = run(['audit-url', 'ldaps://127.0.0.1/dc=x']);
  assert.equal(result.status, 1);
  assert.match(result.stdout, /LDAPCAGE_URL_UNTRUSTED_HOST/);
});

test('audit-url malformed input exits one', () => {
  const result = run(['audit-url', 'http://example.com/dc=x']);
  assert.equal(result.status, 1);
  assert.match(result.stdout, /LDAPCAGE_URL_SYNTAX/);
});

test('audit-url JSON output is parseable', () => {
  const result = run(['audit-url', 'ldaps://example.com/dc=x', '--json']);
  assert.equal(result.status, 0);
  const report = JSON.parse(result.stdout);
  assert.equal(report.url.host, 'example.com');
});

test('escape-filter prints escaped value', () => {
  const result = run(['escape-filter', 'a*)(\\']);
  assert.equal(result.status, 0);
  assert.equal(result.stdout, 'a\\2A\\29\\28\\5C\n');
});

test('escape-filter reads standard input with hyphen', () => {
  const result = run(['escape-filter', '-'], { input: 'a*\n' });
  assert.equal(result.status, 0);
  assert.equal(result.stdout, 'a\\2A\n');
});

test('escape-dn prints escaped value', () => {
  const result = run(['escape-dn', ' Alice, Jr. ']);
  assert.equal(result.status, 0);
  assert.equal(result.stdout, '\\ Alice\\, Jr.\\ \n');
});

test('check-base accepts a child DN', () => {
  const result = run(['check-base', 'uid=a,ou=users,dc=x', 'ou=users,dc=x']);
  assert.equal(result.status, 0);
  assert.equal(result.stdout, 'within\n');
});

test('check-base rejects a sibling DN', () => {
  const result = run(['check-base', 'uid=a,ou=admins,dc=x', 'ou=users,dc=x']);
  assert.equal(result.status, 1);
  assert.equal(result.stdout, 'outside\n');
});

test('check-base rejects invalid input as outside', () => {
  const result = run(['check-base', 'bad dn', 'dc=x']);
  assert.equal(result.status, 1);
});

test('check-base JSON output is parseable', () => {
  const result = run(['check-base', 'uid=a,dc=x', 'dc=x', '--json']);
  assert.equal(result.status, 0);
  assert.deepEqual(JSON.parse(result.stdout), { within: true });
});

test('missing command exits two', () => {
  const result = run([]);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /Usage:/);
});

test('help exits zero and prints usage lines', () => {
  const result = run(['--help']);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /audit-filter/);
  assert.equal(result.stdout.split('\n').length > 3, true);
});

test('unknown command exits two', () => {
  const result = run(['missing']);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /unknown command/);
});

test('missing input exits two', () => {
  const result = run(['audit-filter']);
  assert.equal(result.status, 2);
});

test('extra positional input exits two', () => {
  const result = run(['audit-filter', '(uid=x)', '(cn=x)']);
  assert.equal(result.status, 2);
});

test('unknown option exits two', () => {
  const result = run(['audit-filter', '(uid=x)', '--wat']);
  assert.equal(result.status, 2);
});

test('policy option is rejected for escape commands', () => {
  const result = run(['escape-filter', 'x', '--policy', 'auth']);
  assert.equal(result.status, 2);
});

test('ANSI escape sequence is stripped from error output', () => {
  const result = run(['bad\u001b[31mcommand']);
  assert.equal(result.stderr.includes('\u001b'), false);
  assert.equal(result.stderr.includes('[31m'), false);
});

test('bidi controls are stripped from error output', () => {
  const result = run(['bad\u202ecommand']);
  assert.equal(result.stderr.includes('\u202e'), false);
});

test('C1 controls are stripped from error output', () => {
  const result = run(['bad\u0085command']);
  assert.equal(result.stderr.includes('\u0085'), false);
});

test('CLI stderr does not expose raw control characters from arguments', () => {
  const result = run(['bad\u0007command']);
  assert.equal(result.stderr.includes('\u0007'), false);
});

test('Unicode line and paragraph separators are stripped from error output', () => {
  const result = run(['bad\u2028mid\u2029command']);
  assert.equal(result.stderr.includes('\u2028'), false);
  assert.equal(result.stderr.includes('\u2029'), false);
});

test('standard input is capped before parsing', () => {
  const result = run(['escape-filter', '-'], { input: 'a'.repeat(1024 * 1024 + 1) });
  assert.equal(result.status, 2);
  assert.match(result.stderr, /1048576 byte limit/);
});
