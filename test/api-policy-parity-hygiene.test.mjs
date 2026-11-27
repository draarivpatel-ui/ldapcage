import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import * as esm from '../src/index.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(import.meta.url);
const cjs = require('../cjs/index.cjs');

const exportedNames = [
  'LDAPCAGE_VERSION',
  'LDAPCAGE_ERROR_CODES',
  'LDAPCAGE_FINDING_CODES',
  'SEVERITY',
  'LdapCageError',
  'ldapcageError',
  'isLdapCageError',
  'LDAPCAGE_SENSITIVE_ATTRIBUTES',
  'LDAPCAGE_DANGEROUS_MATCHING_RULES',
  'LdapPolicy',
  'LDAPCAGE_POLICY_PRESETS',
  'getPolicy',
  'createPolicy',
  'escapeFilterValue',
  'escapeFilterBytes',
  'buildFilter',
  'ldapFilter',
  'parseFilter',
  'auditFilter',
  'validateFilter',
  'isSafeFilter',
  'assertSafeFilter',
  'escapeDnValue',
  'parseDn',
  'auditDn',
  'validateDn',
  'isSafeDn',
  'isDnWithinBase',
  'buildDn',
  'parseLdapUrl',
  'auditLdapUrl',
  'validateLdapUrl',
  'isSafeLdapUrl'
];

for (const name of exportedNames) {
  test('ESM export exists: ' + name, () => {
    assert.notEqual(esm[name], undefined);
  });
  test('CJS export exists: ' + name, () => {
    assert.notEqual(cjs[name], undefined);
  });
}

test('export list has no duplicates', () => {
  assert.equal(new Set(exportedNames).size, exportedNames.length);
});

test('version is 1.0.0 in both module systems', () => {
  assert.equal(esm.LDAPCAGE_VERSION, '1.0.0');
  assert.equal(cjs.LDAPCAGE_VERSION, '1.0.0');
});

const filterParityInputs = [
  '(uid=alice)',
  '(&(uid=alice)(objectClass=person))',
  '(uid=*)',
  '(|(uid=*)(objectClass=*))',
  '(cn=*smith)',
  '(memberOf:dn:1.2.840.113556.1.4.1941:=cn=a,dc=x)',
  'bad filter'
];
for (const input of filterParityInputs) {
  test('CJS and ESM filter audit parity ' + input.slice(0, 24), () => {
    const left = esm.auditFilter(input);
    const right = cjs.auditFilter(input);
    assert.deepEqual({ safe: right.safe, findings: right.findings, metrics: right.metrics }, { safe: left.safe, findings: left.findings, metrics: left.metrics });
  });
}

const dnParityInputs = [
  'uid=alice,ou=users,dc=x',
  'cn=a+uid=b,dc=x',
  'cn=a\\00b,dc=x',
  'bad dn'
];
for (const input of dnParityInputs) {
  test('CJS and ESM DN audit parity ' + input.slice(0, 24), () => {
    const left = esm.auditDn(input);
    const right = cjs.auditDn(input);
    assert.deepEqual({ safe: right.safe, findings: right.findings, metrics: right.metrics }, { safe: left.safe, findings: left.findings, metrics: left.metrics });
  });
}

const urlParityInputs = [
  'ldaps://example.com/dc=x',
  'ldap://127.0.0.1/dc=x',
  'ldapi:///dc=x',
  'ldaps://example.com/dc=x??sub?(uid=*)',
  'not a url'
];
for (const input of urlParityInputs) {
  test('CJS and ESM URL audit parity ' + input.slice(0, 24), () => {
    const left = esm.auditLdapUrl(input);
    const right = cjs.auditLdapUrl(input);
    assert.deepEqual({ safe: right.safe, findings: right.findings, metrics: right.metrics }, { safe: left.safe, findings: left.findings, metrics: left.metrics });
  });
}

test('CJS escaping parity', () => {
  assert.equal(cjs.escapeFilterValue('a*é'), esm.escapeFilterValue('a*é'));
  assert.equal(cjs.escapeDnValue(' a,é'), esm.escapeDnValue(' a,é'));
});

test('CJS builder parity', () => {
  assert.equal(cjs.buildFilter('(uid={x})', { x: 'a*' }), esm.buildFilter('(uid={x})', { x: 'a*' }));
  assert.equal(cjs.buildDn([{ uid: 'a,b' }], 'dc=x'), esm.buildDn([{ uid: 'a,b' }], 'dc=x'));
});

test('CJS validation throws typed error like ESM', () => {
  assert.throws(() => cjs.validateFilter('(uid=*)'), { code: 'LDAPCAGE_FILTER_UNSAFE' });
  assert.throws(() => esm.validateFilter('(uid=*)'), { code: 'LDAPCAGE_FILTER_UNSAFE' });
});

test('generated CJS bundle is current', () => {
  const result = spawnSync(process.execPath, [path.join(root, 'scripts', 'build-cjs.mjs'), '--check'], { cwd: root, encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr + result.stdout);
});

test('presets are frozen', () => {
  for (const name of ['strict', 'auth', 'search', 'directory']) {
    assert.equal(Object.isFrozen(esm.LDAPCAGE_POLICY_PRESETS[name]), true);
    assert.throws(() => { esm.LDAPCAGE_POLICY_PRESETS[name].maxFilterDepth = 999; }, TypeError);
  }
});

test('getPolicy returns strict by default', () => {
  assert.equal(esm.getPolicy().name, 'strict');
});

for (const name of ['strict', 'auth', 'search', 'directory']) {
  test('getPolicy returns preset ' + name, () => {
    assert.equal(esm.getPolicy(name).name, name);
  });
}

test('getPolicy is case insensitive', () => {
  assert.equal(esm.getPolicy('AUTH').name, 'auth');
});

test('getPolicy rejects unknown preset', () => {
  assert.throws(() => esm.getPolicy('missing'), { code: 'LDAPCAGE_POLICY_ERROR' });
});

test('createPolicy returns an LdapPolicy instance unchanged', () => {
  const policy = esm.getPolicy('search');
  assert.equal(esm.createPolicy(policy), policy);
});

test('createPolicy applies integer overrides', () => {
  const policy = esm.createPolicy({ name: 'search', maxFilterDepth: 3 });
  assert.equal(policy.maxFilterDepth, 3);
  assert.equal(policy.name, 'search');
});

test('createPolicy canonicalizes attributes case insensitively', () => {
  const policy = esm.createPolicy({ deniedAttributes: ['CN', 'cn'] });
  assert.deepEqual([...policy.deniedAttributes], ['cn']);
});

test('createPolicy canonicalizes numeric OID attributes', () => {
  const policy = esm.createPolicy({ deniedAttributes: ['01.02.003'] });
  assert.deepEqual([...policy.deniedAttributes], ['1.2.3']);
});

test('createPolicy rejects unknown keys', () => {
  assert.throws(() => esm.createPolicy({ noSuchOption: true }), { code: 'LDAPCAGE_POLICY_ERROR' });
});

test('createPolicy rejects negative integer budgets', () => {
  assert.throws(() => esm.createPolicy({ maxFilterDepth: -1 }), { code: 'LDAPCAGE_POLICY_ERROR' });
});

test('createPolicy rejects non integer budgets', () => {
  assert.throws(() => esm.createPolicy({ maxFilterDepth: 1.5 }), { code: 'LDAPCAGE_POLICY_ERROR' });
});

test('createPolicy rejects zero critical budgets', () => {
  assert.throws(() => esm.createPolicy({ maxFindings: 0 }), { code: 'LDAPCAGE_POLICY_ERROR' });
});

test('createPolicy rejects non boolean switches', () => {
  assert.throws(() => esm.createPolicy({ allowLeadingWildcard: 'yes' }), { code: 'LDAPCAGE_POLICY_ERROR' });
});

test('createPolicy rejects malformed attributes', () => {
  assert.throws(() => esm.createPolicy({ deniedAttributes: ['bad attr'] }), { code: 'LDAPCAGE_POLICY_ERROR' });
});

test('createPolicy rejects non array attribute lists', () => {
  assert.throws(() => esm.createPolicy({ deniedAttributes: 'cn' }), { code: 'LDAPCAGE_POLICY_ERROR' });
});

test('createPolicy rejects invalid baseDn type', () => {
  assert.throws(() => esm.createPolicy({ baseDn: 42 }), { code: 'LDAPCAGE_POLICY_ERROR' });
});

test('policy arrays are frozen copies', () => {
  const input = ['cn'];
  const policy = esm.createPolicy({ deniedAttributes: input });
  input.push('uid');
  assert.deepEqual([...policy.deniedAttributes], ['cn']);
  assert.equal(Object.isFrozen(policy.deniedAttributes), true);
});

test('error objects expose code detail and offset', () => {
  try {
    esm.parseFilter('(cn=x');
    assert.fail('expected syntax error');
  } catch (error) {
    assert.equal(error instanceof esm.LdapCageError, true);
    assert.equal(error.code, 'LDAPCAGE_FILTER_SYNTAX');
    assert.equal(typeof error.offset, 'number');
  }
});

test('isLdapCageError recognizes real and shaped errors', () => {
  try {
    esm.parseFilter('bad');
    assert.fail('expected syntax error');
  } catch (error) {
    assert.equal(esm.isLdapCageError(error), true);
  }
  assert.equal(esm.isLdapCageError({ name: 'LdapCageError', code: 'X' }), true);
  assert.equal(esm.isLdapCageError(new Error('x')), false);
});

test('package dependencies and devDependencies are empty', () => {
  const packageJson = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.deepEqual(packageJson.dependencies, {});
  assert.deepEqual(packageJson.devDependencies, {});
});

test('package metadata has correct name version license and engines', () => {
  const packageJson = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.equal(packageJson.name, 'ldapcage');
  assert.equal(packageJson.version, '1.0.0');
  assert.equal(packageJson.license, 'MIT');
  assert.equal(packageJson.engines.node, '>=18.0.0');
});

test('package exports ESM CJS and types', () => {
  const packageJson = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.equal(packageJson.exports['.'].import, './src/index.mjs');
  assert.equal(packageJson.exports['.'].require, './cjs/index.cjs');
  assert.equal(packageJson.exports['.'].types, './types/index.d.ts');
});

test('package bin points to ldapcage CLI', () => {
  const packageJson = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.equal(packageJson.bin.ldapcage, 'bin/ldapcage.mjs');
});

test('package file list excludes tests and scripts', () => {
  const packageJson = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.equal(packageJson.files.includes('test'), false);
  assert.equal(packageJson.files.includes('tests'), false);
  assert.equal(packageJson.files.includes('scripts'), false);
  assert.equal(packageJson.files.includes('src'), true);
  assert.equal(packageJson.files.includes('cjs'), true);
});

function walkFiles(directory, output = []) {
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    if (entry.name === '.git' || entry.name === 'node_modules') continue;
    const full = path.join(directory, entry.name);
    if (entry.isDirectory()) walkFiles(full, output);
    else output.push(full);
  }
  return output;
}

test('repository files contain no em dash or en dash characters', () => {
  const forbidden = [String.fromCharCode(8212), String.fromCharCode(8211)];
  const offenders = [];
  for (const file of walkFiles(root)) {
    const text = fs.readFileSync(file, 'utf8');
    if (forbidden.some((character) => text.includes(character))) offenders.push(path.relative(root, file));
  }
  assert.deepEqual(offenders, []);
});

test('repository files contain no local absolute user paths or private identifiers', () => {
  const forbidden = [['/', 'Users', '/'].join(''), ['someone', '@gmail'].join(''), ['handle-redacted286', '@gmail'].join(''), ['Exampleton', ' Manor'].join('')];
  const offenders = [];
  for (const file of walkFiles(root)) {
    const text = fs.readFileSync(file, 'utf8');
    if (forbidden.some((value) => text.includes(value))) offenders.push(path.relative(root, file));
  }
  assert.deepEqual(offenders, []);
});

test('.gitattributes enforces LF for required file classes', () => {
  const text = fs.readFileSync(path.join(root, '.gitattributes'), 'utf8');
  for (const pattern of ['.gitattributes', '.gitignore', 'LICENSE', '*.mjs', '*.cjs', '*.js', '*.ts', '*.d.ts', '*.json', '*.md', '*.yml', '*.yaml']) {
    assert.equal(text.includes(pattern + ' text eol=lf'), true, pattern);
  }
});

test('CI matrix covers two operating systems and four Node versions', () => {
  const text = fs.readFileSync(path.join(root, '.github', 'workflows', 'ci.yml'), 'utf8');
  assert.match(text, /os: \[ubuntu-24\.04, windows-latest\]/);
  assert.match(text, /node: \[18, 20, 22, 24\]/);
});

test('test runner enumerates tests with readdirSync', () => {
  const text = fs.readFileSync(path.join(root, 'scripts', 'run-tests.mjs'), 'utf8');
  assert.match(text, /readdirSync/);
});

test('check pack script validates dependencies tarball files and warnings', () => {
  const text = fs.readFileSync(path.join(root, 'scripts', 'check-pack.mjs'), 'utf8');
  assert.match(text, /npm warn/i);
  assert.match(text, /dependencies/);
  assert.match(text, /unexpected file in tarball/);
});

test('TypeScript declarations contain no any or suppression comments', () => {
  const text = fs.readFileSync(path.join(root, 'types', 'index.d.ts'), 'utf8');
  assert.equal(/\bany\b/.test(text), false);
  assert.equal(text.includes('@ts-ignore'), false);
  assert.equal(text.includes('@ts-expect-error'), false);
});

test('TypeScript declarations compile in strict mode when tsc is available', (t) => {
  const probe = spawnSync('tsc', ['--version'], { encoding: 'utf8' });
  if (probe.error || probe.status !== 0) {
    t.skip('tsc is not installed in this environment');
    return;
  }
  const scratch = fs.mkdtempSync(path.join(process.platform === 'win32' ? process.env.TEMP : '/tmp', 'ldapcage-types-'));
  try {
    fs.copyFileSync(path.join(root, 'types', 'index.d.ts'), path.join(scratch, 'index.d.ts'));
    fs.writeFileSync(path.join(scratch, 'check.ts'), [
      'import { auditFilter, auditDn, auditLdapUrl, buildDn, buildFilter, createPolicy, escapeDnValue, escapeFilterValue, getPolicy, isDnWithinBase, ldapFilter, parseDn, parseFilter, parseLdapUrl, validateFilter, type LdapFilterAuditReport, type LdapPolicyOptions } from "./index";',
      'const options: LdapPolicyOptions = { maxFilterDepth: 4, allowedAttributes: ["uid"] };',
      'const report: LdapFilterAuditReport = auditFilter("(uid=alice)", options);',
      'const safe: boolean = report.safe;',
      'validateFilter("(uid=alice)");',
      'const policy = createPolicy(options);',
      'getPolicy("auth");',
      'parseFilter("(uid=x)");',
      'parseDn("uid=x,dc=x");',
      'parseLdapUrl("ldaps://example.com/dc=x");',
      'auditDn("uid=x,dc=x");',
      'auditLdapUrl("ldaps://example.com/dc=x");',
      'const one: string = escapeFilterValue("a*");',
      'const two: string = escapeDnValue(" a");',
      'const three: string = ldapFilter`(uid=${"x"})`;',
      'const four: string = buildFilter("(uid={x})", { x: "x" });',
      'const five: string = buildDn([{ uid: "x" }], "dc=x");',
      'const within: boolean = isDnWithinBase(five, "dc=x");',
      'console.log(safe, policy, one, two, three, four, within);'
    ].join('\n'), 'utf8');
    const result = spawnSync('tsc', ['--noEmit', '--strict', '--target', 'es2022', '--module', 'nodenext', '--moduleResolution', 'nodenext', 'check.ts'], { cwd: scratch, encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr + result.stdout);
  } finally {
    fs.rmSync(scratch, { recursive: true, force: true });
  }
});
