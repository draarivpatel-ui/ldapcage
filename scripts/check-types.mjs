import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const isWindows = process.platform === 'win32';
const tscCommand = isWindows ? 'tsc.cmd' : 'tsc';

function runTsc(args, options = {}) {
  return spawnSync(tscCommand, args, {
    encoding: 'utf8',
    shell: isWindows,
    ...options
  });
}

const probe = runTsc(['--version']);
if (probe.error || probe.status !== 0) {
  console.log('strict type check skipped: tsc is not installed');
  process.exitCode = 0;
} else {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'ldapcage-types-'));
  try {
    fs.copyFileSync(path.join(root, 'types', 'index.d.ts'), path.join(scratch, 'index.d.ts'));
    fs.writeFileSync(path.join(scratch, 'check.ts'), [
      'import { auditFilter, auditDn, auditLdapUrl, buildDn, buildFilter, createPolicy, escapeDnValue, escapeFilterValue, getPolicy, isDnWithinBase, ldapFilter, parseDn, parseFilter, parseLdapUrl, validateFilter, type LdapFilterAuditReport, type LdapPolicyOptions } from "./index";',
      'const options: LdapPolicyOptions = { maxFilterDepth: 4, allowedAttributes: ["uid"], allowCriticalUrlExtensions: true };',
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
    const result = runTsc(['--noEmit', '--strict', '--target', 'es2022', '--module', 'nodenext', '--moduleResolution', 'nodenext', 'check.ts'], { cwd: scratch });
    if (result.status !== 0) {
      process.stderr.write(result.stderr + result.stdout);
      process.exitCode = 1;
    } else {
      console.log('strict type check ok');
    }
  } finally {
    fs.rmSync(scratch, { recursive: true, force: true });
  }
}
