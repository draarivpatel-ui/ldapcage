import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const bin = path.join(root, 'bin', 'ldapcage.mjs');
const scratch = mkdtempSync(path.join(tmpdir(), 'ldapcage-smoke-'));
try {
  const safe = spawnSync(process.execPath, [bin, 'audit-filter', '(uid=alice)', '--policy', 'auth', '--json'], { encoding: 'utf8' });
  if (safe.status !== 0) throw new Error('safe CLI filter audit did not exit 0: ' + safe.stderr + safe.stdout);
  if (!JSON.parse(safe.stdout).safe) throw new Error('safe CLI filter audit reported unsafe');

  const unsafe = spawnSync(process.execPath, [bin, 'audit-filter', '(uid=*)', '--policy', 'auth'], { encoding: 'utf8' });
  if (unsafe.status !== 1) throw new Error('unsafe CLI filter audit did not exit 1');

  const dn = spawnSync(process.execPath, [bin, 'audit-dn', 'uid=alice,ou=users,dc=example,dc=com', '--json'], { encoding: 'utf8' });
  if (dn.status !== 0) throw new Error('safe CLI DN audit did not exit 0');

  const url = spawnSync(process.execPath, [bin, 'audit-url', 'ldap://127.0.0.1/dc=example'], { encoding: 'utf8' });
  if (url.status !== 1) throw new Error('unsafe CLI URL audit did not exit 1');

  const escaped = spawnSync(process.execPath, [bin, 'escape-filter', 'a*'], { encoding: 'utf8' });
  if (escaped.status !== 0 || escaped.stdout.trim() !== 'a\\2A') throw new Error('escape-filter output was incorrect');

  const base = spawnSync(process.execPath, [bin, 'check-base', 'uid=a,ou=users,dc=example,dc=com', 'ou=users,dc=example,dc=com'], { encoding: 'utf8' });
  if (base.status !== 0) throw new Error('check-base did not accept a child DN');

  const usage = spawnSync(process.execPath, [bin], { encoding: 'utf8' });
  if (usage.status !== 2) throw new Error('usage failure did not exit 2');
  process.stdout.write('cli smoke ok\n');
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
