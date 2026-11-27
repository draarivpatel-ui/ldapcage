#!/usr/bin/env node
import { readSync } from 'node:fs';
import { auditFilter, auditDn, auditLdapUrl, escapeFilterValue, escapeDnValue, isDnWithinBase } from '../src/index.mjs';

const USAGE = [
  'Usage:',
  '  ldapcage audit-filter <filter|-> [--policy strict|auth|search|directory] [--json]',
  '  ldapcage audit-dn <dn|-> [--policy strict|auth|search|directory] [--json]',
  '  ldapcage audit-url <url|-> [--policy strict|auth|search|directory] [--json]',
  '  ldapcage escape-filter <value|->',
  '  ldapcage escape-dn <value|->',
  '  ldapcage check-base <dn> <base-dn> [--json]',
  '',
  'Use a single hyphen as the input argument to read one value from standard input.'
].join('\n');

function neutralizeTerminal(value) {
  let text = String(value);
  text = text.replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, '');
  text = text.replace(/\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g, '');
  let output = '';
  for (const character of text) {
    const code = character.codePointAt(0);
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) continue;
    if (code === 0x061c || code === 0x200e || code === 0x200f) continue;
    if (code >= 0x202a && code <= 0x202e) continue;
    if (code === 0x2028 || code === 0x2029) continue;
    if (code >= 0x2066 && code <= 0x2069) continue;
    output += character;
  }
  return output;
}

function writeLine(value) {
  process.stdout.write(neutralizeTerminal(value) + '\n');
}

function writeError(value) {
  process.stderr.write(neutralizeTerminal(value) + '\n');
}

function writeUsage(writer) {
  for (const line of USAGE.split('\n')) writer(line);
}

function parseOptions(args, allowPolicy) {
  const positional = [];
  let policy = 'strict';
  let json = false;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === '--json') {
      json = true;
    } else if (arg === '--policy') {
      if (!allowPolicy) throw new Error('--policy is not valid for this command');
      if (index + 1 >= args.length) throw new Error('--policy requires a value');
      policy = args[index + 1];
      index += 1;
    } else if (arg.startsWith('--policy=')) {
      if (!allowPolicy) throw new Error('--policy is not valid for this command');
      policy = arg.slice('--policy='.length);
    } else if (arg.startsWith('--')) {
      throw new Error('unknown option: ' + arg);
    } else {
      positional.push(arg);
    }
  }
  return { positional, policy, json };
}

const MAX_STDIN_BYTES = 1024 * 1024;

function readStdinLimited() {
  const chunks = [];
  const buffer = Buffer.allocUnsafe(65536);
  let total = 0;
  for (;;) {
    let bytesRead;
    try {
      bytesRead = readSync(0, buffer, 0, buffer.length, null);
    } catch (error) {
      throw new Error('standard input could not be read synchronously: ' + (error && error.message ? error.message : String(error)));
    }
    if (bytesRead === 0) break;
    total += bytesRead;
    if (total > MAX_STDIN_BYTES) throw new Error('standard input exceeds the 1048576 byte limit');
    chunks.push(Buffer.from(buffer.subarray(0, bytesRead)));
  }
  return Buffer.concat(chunks).toString('utf8');
}

function readInput(value) {
  if (value !== '-') return value;
  return readStdinLimited().replace(/\r?\n$/, '');
}

function printAudit(report, json) {
  if (json) {
    writeLine(JSON.stringify(report));
  } else {
    writeLine(report.safe ? 'safe' : 'unsafe');
    for (const finding of report.findings) {
      writeLine(finding.severity + ' ' + finding.code + ' ' + finding.message);
    }
  }
  return report.safe ? 0 : 1;
}

function main(argv) {
  const command = argv[0];
  if (!command || command === '--help' || command === '-h') {
    if (!command) throw new Error('missing command');
    writeUsage(writeLine);
    return 0;
  }
  if (command === 'audit-filter' || command === 'audit-dn' || command === 'audit-url') {
    const options = parseOptions(argv.slice(1), true);
    if (options.positional.length !== 1) throw new Error(command + ' requires exactly one input');
    const input = readInput(options.positional[0]);
    const report = command === 'audit-filter' ? auditFilter(input, options.policy) : command === 'audit-dn' ? auditDn(input, options.policy) : auditLdapUrl(input, options.policy);
    return printAudit(report, options.json);
  }
  if (command === 'escape-filter' || command === 'escape-dn') {
    const options = parseOptions(argv.slice(1), false);
    if (options.positional.length !== 1) throw new Error(command + ' requires exactly one input');
    const input = readInput(options.positional[0]);
    writeLine(command === 'escape-filter' ? escapeFilterValue(input) : escapeDnValue(input));
    return 0;
  }
  if (command === 'check-base') {
    const options = parseOptions(argv.slice(1), false);
    if (options.positional.length !== 2) throw new Error('check-base requires a distinguished name and a base distinguished name');
    const within = isDnWithinBase(options.positional[0], options.positional[1]);
    if (options.json) writeLine(JSON.stringify({ within }));
    else writeLine(within ? 'within' : 'outside');
    return within ? 0 : 1;
  }
  throw new Error('unknown command: ' + command);
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (error) {
  writeError('error: ' + (error && error.message ? error.message : String(error)));
  writeUsage(writeError);
  process.exitCode = 2;
}
