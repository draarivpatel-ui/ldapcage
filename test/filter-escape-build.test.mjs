import test from 'node:test';
import assert from 'node:assert/strict';
import {
  escapeFilterValue,
  escapeFilterBytes,
  ldapFilter,
  buildFilter,
  parseFilter,
  auditFilter,
  LdapCageError
} from '../src/index.mjs';

function expectedByteEscape(byte) {
  const mandatory = byte === 0 || byte === 0x28 || byte === 0x29 || byte === 0x2a || byte === 0x5c;
  const unsafe = byte < 0x20 || byte >= 0x7f;
  if (mandatory || unsafe) return '\\' + byte.toString(16).toUpperCase().padStart(2, '0');
  return String.fromCharCode(byte);
}

for (let byte = 0; byte <= 255; byte += 1) {
  test('escapeFilterBytes exact byte matrix ' + byte, () => {
    assert.equal(escapeFilterBytes([byte]), expectedByteEscape(byte));
  });
}

test('escapeFilterBytes accepts Uint8Array', () => {
  assert.equal(escapeFilterBytes(new Uint8Array([0x61, 0, 0x2a, 0xc3, 0xa9])), 'a\\00\\2A\\C3\\A9');
});

test('escapeFilterBytes rejects a non byte value', () => {
  assert.throws(() => escapeFilterBytes([256]), TypeError);
});

test('escapeFilterBytes rejects negative byte values', () => {
  assert.throws(() => escapeFilterBytes([-1]), TypeError);
});

test('escapeFilterBytes rejects non array input', () => {
  assert.throws(() => escapeFilterBytes('abc'), TypeError);
});

test('escapeFilterValue escapes RFC 4515 mandatory characters', () => {
  assert.equal(escapeFilterValue('a*()\\'), 'a\\2A\\28\\29\\5C');
});

test('escapeFilterValue escapes NUL as a hexadecimal byte', () => {
  assert.equal(escapeFilterValue('a\0b'), 'a\\00b');
});

test('escapeFilterValue escapes newline and tab as hexadecimal bytes', () => {
  assert.equal(escapeFilterValue('a\n\tb'), 'a\\0A\\09b');
});

test('escapeFilterValue escapes DEL', () => {
  assert.equal(escapeFilterValue('a' + String.fromCharCode(127) + 'b'), 'a\\7Fb');
});

test('escapeFilterValue leaves ordinary printable ASCII unchanged', () => {
  assert.equal(escapeFilterValue('Alice Smith 123_-+=@#$%^&[]{};:\'",.<>?/|`~'), 'Alice Smith 123_-+=@#$%^&[]{};:\'",.<>?/|`~');
});

test('escapeFilterValue encodes non ASCII text as UTF-8 hexadecimal bytes', () => {
  assert.equal(escapeFilterValue('é'), '\\C3\\A9');
});

test('escapeFilterValue encodes astral Unicode as UTF-8 hexadecimal bytes', () => {
  assert.equal(escapeFilterValue('😀'), '\\F0\\9F\\98\\80');
});

test('escapeFilterValue does not reinterpret existing escape-looking text', () => {
  assert.equal(escapeFilterValue('\\2A'), '\\5C2A');
});

test('escaped backslash hex text parses back as literal text', () => {
  const escaped = escapeFilterValue('\\2A');
  const parsed = parseFilter('(cn=' + escaped + ')');
  assert.equal(parsed.root.value, '\\2A');
});

test('escaped asterisk parses back as a literal asterisk', () => {
  const parsed = parseFilter('(cn=' + escapeFilterValue('*') + ')');
  assert.equal(parsed.root.type, 'equality');
  assert.equal(parsed.root.value, '*');
});

test('escaped parenthesis does not alter filter structure', () => {
  const input = 'x)(objectClass=*';
  const filter = '(uid=' + escapeFilterValue(input) + ')';
  const parsed = parseFilter(filter);
  assert.equal(parsed.root.type, 'equality');
  assert.equal(parsed.root.value, input);
  assert.equal(parsed.metrics.clauses, 1);
});

test('tagged template escapes injected filter syntax', () => {
  const hostile = 'alice*)(objectClass=*';
  const filter = ldapFilter`(&(uid=${hostile})(objectClass=person))`;
  assert.equal(filter, '(&(uid=alice\\2A\\29\\28objectClass=\\2A)(objectClass=person))');
  assert.equal(parseFilter(filter).metrics.clauses, 2);
  assert.equal(auditFilter(filter, 'auth').safe, true);
});

test('tagged template supports a complete equality value', () => {
  assert.equal(ldapFilter(['(uid=', ')'], 'alice'), '(uid=alice)');
});

test('tagged template supports text inside a substring value', () => {
  assert.equal(ldapFilter(['(cn=pre-', '-post*)'], 'x*y'), '(cn=pre-x\\2Ay-post*)');
});

test('tagged template supports several values', () => {
  const filter = ldapFilter(['(&(uid=', ')(mail=', '))'], 'alice', 'a@example.com');
  assert.equal(filter, '(&(uid=alice)(mail=a@example.com))');
});

test('tagged template supports extensible match assertion values', () => {
  const filter = ldapFilter(['(memberOf:dn:caseExactMatch:=', ')'], 'cn=admins,dc=example,dc=com');
  assert.equal(filter, '(memberOf:dn:caseExactMatch:=cn=admins,dc=example,dc=com)');
});

test('tagged template rejects interpolation in an attribute name', () => {
  assert.throws(() => ldapFilter(['(', '=alice)'], 'uid'), { code: 'LDAPCAGE_FILTER_TEMPLATE' });
});

test('tagged template rejects interpolation in the middle of an attribute name', () => {
  assert.throws(() => ldapFilter(['(u', '=alice)'], 'id'), { code: 'LDAPCAGE_FILTER_TEMPLATE' });
});

test('tagged template rejects interpolation in raw filter structure', () => {
  assert.throws(() => ldapFilter(['', ''], '(uid=alice)'), { code: 'LDAPCAGE_FILTER_TEMPLATE' });
});

test('tagged template rejects interpolation outside a filter', () => {
  assert.throws(() => ldapFilter(['(uid=alice)', ''], 'x'), { code: 'LDAPCAGE_FILTER_TEMPLATE' });
});

test('tagged template rejects interpolation in a matching rule', () => {
  assert.throws(() => ldapFilter(['(memberOf:dn:', ':=x)'], 'caseExactMatch'), { code: 'LDAPCAGE_FILTER_TEMPLATE' });
});

test('tagged template rejects interpolation in a DN marker', () => {
  assert.throws(() => ldapFilter(['(memberOf:', ':caseExactMatch:=x)'], 'dn'), { code: 'LDAPCAGE_FILTER_TEMPLATE' });
});

test('tagged template rejects interpolation in an operator position', () => {
  assert.throws(() => ldapFilter(['(uid', 'alice)'], '~='), { code: 'LDAPCAGE_FILTER_TEMPLATE' });
});

test('tagged template rejects interpolation in a logical operator', () => {
  assert.throws(() => ldapFilter(['(', '(uid=x))'], '&'), { code: 'LDAPCAGE_FILTER_TEMPLATE' });
});

test('tagged template rejects object values', () => {
  assert.throws(() => ldapFilter(['(uid=', ')'], {}), TypeError);
});

test('tagged template rejects null values', () => {
  assert.throws(() => ldapFilter(['(uid=', ')'], null), TypeError);
});

test('tagged template accepts finite numbers', () => {
  assert.equal(ldapFilter(['(employeeNumber=', ')'], 42), '(employeeNumber=42)');
});

test('tagged template accepts booleans', () => {
  assert.equal(ldapFilter(['(enabled=', ')'], true), '(enabled=true)');
});

test('tagged template accepts bigints', () => {
  assert.equal(ldapFilter(['(employeeNumber=', ')'], 42n), '(employeeNumber=42)');
});

test('ldapFilter must be used with template parts', () => {
  assert.throws(() => ldapFilter('(uid=x)'), { code: 'LDAPCAGE_FILTER_TEMPLATE' });
});

test('buildFilter escapes object parameter values', () => {
  const filter = buildFilter('(&(uid={user})(memberOf={group}))', {
    user: 'a*',
    group: 'cn=admins,dc=example,dc=com'
  });
  assert.equal(filter, '(&(uid=a\\2A)(memberOf=cn=admins,dc=example,dc=com))');
});

test('buildFilter accepts repeated placeholders', () => {
  const filter = buildFilter('(|(uid={name})(cn={name}))', { name: 'alice' });
  assert.equal(filter, '(|(uid=alice)(cn=alice))');
});

test('buildFilter accepts number parameters', () => {
  assert.equal(buildFilter('(employeeNumber={id})', { id: 7 }), '(employeeNumber=7)');
});

test('buildFilter without placeholders returns a valid unchanged filter', () => {
  assert.equal(buildFilter('(uid=alice)', {}), '(uid=alice)');
});

test('buildFilter without placeholders rejects invalid syntax', () => {
  assert.throws(() => buildFilter('uid=alice', {}), { code: 'LDAPCAGE_FILTER_SYNTAX' });
});

test('buildFilter rejects a missing parameter', () => {
  assert.throws(() => buildFilter('(uid={user})', {}), { code: 'LDAPCAGE_FILTER_TEMPLATE' });
});

test('buildFilter rejects an unused parameter', () => {
  assert.throws(() => buildFilter('(uid={user})', { user: 'a', extra: 'b' }), { code: 'LDAPCAGE_FILTER_TEMPLATE' });
});

test('buildFilter rejects malformed placeholder names', () => {
  assert.throws(() => buildFilter('(uid={1user})', { '1user': 'a' }), { code: 'LDAPCAGE_FILTER_TEMPLATE' });
});

test('buildFilter rejects an unmatched opening brace', () => {
  assert.throws(() => buildFilter('(uid={user', { user: 'a' }), { code: 'LDAPCAGE_FILTER_TEMPLATE' });
});

test('buildFilter rejects an unmatched closing brace', () => {
  assert.throws(() => buildFilter('(uid=user})', {}), { code: 'LDAPCAGE_FILTER_TEMPLATE' });
});

test('buildFilter rejects interpolation in an attribute position', () => {
  assert.throws(() => buildFilter('({attr}=alice)', { attr: 'uid' }), { code: 'LDAPCAGE_FILTER_TEMPLATE' });
});

test('buildFilter rejects interpolation in raw syntax', () => {
  assert.throws(() => buildFilter('{raw}', { raw: '(uid=alice)' }), { code: 'LDAPCAGE_FILTER_TEMPLATE' });
});

test('buildFilter does not read inherited object properties', () => {
  assert.throws(() => buildFilter('(uid={constructor})', {}), { code: 'LDAPCAGE_FILTER_TEMPLATE' });
});

test('buildFilter accepts an own constructor parameter from a null prototype object', () => {
  const params = Object.create(null);
  params.constructor = 'alice';
  assert.equal(buildFilter('(uid={constructor})', params), '(uid=alice)');
});

test('parameterized output parses with exact metrics', () => {
  const filter = buildFilter('(&(uid={user})(mail={mail}))', { user: 'alice', mail: 'a@example.com' });
  const parsed = parseFilter(filter);
  assert.equal(parsed.metrics.depth, 2);
  assert.equal(parsed.metrics.clauses, 2);
  assert.equal(parsed.metrics.wildcards, 0);
});

test('LdapCageError is used for template position failures', () => {
  try {
    ldapFilter(['(', '=x)'], 'uid');
    assert.fail('expected template failure');
  } catch (error) {
    assert.equal(error instanceof LdapCageError, true);
    assert.equal(error.code, 'LDAPCAGE_FILTER_TEMPLATE');
  }
});
