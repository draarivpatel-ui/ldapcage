import test from 'node:test';
import assert from 'node:assert/strict';
import { parseFilter } from '../src/index.mjs';
import { nestedFilter, wideFilter } from './helpers.mjs';

const equalityCases = [
  ['(cn=alice)', 'cn', 'alice'],
  ['(uid=alice.smith)', 'uid', 'alice.smith'],
  ['(mail=a+b@example.com)', 'mail', 'a+b@example.com'],
  ['(cn=)', 'cn', ''],
  ['(cn=alpha beta)', 'cn', 'alpha beta'],
  ['(cn=42)', 'cn', '42'],
  ['(cn=-42)', 'cn', '-42'],
  ['(cn=é)', 'cn', 'é'],
  ['(cn=😀)', 'cn', '😀'],
  ['(cn=a=b)', 'cn', 'a=b'],
  ['(cn=a,b)', 'cn', 'a,b'],
  ['(cn==x)', 'cn', '=x']
];
for (const [filter, attribute, value] of equalityCases) {
  test('equality parse ' + filter, () => {
    const parsed = parseFilter(filter);
    assert.equal(parsed.root.type, 'equality');
    assert.equal(parsed.root.attributeKey, attribute.toLowerCase());
    assert.equal(parsed.root.value, value);
    assert.equal(parsed.metrics.clauses, 1);
  });
}

const operatorCases = [
  ['(cn~=alice)', 'approximate', '~='],
  ['(uidNumber>=1000)', 'greaterOrEqual', '>='],
  ['(uidNumber<=2000)', 'lessOrEqual', '<='],
  ['(cn=alice)', 'equality', '=']
];
for (const [filter, type, operator] of operatorCases) {
  test('operator parse ' + operator, () => {
    const parsed = parseFilter(filter);
    assert.equal(parsed.root.type, type);
    assert.equal(parsed.root.operator, operator);
  });
}

test('presence filter parse', () => {
  const parsed = parseFilter('(cn=*)');
  assert.equal(parsed.root.type, 'presence');
  assert.equal(parsed.root.value, '*');
  assert.equal(parsed.metrics.presenceFilters, 1);
  assert.equal(parsed.metrics.wildcards, 1);
});

const substringCases = [
  ['(cn=*alice)', null, [], 'alice', 1],
  ['(cn=alice*)', 'alice', [], null, 1],
  ['(cn=*alice*)', null, ['alice'], null, 2],
  ['(cn=al*ice)', 'al', [], 'ice', 1],
  ['(cn=a*b*c)', 'a', ['b'], 'c', 2],
  ['(cn=a*b*c*d)', 'a', ['b', 'c'], 'd', 3],
  ['(cn=*a*b*)', null, ['a', 'b'], null, 3]
];
for (const [filter, initial, middle, final, wildcards] of substringCases) {
  test('substring parse ' + filter, () => {
    const parsed = parseFilter(filter);
    assert.equal(parsed.root.type, 'substring');
    assert.equal(parsed.root.initial, initial);
    assert.deepEqual([...parsed.root.middle], middle);
    assert.equal(parsed.root.final, final);
    assert.equal(parsed.root.wildcardCount, wildcards);
  });
}

const escapeCases = [
  ['(cn=\\2A)', '*'],
  ['(cn=\\2a)', '*'],
  ['(cn=\\28\\29)', '()'],
  ['(cn=\\5C)', '\\'],
  ['(cn=\\00)', '\0'],
  ['(cn=a\\20b)', 'a b'],
  ['(cn=\\C3\\A9)', 'é'],
  ['(cn=\\F0\\9F\\98\\80)', '😀'],
  ['(cn=abc\\2A)', 'abc*'],
  ['(cn=\\2Aabc)', '*abc']
];
for (const [filter, value] of escapeCases) {
  test('hex escape parse ' + filter, () => {
    const parsed = parseFilter(filter);
    assert.equal(parsed.root.value, value);
    assert.equal(parsed.root.type, 'equality');
  });
}

test('consecutive wildcard substring forms follow RFC 4515 empty assertion grammar', () => {
  for (const filter of ['(cn=a**b)', '(cn=**)', '(cn=***a)']) {
    const parsed = parseFilter(filter);
    assert.equal(parsed.root.type, 'substring');
  }
  assert.equal(parseFilter('(cn=**)').root.wildcardCount, 2);
});

test('escaped star does not become substring syntax', () => {
  const parsed = parseFilter('(cn=\\2A)');
  assert.equal(parsed.root.type, 'equality');
  assert.equal(parsed.metrics.substringFilters, 0);
});

test('case insensitive attribute normalization', () => {
  const parsed = parseFilter('(Cn;LANG-EN=alice)');
  assert.equal(parsed.root.attributeKey, 'cn;lang-en');
});

test('numeric OID attribute normalization', () => {
  const parsed = parseFilter('(01.02.003=value)');
  assert.equal(parsed.root.attributeKey, '1.2.3');
});

test('long numeric OID attribute parse', () => {
  const parsed = parseFilter('(1.2.840.113556.1.4.1=value)');
  assert.equal(parsed.root.attributeKey, '1.2.840.113556.1.4.1');
});

const logicalCases = [
  ['(&(cn=a))', 'and', 1],
  ['(&(cn=a)(uid=b))', 'and', 2],
  ['(|(cn=a)(uid=b)(mail=c))', 'or', 3],
  ['(!(cn=a))', 'not', 1],
  ['(&(|(cn=a)(uid=b))(!(mail=c)))', 'and', 2]
];
for (const [filter, type, children] of logicalCases) {
  test('logical parse ' + filter, () => {
    const parsed = parseFilter(filter);
    assert.equal(parsed.root.type, type);
    assert.equal(parsed.root.children.length, children);
  });
}

test('nested logical metrics are correct', () => {
  const parsed = parseFilter('(&(|(cn=a)(uid=b))(mail=c))');
  assert.equal(parsed.metrics.depth, 3);
  assert.equal(parsed.metrics.clauses, 3);
  assert.equal(parsed.metrics.comparisons, 3);
});

test('single child and is valid RFC 4515 syntax', () => {
  const parsed = parseFilter('(&(cn=a))');
  assert.equal(parsed.root.type, 'and');
  assert.equal(parsed.root.children.length, 1);
});

const extensibleCases = [
  ['(cn:=x)', 'cn', false, null],
  ['(cn:dn:=x)', 'cn', true, null],
  ['(cn:caseExactMatch:=x)', 'cn', false, 'caseexactmatch'],
  ['(cn:dn:caseExactMatch:=x)', 'cn', true, 'caseexactmatch'],
  ['(:caseExactMatch:=x)', null, false, 'caseexactmatch'],
  ['(:dn:caseExactMatch:=x)', null, true, 'caseexactmatch'],
  ['(memberOf:dn:1.2.840.113556.1.4.1941:=cn=a,dc=x)', 'memberof', true, '1.2.840.113556.1.4.1941'],
  ['(cn:=)', 'cn', false, null]
];
for (const [filter, attribute, dnAttributes, matchingRuleKey] of extensibleCases) {
  test('extensible parse ' + filter, () => {
    const parsed = parseFilter(filter);
    assert.equal(parsed.root.type, 'extensible');
    assert.equal(parsed.root.attributeKey, attribute);
    assert.equal(parsed.root.dnAttributes, dnAttributes);
    assert.equal(parsed.root.matchingRuleKey, matchingRuleKey);
  });
}

test('extensible matching rule case is normalized', () => {
  const parsed = parseFilter('(cn:CaseExactMatch:=x)');
  assert.equal(parsed.root.matchingRule, 'CaseExactMatch');
  assert.equal(parsed.root.matchingRuleKey, 'caseexactmatch');
});

const invalidFilters = [
  '',
  '(',
  ')',
  'cn=x',
  '(cn=x',
  '(cn=x))',
  '((cn=x))',
  '()',
  '(&)',
  '(|)',
  '(!)',
  '(&(cn=x)',
  '(&(cn=x)abc)',
  '(cn=x) trailing',
  '(=x)',
  '(1=x)',
  '(cn x=y)',
  '(cn~x)',
  '(cn>x)',
  '(cn<x)',
  '(cn:x=y)',
  '(:=x)',
  '(:dn:=x)',
  '(cn:foo:bar:=x)',
  '(cn=a\\)',
  '(cn=a\\0)',
  '(cn=a\\zz)',
  '(!(cn=x)(uid=y))',
  '(&(cn=x))extra',
  '|(cn=x)',
  '&(cn=x)',
  '(cn==',
  '(;x=y)',
  '(cn;=y)',
  '(cn;;x=y)',
  '(cn~=x)extra'
];
for (const filter of invalidFilters) {
  test('invalid filter rejected ' + JSON.stringify(filter), () => {
    assert.throws(() => parseFilter(filter), { code: 'LDAPCAGE_FILTER_SYNTAX' });
  });
}

test('direct NUL is rejected by the strict RFC 4515 parser', () => {
  assert.throws(() => parseFilter('(cn=a\0b)'), { code: 'LDAPCAGE_FILTER_SYNTAX' });
});

test('invalid UTF-8 escape sequence is represented as invalid data', () => {
  const parsed = parseFilter('(cn=\\FF)');
  assert.equal(parsed.root.validUtf8, false);
  assert.equal(parsed.root.value, null);
});

test('parser output is deeply frozen', () => {
  const parsed = parseFilter('(&(cn=a)(uid=b))');
  assert.equal(Object.isFrozen(parsed), true);
  assert.equal(Object.isFrozen(parsed.root), true);
  assert.equal(Object.isFrozen(parsed.root.children), true);
  assert.equal(Object.isFrozen(parsed.metrics), true);
  assert.throws(() => { parsed.metrics.clauses = 99; }, TypeError);
});

test('parser output uses exact source offsets for a simple item', () => {
  const parsed = parseFilter('(cn=alice)');
  assert.equal(parsed.root.start, 0);
  assert.equal(parsed.root.end, 10);
  assert.equal(parsed.root.valueStart, 4);
  assert.equal(parsed.root.valueEnd, 9);
});

for (const depth of [1, 2, 3, 8, 16, 32]) {
  test('iterative nested parser depth ' + depth, () => {
    const parsed = parseFilter(nestedFilter(depth - 1));
    assert.equal(parsed.metrics.depth, depth);
    assert.equal(parsed.metrics.clauses, 1);
  });
}

for (const count of [1, 2, 10, 100]) {
  test('wide logical clause count ' + count, () => {
    const parsed = parseFilter(wideFilter(count));
    assert.equal(parsed.metrics.clauses, count);
  });
}

test('parser rejects non string input', () => {
  assert.throws(() => parseFilter(null), TypeError);
});

test('parser input limit is enforced', () => {
  const huge = '(cn=' + 'a'.repeat(1024 * 1024) + ')';
  assert.throws(() => parseFilter(huge), { code: 'LDAPCAGE_INPUT_TOO_LARGE' });
});
