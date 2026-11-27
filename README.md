# ldapcage

`ldapcage` is a zero-dependency Node.js security library for LDAP authentication, enterprise directory lookup, Active Directory, and OpenLDAP applications. It combines strict RFC 4514 distinguished name parsing, strict RFC 4515 search filter parsing, safe value escaping, parameterized filter construction, subtree containment checks, and RFC 4516 LDAP URL validation in one small auditable package.

The library is designed for CWE-90 LDAP injection defense. It also detects wildcard-only authentication, common tautologies, blind LDAP exfiltration shapes, sensitive attribute probing, dangerous extensible matching rules, DN traversal, cleartext LDAP URLs, local socket URLs, loopback and private network targets, cloud metadata endpoints, and filter complexity denial-of-service patterns.

## Install

```sh
npm install ldapcage
```

Node.js 18 or newer is required. There are no runtime dependencies and no development dependencies.

## Quick start

```js
import {
  ldapFilter,
  auditFilter,
  buildDn,
  isDnWithinBase,
  auditLdapUrl
} from 'ldapcage';

const userInput = 'alice*)(objectClass=*';
const filter = ldapFilter`(&(uid=${userInput})(objectClass=person))`;

// filter is safe to send because the input was escaped:
// (&(uid=alice\2A\29\28objectClass=\2A)(objectClass=person))

const report = auditFilter(filter, 'auth');
if (!report.safe) throw new Error('unsafe LDAP filter');

const dn = buildDn([{ uid: userInput }], 'ou=users,dc=example,dc=com');
if (!isDnWithinBase(dn, 'ou=users,dc=example,dc=com')) {
  throw new Error('DN escaped the users subtree');
}

const urlReport = auditLdapUrl('ldaps://directory.example.com/ou=users,dc=example,dc=com??sub?(uid=alice)');
if (!urlReport.safe) throw new Error('unsafe LDAP URL');
```

CommonJS is supported through the same API:

```js
const { escapeFilterValue, auditDn } = require('ldapcage');
```

## Security model

`ldapcage` uses a secure-by-default model:

- `parseFilter` and `parseDn` validate syntax only and throw typed syntax errors.
- `auditFilter`, `auditDn`, and `auditLdapUrl` return immutable reports instead of throwing for policy violations.
- A report is unsafe when it contains a `high` or `critical` finding. `medium`, `low`, and `info` findings are advisory.
- `validateFilter`, `validateDn`, and `validateLdapUrl` return `true` for acceptable input and throw `LdapCageError` with code `LDAPCAGE_FILTER_UNSAFE`, `LDAPCAGE_DN_UNSAFE`, or `LDAPCAGE_URL_UNSAFE` for blocking findings.
- The default policy is `strict`. Explicitly choose `search` or `directory` only when that behavior matches the trust boundary.
- Escaping is never a substitute for structural validation. Use `ldapFilter` or `buildFilter` for filter construction and `buildDn` for DN construction.

## RFC 4515 filter safety

### Escaping

```js
import { escapeFilterValue, escapeFilterBytes } from 'ldapcage';

escapeFilterValue('a*()\\');
// a\2A\28\29\5C

escapeFilterBytes(new Uint8Array([0x61, 0x00, 0xc3, 0xa9]));
// a\00\C3\A9
```

`escapeFilterValue` encodes the string as UTF-8 first, then escapes every byte that RFC 4515 requires or that can create ambiguity across directory implementations. This includes `*`, `(`, `)`, `\`, NUL, all control bytes, DEL, and all non-ASCII bytes. Escaping is deterministic uppercase hexadecimal.

### Tagged templates

```js
const uid = 'alice';
const group = 'cn=admins,ou=groups,dc=example,dc=com';
const filter = ldapFilter`(&(uid=${uid})(memberOf=${group}))`;
```

Interpolations are accepted only inside assertion value positions. The template is parsed with sentinel values before user data is inserted. Interpolation in an attribute name, operator, matching rule, or raw filter structure is rejected with `LDAPCAGE_FILTER_TEMPLATE`.

### Object parameter templates

```js
import { buildFilter } from 'ldapcage';

const filter = buildFilter('(&(uid={user})(memberOf={group}))', {
  user: 'alice',
  group: 'cn=admins,ou=groups,dc=example,dc=com'
});
```

Placeholder names use `{name}`. Missing, unused, malformed, or incorrectly positioned parameters are rejected.

### Parsing and auditing

```js
import { parseFilter, auditFilter } from 'ldapcage';

const parsed = parseFilter('(&(uid=alice)(mail=*@example.com))');
console.log(parsed.metrics.depth, parsed.metrics.clauses);

const report = auditFilter('(|(uid=*)(objectClass=*))', 'auth');
for (const finding of report.findings) {
  console.log(finding.severity, finding.code, finding.message);
}
```

The iterative parser supports:

- `(&...)`, `(|...)`, and `(!...)`
- equality, approximate, greater-or-equal, and less-or-equal assertions
- presence filters such as `(cn=*)`
- substring filters such as `(cn=alice*smith)`
- extensible matches such as `(memberOf:dn:1.2.840.113556.1.4.1941:=cn=admins,dc=example,dc=com)`
- RFC 4515 `\XX` hexadecimal escapes

The parser uses an explicit stack rather than recursive descent. Audit budgets independently limit length, depth, clauses, wildcards, and findings.

Detected security shapes include:

- objectClass presence tautologies and OR-injection tautologies
- negated tautologies
- wildcard-only identity filters
- leading wildcards and substring probe patterns
- presence or substring access to password, secret, token, hash, and key attributes, including numeric OID aliases such as `2.5.4.35` for `userPassword`
- NUL bytes, malformed UTF-8, control characters, and bidi formatting characters
- denied attributes and attributes outside a configured allowlist
- prototype-polluting attribute names such as `__proto__`, `constructor`, and `prototype`
- attribute-less extensible matches that would otherwise bypass attribute allowlists
- OR expressions with negated branches, including exact positive and negative assertion tautologies
- disallowed extensible match syntax, `:dn:` matching, unapproved matching rules, and the Active Directory in-chain matching rule `1.2.840.113556.1.4.1941`

## RFC 4514 distinguished names

```js
import { escapeDnValue, buildDn, parseDn, isDnWithinBase, auditDn } from 'ldapcage';

escapeDnValue(' Alice, Jr. ');
// \ Alice\, Jr.\

const dn = buildDn([
  { uid: 'alice,ou=admins,dc=example,dc=com' }
], 'ou=users,dc=example,dc=com');

// uid=alice\,ou\=admins\,dc\=example\,dc\=com,ou=users,dc=example,dc=com
```

The DN parser handles:

- multi-valued RDNs such as `cn=alice+uid=a123,ou=users,dc=example,dc=com`
- hexadecimal escapes such as `\2C` and `\20`
- BER hexadecimal values such as `#04024869`, preserved as a distinct representation during canonicalization and containment checks
- descriptor and numeric OID attribute types
- case-insensitive attribute type normalization and numeric OID canonicalization
- strict rejection of unescaped leading spaces, trailing spaces, separators, quotes, angle brackets, semicolons, and NUL characters

`isDnWithinBase(dn, baseDn)` parses both names and compares the base as an exact RDN suffix. Multi-valued RDNs are compared as unordered attribute sets. Invalid input is never considered inside the base.

```js
isDnWithinBase(
  'uid=alice,ou=users,dc=example,dc=com',
  'ou=users,dc=example,dc=com'
);
// true

isDnWithinBase(
  'uid=alice,ou=admins,dc=example,dc=com',
  'ou=users,dc=example,dc=com'
);
// false
```

## RFC 4516 LDAP URL validation

```js
import { auditLdapUrl } from 'ldapcage';

const report = auditLdapUrl(
  'ldaps://directory.example.com/ou=users,dc=example,dc=com?cn,mail?sub?(uid=alice)'
);
```

URL validation covers:

- `ldap://`, `ldaps://`, and `ldapi://` scheme validation, including correctly percent-encoded `ldapi` socket paths
- cleartext `ldap://` blocking unless explicitly allowed
- `ldapi://` local socket blocking unless explicitly allowed
- credential-like user information in the authority
- missing or malformed hosts and ports
- loopback, private, link-local, non-global, multicast, documentation, and cloud metadata IP targets
- IPv4-mapped and IPv4-embedded IPv6 addresses
- decimal, octal, hexadecimal, and shortened IPv4 encodings
- AWS instance metadata and EKS Pod Identity credential endpoints, including IPv4-embedded forms
- percent-encoded host delimiter confusion and decoded control characters in extensions
- critical URL extensions unless independently allowed by policy
- advisory reporting for non-standard LDAP ports
- `localhost` and trailing-dot forms
- embedded DN and filter validation with the same RFC 4514 and RFC 4515 firewalls
- requested attributes, scope, extensions, control characters, and bidi formatting characters

## Policies and presets

```js
import { getPolicy, createPolicy, auditFilter } from 'ldapcage';

const auth = getPolicy('auth');
const custom = createPolicy({
  name: 'auth',
  allowedAttributes: ['uid', 'mail', 'memberOf'],
  maxFilterDepth: 3,
  maxFilterClauses: 4
});

auditFilter('(uid=alice)', custom);
```

Presets:

- `strict`: secure default for validation boundaries
- `auth`: smallest budgets for login and bind lookup filters
- `search`: balanced user search policy with larger budgets
- `directory`: administrative directory policy that permits extensible matching and larger structures while still blocking denied matching rules and unsafe network targets

Policies are frozen at construction. Attribute and matching-rule names are canonicalized case-insensitively, including numeric OID normalization. Security checks also resolve carefully selected numeric OID aliases such as `2.5.4.0` for `objectClass` and `2.5.4.35` for `userPassword`, in both directions. Unknown policy keys, invalid types, invalid names, zero-sized critical budgets, and malformed arrays throw `LDAPCAGE_POLICY_ERROR`. `allowUrlExtensions` permits ordinary extensions only; critical extensions require the separate `allowCriticalUrlExtensions` switch.

## CLI

```sh
ldapcage audit-filter '(uid=alice)' --policy auth --json
ldapcage audit-dn 'uid=alice,ou=users,dc=example,dc=com' --json
ldapcage audit-url 'ldaps://directory.example.com/dc=example,dc=com??sub?(uid=alice)' --json
ldapcage escape-filter 'alice*)(objectClass=*'
ldapcage escape-dn ' Alice, Jr. '
ldapcage check-base 'uid=alice,ou=users,dc=example,dc=com' 'ou=users,dc=example,dc=com'
```

Use `-` as the input argument to read one value from standard input. Standard input is capped at 1,048,576 bytes before parsing. Exit code `0` means safe or within base, `1` means unsafe or outside base, and `2` means usage or invocation failure. CLI output is terminal-neutralized by removing ANSI sequences, C0 and C1 controls, bidi formatting characters, and Unicode line or paragraph separators.

## Errors

All library errors use `LdapCageError` with:

- `code`: stable machine-readable `LDAPCAGE_*` code
- `detail`: optional structured detail
- `offset`: optional input offset for syntax and audit errors

## Examples

Run the examples locally:

```sh
node examples/authentication-filter.mjs
node examples/directory-search.mjs
node examples/url-policy.mjs
```

## Development verification

```sh
npm test
node scripts/build-cjs.mjs --check
node scripts/cli-smoke.mjs
node scripts/check-types.mjs
npm pack --dry-run
node scripts/check-pack.mjs
```

The test suite covers RFC conformance, injection resistance, immutable output, CommonJS parity, TypeScript declarations, CLI behavior, repository hygiene, and iterative denial-of-service defense.

## License

MIT
