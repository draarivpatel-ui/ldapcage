# Filter security notes

RFC 4515 escaping and parsing are separate controls. Escaping makes one untrusted value safe inside one assertion value. Parsing and auditing decide whether the complete filter structure is acceptable.

Use this order for user-controlled search input:

1. Build the filter with `ldapFilter` or `buildFilter`.
2. Audit it with the narrowest policy that matches the operation.
3. Send only the exact validated string to the LDAP client.
4. Never concatenate a raw filter fragment supplied by a user.

The strict and auth presets block sensitive password and token attributes entirely. The search and directory presets report them without making every reference a policy failure. Applications can tighten this behavior with `deniedAttributes` or `allowedAttributes`.

Leading wildcards often defeat normal indexing and can be used for incremental response probing. Multiple short substring pieces are treated as a blind extraction shape after hexadecimal decoding, so writing a one-character atom as `\61` does not hide it. A single wildcard in a presence filter is valid LDAP syntax, but presence checks on identity attributes are dangerous when used as authentication logic.

Security checks resolve common numeric OID aliases in both directions. For example, `2.5.4.35` is treated as `userPassword`, and `2.5.4.0` is treated as `objectClass`. This prevents policy and tautology bypasses that merely spell the same attribute numerically. Attribute-less extensible matches are blocked because they can apply across attributes outside the configured allowlist. OR expressions with negated branches are treated as broad authentication-bypass shapes, and an exact assertion plus its negation is treated as a tautology.

The Active Directory matching rule `1.2.840.113556.1.4.1941` can recursively walk linked attributes. It is denied in every preset. Administrative applications that truly need it must explicitly remove it from `deniedMatchingRules` and permit extensible matching.
