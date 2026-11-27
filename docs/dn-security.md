# Distinguished name security notes

A distinguished name is a sequence of relative distinguished names. User input must be escaped as one value, not inserted as raw DN syntax. `buildDn` performs this separation and validates every attribute type.

`escapeDnValue` escapes separators and other special characters required by RFC 4514. It also escapes control bytes and non-ASCII UTF-8 bytes deterministically. This conservative form is valid RFC 4514 and avoids inconsistent treatment of Unicode and terminal control characters.

`isDnWithinBase` compares complete RDNs as a suffix. It does not perform string prefix matching. For example, a child under `ou=users` is inside the users base, while a sibling under `ou=admins` is outside it. Multi-valued RDN components are compared as unordered sets.

LDAP servers can use schema-specific matching rules for DN equality. This library intentionally uses exact canonical value bytes for containment. BER hexadecimal values are kept representationally distinct from string values, so bytes inside a `#` form are never reinterpreted as though they had been written as a normal string. That is conservative for an authorization boundary because uncertain input is rejected rather than accepted.
