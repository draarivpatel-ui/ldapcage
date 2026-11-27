# LDAP URL security notes

RFC 4516 URLs embed a distinguished name, optional attribute list, scope, filter, and extensions. `auditLdapUrl` applies the DN and filter firewalls to those embedded components instead of treating the URL as an opaque string.

The strict, auth, search, and directory presets block cleartext `ldap://` and local `ldapi://` targets. They also block loopback, private, link-local, non-global, and cloud metadata IP literals unless the relevant policy switch is explicitly changed.

Numeric host interpretation differs across operating systems and URL parsers. The validator recognizes dotted decimal, shortened, decimal integer, octal, and hexadecimal IPv4 forms before classification. IPv4-mapped and IPv4-embedded IPv6 forms are unwrapped before classification.

A URL with credential-like user information is flagged because LDAP URLs are not a safe credential carrier and because logs and diagnostics often retain URLs.
