# Security policy

## Supported versions

Security fixes are applied to the latest published minor version of `ldapcage`.

## Reporting a vulnerability

Report suspected vulnerabilities through a private GitHub security advisory for the repository. Do not open a public issue with exploit details, customer data, production directory data, or credentials.

Include:

- the affected version
- a minimal input or proof of concept
- the security impact and attacker model
- whether the issue concerns RFC parsing, escaping, policy evaluation, URL validation, CLI output, or package integrity

## Security expectations

`ldapcage` is a validation and construction layer. It does not replace LDAP server access controls, bind authentication policy, TLS configuration, schema-aware authorization, rate limiting, or monitoring. Applications should use the narrowest practical preset, allowlist attributes where possible, use `ldaps://` or StartTLS at the client layer, and keep directory credentials out of URLs and logs.

Findings of severity `high` or `critical` make a report unsafe. Advisory findings do not prove exploitability by themselves. Application owners remain responsible for interpreting directory schema matching rules, especially case-insensitive DN matching behavior that can differ by attribute type and server implementation.
