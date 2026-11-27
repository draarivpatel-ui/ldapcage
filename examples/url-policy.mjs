import { auditLdapUrl } from '../src/index.mjs';

const urls = [
  'ldaps://directory.example.com/ou=users,dc=example,dc=com?cn,mail?sub?(uid=alice)',
  'ldap://127.0.0.1/dc=example,dc=com',
  'ldapi:///dc=example,dc=com',
  'ldap://169.254.169.254/dc=example,dc=com'
];

for (const url of urls) {
  const report = auditLdapUrl(url, 'strict');
  console.log(url);
  console.log('  safe:', report.safe);
  for (const finding of report.findings) console.log(' ', finding.severity, finding.code);
}
