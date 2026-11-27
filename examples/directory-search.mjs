import { buildFilter, auditFilter, createPolicy } from '../src/index.mjs';

const policy = createPolicy({
  name: 'search',
  allowedAttributes: ['objectClass', 'uid', 'cn', 'mail', 'memberOf'],
  maxFilterClauses: 4,
  maxFilterWildcards: 2
});

const filter = buildFilter('(&(objectClass=person)(|(uid={name})(cn={name})(mail={name})))', {
  name: 'alice'
});

const report = auditFilter(filter, policy);
console.log('search filter:', filter);
console.log('safe:', report.safe);
console.log('clauses:', report.metrics.clauses);
if (!report.safe) {
  for (const finding of report.findings) console.error(finding.severity, finding.code, finding.message);
  process.exitCode = 1;
}
