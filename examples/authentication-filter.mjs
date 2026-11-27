import { ldapFilter, buildDn, auditFilter, auditDn, isDnWithinBase } from '../src/index.mjs';

const userSuppliedUid = 'alice*)(objectClass=*';
const baseDn = 'ou=users,dc=example,dc=com';

const filter = ldapFilter`(&(uid=${userSuppliedUid})(objectClass=person))`;
const dn = buildDn([{ uid: userSuppliedUid }], baseDn);

const filterReport = auditFilter(filter, 'auth');
const dnReport = auditDn(dn, 'auth');

console.log('escaped filter:', filter);
console.log('escaped dn:', dn);
console.log('filter safe:', filterReport.safe);
console.log('dn safe:', dnReport.safe);
console.log('inside users subtree:', isDnWithinBase(dn, baseDn));

if (!filterReport.safe || !dnReport.safe || !isDnWithinBase(dn, baseDn)) {
  throw new Error('authentication lookup did not pass the firewall');
}
