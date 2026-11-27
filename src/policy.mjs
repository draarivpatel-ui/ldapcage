import { LDAPCAGE_ERROR_CODES, LdapCageError } from './errors.mjs';
import { canonicalizeAttributeName, canonicalizeMatchingRule, deepFreeze } from './util.mjs';

export const LDAPCAGE_SENSITIVE_ATTRIBUTES = Object.freeze([
  'userpassword',
  'unicodepwd',
  'nthash',
  'krbprincipalkey',
  'secret',
  'token',
  'password',
  'supplementalcredentials',
  'ms-mcs-admpwd',
  'authpassword',
  'apikey',
  'privatekey'
]);

export const LDAPCAGE_DANGEROUS_MATCHING_RULES = Object.freeze([
  '1.2.840.113556.1.4.1941'
]);

const INTEGER_KEYS = new Set([
  'maxFilterLength',
  'maxFilterDepth',
  'maxFilterClauses',
  'maxFilterWildcards',
  'maxFindings',
  'maxDnLength',
  'maxDnRdns',
  'maxDnMultiValued',
  'maxDnValueLength',
  'maxUrlLength',
  'maxUrlAttributes'
]);

const BOOLEAN_KEYS = new Set([
  'allowLeadingWildcard',
  'allowExtensibleMatch',
  'allowDnAttributes',
  'blockTautologies',
  'blockWildcardOnly',
  'blockSensitiveAttributes',
  'allowMultiValuedRdn',
  'allowCleartextLdap',
  'allowLdapi',
  'allowMissingUrlHost',
  'allowUrlExtensions',
  'allowCriticalUrlExtensions',
  'allowPrivateHosts',
  'allowLoopbackHosts',
  'allowLinkLocalHosts',
  'allowCloudMetadata',
  'allowCredentialsInUrl'
]);

const ARRAY_KEYS = new Set([
  'allowedMatchingRules',
  'deniedMatchingRules',
  'allowedAttributes',
  'deniedAttributes',
  'sensitiveAttributes'
]);

const KNOWN_KEYS = new Set([
  ...INTEGER_KEYS,
  ...BOOLEAN_KEYS,
  ...ARRAY_KEYS,
  'name',
  'baseDn'
]);

function policyError(message, detail) {
  return new LdapCageError(LDAPCAGE_ERROR_CODES.POLICY_ERROR, message, { detail });
}

function canonicalArray(value, key, canonicalizer) {
  if (!Array.isArray(value)) throw policyError('policy option must be an array', { option: key });
  const output = [];
  const seen = new Set();
  for (const item of value) {
    if (typeof item !== 'string') throw policyError('policy array entries must be strings', { option: key });
    const canonical = canonicalizer(item);
    if (canonical === null) throw policyError('policy array entry is not a valid LDAP name or OID', { option: key, value: item });
    if (!seen.has(canonical)) {
      seen.add(canonical);
      output.push(canonical);
    }
  }
  return output;
}

function normalizeFields(fields) {
  const normalized = { ...fields };
  for (const key of Object.keys(normalized)) {
    if (!KNOWN_KEYS.has(key)) throw policyError('unknown LDAP policy option', { option: key });
  }
  if (typeof normalized.name !== 'string' || normalized.name.length === 0 || normalized.name.length > 64) {
    throw policyError('policy name must be a non-empty string of at most 64 characters');
  }
  for (const key of INTEGER_KEYS) {
    const value = normalized[key];
    if (!Number.isSafeInteger(value) || value < 0) throw policyError('policy option must be a non-negative safe integer', { option: key, value });
  }
  for (const key of ['maxFilterLength', 'maxFilterDepth', 'maxFilterClauses', 'maxFindings', 'maxDnLength', 'maxDnRdns', 'maxDnValueLength', 'maxUrlLength']) {
    if (normalized[key] === 0) throw policyError('policy option must be greater than zero', { option: key });
  }
  for (const key of BOOLEAN_KEYS) {
    if (typeof normalized[key] !== 'boolean') throw policyError('policy option must be a boolean', { option: key });
  }
  for (const key of ARRAY_KEYS) {
    if (normalized[key] === null) {
      if (key !== 'allowedMatchingRules' && key !== 'allowedAttributes') throw policyError('policy option cannot be null', { option: key });
      continue;
    }
    const canonicalizer = key.endsWith('MatchingRules') ? canonicalizeMatchingRule : canonicalizeAttributeName;
    normalized[key] = canonicalArray(normalized[key], key, canonicalizer);
  }
  if (normalized.baseDn !== null && typeof normalized.baseDn !== 'string') throw policyError('baseDn must be null or a string');
  return normalized;
}

export class LdapPolicy {
  constructor(fields) {
    const normalized = normalizeFields(fields);
    for (const [key, value] of Object.entries(normalized)) {
      this[key] = Array.isArray(value) ? Object.freeze([...value]) : value;
    }
    Object.freeze(this);
  }
}

const BASE_FIELDS = Object.freeze({
  maxFilterLength: 4096,
  maxFilterDepth: 8,
  maxFilterClauses: 32,
  maxFilterWildcards: 4,
  maxFindings: 50,
  allowLeadingWildcard: false,
  allowExtensibleMatch: false,
  allowDnAttributes: false,
  allowedMatchingRules: null,
  deniedMatchingRules: [...LDAPCAGE_DANGEROUS_MATCHING_RULES],
  allowedAttributes: null,
  deniedAttributes: [...LDAPCAGE_SENSITIVE_ATTRIBUTES],
  sensitiveAttributes: [...LDAPCAGE_SENSITIVE_ATTRIBUTES],
  blockTautologies: true,
  blockWildcardOnly: true,
  blockSensitiveAttributes: true,
  maxDnLength: 1024,
  maxDnRdns: 32,
  maxDnMultiValued: 2,
  maxDnValueLength: 256,
  allowMultiValuedRdn: true,
  baseDn: null,
  allowCleartextLdap: false,
  allowLdapi: false,
  allowMissingUrlHost: false,
  allowUrlExtensions: false,
  allowCriticalUrlExtensions: false,
  maxUrlLength: 2048,
  maxUrlAttributes: 64,
  allowPrivateHosts: false,
  allowLoopbackHosts: false,
  allowLinkLocalHosts: false,
  allowCloudMetadata: false,
  allowCredentialsInUrl: false
});

function preset(name, overrides) {
  return new LdapPolicy({ ...BASE_FIELDS, name, ...overrides });
}

export const LDAPCAGE_POLICY_PRESETS = deepFreeze({
  strict: preset('strict', {}),
  auth: preset('auth', {
    maxFilterLength: 2048,
    maxFilterDepth: 4,
    maxFilterClauses: 8,
    maxFilterWildcards: 1,
    maxDnRdns: 16,
    allowMultiValuedRdn: false
  }),
  search: preset('search', {
    maxFilterLength: 8192,
    maxFilterDepth: 10,
    maxFilterClauses: 100,
    maxFilterWildcards: 10,
    deniedAttributes: [],
    blockSensitiveAttributes: false,
    maxDnRdns: 48,
    maxDnMultiValued: 4,
    allowUrlExtensions: true
  }),
  directory: preset('directory', {
    maxFilterLength: 16384,
    maxFilterDepth: 16,
    maxFilterClauses: 250,
    maxFilterWildcards: 25,
    allowLeadingWildcard: true,
    allowExtensibleMatch: true,
    allowDnAttributes: true,
    deniedAttributes: [],
    blockSensitiveAttributes: false,
    maxDnLength: 4096,
    maxDnRdns: 96,
    maxDnMultiValued: 8,
    maxDnValueLength: 1024,
    maxUrlLength: 4096,
    maxUrlAttributes: 256,
    allowUrlExtensions: true
  })
});

export function getPolicy(name = 'strict') {
  if (name instanceof LdapPolicy) return name;
  if (typeof name !== 'string') throw policyError('policy preset name must be a string');
  const key = name.toLowerCase();
  if (!Object.hasOwn(LDAPCAGE_POLICY_PRESETS, key)) throw policyError('unknown LDAP policy preset', { preset: name });
  return LDAPCAGE_POLICY_PRESETS[key];
}

export function createPolicy(options = {}) {
  let presetName = 'strict';
  let overrides = {};
  if (typeof options === 'string') {
    presetName = options;
  } else if (options instanceof LdapPolicy) {
    return options;
  } else if (options && typeof options === 'object') {
    overrides = { ...options };
    if (typeof overrides.name === 'string' && Object.hasOwn(LDAPCAGE_POLICY_PRESETS, overrides.name.toLowerCase())) {
      presetName = overrides.name.toLowerCase();
    }
  } else {
    throw policyError('policy options must be an object, preset name, or LdapPolicy');
  }
  const base = getPolicy(presetName);
  const merged = {};
  for (const key of KNOWN_KEYS) merged[key] = base[key];
  for (const [key, value] of Object.entries(overrides)) {
    if (!KNOWN_KEYS.has(key)) throw policyError('unknown LDAP policy option', { option: key });
    if (key === 'name' && typeof value === 'string' && Object.hasOwn(LDAPCAGE_POLICY_PRESETS, value.toLowerCase())) continue;
    merged[key] = value;
  }
  if (!Object.hasOwn(overrides, 'name')) merged.name = presetName;
  return new LdapPolicy(merged);
}

export function resolvePolicy(policy) {
  if (policy === undefined || policy === null) return getPolicy('strict');
  return createPolicy(policy);
}
