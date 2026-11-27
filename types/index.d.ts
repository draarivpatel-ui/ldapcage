export const LDAPCAGE_VERSION: '1.0.0';

export type LdapCageErrorCode =
  | 'LDAPCAGE_INPUT_TYPE'
  | 'LDAPCAGE_INPUT_TOO_LARGE'
  | 'LDAPCAGE_FILTER_SYNTAX'
  | 'LDAPCAGE_FILTER_UNSAFE'
  | 'LDAPCAGE_FILTER_TEMPLATE'
  | 'LDAPCAGE_DN_SYNTAX'
  | 'LDAPCAGE_DN_UNSAFE'
  | 'LDAPCAGE_URL_SYNTAX'
  | 'LDAPCAGE_URL_UNSAFE'
  | 'LDAPCAGE_POLICY_ERROR';

export const LDAPCAGE_ERROR_CODES: Readonly<Record<string, LdapCageErrorCode>>;
export const LDAPCAGE_FINDING_CODES: Readonly<Record<string, string>>;
export const SEVERITY: Readonly<{
  CRITICAL: 'critical';
  HIGH: 'high';
  MEDIUM: 'medium';
  LOW: 'low';
  INFO: 'info';
}>;

export class LdapCageError extends Error {
  constructor(code: LdapCageErrorCode | string, message: string, options?: {
    offset?: number;
    detail?: unknown;
  });
  code: string;
  offset?: number;
  detail?: unknown;
}

export function ldapcageError(code: LdapCageErrorCode | string, message: string, options?: {
  offset?: number;
  detail?: unknown;
}): LdapCageError;
export function isLdapCageError(value: unknown): value is LdapCageError;

export type LdapCagePresetName = 'strict' | 'auth' | 'search' | 'directory';
export type LdapCageSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface LdapPolicyFields {
  name: string;
  maxFilterLength: number;
  maxFilterDepth: number;
  maxFilterClauses: number;
  maxFilterWildcards: number;
  maxFindings: number;
  allowLeadingWildcard: boolean;
  allowExtensibleMatch: boolean;
  allowDnAttributes: boolean;
  allowedMatchingRules: readonly string[] | null;
  deniedMatchingRules: readonly string[];
  allowedAttributes: readonly string[] | null;
  deniedAttributes: readonly string[];
  sensitiveAttributes: readonly string[];
  blockTautologies: boolean;
  blockWildcardOnly: boolean;
  blockSensitiveAttributes: boolean;
  maxDnLength: number;
  maxDnRdns: number;
  maxDnMultiValued: number;
  maxDnValueLength: number;
  allowMultiValuedRdn: boolean;
  baseDn: string | null;
  allowCleartextLdap: boolean;
  allowLdapi: boolean;
  allowMissingUrlHost: boolean;
  allowUrlExtensions: boolean;
  allowCriticalUrlExtensions: boolean;
  maxUrlLength: number;
  maxUrlAttributes: number;
  allowPrivateHosts: boolean;
  allowLoopbackHosts: boolean;
  allowLinkLocalHosts: boolean;
  allowCloudMetadata: boolean;
  allowCredentialsInUrl: boolean;
}

export type LdapPolicyOptions = Partial<LdapPolicyFields>;

export class LdapPolicy implements LdapPolicyFields {
  constructor(fields: LdapPolicyFields);
  readonly name: string;
  readonly maxFilterLength: number;
  readonly maxFilterDepth: number;
  readonly maxFilterClauses: number;
  readonly maxFilterWildcards: number;
  readonly maxFindings: number;
  readonly allowLeadingWildcard: boolean;
  readonly allowExtensibleMatch: boolean;
  readonly allowDnAttributes: boolean;
  readonly allowedMatchingRules: readonly string[] | null;
  readonly deniedMatchingRules: readonly string[];
  readonly allowedAttributes: readonly string[] | null;
  readonly deniedAttributes: readonly string[];
  readonly sensitiveAttributes: readonly string[];
  readonly blockTautologies: boolean;
  readonly blockWildcardOnly: boolean;
  readonly blockSensitiveAttributes: boolean;
  readonly maxDnLength: number;
  readonly maxDnRdns: number;
  readonly maxDnMultiValued: number;
  readonly maxDnValueLength: number;
  readonly allowMultiValuedRdn: boolean;
  readonly baseDn: string | null;
  readonly allowCleartextLdap: boolean;
  readonly allowLdapi: boolean;
  readonly allowMissingUrlHost: boolean;
  readonly allowUrlExtensions: boolean;
  readonly allowCriticalUrlExtensions: boolean;
  readonly maxUrlLength: number;
  readonly maxUrlAttributes: number;
  readonly allowPrivateHosts: boolean;
  readonly allowLoopbackHosts: boolean;
  readonly allowLinkLocalHosts: boolean;
  readonly allowCloudMetadata: boolean;
  readonly allowCredentialsInUrl: boolean;
}

export const LDAPCAGE_SENSITIVE_ATTRIBUTES: readonly string[];
export const LDAPCAGE_DANGEROUS_MATCHING_RULES: readonly string[];
export const LDAPCAGE_POLICY_PRESETS: Readonly<Record<LdapCagePresetName, LdapPolicy>>;
export function getPolicy(name?: LdapCagePresetName | string | LdapPolicy): LdapPolicy;
export function createPolicy(options?: LdapPolicyOptions | LdapPolicy | LdapPresetInput): LdapPolicy;
export type LdapPresetInput = LdapCagePresetName | string;
export type LdapPolicyInput = LdapPolicyOptions | LdapPolicy | LdapPresetInput | null | undefined;

export interface LdapFinding {
  code: string;
  severity: LdapCageSeverity;
  message: string;
  offset?: number;
  attribute?: string;
  component?: 'dn' | 'filter' | string;
  detail?: unknown;
}

export interface LdapAuditStats {
  findingsTotal: number;
  findingsCapped: boolean;
}

export interface LdapFilterMetrics {
  length: number;
  depth: number;
  clauses: number;
  wildcards: number;
  extensibleMatches: number;
  presenceFilters: number;
  substringFilters: number;
  comparisons: number;
}

export interface LdapFilterAuditReport {
  safe: boolean;
  findings: readonly LdapFinding[];
  metrics: LdapFilterMetrics;
  policy: string;
  stats: LdapAuditStats;
}

interface LdapNodeBase {
  start: number;
  end: number;
}

export interface LdapLogicalNode extends LdapNodeBase {
  type: 'and' | 'or' | 'not';
  children: readonly LdapFilterNode[];
}

export interface LdapAssertionNode extends LdapNodeBase {
  type: 'equality' | 'approximate' | 'greaterOrEqual' | 'lessOrEqual' | 'presence' | 'substring' | 'extensible';
  attribute: string | null;
  attributeKey: string | null;
  operator?: string;
  rawValue: string;
  value: string | null;
  validUtf8: boolean;
  valueBytes: readonly number[];
  valueStart: number;
  valueEnd: number;
  wildcardCount?: number;
}

export interface LdapSubstringNode extends LdapAssertionNode {
  type: 'substring';
  initial: string | null;
  middle: readonly string[];
  final: string | null;
}

export interface LdapExtensibleNode extends LdapAssertionNode {
  type: 'extensible';
  dnAttributes: boolean;
  matchingRule: string | null;
  matchingRuleKey: string | null;
}

export type LdapFilterNode = LdapLogicalNode | LdapAssertionNode | LdapSubstringNode | LdapExtensibleNode;

export interface LdapParsedFilter {
  source: string;
  root: LdapFilterNode;
  metrics: LdapFilterMetrics;
}

export type LdapScalar = string | number | bigint | boolean;

export function escapeFilterValue(value: string): string;
export function escapeFilterBytes(bytes: readonly number[] | Uint8Array): string;
export function ldapFilter(strings: TemplateStringsArray, ...values: LdapScalar[]): string;
export function buildFilter(template: string, params: Readonly<Record<string, LdapScalar>>): string;
export function parseFilter(filter: string): LdapParsedFilter;
export function auditFilter(filter: string, policy?: LdapPolicyInput): LdapFilterAuditReport;
export function validateFilter(filter: string, policy?: LdapPolicyInput): true;
export function assertSafeFilter(filter: string, policy?: LdapPolicyInput): true;
export function isSafeFilter(filter: string, policy?: LdapPolicyInput): boolean;

export interface LdapDnComponent {
  attribute: string;
  attributeKey: string;
  rawValue: string;
  value: string | null;
  validUtf8: boolean;
  valueBytes: readonly number[];
  valueHex: string;
  hexValue: boolean;
  start: number;
  valueStart: number;
  end: number;
}

export interface LdapRdn {
  type: 'rdn';
  components: readonly LdapDnComponent[];
  start: number;
  end: number;
}

export interface LdapDnMetrics {
  length: number;
  rdnCount: number;
  multiValuedRdns: number;
  maxComponents: number;
  hexValues: number;
}

export interface LdapParsedDn {
  dn: string;
  rdns: readonly LdapRdn[];
  canonical: string;
  metrics: LdapDnMetrics;
}

export interface LdapDnAuditReport {
  safe: boolean;
  findings: readonly LdapFinding[];
  metrics: LdapDnMetrics;
  policy: string;
  stats: LdapAuditStats;
}

export type LdapDnInputObject = Readonly<Record<string, LdapScalar>> | {
  readonly attribute: string;
  readonly value: LdapScalar;
};
export type LdapDnInputRdn = LdapDnInputObject | readonly LdapDnInputObject[];

export function escapeDnValue(value: string): string;
export function parseDn(dn: string): LdapParsedDn;
export function auditDn(dn: string, policy?: LdapPolicyInput): LdapDnAuditReport;
export function validateDn(dn: string, policy?: LdapPolicyInput): true;
export function isSafeDn(dn: string, policy?: LdapPolicyInput): boolean;
export function isDnWithinBase(dn: string, baseDn: string): boolean;
export function buildDn(rdns: readonly LdapDnInputRdn[], baseDn?: string): string;

export interface LdapUrlExtension {
  critical: boolean;
  type: string;
  value: string | null;
}

export interface LdapUrlHostInfo {
  category: string;
  label: string;
  host: string;
  literal?: 'ipv4' | 'ipv6';
  canonicalIPv4?: string;
  nonCanonicalIPv4?: boolean;
  embeddedIPv4?: boolean;
}

export interface LdapParsedUrl {
  scheme: 'ldap' | 'ldaps' | 'ldapi';
  host: string;
  port: number | null;
  credentials: boolean;
  hostInfo: LdapUrlHostInfo;
  dn: string;
  attributes: readonly string[];
  scope: 'base' | 'one' | 'sub' | null;
  filter: string | null;
  extensions: readonly LdapUrlExtension[];
}

export interface LdapUrlMetrics {
  length: number;
  attributes: number;
  extensions: number;
  hasExplicitFilter: boolean;
  hostCategory?: string;
  scheme?: string;
}

export interface LdapUrlSummary {
  scheme: 'ldap' | 'ldaps' | 'ldapi';
  host: string;
  port: number | null;
  dn: string;
  attributes: readonly string[];
  scope: 'base' | 'one' | 'sub' | null;
  hasExplicitFilter: boolean;
  extensions: readonly LdapUrlExtension[];
}

export interface LdapUrlAuditReport {
  safe: boolean;
  findings: readonly LdapFinding[];
  metrics: LdapUrlMetrics;
  url: LdapUrlSummary | null;
  policy: string;
  stats: LdapAuditStats;
}

export function parseLdapUrl(url: string): LdapParsedUrl;
export function auditLdapUrl(url: string, policy?: LdapPolicyInput): LdapUrlAuditReport;
export function validateLdapUrl(url: string, policy?: LdapPolicyInput): true;
export function isSafeLdapUrl(url: string, policy?: LdapPolicyInput): boolean;
