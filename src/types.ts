export type SecurityPillarId =
  | 'database-security'
  | 'api-secrets'
  | 'vulnerable-dependencies'
  | 'build-integrity';

/** Backward-compatible input accepting legacy 'database-rls' alias */
export type SecurityPillarInput = SecurityPillarId | 'database-rls';

export type SecurityStatus = 'passed' | 'warning' | 'failed';
export type SecurityFindingLevel = 'info' | 'warning' | 'critical';
export type RuleSeverity = 'low' | 'medium' | 'high' | 'critical';

export type RuleStackCategory =
  | 'supabase'
  | 'cloudflare'
  | 'firebase'
  | 'mongodb'
  | 'sql-orm'
  | 'redis'
  | 'aws-docker-iac'
  | 'secrets'
  | 'web-auth-sast'
  | 'ast-taint'
  | 'endpoint-matrix'
  | 'supply-chain'
  | 'dependencies'
  | 'build-git'
  | 'dast-verify';

export interface RuleMetadata {
  id: string;
  title: string;
  severity: RuleSeverity;
  cwe: string;
  owasp: string[];
  compliance: string[];
  stackCategory: RuleStackCategory;
  description: string;
  remediation: string;
  idPrefixes: string[];
}

export type DetectedDatabase =
  | 'supabase'
  | 'postgresql'
  | 'mongodb'
  | 'cloudflare-d1'
  | 'cloudflare-kv'
  | 'cloudflare-r2'
  | 'firebase-firestore'
  | 'firebase-rtdb'
  | 'firebase-storage'
  | 'mysql'
  | 'sqlite'
  | 'turso'
  | 'neon'
  | 'planetscale'
  | 'redis'
  | 'upstash'
  | 'dynamodb'
  | 's3';

export type DetectedOrm =
  | 'prisma'
  | 'drizzle'
  | 'mongoose'
  | 'typeorm'
  | 'sequelize'
  | 'knex'
  | 'kysely';

export type DetectedCloud =
  | 'supabase'
  | 'cloudflare'
  | 'firebase'
  | 'aws'
  | 'vercel'
  | 'docker'
  | 'terraform';

export type DetectedFramework =
  | 'vite'
  | 'nextjs'
  | 'nuxt'
  | 'astro'
  | 'sveltekit'
  | 'remix'
  | 'tanstack-start'
  | 'express'
  | 'fastify'
  | 'hono'
  | 'nestjs'
  | 'lovable'
  | 'node';

export type PackageManager = 'npm' | 'pnpm' | 'yarn' | 'bun' | 'none';

export interface StackFreshnessItem {
  id: string;
  kind: 'deprecated' | 'eol' | 'legacy-runtime' | 'outdated' | 'prerelease';
  severity: 'warning' | 'info';
  name: string;
  currentVersion: string;
  recommended: string;
  detail: string;
  file?: string;
}

export interface StackFreshnessReport {
  status: 'up-to-date' | 'review' | 'outdated';
  warningCount: number;
  infoCount: number;
  items: StackFreshnessItem[];
}

export interface StackProfile {
  databases: DetectedDatabase[];
  orms: DetectedOrm[];
  clouds: DetectedCloud[];
  frameworks: DetectedFramework[];
  packageManager: PackageManager;
  languages: string[];
  hasDocker: boolean;
  productionTarget: string | null;
  freshness?: StackFreshnessReport;
}

export interface SecurityFinding {
  id: string;
  ruleId?: string;
  category: SecurityPillarId;
  level: SecurityFindingLevel;
  severity?: RuleSeverity;
  title: string;
  detail: string;
  description?: string;
  file?: string;
  line?: number;
  column?: number;
  remediation?: string;
  provider?: string;
  cwe?: string;
  owasp?: string[];
  stackCategory?: RuleStackCategory;
  compliance?: string[];
  riskScore?: number;
  riskFactors?: string[];
}

export interface SuppressionEntry {
  ruleId: string;
  path?: string;
  reason?: string;
  expires?: string;
}

export interface BaselineEntry {
  fingerprint: string;
  ruleId: string;
  file?: string;
  title: string;
}

export interface BaselineFile {
  version: 1;
  tool: 'ScrDev';
  generatedAt: string;
  entries: BaselineEntry[];
}

export interface ComplianceControlSummary {
  framework: string;
  failedFindings: number;
  controls: string[];
}

export interface SecurityPillarResult {
  id: SecurityPillarId;
  name: string;
  description: string;
  status: SecurityStatus;
  score: number;
  summary: string;
  findings: SecurityFinding[];
  durationMs: number;
}

export interface SecurityAuditSummary {
  totalChecks: number;
  passedChecks: number;
  warnings: number;
  criticals: number;
}

export interface SecurityGitSyncInfo {
  isGit: boolean;
  branch?: string;
  localCommit?: string;
  remoteCommit?: string | null;
  syncStatus:
    | 'in_sync'
    | 'behind'
    | 'ahead'
    | 'diverged'
    | 'offline'
    | 'not_connected'
    | 'not_git';
  ahead: number;
  behind: number;
  hasUncommittedChanges: boolean;
  checkedAt: string;
}

export interface SecurityAuditReport {
  tool: 'ScrDev';
  version: string;
  author?: string;
  license?: string;
  repository?: string;
  timestamp: string;
  projectPath: string;
  detectedStack: StackProfile;
  overallStatus: SecurityStatus;
  overallScore: number;
  canDeploy: boolean;
  pillars: SecurityPillarResult[];
  summary: SecurityAuditSummary;
  suppressedCount?: number;
  expiredSuppressions?: number;
  baselinedCount?: number;
  suppressedDetails?: Array<{
    ruleId: string;
    file?: string;
    reason?: string;
    expires?: string;
    title?: string;
  }>;
  complianceSummary?: ComplianceControlSummary[];
  gitSync?: SecurityGitSyncInfo;
}

export interface SecurityScanOptions {
  pillars?: SecurityPillarInput[];
  skipDeps?: boolean;
  skipGitFetch?: boolean;
  skipGitHistory?: boolean;
  historyDepth?: number;
  ignoreFile?: string;
  baselineFile?: string;
  allowWildcardIgnore?: boolean;
  noIgnore?: boolean;
  strictCi?: boolean;
  baseRef?: string;
}

export interface LiveVerifyCheckResult {
  id: string;
  level: SecurityFindingLevel;
  title: string;
  detail: string;
  cwe?: string;
  compliance?: string[];
  remediation?: string;
}

export interface LiveVerifyReport {
  tool: 'ScrDev';
  version: string;
  author: string;
  license: string;
  repository: string;
  timestamp: string;
  targetUrl?: string;
  projectPath?: string;
  overallStatus: SecurityStatus;
  overallScore: number;
  checks: LiveVerifyCheckResult[];
}
