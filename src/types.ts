export type SecurityPillarId =
  | 'database-rls'
  | 'api-secrets'
  | 'vulnerable-dependencies'
  | 'build-integrity';

export type SecurityStatus = 'passed' | 'warning' | 'failed';
export type SecurityFindingLevel = 'info' | 'warning' | 'critical';

export interface SecurityFinding {
  id: string;
  category: SecurityPillarId;
  level: SecurityFindingLevel;
  title: string;
  detail: string;
  file?: string;
  line?: number;
  remediation?: string;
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
  timestamp: string;
  projectPath: string;
  overallStatus: SecurityStatus;
  overallScore: number;
  canDeploy: boolean;
  pillars: SecurityPillarResult[];
  summary: SecurityAuditSummary;
  gitSync?: SecurityGitSyncInfo;
}

export interface SecurityScanOptions {
  pillars?: SecurityPillarId[];
  skipDeps?: boolean;
  skipGitFetch?: boolean;
}
