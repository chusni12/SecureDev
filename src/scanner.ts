import fs from 'node:fs';
import path from 'node:path';
import type {
  SecurityAuditReport,
  SecurityPillarId,
  SecurityPillarResult,
  SecurityScanOptions,
  SecurityStatus,
} from './types.js';
import {
  SCRDEV_AUTHOR,
  SCRDEV_LICENSE,
  SCRDEV_REPO_URL,
  SCRDEV_VERSION,
  normalizePillarId,
  resolveEffectiveProjectRoot,
} from './utils.js';
import { applyComplianceMapping } from './compliance.js';
import { applySuppressionsAndBaseline } from './suppression.js';
import { detectProjectStack } from './stack-detector.js';
import { auditDatabaseSecurity } from './scanners/database/index.js';
import { auditApiSecrets } from './scanners/api-secrets.js';
import { auditDependencies } from './scanners/dependencies.js';
import { auditBuildIntegrity, inspectGitRemoteSync } from './scanners/build-integrity.js';

export { detectProjectStack } from './stack-detector.js';
export { auditDatabaseSecurity, auditDatabaseSecurity as auditDatabaseRLS } from './scanners/database/index.js';
export { auditApiSecrets } from './scanners/api-secrets.js';
export { auditDependencies } from './scanners/dependencies.js';
export { inspectStackFreshnessOffline, checkLiveOutdatedDependencies } from './scanners/stack-freshness.js';
export { auditBuildIntegrity, inspectGitRemoteSync } from './scanners/build-integrity.js';

const ALL_PILLARS: SecurityPillarId[] = [
  'database-security',
  'api-secrets',
  'vulnerable-dependencies',
  'build-integrity',
];

export async function runSecurityAudit(
  rawProjectPath: string,
  options: SecurityScanOptions = {}
): Promise<SecurityAuditReport> {
  const initialPath = path.resolve(rawProjectPath || process.cwd());

  if (!fs.existsSync(initialPath)) {
    throw new Error(`Direktori proyek tidak ditemukan: ${initialPath}`);
  }

  const { resolvedPath: projectPath } = resolveEffectiveProjectRoot(initialPath);
  const detectedStack = detectProjectStack(projectPath);

  const normalizedInput = (options.pillars || [])
    .map((p) => normalizePillarId(p))
    .filter((p): p is SecurityPillarId => p !== null);

  const selectedSet = new Set<SecurityPillarId>(
    normalizedInput.length > 0 ? normalizedInput : ALL_PILLARS
  );
  if (options.skipDeps) {
    selectedSet.delete('vulnerable-dependencies');
  }

  const needsGitSync = selectedSet.has('build-integrity');
  const gitSync = needsGitSync
    ? await inspectGitRemoteSync(projectPath, Boolean(options.skipGitFetch))
    : undefined;

  const tasks: Promise<SecurityPillarResult>[] = [];
  if (selectedSet.has('database-security')) tasks.push(auditDatabaseSecurity(projectPath, detectedStack));
  if (selectedSet.has('api-secrets')) tasks.push(auditApiSecrets(projectPath, detectedStack, options));
  if (selectedSet.has('vulnerable-dependencies')) tasks.push(auditDependencies(projectPath, detectedStack));
  if (selectedSet.has('build-integrity')) tasks.push(auditBuildIntegrity(projectPath, detectedStack, gitSync));

  const pillars = await Promise.all(tasks);

  let totalChecks = 0;
  let passedChecks = 0;
  let warnings = 0;
  let criticals = 0;

  for (const pillar of pillars) {
    for (const finding of pillar.findings) {
      totalChecks++;
      if (finding.level === 'critical') criticals++;
      else if (finding.level === 'warning') warnings++;
      else passedChecks++;
    }
  }

  const overallScore =
    pillars.length > 0
      ? Math.round(pillars.reduce((acc, curr) => acc + curr.score, 0) / pillars.length)
      : 100;

  let overallStatus: SecurityStatus = 'passed';
  if (criticals > 0 || pillars.some((p) => p.status === 'failed')) {
    overallStatus = 'failed';
  } else if (warnings > 0 || pillars.some((p) => p.status === 'warning')) {
    overallStatus = 'warning';
  }

  const canDeploy = criticals === 0 && overallStatus !== 'failed';

  const complianceReport = applyComplianceMapping({
    tool: 'ScrDev',
    version: SCRDEV_VERSION,
    author: SCRDEV_AUTHOR,
    license: SCRDEV_LICENSE,
    repository: SCRDEV_REPO_URL,
    timestamp: new Date().toISOString(),
    projectPath,
    detectedStack,
    overallStatus,
    overallScore,
    canDeploy,
    pillars,
    summary: {
      totalChecks,
      passedChecks,
      warnings,
      criticals,
    },
    gitSync,
  });

  return applySuppressionsAndBaseline(complianceReport, {
    ignoreFile: options.ignoreFile,
    baselineFile: options.baselineFile,
  });
}
