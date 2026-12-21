// Copyright 2026 chusni12 — https://github.com/chusni12/SecureDev
// SPDX-License-Identifier: Apache-2.0

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  BaselineEntry,
  BaselineFile,
  RuleSeverity,
  SecurityAuditReport,
  SecurityFinding,
  SecurityStatus,
  SuppressionEntry,
} from './types.js';
import { clampScore, readFileSafe } from './utils.js';

const SEVERITY_RANK: Record<RuleSeverity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export function severityMeetsThreshold(
  severity: RuleSeverity | undefined,
  level: SecurityFinding['level'],
  threshold: RuleSeverity
): boolean {
  const effective: RuleSeverity =
    severity || (level === 'critical' ? 'critical' : level === 'warning' ? 'medium' : 'low');
  return SEVERITY_RANK[effective] >= SEVERITY_RANK[threshold];
}

export function reportExceedsSeverityThreshold(
  report: SecurityAuditReport,
  threshold: RuleSeverity
): boolean {
  for (const pillar of report.pillars) {
    for (const f of pillar.findings) {
      if (f.level === 'info') continue;
      if (severityMeetsThreshold(f.severity, f.level, threshold)) {
        return true;
      }
    }
  }
  return false;
}

/** Matches normalized relative file path against simple glob (`*`, `**`, `?`). */
export function matchGlobPath(filePath: string | undefined, pattern: string | undefined): boolean {
  if (!pattern || pattern === '*' || pattern === '**') return true;
  if (!filePath) return false;
  const normFile = filePath.replace(/\\/g, '/').replace(/^\.\//, '');
  const normPat = pattern.replace(/\\/g, '/').replace(/^\.\//, '');

  let reStr = '^';
  for (let i = 0; i < normPat.length; i++) {
    const ch = normPat[i];
    if (ch === '*' && normPat[i + 1] === '*') {
      reStr += '.*';
      i++;
      if (normPat[i + 1] === '/') i++;
    } else if (ch === '*') {
      reStr += '[^/]*';
    } else if (ch === '?') {
      reStr += '[^/]';
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      reStr += `\\${ch}`;
    } else {
      reStr += ch;
    }
  }
  reStr += '$';
  return new RegExp(reStr, 'i').test(normFile);
}

/** Parses `.scrdevignore` supporting both JSON and clean YAML-subset lists without external deps. */
export function parseScrdevIgnore(raw: string): SuppressionEntry[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed) as { ignores?: unknown } | unknown[];
      const arr = Array.isArray(parsed)
        ? parsed
        : Array.isArray((parsed as { ignores?: unknown })?.ignores)
        ? (parsed as { ignores: unknown[] }).ignores
        : [];
      return arr
        .filter((x): x is Record<string, unknown> => Boolean(x) && typeof x === 'object')
        .map((obj) => ({
          ruleId: String(obj.ruleId || obj.rule || obj.id || '').trim(),
          path: typeof obj.path === 'string' ? obj.path.trim() : undefined,
          reason: typeof obj.reason === 'string' ? obj.reason.trim() : undefined,
          expires:
            typeof obj.expires === 'string'
              ? obj.expires.trim()
              : typeof obj.expiry === 'string'
              ? obj.expiry.trim()
              : undefined,
        }))
        .filter((e) => Boolean(e.ruleId));
    } catch {
      return [];
    }
  }

  // Zero-dep YAML subset parser: list of `- ruleId: ...` objects under optional `ignores:`
  const entries: SuppressionEntry[] = [];
  let current: Partial<SuppressionEntry> | null = null;

  const flush = () => {
    if (current && current.ruleId) {
      entries.push({
        ruleId: current.ruleId,
        path: current.path,
        reason: current.reason,
        expires: current.expires,
      });
    }
    current = null;
  };

  for (const rawLine of raw.split(/\r?\n/)) {
    const clean = rawLine.replace(/\s+#.*$/, '').trim();
    if (!clean || clean.startsWith('#') || /^ignores\s*:\s*$/i.test(clean)) continue;

    if (clean.startsWith('- ')) {
      flush();
      current = {};
      const rest = clean.slice(2).trim();
      const kv = rest.match(/^([A-Za-z0-9_-]+)\s*:\s*(.+)$/);
      if (kv) {
        assignIgnoreField(current, kv[1], kv[2]);
      } else if (rest) {
        current.ruleId = unquoteYaml(rest);
      }
      continue;
    }

    if (current) {
      const kv = clean.match(/^([A-Za-z0-9_-]+)\s*:\s*(.+)$/);
      if (kv) {
        assignIgnoreField(current, kv[1], kv[2]);
      }
    }
  }
  flush();
  return entries;
}

function unquoteYaml(v: string): string {
  const t = v.trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
    return t.slice(1, -1).trim();
  }
  return t;
}

function assignIgnoreField(target: Partial<SuppressionEntry>, rawKey: string, rawVal: string): void {
  const key = rawKey.toLowerCase();
  const val = unquoteYaml(rawVal);
  if (key === 'ruleid' || key === 'rule' || key === 'id') target.ruleId = val;
  else if (key === 'path' || key === 'file') target.path = val;
  else if (key === 'reason') target.reason = val;
  else if (key === 'expires' || key === 'expiry') target.expires = val;
}

function isEntryExpired(expires: string | undefined, nowDate: Date): boolean {
  if (!expires) return false;
  if (!/^\d{4}-\d{2}-\d{2}/.test(expires)) return false;
  const endOfDay = new Date(`${expires.slice(0, 10)}T23:59:59.999Z`);
  if (Number.isNaN(endOfDay.getTime())) return false;
  return nowDate.getTime() > endOfDay.getTime();
}

export function computeFindingFingerprint(f: SecurityFinding): string {
  const canonicalRule = f.ruleId || f.id;
  const normFile = (f.file || '').replace(/\\/g, '/');
  const seed = `${canonicalRule}::${normFile}::${f.title}`;
  return crypto.createHash('sha256').update(seed).digest('hex').slice(0, 16);
}

export function buildBaselineFromReport(report: SecurityAuditReport): BaselineFile {
  const seen = new Set<string>();
  const entries: BaselineEntry[] = [];
  for (const pillar of report.pillars) {
    for (const f of pillar.findings) {
      if (f.level === 'info') continue;
      const fp = computeFindingFingerprint(f);
      if (seen.has(fp)) continue;
      seen.add(fp);
      entries.push({
        fingerprint: fp,
        ruleId: f.ruleId || f.id,
        ...(f.file ? { file: f.file.replace(/\\/g, '/') } : {}),
        title: f.title,
      });
    }
  }
  return {
    version: 1,
    tool: 'ScrDev',
    generatedAt: new Date().toISOString(),
    entries,
  };
}

export function loadBaselineFingerprints(baselinePath: string): Set<string> {
  const raw = readFileSafe(baselinePath);
  if (!raw) return new Set();
  try {
    const parsed = JSON.parse(raw) as { entries?: Array<{ fingerprint?: string }> };
    const fps = new Set<string>();
    for (const e of parsed.entries || []) {
      if (e?.fingerprint) fps.add(String(e.fingerprint));
    }
    return fps;
  } catch {
    return new Set();
  }
}

/**
 * Applies `.scrdevignore` suppressions (with expiry enforcement) and optional baseline filtering,
 * then recomputes pillar scores, summary counts, and overall report status cleanly.
 */
export function applySuppressionsAndBaseline(
  report: SecurityAuditReport,
  options: { ignoreFile?: string; baselineFile?: string; now?: Date } = {}
): SecurityAuditReport {
  const ignorePath = options.ignoreFile
    ? path.resolve(options.ignoreFile)
    : path.join(report.projectPath, '.scrdevignore');
  const rawIgnore = fs.existsSync(ignorePath) ? readFileSafe(ignorePath) : null;
  const parsedIgnores = rawIgnore ? parseScrdevIgnore(rawIgnore) : [];

  const now = options.now || new Date();
  const activeIgnores: SuppressionEntry[] = [];
  const expiredWarnings: SecurityFinding[] = [];

  for (const entry of parsedIgnores) {
    if (isEntryExpired(entry.expires, now)) {
      expiredWarnings.push({
        id: `suppression-expired-${entry.ruleId}`,
        ruleId: 'suppression-expired',
        category: 'build-integrity',
        provider: 'suppression',
        level: 'warning',
        severity: 'medium',
        title: `Suppression Kedaluwarsa untuk Rule '${entry.ruleId}' (.scrdevignore)`,
        detail: `Aturan suppression untuk \`${entry.ruleId}\` (${entry.path || '*'}) telah kedaluwarsa pada ${entry.expires}. Perbaiki masalahnya atau tinjau ulang alasan suppression.`,
        file: path.relative(report.projectPath, ignorePath) || '.scrdevignore',
        remediation: 'Perbaiki temuan terkait dan hapus entri kedaluwarsa dari `.scrdevignore`.',
      });
    } else {
      activeIgnores.push(entry);
    }
  }

  const baselineFps = options.baselineFile
    ? loadBaselineFingerprints(path.resolve(options.baselineFile))
    : new Set<string>();

  if (activeIgnores.length === 0 && expiredWarnings.length === 0 && baselineFps.size === 0) {
    return report;
  }

  let suppressedCount = 0;
  let baselinedCount = 0;

  for (const pillar of report.pillars) {
    const kept: SecurityFinding[] = [];
    for (const f of pillar.findings) {
      if (f.level === 'info') {
        kept.push(f);
        continue;
      }

      const matchedIgnore = activeIgnores.find(
        (ig) =>
          (ig.ruleId === '*' ||
            ig.ruleId === f.ruleId ||
            ig.ruleId === f.id ||
            f.id.startsWith(ig.ruleId)) &&
          matchGlobPath(f.file, ig.path)
      );
      if (matchedIgnore) {
        suppressedCount++;
        continue;
      }

      if (baselineFps.size > 0 && baselineFps.has(computeFindingFingerprint(f))) {
        baselinedCount++;
        continue;
      }

      kept.push(f);
    }

    if (pillar.id === 'build-integrity' && expiredWarnings.length > 0) {
      kept.push(...expiredWarnings);
    }

    pillar.findings = kept;

    // Recompute pillar score & status cleanly
    const critCount = kept.filter((f) => f.level === 'critical').length;
    const warnCount = kept.filter((f) => f.level === 'warning').length;
    if (critCount > 0) {
      pillar.status = 'failed';
      pillar.score = clampScore(Math.min(pillar.score, 100 - Math.min(70, critCount * 35)));
    } else if (warnCount > 0) {
      pillar.status = 'warning';
      pillar.score = clampScore(Math.max(40, 100 - warnCount * 10));
    } else {
      pillar.status = 'passed';
      pillar.score = 100;
      if (kept.length === 0) {
        kept.push({
          id: `${pillar.id}-suppressed-clean`,
          category: pillar.id,
          level: 'info',
          title: `Temuan pada ${pillar.id} tersaring oleh suppression/baseline`,
          detail: `Seluruh temuan pada pilar ${pillar.id} disaring melalui .scrdevignore atau baseline.`,
        });
      }
    }
  }

  let totalChecks = 0;
  let passedChecks = 0;
  let warnings = 0;
  let criticals = 0;
  for (const pillar of report.pillars) {
    for (const f of pillar.findings) {
      totalChecks++;
      if (f.level === 'critical') criticals++;
      else if (f.level === 'warning') warnings++;
      else passedChecks++;
    }
  }

  const overallScore =
    report.pillars.length > 0
      ? Math.round(report.pillars.reduce((acc, p) => acc + p.score, 0) / report.pillars.length)
      : 100;
  let overallStatus: SecurityStatus = 'passed';
  if (criticals > 0 || report.pillars.some((p) => p.status === 'failed')) overallStatus = 'failed';
  else if (warnings > 0 || report.pillars.some((p) => p.status === 'warning')) overallStatus = 'warning';

  return {
    ...report,
    overallStatus,
    overallScore,
    canDeploy: criticals === 0 && overallStatus !== 'failed',
    suppressedCount,
    expiredSuppressions: expiredWarnings.length,
    baselinedCount,
    summary: {
      totalChecks,
      passedChecks,
      warnings,
      criticals,
    },
  };
}
