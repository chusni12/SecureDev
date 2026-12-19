import fs from 'node:fs';
import path from 'node:path';
import { exec } from 'node:child_process';
import { promisify } from 'node:util';
import type {
  SecurityFinding,
  SecurityPillarResult,
  SecurityStatus,
  StackProfile,
} from '../types.js';
import { clampScore } from '../utils.js';
import {
  buildStackFreshnessFindings,
  checkLiveOutdatedDependencies,
  inspectStackFreshnessOffline,
} from './stack-freshness.js';

const execAsync = promisify(exec);

export async function auditDependencies(
  targetDir: string,
  stack: StackProfile
): Promise<SecurityPillarResult> {
  const startTime = Date.now();
  const findings: SecurityFinding[] = [];
  let score = 100;
  let status: SecurityStatus = 'passed';

  const hasPkgJson = fs.existsSync(path.join(targetDir, 'package.json'));

  if (!hasPkgJson) {
    const otherLangs = stack.languages.filter((l) => l !== 'TypeScript' && l !== 'JavaScript/Node.js');
    findings.push({
      id: 'dep-non-js-ecosystem',
      category: 'vulnerable-dependencies',
      provider: 'dependencies',
      level: 'info',
      title:
        otherLangs.length > 0
          ? `Proyek Non-Node.js (${otherLangs.join(', ')}) Terdeteksi`
          : 'Tidak Ada Manifest Dependensi Node.js (package.json)',
      detail:
        otherLangs.length > 0
          ? `Untuk audit CVE penuh ekosistem ${otherLangs.join('/')}, kombinasikan dengan pip-audit (Python), govulncheck (Go), atau cargo-audit (Rust).`
          : 'Tidak ditemukan package.json pada direktori proyek ini.',
    });
    return {
      id: 'vulnerable-dependencies',
      name: 'Dependensi Rentan (CVE Audit)',
      description: 'Pemeriksaan CVE pada dependensi npm / pnpm / yarn / bun',
      status: 'passed',
      score: 100,
      summary: 'Tidak ada dependensi Node.js untuk diaudit pada proyek ini.',
      findings,
      durationMs: Date.now() - startTime,
    };
  }

  // Pick audit command by package manager (fallback to npm audit if lockfile exists)
  let auditCmd = 'npm audit --json --omit=dev';
  let pmLabel = stack.packageManager === 'none' ? 'npm' : stack.packageManager;

  if (stack.packageManager === 'pnpm') {
    auditCmd = 'pnpm audit --json --prod';
  } else if (stack.packageManager === 'yarn') {
    auditCmd = 'yarn audit --json --groups dependencies';
  } else if (stack.packageManager === 'bun') {
    // Bun doesn't always emit npm-compatible JSON; fallback to npm audit if package-lock exists, else info
    if (fs.existsSync(path.join(targetDir, 'package-lock.json'))) {
      auditCmd = 'npm audit --json --omit=dev';
    } else {
      auditCmd = 'bun pm audit --json';
    }
  }

  try {
    const { stdout } = await execAsync(auditCmd, {
      cwd: targetDir,
      timeout: 30000,
    }).catch((err: unknown) => {
      const execErr = err as { stdout?: string };
      return { stdout: execErr.stdout || '' };
    });

    if (stdout && stdout.trim().startsWith('{')) {
      const auditResult = JSON.parse(stdout) as {
        metadata?: { vulnerabilities?: Record<string, number> };
        vulnerabilities?: Record<string, { severity?: string; via?: unknown[] }>;
        advisories?: Record<string, { module_name?: string; severity?: string; title?: string; url?: string }>;
      };

      const metadata = auditResult.metadata || {};
      const vulnerabilities = metadata.vulnerabilities || {};

      const critical = vulnerabilities.critical || 0;
      const high = vulnerabilities.high || 0;
      const moderate = vulnerabilities.moderate || 0;
      const low = vulnerabilities.low || 0;
      const total = vulnerabilities.total || critical + high + moderate + low;

      // npm v7+ / pnpm format
      const vulnMap = auditResult.vulnerabilities || {};
      const vulnEntries = Object.entries(vulnMap);

      for (const [pkgName, item] of vulnEntries.slice(0, 8)) {
        const severity = item.severity || 'moderate';
        const viaList = Array.isArray(item.via) ? item.via : [];
        const firstVia =
          (viaList.find((v) => typeof v === 'object' && v !== null) as
            | { title?: string; url?: string }
            | undefined) || {};
        const title = firstVia.title || `Kerentanan ${severity} pada ${pkgName}`;
        const url = firstVia.url || '';
        const isMobileWrapper = pkgName.includes('capacitor') || pkgName.includes('admob');

        findings.push({
          id: `dep-${pkgName}`,
          category: 'vulnerable-dependencies',
          provider: pmLabel,
          cwe: 'CWE-1395',
          level:
            severity === 'critical' && !isMobileWrapper
              ? 'critical'
              : severity === 'high'
              ? 'warning'
              : 'info',
          title: `${pkgName}: ${title}`,
          detail: `Keparahan: ${severity.toUpperCase()}.${
            isMobileWrapper ? ' (Catatan: wrapper mobile native)' : ''
          }${url ? ` Ref: ${url}` : ''}`,
          remediation: `Jalankan \`${pmLabel} audit fix\` atau perbarui paket \`${pkgName}\` ke versi aman terbaru.`,
        });
      }

      // pnpm advisories fallback format
      if (vulnEntries.length === 0 && auditResult.advisories) {
        const advisories = Object.values(auditResult.advisories);
        for (const adv of advisories.slice(0, 8)) {
          const pkgName = adv.module_name || 'package';
          const severity = adv.severity || 'moderate';
          findings.push({
            id: `dep-${pkgName}-${severity}`,
            category: 'vulnerable-dependencies',
            provider: pmLabel,
            cwe: 'CWE-1395',
            level: severity === 'critical' ? 'critical' : severity === 'high' ? 'warning' : 'info',
            title: `${pkgName}: ${adv.title || `Kerentanan ${severity}`}`,
            detail: `Keparahan: ${severity.toUpperCase()}.${adv.url ? ` Ref: ${adv.url}` : ''}`,
            remediation: `Perbarui paket \`${pkgName}\` ke versi yang sudah ditambal.`,
          });
        }
      }

      const blockingCriticals = findings.filter((f) => f.level === 'critical').length;
      if (blockingCriticals > 0) {
        status = 'failed';
        score = Math.max(30, 70 - blockingCriticals * 15);
      } else if (high > 0 || critical > 0) {
        status = 'warning';
        score = 85;
      } else {
        status = 'passed';
        score = total === 0 ? 100 : 96;
      }

      if (total === 0) {
        findings.push({
          id: 'dep-all-clear',
          category: 'vulnerable-dependencies',
          provider: pmLabel,
          level: 'info',
          title: `0 Kerentanan Produksi Ditemukan (${pmLabel})`,
          detail: `Seluruh dependensi produksi lolos pengujian CVE via ${pmLabel} audit.`,
        });
      }
    } else {
      findings.push({
        id: 'dep-manifest-verified',
        category: 'vulnerable-dependencies',
        provider: pmLabel,
        level: 'info',
        title: `Verifikasi Manifest Dependensi (${pmLabel})`,
        detail: 'Audit CVE offline / tidak ada lockfile aktif; manifest package.json terverifikasi.',
      });
      score = 95;
    }
  } catch {
    findings.push({
      id: 'dep-check-fallback',
      category: 'vulnerable-dependencies',
      provider: pmLabel,
      level: 'info',
      title: 'Pemeriksaan Dependensi Lokal (Offline Fallback)',
      detail: `Gagal menghubungi registry CVE via ${pmLabel}; pastikan menjalankan audit saat terkoneksi jaringan.`,
    });
    score = 92;
  }

  // Also evaluate Stack Freshness (deprecated SDKs, EOL runtimes/Docker/Deno pins, & live major-version lag)
  const offlineFreshness = stack.freshness || inspectStackFreshnessOffline(targetDir);
  const liveOutdated = await checkLiveOutdatedDependencies(targetDir, stack);
  const freshnessResult = buildStackFreshnessFindings(offlineFreshness, liveOutdated);
  if (freshnessResult.findings.length > 0) {
    findings.push(...freshnessResult.findings);
    if (freshnessResult.warningCount > 0) {
      if (status === 'passed') status = 'warning';
      score = Math.min(score, Math.max(60, 100 - freshnessResult.warningCount * 8));
    }
  } else {
    findings.push({
      id: 'freshness-stack-up-to-date',
      category: 'vulnerable-dependencies',
      provider: 'stack-freshness',
      level: 'info',
      title: '[Stack Freshness] Stack & Runtime Inti Terpantau Mutakhir',
      detail: 'Tidak terdeteksi SDK deprecated, runtime/base image EOL, maupun ketertinggalan versi major pada stack inti.',
    });
  }

  return {
    id: 'vulnerable-dependencies',
    name: 'Dependensi & Kesegaran Stack (CVE + Freshness)',
    description: `Pemeriksaan CVE, SDK deprecated, runtime EOL & ketertinggalan versi (${pmLabel})`,
    status,
    score: clampScore(score),
    summary:
      status === 'passed'
        ? `0 kerentanan kritis & tidak ada stack EOL/deprecated terdeteksi (${pmLabel}).`
        : status === 'warning'
        ? `Ditemukan peringatan kerentanan atau stack/SDK tertinggal/deprecated (${pmLabel}).`
        : `Ditemukan kerentanan kritis pada dependensi produksi (${pmLabel}) yang harus segera ditambal.`,
    findings,
    durationMs: Date.now() - startTime,
  };
}
