import type { SecurityAuditReport, SecurityFinding } from './types.js';

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
};

function statusLabel(status: SecurityAuditReport['overallStatus'], useColor = true): string {
  const upper = status.toUpperCase();
  if (!useColor) return upper;
  if (status === 'passed') return `${ANSI.green}${ANSI.bold}${upper}${ANSI.reset}`;
  if (status === 'warning') return `${ANSI.yellow}${ANSI.bold}${upper}${ANSI.reset}`;
  return `${ANSI.red}${ANSI.bold}${upper}${ANSI.reset}`;
}

export function formatTerminalReport(report: SecurityAuditReport): string {
  const lines: string[] = [];
  lines.push(`${ANSI.bold}=== ARTASEC SECURITY AUDIT REPORT ===${ANSI.reset}`);
  lines.push(`Project     : ${ANSI.cyan}${report.projectPath}${ANSI.reset}`);
  lines.push(`Timestamp   : ${report.timestamp}`);
  lines.push(`Overall     : ${statusLabel(report.overallStatus)} | Score: ${ANSI.bold}${report.overallScore}/100${ANSI.reset} | Can Deploy: ${report.canDeploy ? `${ANSI.green}YES${ANSI.reset}` : `${ANSI.red}NO${ANSI.reset}`}`);
  lines.push(
    `Checks      : ${report.summary.totalChecks} total (${ANSI.green}${report.summary.passedChecks} info/passed${ANSI.reset}, ${ANSI.yellow}${report.summary.warnings} warnings${ANSI.reset}, ${ANSI.red}${report.summary.criticals} criticals${ANSI.reset})`
  );

  if (report.gitSync && report.gitSync.isGit) {
    lines.push(
      `Git Sync    : ${report.gitSync.branch || 'HEAD'} @ ${(report.gitSync.localCommit || '').slice(0, 7) || '-'} [${report.gitSync.syncStatus}]`
    );
  }

  lines.push('');
  lines.push(`${ANSI.bold}--- Pillars ---${ANSI.reset}`);
  for (const p of report.pillars) {
    const critCount = p.findings.filter((f) => f.level === 'critical').length;
    const warnCount = p.findings.filter((f) => f.level === 'warning').length;
    const infoCount = p.findings.filter((f) => f.level === 'info').length;
    lines.push(
      `  [${statusLabel(p.status)}] ${p.id.padEnd(23)} | score=${String(p.score).padStart(3)}/100 | crit=${critCount} warn=${warnCount} info=${infoCount} | ${p.durationMs}ms`
    );
  }

  const actionable: SecurityFinding[] = report.pillars
    .flatMap((p) => p.findings)
    .filter((f) => f.level === 'critical' || f.level === 'warning');

  if (actionable.length > 0) {
    lines.push('');
    lines.push(`${ANSI.bold}--- Critical & Warning Findings (${actionable.length}) ---${ANSI.reset}`);
    actionable.forEach((f, idx) => {
      const badge =
        f.level === 'critical'
          ? `${ANSI.red}${ANSI.bold}[CRITICAL]${ANSI.reset}`
          : `${ANSI.yellow}${ANSI.bold}[WARNING]${ANSI.reset}`;
      const loc = f.file ? ` (${f.file}${f.line ? `:${f.line}` : ''})` : '';
      lines.push(`${idx + 1}. ${badge} ${f.title}${ANSI.dim}${loc}${ANSI.reset}`);
      lines.push(`   ${f.detail}`);
      if (f.remediation) {
        lines.push(`   ${ANSI.cyan}Fix:${ANSI.reset} ${f.remediation}`);
      }
    });
  } else {
    lines.push('');
    lines.push(`${ANSI.green}Tidak ada temuan critical atau warning.${ANSI.reset}`);
  }

  return lines.join('\n');
}

export function formatMarkdownReport(report: SecurityAuditReport): string {
  const lines: string[] = [];
  lines.push(`# Laporan Audit Keamanan ArtaSec`);
  lines.push('');
  lines.push(`- **Project:** \`${report.projectPath}\``);
  lines.push(`- **Timestamp:** \`${report.timestamp}\``);
  lines.push(`- **Overall Status:** \`${report.overallStatus.toUpperCase()}\``);
  lines.push(`- **Overall Score:** **${report.overallScore}/100**`);
  lines.push(`- **Can Deploy:** ${report.canDeploy ? 'Ya' : 'Tidak'}`);
  if (report.gitSync && report.gitSync.isGit) {
    lines.push(
      `- **Git Sync:** \`${report.gitSync.branch || 'HEAD'}\` @ \`${(report.gitSync.localCommit || '').slice(0, 7) || '-'}\` (\`${report.gitSync.syncStatus}\`, ahead=${report.gitSync.ahead}, behind=${report.gitSync.behind}, dirty=${report.gitSync.hasUncommittedChanges})`
    );
  }
  lines.push('');
  lines.push(`## Ringkasan Pilar`);
  lines.push('');
  lines.push(`| Pilar | Status | Skor | Critical | Warning | Info | Durasi |`);
  lines.push(`| :--- | :--- | :---: | :---: | :---: | :---: | :---: |`);

  for (const p of report.pillars) {
    const crit = p.findings.filter((f) => f.level === 'critical').length;
    const warn = p.findings.filter((f) => f.level === 'warning').length;
    const info = p.findings.filter((f) => f.level === 'info').length;
    lines.push(
      `| ${p.name} (\`${p.id}\`) | \`${p.status.toUpperCase()}\` | ${p.score}/100 | ${crit} | ${warn} | ${info} | ${p.durationMs}ms |`
    );
  }

  const allFindings = report.pillars.flatMap((p) => p.findings);
  const criticals = allFindings.filter((f) => f.level === 'critical');
  const warnings = allFindings.filter((f) => f.level === 'warning');
  const infos = allFindings.filter((f) => f.level === 'info');

  const writeGroup = (heading: string, list: SecurityFinding[]) => {
    lines.push('');
    lines.push(`## ${heading} (${list.length})`);
    if (list.length === 0) {
      lines.push('');
      lines.push(`Tidak ada temuan.`);
      return;
    }
    for (const f of list) {
      const loc = f.file ? `\`${f.file}${f.line ? `:${f.line}` : ''}\`` : '-';
      lines.push('');
      lines.push(`### ${f.title}`);
      lines.push(`- **ID:** \`${f.id}\` | **Kategori:** \`${f.category}\` | **Lokasi:** ${loc}`);
      lines.push(`- **Detail:** ${f.detail}`);
      if (f.remediation) {
        lines.push(`- **Rekomendasi:** ${f.remediation}`);
      }
    }
  };

  writeGroup('Temuan Critical', criticals);
  writeGroup('Temuan Warning', warnings);
  writeGroup('Informasi & Pemeriksaan Lolos', infos);

  return lines.join('\n') + '\n';
}

export function formatAutoFixPrompt(report: SecurityAuditReport): string {
  const actionable = report.pillars
    .flatMap((p) => p.findings)
    .filter((f) => f.level === 'critical' || f.level === 'warning');

  if (actionable.length === 0) {
    return `[SISTEM AUTO-FIX ARTASEC]: Tidak ditemukan temuan critical atau warning pada "${report.projectPath}" (skor ${report.overallScore}/100). Proyek siap dipublikasikan.`;
  }

  const issuesSummary = actionable
    .map((f, idx) => {
      const loc = f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : f.category;
      const fix = f.remediation ? `\n   Rekomendasi: ${f.remediation}` : '';
      return `${idx + 1}. [${f.level.toUpperCase()}] ${f.title} (${loc}): ${f.detail}${fix}`;
    })
    .join('\n');

  return `[SISTEM AUTO-FIX SEMUA TEMUAN]:\nProyek: ${report.projectPath}\nDitemukan ${actionable.length} temuan keamanan & integritas (Skor ${report.overallScore}/100):\n${issuesSummary}\n\nTolong periksa setiap temuan di atas dan perbaiki berkas/konfigurasi terkait agar aman dipublikasikan.`;
}
