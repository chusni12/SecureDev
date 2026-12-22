import fs from 'node:fs';
import path from 'node:path';
import { detectProjectStack, runSecurityAudit } from './scanner.js';
import {
  formatMarkdownReport,
  formatStackFreshnessSummary,
  formatStackSummary,
  formatTerminalReport,
} from './formatters.js';
import {
  buildDeepAuditPromptPlan,
  checkAiReport,
  clampBatchSize,
  normalizeAiProfile,
  parseTokenBudget,
  writeDeepAuditPromptFiles,
} from './deep-audit.js';
import { startSecurityServer } from './server.js';
import { startMcpStdioServer } from './mcp.js';
import { startInteractiveMenu } from './interactive.js';
import { formatSarifReport } from './compliance.js';
import {
  buildBaselineFromReport,
  reportExceedsSeverityThreshold,
} from './suppression.js';
import { generateCycloneDxSbom } from './scanners/supply-chain.js';
import { verifyLiveTarget } from './verify.js';
import type { RuleSeverity, SecurityPillarId } from './types.js';
import { SCRDEV_VERSION, copyToClipboard, normalizePillarId, stripAnsi } from './utils.js';

interface ParsedArgs {
  command: string;
  flags: Record<string, string | boolean>;
  positionals: string[];
}

function parseArgs(argv: string[]): ParsedArgs {
  const knownCommands = new Set([
    'scan',
    'detect',
    'sbom',
    'verify',
    'check-ai-report',
    'serve',
    'mcp',
    'menu',
    'interactive',
    'help',
    '--help',
    '-h',
    '--version',
    '-v',
  ]);
  let idx = 0;
  let command = 'scan';

  if (argv[0] && knownCommands.has(argv[0].toLowerCase())) {
    command = argv[0].toLowerCase();
    idx = 1;
  }

  const flags: Record<string, string | boolean> = {};
  const positionals: string[] = [];

  for (let i = idx; i < argv.length; i++) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      if (eq !== -1) {
        flags[token.slice(2, eq).toLowerCase()] = token.slice(eq + 1);
      } else {
        const key = token.slice(2).toLowerCase();
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith('--')) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else if (token === '-v') {
      flags.version = true;
    } else if (token === '-h') {
      flags.help = true;
    } else if (token === '-i') {
      flags.interactive = true;
    } else {
      positionals.push(token);
    }
  }

  return { command, flags, positionals };
}

function printHelp(): void {
  console.log(`ScrDev v${SCRDEV_VERSION} — Universal Multi-Database & Pre-Flight Security Scanner
Repo: https://github.com/chusni12/SecureDev

Penggunaan:
  scrdev                        Membuka menu interaktif (pilih mode & paste folder proyek)
  scrdev menu                   Membuka menu interaktif secara eksplisit (alias: -i)
  scrdev scan [path] [opsi]     Memindai keamanan proyek secara menyeluruh (default: cwd)
  scrdev [path] [opsi]          Sama dengan 'scrdev scan [path]'
  scrdev detect [path] [--json] Mendeteksi stack DB/ORM/Cloud/Framework proyek secara cepat
  scrdev sbom [path] [--out <file>]
                                Menghasilkan SBOM CycloneDX v1.5 JSON
  scrdev verify [--url https://...] [--path <dir>] [--cloud] [--rls-sandbox] [--json]
                                Verifikasi live HTTP headers, CORS, file exposure, cloud drift & RLS sandbox Postgres (read-only)
  scrdev check-ai-report <laporan.json> [--path <dir>] [--json]
                                Memvalidasi laporan audit JSON dari AI secara deterministik (anti-halusinasi bukti)
  scrdev serve [--port 4050] [--path <dir>] [--allow-path <d1,d2>]
                                Menyalakan Web Dashboard & REST API (/api/security/audit)
  scrdev mcp                    Menjalankan MCP JSON-RPC stdio server
  scrdev --version              Menampilkan versi CLI

Opsi 'scan':
  --json                        Cetak laporan JSON lengkap ke stdout
  --sarif [file]                Ekspor / cetak laporan format SARIF v2.1.0 (GitHub Code Scanning)
  --prompt                      Cetak prompt Auto-Fix & Deep-Audit AI (otomatis split multi-part jika besar)
  --ai-profile <profil>         Profil model AI untuk --prompt (full | limited | minimal)
  --resume <laporan.json>       Lanjutkan prompt dari file laporan AI sebelumnya (lewati reviewed)
  --batch-size <5-50>           Maks file hotspot per batch ruang kode untuk --prompt (default: 10)
  --token-budget <100k|200k>    Budget konteks token AI per part untuk --prompt (default: 100k)
  --prompts-dir <dir>           Folder tujuan simpan file multi-part .md (default: <project>/scrdev-prompts)
  --copy                        Otomatis salin output ke clipboard
  --md <file>                   Simpan laporan Markdown ke <file>
  --out <file>                  Simpan laporan JSON ke <file>
  --pillar <id1,id2>            Filter pilar (database-security,api-secrets,vulnerable-dependencies,build-integrity)
  --skip-deps                   Lewati audit CVE dependensi
  --skip-git-fetch              Lewati git fetch origin
  --skip-git-history            Lewati pemindaian secret di riwayat commit Git
  --history-depth <n>           Batas commit pada scan riwayat Git (default: 80)
  --ignore-file <file>          Path file .scrdevignore kustom (JSON/YAML dengan reason & expires)
  --allow-wildcard-ignore       Izinkan ruleId: '*' pada .scrdevignore (tidak disarankan)
  --no-ignore                   Abaikan semua entri .scrdevignore pada pemindaian ini
  --strict-ci                   Baca .scrdevignore dari ref dasar tepercaya (git origin/main)
  --baseline <file.json>        Filter temuan agar hanya melaporkan temuan baru dibanding baseline
  --save-baseline <file.json>   Simpan temuan saat ini sebagai file baseline JSON
  --fail-on <severity>          Exit code 1 bila ada temuan >= ambang (low|medium|high|critical)
  --fail-on-critical            Exit code 1 jika terdapat temuan critical
  --strict                      Exit code 1 jika terdapat temuan critical atau warning
`);
}

async function main(): Promise<void> {
  const rawArgv = process.argv.slice(2);

  // Bare `scrdev` in an interactive terminal opens the guided menu
  if (rawArgv.length === 0 && process.stdin.isTTY && process.stdout.isTTY) {
    await startInteractiveMenu();
    return;
  }

  const { command, flags, positionals } = parseArgs(rawArgv);

  if (command === '--version' || command === '-v' || flags.version === true) {
    console.log(SCRDEV_VERSION);
    process.exit(0);
  }

  if (command === 'help' || command === '--help' || command === '-h' || flags.help === true) {
    printHelp();
    process.exit(0);
  }

  if (command === 'menu' || command === 'interactive' || flags.interactive === true) {
    await startInteractiveMenu();
    return;
  }

  if (command === 'mcp') {
    startMcpStdioServer();
    return;
  }

  if (command === 'serve') {
    const portRaw = typeof flags.port === 'string' ? parseInt(flags.port, 10) : 4050;
    const port = Number.isFinite(portRaw) && portRaw > 0 ? portRaw : 4050;
    const targetPath = typeof flags.path === 'string' ? flags.path : positionals[0] || process.cwd();
    const allowPaths =
      typeof flags['allow-path'] === 'string'
        ? flags['allow-path'].split(',').map((p) => p.trim()).filter(Boolean)
        : undefined;
    startSecurityServer({ port, defaultPath: targetPath, allowPaths });
    return;
  }

  if (command === 'sbom') {
    const targetPath = path.resolve(
      positionals[0] || (typeof flags.path === 'string' ? flags.path : process.cwd())
    );
    const sbom = generateCycloneDxSbom(targetPath);
    const jsonOut = JSON.stringify(sbom, null, 2);
    if (typeof flags.out === 'string') {
      const outPath = path.resolve(flags.out);
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, jsonOut, 'utf-8');
      console.error(`[ScrDev] CycloneDX v1.5 SBOM (${sbom.components.length} components) disimpan ke: ${outPath}`);
    } else {
      console.log(jsonOut);
    }
    return;
  }

  if (command === 'check-ai-report') {
    const reportArg = positionals[0] || (typeof flags.report === 'string' ? flags.report : '');
    if (!reportArg) {
      console.error('[ScrDev Error] Gunakan: scrdev check-ai-report <laporan.json> [--path <dir>]');
      process.exit(1);
    }
    const projectPath = typeof flags.path === 'string' ? flags.path : process.cwd();
    const profile = typeof flags.profile === 'string' ? normalizeAiProfile(flags.profile) : undefined;
    const res = checkAiReport(reportArg, { projectPath, profile });
    if (flags.json === true) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.valid) {
      console.log(
        `VALID: Laporan AI lulus validasi deterministik (${res.checkedFindings} findings, ${res.reviewedCount} reviewed, ${res.skippedCount} skipped).`
      );
    } else {
      console.error(`INVALID: Laporan AI gagal validasi (${res.errors.length} pelanggaran):`);
      for (const e of res.errors) console.error(`  - ${e}`);
    }
    if (!res.valid) process.exit(1);
    return;
  }

  if (command === 'verify') {
    const url = typeof flags.url === 'string' ? flags.url : undefined;
    const targetPath =
      typeof flags.path === 'string'
        ? path.resolve(flags.path)
        : positionals[0] && !/^https?:\/\//i.test(positionals[0])
        ? path.resolve(positionals[0])
        : process.cwd();
    const effectiveUrl =
      url || (positionals[0] && /^https?:\/\//i.test(positionals[0]) ? positionals[0] : undefined);
    const verifyReport = await verifyLiveTarget({
      url: effectiveUrl,
      projectPath: targetPath,
      checkCloud: flags.cloud === true,
      rlsSandbox: flags['rls-sandbox'] === true,
    });
    if (flags.json === true) {
      console.log(JSON.stringify(verifyReport, null, 2));
    } else {
      console.log(`=== ScrDev v${verifyReport.version} — LIVE DAST & CLOUD VERIFIER ===`);
      if (verifyReport.targetUrl) console.log(`Target : ${verifyReport.targetUrl}`);
      console.log(`Status : ${verifyReport.overallStatus.toUpperCase()} | Score: ${verifyReport.overallScore}/100`);
      for (const c of verifyReport.checks) {
        console.log(`- [${c.level.toUpperCase()}] ${c.title}: ${c.detail}`);
      }
      console.log(`\nCreated by ${verifyReport.author} (${verifyReport.license}) | ${verifyReport.repository}`);
    }
    if (verifyReport.overallStatus === 'failed' || (flags.strict === true && verifyReport.overallStatus !== 'passed')) {
      process.exit(1);
    }
    return;
  }

  if (command === 'detect') {
    const targetPath = path.resolve(
      positionals[0] || (typeof flags.path === 'string' ? flags.path : process.cwd())
    );
    const stack = detectProjectStack(targetPath);
    if (flags.json === true) {
      console.log(JSON.stringify(stack, null, 2));
    } else {
      console.log(`ScrDev v${SCRDEV_VERSION} — Stack Detection`);
      console.log(`Project   : ${targetPath}`);
      console.log(`Stack     : ${formatStackSummary(stack)}`);
      console.log(`Freshness : ${formatStackFreshnessSummary(stack)}`);
      if (stack.languages.length > 0) console.log(`Langs     : ${stack.languages.join(', ')}`);
      if (stack.productionTarget) console.log(`Prod      : ${stack.productionTarget}`);
      if (stack.freshness && stack.freshness.items.length > 0) {
        console.log('\nStatus Pembaruan Stack / SDK:');
        for (const item of stack.freshness.items) {
          const badge = item.severity === 'warning' ? '[OUTDATED/EOL]' : '[INFO]';
          console.log(`  - ${badge} ${item.name} (${item.currentVersion}) -> Rekomendasi: ${item.recommended}`);
        }
      }
    }
    return;
  }

  // Default: scan
  const targetPath = positionals[0] || (typeof flags.path === 'string' ? flags.path : process.cwd());
  const rawPillar = typeof flags.pillar === 'string' ? flags.pillar : '';
  const pillars = rawPillar
    .split(',')
    .map((p) => normalizePillarId(p))
    .filter((p): p is SecurityPillarId => p !== null);

  const saveBaseline = typeof flags['save-baseline'] === 'string' ? flags['save-baseline'] : undefined;
  const baselineFile = typeof flags.baseline === 'string' ? flags.baseline : undefined;
  const ignoreFile = typeof flags['ignore-file'] === 'string' ? flags['ignore-file'] : undefined;

  const report = await runSecurityAudit(targetPath, {
    pillars: pillars.length > 0 ? pillars : undefined,
    skipDeps: flags['skip-deps'] === true,
    skipGitFetch: flags['skip-git-fetch'] === true,
    skipGitHistory: flags['skip-git-history'] === true,
    historyDepth: typeof flags['history-depth'] === 'string' ? parseInt(flags['history-depth'], 10) : undefined,
    ignoreFile,
    // Do not filter against baseline if --save-baseline is generating a fresh snapshot
    baselineFile: saveBaseline ? undefined : baselineFile,
    allowWildcardIgnore: flags['allow-wildcard-ignore'] === true,
    noIgnore: flags['no-ignore'] === true,
    strictCi: flags['strict-ci'] === true,
    baseRef: typeof flags['base-ref'] === 'string' ? flags['base-ref'] : undefined,
  });

  if (saveBaseline) {
    const baseOut = path.resolve(saveBaseline);
    fs.mkdirSync(path.dirname(baseOut), { recursive: true });
    const baseData = buildBaselineFromReport(report);
    fs.writeFileSync(baseOut, JSON.stringify(baseData, null, 2), 'utf-8');
    console.error(`[ScrDev] Baseline (${baseData.entries.length} temuan) disimpan ke: ${baseOut}`);
  }

  if (typeof flags.out === 'string') {
    const outPath = path.resolve(flags.out);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, JSON.stringify(report, null, 2), 'utf-8');
  }

  if (typeof flags.sarif === 'string') {
    const sarifPath = path.resolve(flags.sarif);
    fs.mkdirSync(path.dirname(sarifPath), { recursive: true });
    fs.writeFileSync(sarifPath, formatSarifReport(report), 'utf-8');
  }

  if (typeof flags.md === 'string') {
    const mdPath = path.resolve(flags.md);
    fs.mkdirSync(path.dirname(mdPath), { recursive: true });
    fs.writeFileSync(mdPath, formatMarkdownReport(report), 'utf-8');
  }

  let printedOutput = '';
  if (flags.sarif === true) {
    printedOutput = formatSarifReport(report);
  } else if (flags.json === true) {
    printedOutput = JSON.stringify(report, null, 2);
  } else if (flags.prompt === true) {
    const aiProfile = typeof flags['ai-profile'] === 'string' ? normalizeAiProfile(flags['ai-profile']) : undefined;
    const batchSize =
      typeof flags['batch-size'] === 'string'
        ? clampBatchSize(parseInt(flags['batch-size'].replace(/^\//, ''), 10))
        : undefined;
    const tokenBudget =
      typeof flags['token-budget'] === 'string' || typeof flags['token-budget'] === 'number'
        ? parseTokenBudget(flags['token-budget'])
        : undefined;
    const customPromptsDir =
      typeof flags['prompts-dir'] === 'string' ? path.resolve(flags['prompts-dir']) : null;
    const promptsDirAbs = customPromptsDir || path.join(report.projectPath, 'scrdev-prompts');
    const promptsDirRel = path.relative(report.projectPath, promptsDirAbs) || 'scrdev-prompts';
    const resumeReportPath = typeof flags.resume === 'string' ? path.resolve(flags.resume) : undefined;

    const plan = buildDeepAuditPromptPlan(report, {
      aiProfile,
      batchSize,
      tokenBudget,
      promptsDirRel,
      resumeReportPath,
    });

    if (plan.parts.length > 1 || customPromptsDir) {
      const written = writeDeepAuditPromptFiles(plan, promptsDirAbs);
      console.error(
        `[ScrDev] Deep-Audit terbagi menjadi ${plan.parts.length} part (/${plan.batchSize} file, budget ${Math.round(plan.tokenBudget / 1000)}k token). Tersimpan di: ${written.outDir}`
      );
    }

    printedOutput = plan.parts[0].promptText;
  } else {
    printedOutput = formatTerminalReport(report);
  }
  console.log(printedOutput);

  if (flags.copy === true) {
    const clipRes = copyToClipboard(stripAnsi(printedOutput));
    if (clipRes.ok) {
      console.error('[ScrDev] Output berhasil disalin ke clipboard.');
    } else {
      console.error(`[ScrDev Warning] Gagal menyalin ke clipboard: ${clipRes.error || 'unknown'}`);
    }
  }

  if (flags.strict === true && report.overallStatus !== 'passed') {
    process.exit(1);
  }
  if (flags['fail-on-critical'] === true && report.overallStatus === 'failed') {
    process.exit(1);
  }
  if (typeof flags['fail-on'] === 'string') {
    const thr = flags['fail-on'].trim().toLowerCase() as RuleSeverity;
    if (!['low', 'medium', 'high', 'critical'].includes(thr)) {
      console.error(`[ScrDev Error] Ambang --fail-on tidak valid: ${flags['fail-on']} (gunakan low|medium|high|critical)`);
      process.exit(1);
    }
    if (reportExceedsSeverityThreshold(report, thr)) {
      process.exit(1);
    }
  }
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  console.error(`[ScrDev Error] ${message}`);
  process.exit(1);
});
