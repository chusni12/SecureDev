// Copyright 2026 chusni12 — https://github.com/chusni12/SecureDev
// SPDX-License-Identifier: Apache-2.0

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import type { SecurityFinding } from '../types.js';
import {
  SCRDEV_AUTHOR,
  SCRDEV_REPO_URL,
  SCRDEV_VERSION,
  makeFindingId,
  readFileSafe,
} from '../utils.js';

const execFileAsync = promisify(execFile);

const GIT_HISTORY_SECRET_PATTERNS: Array<{
  id: string;
  label: string;
  regex: RegExp;
}> = [
  {
    id: 'private-key',
    label: 'Private Key PEM',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/,
  },
  {
    id: 'aws-access-key',
    label: 'AWS Access Key ID',
    regex: /\bAKIA[0-9A-Z]{16}\b/,
  },
  {
    id: 'stripe-live-key',
    label: 'Stripe Live Secret Key',
    regex: /\bsk_live_[0-9a-zA-Z]{16,}\b/,
  },
  {
    id: 'github-pat',
    label: 'GitHub Personal Access Token',
    regex: /\b(?:ghp|gho|ghu|ghs)_[0-9a-zA-Z]{20,}\b/,
  },
  {
    id: 'slack-token',
    label: 'Slack API Token',
    regex: /\bxox[baprs]-[0-9a-zA-Z-]{12,}\b/,
  },
  {
    id: 'google-api-key',
    label: 'Google / Gemini API Key',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/,
  },
  {
    id: 'db-uri-secret',
    label: 'Database URI dengan Password',
    regex:
      /\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|rediss?):\/\/[^:\s'"`]+:[^@\s'"`]{8,}@(?!localhost\b|127\.0\.0\.1\b|postgres\b|host\.docker\.internal\b)[a-zA-Z0-9.-]+/i,
  },
];

const PLACEHOLDER_VALUE_REGEX =
  /(?:example|placeholder|changeme|your[-_]|dummy|test[-_]?key|localhost|127\.0\.0\.1|user:pass|username:password|redacted)/i;

/**
 * Scans bounded recent git commit history (`git log -n <depth> -p`) for secret tokens.
 * Counts occurrences per secret category and emits an informational note if truncated by timeout/buffer.
 */
export async function scanGitHistorySecrets(
  targetDir: string,
  options: { historyDepth?: number } = {}
): Promise<SecurityFinding[]> {
  if (!fs.existsSync(path.join(targetDir, '.git'))) return [];

  const depth = Math.max(10, Math.min(2000, Number(options.historyDepth) || 80));
  let stdout = '';
  let truncated = false;
  try {
    const res = await execFileAsync(
      'git',
      [
        'log',
        '-n',
        String(depth),
        '-p',
        '--no-color',
        '--',
        '.',
        ':!test',
        ':!__tests__',
        ':!*.test.*',
        ':!*.spec.*',
        ':!src/scanners',
        ':!scrdev-prompts',
        ':!dist',
      ],
      { cwd: targetDir, timeout: 5000, maxBuffer: 6 * 1024 * 1024 }
    );
    stdout = res.stdout || '';
  } catch (err: unknown) {
    const e = err as { stdout?: string; killed?: boolean; code?: string; message?: string };
    stdout = e?.stdout || '';
    truncated = Boolean(e?.killed || /maxBuffer|ETIMEDOUT/i.test(String(e?.code || e?.message || '')));
    if (!stdout && !truncated) return [];
  }

  const findings: SecurityFinding[] = [];
  if (truncated) {
    findings.push({
      id: 'git-history-incomplete',
      category: 'api-secrets',
      provider: 'git-history',
      level: 'info',
      title: '[Git History] Pemindaian Riwayat Commit Terpotong (Timeout / Batas Buffer)',
      detail: `Pemeriksaan \`git log -n ${depth}\` melebihi batas waktu/buffer 6MB sehingga sebagian commit lama tidak terpindai penuh. Naikkan \`--history-depth\` bila perlu.`,
      file: '.git',
    });
  }

  if (!stdout) return findings;

  const groupedHits = new Map<
    string,
    { label: string; count: number; firstCommit: string; firstFile: string }
  >();
  let currentCommit = '';
  let currentFile = '';

  for (const line of stdout.split(/\r?\n/)) {
    if (line.startsWith('commit ')) {
      currentCommit = line.slice(7, 15).trim();
      continue;
    }
    if (line.startsWith('+++ b/')) {
      currentFile = line.slice(6).trim();
      continue;
    }
    if (!line.startsWith('+') || line.startsWith('+++')) continue;
    const added = line.slice(1);
    if (!added || added.length > 500 || PLACEHOLDER_VALUE_REGEX.test(added)) continue;
    if (/regex\s*:|\/.*\\b.*\//.test(added)) continue;

    for (const pat of GIT_HISTORY_SECRET_PATTERNS) {
      if (pat.regex.test(added)) {
        const existing = groupedHits.get(pat.id);
        if (existing) {
          existing.count++;
        } else {
          groupedHits.set(pat.id, {
            label: pat.label,
            count: 1,
            firstCommit: currentCommit,
            firstFile: currentFile || '.git',
          });
        }
      }
    }
  }

  for (const [patId, hit] of groupedHits.entries()) {
    findings.push({
      id: `git-history-secret-${patId}`,
      category: 'api-secrets',
      provider: 'git-history',
      cwe: 'CWE-312',
      level: 'warning',
      title: `[Git History] Jejak Kredensial '${hit.label}' Terdeteksi (${hit.count}x, commit ${hit.firstCommit})`,
      detail: `Riwayat ${depth} commit Git (${hit.firstCommit}, berkas \`${hit.firstFile}\`) mencatat ${hit.count} kemunculan pola ${hit.label}. Menghapusnya di commit terbaru tidak menghilangkan nilainya dari riwayat Git.`,
      file: hit.firstFile,
      remediation: 'Segera rotasi kredensial terkait di dashboard penyedia dan bersihkan riwayat Git dengan `git filter-repo` jika diperlukan.',
    });
  }

  return findings;
}

const CI_UNTRUSTED_EXPR_REGEX =
  /\$\{\{\s*(?:github\.head_ref|github\.event\.(?:issue|pull_request|comment|head_commit|discussion|workflow_run|[a-zA-Z0-9_]+\.(?:title|body|head\.ref))[^}]*)\s*\}\}/;

/** Audits `.github/workflows/*.yml` CI/CD pipelines for script injection & excessive permissions. */
export function scanCiCdWorkflows(targetDir: string): SecurityFinding[] {
  const wfDir = path.join(targetDir, '.github', 'workflows');
  if (!fs.existsSync(wfDir)) return [];

  const findings: SecurityFinding[] = [];
  let entries: fs.Dirent[] = [];
  try {
    entries = fs.readdirSync(wfDir, { withFileTypes: true });
  } catch {
    return [];
  }

  for (const entry of entries) {
    if (!entry.isFile() || !/\.(?:ya?ml)$/i.test(entry.name)) continue;
    const fullPath = path.join(wfDir, entry.name);
    const relFile = path.relative(targetDir, fullPath).replace(/\\/g, '/');
    const content = readFileSafe(fullPath);
    if (!content) continue;

    // 1. Dangerous pull_request_target + PR head checkout
    if (/\bpull_request_target\b/.test(content) && /github\.event\.pull_request\.head/.test(content)) {
      findings.push({
        id: `ci-pr-target-pwn-${entry.name}`,
        category: 'build-integrity',
        provider: 'github-actions',
        cwe: 'CWE-94',
        level: 'critical',
        title: `[CI/CD] Workflow '${entry.name}' Rentan Pwn Request (pull_request_target + PR Head Checkout)`,
        detail: `${relFile} menjalankan \`pull_request_target\` dengan checkout kode PR eksternal, memungkinkan penyerang mengeksekusi kode & mencuri repository secrets.`,
        file: relFile,
        remediation: 'Gunakan trigger `pull_request` biasa untuk kode eksternal, atau isolasi tanpa akses secret.',
      });
    }

    // 2. Shell command injection via ${{ github.event.* }} or ${{ github.head_ref }} inside run: (skip safe env: bindings)
    const runInjectMatch =
      content
        .split(/\r?\n/)
        .find((line) => /^\s*(?:-\s*)?run\s*:/.test(line) && CI_UNTRUSTED_EXPR_REGEX.test(line)) ||
      (() => {
        const blockMatch = /\brun\s*:\s*\|[\r\n]+([\s\S]*?)(?=\n\s*(?:-\s|[a-zA-Z0-9_-]+\s*:|$))/.exec(content);
        if (!blockMatch) return undefined;
        const inner = CI_UNTRUSTED_EXPR_REGEX.exec(blockMatch[1]);
        return inner ? inner[0] : undefined;
      })();
    if (runInjectMatch) {
      findings.push({
        id: `ci-script-injection-${entry.name}`,
        category: 'build-integrity',
        provider: 'github-actions',
        cwe: 'CWE-78',
        level: 'critical',
        title: `[CI/CD] Potensi GitHub Actions Script Injection di '${entry.name}'`,
        detail: `${relFile} menyisipkan ekspresi \`${runInjectMatch.trim()}\` langsung ke blok \`run:\` workflow. Nilai judul/komentar/ref PR dapat mengeksekusi perintah shell arbitrer.`,
        file: relFile,
        remediation: 'Masukkan nilai `github.event.*`/`github.head_ref` ke blok `env:` terlebih dahulu, lalu baca sebagai `"$ENV_VAR"` di `run:`.',
      });
    }

    // 3. Over-privileged write-all token permissions
    if (/permissions\s*:\s*write-all\b/.test(content)) {
      findings.push({
        id: `ci-write-all-permissions-${entry.name}`,
        category: 'build-integrity',
        provider: 'github-actions',
        cwe: 'CWE-250',
        level: 'warning',
        title: `[CI/CD] Workflow '${entry.name}' Memakai 'permissions: write-all'`,
        detail: `${relFile} memberikan hak tulis penuh ke \`GITHUB_TOKEN\`, melanggar prinsip least-privilege.`,
        file: relFile,
        remediation: 'Setel `permissions: { contents: read }` di level atas dan buka scope tulis hanya pada job yang butuh.',
      });
    }

    // 4. All third-party Actions not pinned to immutable 40-char commit SHA
    const unpinnedRegex = /uses:\s*(?!actions\/|github\/)([a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+)@(?!([0-9a-f]{40})\b)([^\s#]+)/g;
    let actionIdx = 0;
    for (const m of content.matchAll(unpinnedRegex)) {
      actionIdx++;
      findings.push({
        id: `ci-unpinned-action-sha-${entry.name}-${actionIdx}`,
        category: 'build-integrity',
        provider: 'github-actions',
        cwe: 'CWE-829',
        level: 'info',
        title: `[CI/CD] Action Pihak Ketiga '${m[1]}@${m[3]}' Belum Di-Pin ke Commit SHA`,
        detail: `${relFile} mengacu pada tag mutable (\`${m[1]}@${m[3]}\`). Untuk standar kepatuhan NIST SSDF, pin third-party actions ke 40-char full commit SHA.`,
        file: relFile,
        remediation: `Pin \`uses: ${m[1]}@<40-char-commit-sha> # ${m[3]}\`.`,
      });
    }
  }

  return findings;
}

const SUSPICIOUS_LIFECYCLE_REGEX =
  /(?:curl\s+.*\|\s*(?:sh|bash)|wget\s+.*\|\s*(?:sh|bash)|powershell\s+-enc|eval\s*\(\s*(?:Buffer\.from|atob\s*\()|new\s+Function\s*\(\s*atob\s*\(|base64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash)|node\s+-e\s+.*Buffer\.from\s*\([^)]+,\s*['"]base64['"]|(?:curl|wget)\s+https?:\/\/\d{1,3}(?:\.\d{1,3}){3})/i;

/** Checks root + workspace package.json lifecycle hooks for suspicious download/exec payloads. */
export function scanPackageLifecycleScripts(targetDir: string): SecurityFinding[] {
  const pkgPaths: string[] = [];
  const rootPkg = path.join(targetDir, 'package.json');
  if (fs.existsSync(rootPkg)) pkgPaths.push(rootPkg);

  for (const wsBase of ['packages', 'apps']) {
    const wsDir = path.join(targetDir, wsBase);
    if (!fs.existsSync(wsDir)) continue;
    try {
      for (const entry of fs.readdirSync(wsDir, { withFileTypes: true })) {
        if (!entry.isDirectory()) continue;
        const candidate = path.join(wsDir, entry.name, 'package.json');
        if (fs.existsSync(candidate)) pkgPaths.push(candidate);
      }
    } catch {
      // ignore
    }
  }

  const findings: SecurityFinding[] = [];
  const hooks = ['preinstall', 'install', 'postinstall', 'prepare', 'prepublishOnly'];

  for (const pkgPath of pkgPaths) {
    const relPkg = path.relative(targetDir, pkgPath).replace(/\\/g, '/');
    const raw = readFileSafe(pkgPath);
    if (!raw) continue;
    try {
      const pkg = JSON.parse(raw) as { scripts?: Record<string, string> };
      const scripts = pkg.scripts || {};
      for (const hook of hooks) {
        const cmd = scripts[hook];
        if (!cmd) continue;
        if (SUSPICIOUS_LIFECYCLE_REGEX.test(cmd)) {
          findings.push({
            id:
              relPkg === 'package.json'
                ? `supply-chain-suspicious-${hook}`
                : makeFindingId(`supply-chain-suspicious-${hook}`, relPkg),
            ruleId: 'supply-chain-suspicious-script',
            category: 'build-integrity',
            provider: 'supply-chain',
            cwe: 'CWE-506',
            level: 'critical',
            title: `[Supply Chain] Lifecycle Script '${hook}' Mencurigakan di ${relPkg}`,
            detail: `Script \`${hook}\` pada ${relPkg} mengeksekusi download-and-exec atau payload terobfuskasi (\`${cmd.slice(0, 100)}\`).`,
            file: relPkg,
            remediation: 'Periksa & hapus perintah download/eval jarak jauh dari lifecycle script instalasi.',
          });
        }
      }
    } catch {
      // ignore malformed package.json
    }
  }

  return findings;
}

export interface CycloneDxComponent {
  type: 'library';
  name: string;
  version: string;
  purl: string;
  scope: 'required' | 'optional';
}

export interface CycloneDxSbom {
  bomFormat: 'CycloneDX';
  specVersion: '1.5';
  version: 1;
  serialNumber: string;
  metadata: {
    timestamp: string;
    tools: Array<{ vendor: string; name: string; version: string; website: string }>;
    component: { type: 'application'; name: string; version: string };
  };
  components: CycloneDxComponent[];
}

/** Generates a standard CycloneDX v1.5 JSON SBOM from package.json & lockfiles (npm, pnpm, yarn). */
export function generateCycloneDxSbom(rawProjectPath: string): CycloneDxSbom {
  const projectPath = path.resolve(rawProjectPath || process.cwd());
  const pkgRaw = readFileSafe(path.join(projectPath, 'package.json'));
  let appName = path.basename(projectPath);
  let appVersion = '0.0.0';
  const components: CycloneDxComponent[] = [];
  const seen = new Set<string>();

  const addComp = (name: string, version: string, scope: 'required' | 'optional' = 'required') => {
    const cleanVer = String(version || '').replace(/^[\^~>=<*\s]+/, '') || '0.0.0';
    const key = `${name}@${cleanVer}`;
    if (!name || seen.has(key)) return;
    seen.add(key);
    components.push({
      type: 'library',
      name,
      version: cleanVer,
      purl: `pkg:npm/${name.startsWith('@') ? name.replace('@', '%40') : name}@${cleanVer}`,
      scope,
    });
  };

  if (pkgRaw) {
    try {
      const pkg = JSON.parse(pkgRaw) as {
        name?: string;
        version?: string;
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };
      if (pkg.name) appName = pkg.name;
      if (pkg.version) appVersion = pkg.version;
      for (const [k, v] of Object.entries(pkg.dependencies || {})) addComp(k, v, 'required');
      for (const [k, v] of Object.entries(pkg.devDependencies || {})) addComp(k, v, 'optional');
    } catch {
      // ignore malformed package.json
    }
  }

  // Enrich from npm package-lock.json
  const lockRaw = readFileSafe(path.join(projectPath, 'package-lock.json'));
  if (lockRaw) {
    try {
      const lock = JSON.parse(lockRaw) as { packages?: Record<string, { version?: string }> };
      for (const [pkgKey, meta] of Object.entries(lock.packages || {})) {
        if (!pkgKey.startsWith('node_modules/') || !meta?.version) continue;
        const depName = pkgKey.slice('node_modules/'.length).split('node_modules/').pop() || '';
        if (depName) addComp(depName, meta.version, 'required');
      }
    } catch {
      // ignore
    }
  }

  // Enrich from pnpm-lock.yaml
  const pnpmRaw = readFileSafe(path.join(projectPath, 'pnpm-lock.yaml'));
  if (pnpmRaw) {
    const pnpmRe = /^\s{2,4}['"]?\/?(@?[a-zA-Z0-9._/-]+)@(\d+\.\d+\.\d+[^('":\s]*)['"]?\s*:/gm;
    for (const m of pnpmRaw.matchAll(pnpmRe)) {
      addComp(m[1], m[2], 'required');
    }
  }

  // Enrich from yarn.lock
  const yarnRaw = readFileSafe(path.join(projectPath, 'yarn.lock'));
  if (yarnRaw) {
    const yarnRe = /^["']?(@?[^@\s"']+)@[^:\r\n]+:\r?\n\s+version\s+"([^"]+)"/gm;
    for (const m of yarnRaw.matchAll(yarnRe)) {
      addComp(m[1], m[2], 'required');
    }
  }

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: [
        {
          vendor: SCRDEV_AUTHOR,
          name: 'ScrDev',
          version: SCRDEV_VERSION,
          website: SCRDEV_REPO_URL,
        },
      ],
      component: {
        type: 'application',
        name: appName,
        version: appVersion,
      },
    },
    components,
  };
}
