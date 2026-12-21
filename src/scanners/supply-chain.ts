// Copyright 2026 chusni12 — https://github.com/chusni12/SecureDev
// SPDX-License-Identifier: Apache-2.0

import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import type { SecurityFinding } from '../types.js';
import {
  SCRDEV_AUTHOR,
  SCRDEV_REPO_URL,
  SCRDEV_VERSION,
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
 * Scans bounded recent git commit history (`git log -n 80 -p`) for secret tokens
 * that were later deleted from HEAD (requiring credential rotation & history scrub).
 */
export async function scanGitHistorySecrets(targetDir: string): Promise<SecurityFinding[]> {
  if (!fs.existsSync(path.join(targetDir, '.git'))) return [];

  let stdout = '';
  try {
    const res = await execFileAsync(
      'git',
      [
        'log',
        '-n',
        '80',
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
  } catch {
    return [];
  }

  if (!stdout) return [];

  const findings: SecurityFinding[] = [];
  const seenKinds = new Set<string>();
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
    // Skip regex source pattern definitions
    if (/regex\s*:|\/.*\\b.*\//.test(added)) continue;

    for (const pat of GIT_HISTORY_SECRET_PATTERNS) {
      if (seenKinds.has(pat.id)) continue;
      if (pat.regex.test(added)) {
        seenKinds.add(pat.id);
        findings.push({
          id: `git-history-secret-${pat.id}`,
          category: 'api-secrets',
          provider: 'git-history',
          cwe: 'CWE-312',
          level: 'warning',
          title: `[Git History] Jejak Kredensial '${pat.label}' Terdeteksi di Commit Lama (${currentCommit})`,
          detail: `Riwayat commit Git (${currentCommit}, berkas \`${currentFile || 'unknown'}\`) pernah mencatat pola kredensial sensitif (${pat.label}). Menghapusnya di commit terbaru tidak menghilangkan nilainya dari riwayat Git publik.`,
          file: currentFile || '.git',
          remediation: 'Segera rotasi kredensial terkait di dashboard penyedia dan bersihkan riwayat Git dengan `git filter-repo` jika diperlukan.',
        });
      }
    }
  }

  return findings;
}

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
    const relFile = path.relative(targetDir, fullPath);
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

    // 2. Shell command injection via ${{ github.event.* }} inside run: (skip safe env: bindings)
    const runInjectMatch = content
      .split(/\r?\n/)
      .find((line) => /^\s*(?:-\s*)?run\s*:/.test(line) && /\$\{\{\s*github\.event\.(?:issue|pull_request|comment|head_commit|discussion)\.[^}]+\}\}/.test(line)) ||
      (() => {
        const blockMatch = /\brun\s*:\s*\|[\r\n]+([\s\S]*?)(?=\n\s*(?:-\s|[a-zA-Z0-9_-]+\s*:|$))/.exec(content);
        if (!blockMatch) return undefined;
        const inner = /\$\{\{\s*github\.event\.(?:issue|pull_request|comment|head_commit|discussion)\.[^}]+\}\}/.exec(blockMatch[1]);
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
        detail: `${relFile} menyisipkan ekspresi \`${runInjectMatch.trim()}\` langsung ke blok \`run:\` workflow. Nilai judul/komentar PR dapat mengeksekusi perintah shell arbitrer.`,
        file: relFile,
        remediation: 'Masukkan nilai `github.event.*` ke blok `env:` terlebih dahulu, lalu baca sebagai `"$ENV_VAR"` di `run:`.',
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

    // 4. Third-party Actions not pinned to immutable 40-char commit SHA
    const unpinnedUse = /uses:\s*(?!actions\/|github\/)([a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+)@(?!([0-9a-f]{40})\b)([^\s#]+)/.exec(
      content
    );
    if (unpinnedUse) {
      findings.push({
        id: `ci-unpinned-action-sha-${entry.name}`,
        category: 'build-integrity',
        provider: 'github-actions',
        cwe: 'CWE-829',
        level: 'info',
        title: `[CI/CD] Action Pihak Ketiga '${unpinnedUse[1]}@${unpinnedUse[3]}' Belum Di-Pin ke Commit SHA`,
        detail: `${relFile} mengacu pada tag mutable (\`@${unpinnedUse[3]}\`). Untuk standar kepatuhan NIST SSDF / instansi, pin third-party actions ke 40-char full commit SHA.`,
        file: relFile,
        remediation: `Pin \`uses: ${unpinnedUse[1]}@<40-char-commit-sha> # ${unpinnedUse[3]}\`.`,
      });
    }
  }

  return findings;
}

/** Checks root package.json install lifecycle hooks for suspicious download/exec payloads. */
export function scanPackageLifecycleScripts(targetDir: string): SecurityFinding[] {
  const pkgPath = path.join(targetDir, 'package.json');
  const raw = readFileSafe(pkgPath);
  if (!raw) return [];
  try {
    const pkg = JSON.parse(raw) as { scripts?: Record<string, string> };
    const scripts = pkg.scripts || {};
    const findings: SecurityFinding[] = [];
    for (const hook of ['preinstall', 'install', 'postinstall']) {
      const cmd = scripts[hook];
      if (!cmd) continue;
      if (/(?:curl\s+.*\|\s*(?:sh|bash)|wget\s+.*\|\s*(?:sh|bash)|powershell\s+-enc|eval\s*\(\s*Buffer\.from)/i.test(cmd)) {
        findings.push({
          id: `supply-chain-suspicious-${hook}`,
          category: 'build-integrity',
          provider: 'supply-chain',
          cwe: 'CWE-506',
          level: 'critical',
          title: `[Supply Chain] Lifecycle Script '${hook}' Mencurigakan di package.json`,
          detail: `Script \`${hook}\` mengeksekusi download-and-exec atau payload ter-encode (\`${cmd.slice(0, 100)}\`).`,
          file: 'package.json',
          remediation: 'Periksa & hapus perintah download/eval jarak jauh dari lifecycle script instalasi.',
        });
      }
    }
    return findings;
  } catch {
    return [];
  }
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

/** Generates a standard CycloneDX v1.5 JSON SBOM from package.json & lockfiles. */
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

  // Enrich resolved exact versions from package-lock.json when available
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

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    serialNumber: `urn:uuid:${Date.now().toString(16)}-scrdev-${components.length}`,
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
