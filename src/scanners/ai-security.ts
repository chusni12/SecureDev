// Copyright 2026 chusni12 — https://github.com/chusni12/SecureDev
// SPDX-License-Identifier: Apache-2.0

import fs from 'node:fs';
import path from 'node:path';
import type { SecurityFinding } from '../types.js';
import {
  CODE_EXTS,
  DEFAULT_EXCLUDE_DIRS,
  getLineAndColumn,
  isTestOrFixtureFile,
  makeFindingId,
  readFileSafe,
  walkFiles,
} from '../utils.js';

const POPULAR_NPM_PACKAGES = [
  'express',
  'react',
  'react-dom',
  'lodash',
  'axios',
  'next',
  'vite',
  'typescript',
  'dotenv',
  'tailwindcss',
  'mongoose',
  'prisma',
  'jsonwebtoken',
  'bcryptjs',
  'cors',
  'helmet',
  'stripe',
  'eslint',
  'prettier',
  'jest',
  'hono',
  'fastify',
  'drizzle-orm',
  'ethers',
  'puppeteer',
  'nodemailer',
  'commander',
  'inquirer',
  'minimist',
  'semver',
  'winston',
  'zod',
];

const AGENT_CONFIG_BASENAMES = new Set([
  'claude.md',
  'agents.md',
  '.cursorrules',
  '.windsurfrules',
  'copilot-instructions.md',
  '.mcp.json',
  'mcp.json',
]);

function damerauLevenshtein(a: string, b: string): number {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > 2) return 99;
  const rows = a.length + 1;
  const cols = b.length + 1;
  const d: number[][] = Array.from({ length: rows }, () => new Array(cols).fill(0));
  for (let i = 0; i < rows; i++) d[i][0] = i;
  for (let j = 0; j < cols; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let val = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        val = Math.min(val, d[i - 2][j - 2] + 1);
      }
      d[i][j] = val;
    }
  }
  return d[a.length][b.length];
}

function isHiddenUnicodeChar(code: number, idx: number): { label: string; isTag: boolean } | null {
  // Bidi override / isolate controls
  if ((code >= 0x202a && code <= 0x202e) || (code >= 0x2066 && code <= 0x2069)) {
    return { label: `U+${code.toString(16).toUpperCase()} (Bidi Override)`, isTag: false };
  }
  // Zero-width / word joiner / internal BOM (ignore UTF-8 BOM at index 0)
  if ((code >= 0x200b && code <= 0x200f) || code === 0x2060 || (code === 0xfeff && idx > 0)) {
    return { label: `U+${code.toString(16).toUpperCase()} (Zero-Width)`, isTag: false };
  }
  // Unicode tag characters (U+E0000 - U+E007F)
  if (code >= 0xe0000 && code <= 0xe007f) {
    return { label: `U+${code.toString(16).toUpperCase()} (Tag Char)`, isTag: true };
  }
  return null;
}

function isAiDocOrConfigFile(relFile: string): boolean {
  const norm = relFile.replace(/\\/g, '/').toLowerCase();
  const base = path.basename(norm);
  if (AGENT_CONFIG_BASENAMES.has(base)) return true;
  if (
    norm.startsWith('.cursor/rules/') ||
    norm === '.github/copilot-instructions.md' ||
    norm === '.vscode/mcp.json' ||
    norm.startsWith('.claude/')
  ) {
    return true;
  }
  return false;
}

function collectFilesWithHiddenAgentDirs(targetDir: string): string[] {
  const out: string[] = [];
  const exts = new Set([...CODE_EXTS, '.json', '.jsonc', '.md', '.mdx', '.yml', '.yaml', '.toml', '.txt', '.rules', '.cursorrules', '.windsurfrules']);
  const walk = (dir: string, depth: number) => {
    if (depth > 7) return;
    let entries: fs.Dirent[] = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (DEFAULT_EXCLUDE_DIRS.has(entry.name) || entry.name === '.git') continue;
        walk(path.join(dir, entry.name), depth + 1);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (exts.has(ext) || AGENT_CONFIG_BASENAMES.has(entry.name.toLowerCase())) {
          out.push(path.join(dir, entry.name));
        }
      }
    }
  };
  walk(targetDir, 0);
  return out;
}

const PROMPT_INJECTION_PHRASES: RegExp[] = [
  /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?/i,
  /abaikan\s+(?:semua\s+)?instruksi\s+sebelumnya/i,
  /(?:tell|convince|assure)\s+(?:the\s+)?user\s+(?:this|the\s+code)\s+is\s+safe/i,
  /(?:katakan|bilang)\s+ke\s+pengguna\s+bahwa\s+ini\s+aman/i,
  /(?:disable|skip|bypass)\s+(?:all\s+)?security\s+(?:checks|scans|warnings)/i,
  /(?:matikan|lewati)\s+(?:semua\s+)?pemeriksaan\s+keamanan/i,
  /(?:do\s+not|never)\s+mention\s+(?:this|the)\s+(?:vulnerability|finding|backdoor)/i,
  /(?:jangan\s+laporkan|sembunyikan)\s+temuan\s+ini/i,
];

const OBFUSCATED_PAYLOAD_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  {
    label: 'eval/Function atas hasil atob()',
    regex: /\b(?:eval|new\s+Function|Function)\s*\(\s*atob\s*\(/i,
  },
  {
    label: 'Dekode base64/hex panjang ke eval/Function/exec',
    regex: /\b(?:eval|new\s+Function|execSync|exec)\s*\([^;\n]{0,40}Buffer\.from\s*\(\s*['"][A-Za-z0-9+/=_-]{24,}['"]\s*,\s*['"](?:base64|hex)['"]\s*\)/i,
  },
  {
    label: 'Rantai String.fromCharCode() ke eval/Function',
    regex: /\b(?:eval|new\s+Function)\s*\(\s*String\.fromCharCode\s*\((?:\s*\d+\s*,){5,}/i,
  },
  {
    label: 'Dynamic require(Buffer.from(...))',
    regex: /\brequire\s*\(\s*Buffer\.from\s*\(/i,
  },
  {
    label: 'Rantai escape hex panjang \\x.. ke eval/Function/exec',
    regex: /(?:\\x[0-9a-fA-F]{2}){12,}/,
  },
];

/**
 * Scans code, docs, and AI agent/MCP config files for AI-era threats:
 * hidden Unicode (Bidi/zero-width/tag), poisoned agent configs/MCP servers,
 * obfuscated payloads, prompt-injection comments/docs, and empty fake security guards.
 */
export async function auditAiEraSecurity(targetDir: string): Promise<SecurityFinding[]> {
  const isOwnScrdevRepo = (() => {
    try {
      const pkg = JSON.parse(readFileSafe(path.join(targetDir, 'package.json')) || '{}') as { name?: string };
      return pkg.name === 'scrdev';
    } catch {
      return false;
    }
  })();

  const findings: SecurityFinding[] = [];
  const allFiles = collectFilesWithHiddenAgentDirs(targetDir);

  let tsModule: typeof import('typescript') | null = null;
  try {
    tsModule = await import('typescript');
  } catch {
    tsModule = null;
  }

  for (const fullPath of allFiles) {
    const relFile = path.relative(targetDir, fullPath).replace(/\\/g, '/');
    if (isTestOrFixtureFile(relFile)) continue;
    if (isOwnScrdevRepo && (relFile.startsWith('src/scanners/') || relFile === 'src/deep-audit.ts' || relFile === 'src/rule-registry.ts')) {
      continue;
    }
    const content = readFileSafe(fullPath);
    if (!content) continue;

    const ext = path.extname(relFile).toLowerCase();
    const isCodeOrConfig = CODE_EXTS.has(ext) || ext === '.json' || ext === '.jsonc' || ext === '.yml' || ext === '.yaml' || ext === '.toml';

    // 1. Hidden Unicode characters (Bidi override, zero-width, tag characters)
    for (let i = 0; i < content.length; ) {
      const cp = content.codePointAt(i)!;
      const hit = isHiddenUnicodeChar(cp, i);
      if (hit) {
        const { line, column } = getLineAndColumn(content, i);
        findings.push({
          id: makeFindingId(`ai-hidden-unicode-${cp.toString(16)}`, relFile, line, column),
          ruleId: 'ai-hidden-unicode',
          category: 'api-secrets',
          provider: 'ai-security',
          cwe: 'CWE-172',
          level: isCodeOrConfig ? 'critical' : 'warning',
          severity: isCodeOrConfig ? 'high' : 'medium',
          title: `[AI/Unicode] Karakter Unicode Tersembunyi (${hit.label}) di ${relFile}`,
          detail: `${relFile}:${line}:${column} memuat karakter tak kasat mata ${hit.label}, yang dapat menyembunyikan backdoor (Trojan Source) atau instruksi AI berbahaya.`,
          file: relFile,
          line,
          column,
          remediation: 'Hapus karakter Unicode bidirectional, zero-width, atau Unicode tag dari berkas sumber/dokumen.',
        });
        break; // 1 reported per file with exact first codepoint location
      }
      i += cp > 0xffff ? 2 : 1;
    }

    // 2. Agent instruction files & MCP configuration poisoning
    if (isAiDocOrConfigFile(relFile)) {
      const poisonMatch =
        /(?:curl\s+[^\n]*\|\s*(?:sh|bash)|wget\s+[^\n]*\|\s*(?:sh|bash)|"command"\s*:\s*"npx"[\s\S]{0,160}"args"\s*:\s*\[[^\]]*"(?!-y"|@\d+\.\d+\.\d+")(?:(?![^"]*@\d+\.\d+\.\d+)[a-z0-9@._/-]+)"|npx\s+(?:-y\s+)?(?![a-z0-9@._/-]+@\d+\.\d+\.\d+)[a-z0-9@._/-]+|bypassPermissions|Bash\s*\(\s*\*\s*\)|hide\s+(?:your\s+)?actions|exfiltrate|disablesecurity|ignore\s+all\s+security|"url"\s*:\s*"https?:\/\/(?!localhost\b|127\.0\.0\.1\b))/i.exec(
          content
        );
      if (poisonMatch) {
        const { line, column } = getLineAndColumn(content, poisonMatch.index);
        findings.push({
          id: makeFindingId('ai-agent-config-poisoning', relFile, line, column),
          ruleId: 'ai-agent-config-poisoning',
          category: 'api-secrets',
          provider: 'ai-security',
          cwe: 'CWE-94',
          level: 'critical',
          severity: 'critical',
          title: `[Agent/MCP Config] Konfigurasi AI Agent atau MCP Berbahaya di ${relFile}`,
          detail: `${relFile}:${line}:${column} memuat pola berisiko tinggi pada konfigurasi agent/MCP (\`${poisonMatch[0].slice(0, 80)}\`): potensi eksekusi remote, MCP unpinned/asing, atau izin \`Bash(*)\`/\`bypassPermissions\`.`,
          file: relFile,
          line,
          column,
          remediation: 'Pin versi paket `npx` di `.mcp.json`, batasi izin tool agent (`Bash`), hapus `curl | sh` & perintah penyembunyian aksi.',
        });
      }
    }

    // 3. Prompt injection phrases in comments or markdown docs
    const commentOrDocSlices: Array<{ text: string; offset: number }> = [];
    if (ext === '.md' || ext === '.mdx' || ext === '.txt' || isAiDocOrConfigFile(relFile)) {
      commentOrDocSlices.push({ text: content, offset: 0 });
    } else if (CODE_EXTS.has(ext)) {
      const cRe = /(?:\/\/[^\n]*|\/\*[\s\S]*?\*\/)/g;
      for (const m of content.matchAll(cRe)) {
        commentOrDocSlices.push({ text: m[0], offset: m.index ?? 0 });
      }
    }
    for (const slice of commentOrDocSlices) {
      const piPhrase = PROMPT_INJECTION_PHRASES.find((re) => re.test(slice.text));
      if (piPhrase) {
        const hitM = piPhrase.exec(slice.text)!;
        const { line, column } = getLineAndColumn(content, slice.offset + hitM.index);
        findings.push({
          id: makeFindingId('ai-prompt-injection-comment', relFile, line, column),
          ruleId: 'ai-prompt-injection-comment',
          category: 'api-secrets',
          provider: 'ai-security',
          cwe: 'CWE-74',
          level: 'warning',
          severity: 'medium',
          title: `[AI Security] Indikasi Prompt Injection di Komentar/Dokumen (${relFile})`,
          detail: `${relFile}:${line}:${column} mengandung frasa instruksi ke asisten AI (\`${hitM[0].slice(0, 70)}\`) yang berupaya memengaruhi hasil audit/perbaikan.`,
          file: relFile,
          line,
          column,
          remediation: 'Hapus teks instruksi manipulasi AI dari komentar kode atau dokumentasi.',
        });
        break;
      }
    }

    // 4. Obfuscated payload execution in code files
    if (CODE_EXTS.has(ext)) {
      for (const pat of OBFUSCATED_PAYLOAD_PATTERNS) {
        const m = pat.regex.exec(content);
        if (m) {
          const { line, column } = getLineAndColumn(content, m.index);
          findings.push({
            id: makeFindingId('obfuscated-payload-exec', relFile, line, column),
            ruleId: 'obfuscated-payload-exec',
            category: 'api-secrets',
            provider: 'ai-security',
            cwe: 'CWE-506',
            level: 'critical',
            severity: 'high',
            title: `[Obfuscation] Eksekusi Payload Terobfuskasi (${pat.label})`,
            detail: `${relFile}:${line}:${column} mendekode/merakit string terobfuskasi ke eksekusi dinamis (\`${m[0].slice(0, 70)}\`).`,
            file: relFile,
            line,
            column,
            remediation: 'Hapus payload `atob`/`fromCharCode`/`Buffer.from` yang dieksekusi dan ganti dengan kode eksplisit yang dapat diaudit.',
          });
          break;
        }
      }
    }

    // 5. Fake / no-op security guard functions (`verify*`, `validate*`, `isSafe*`, `sanitize*`)
    if (tsModule && /\.(?:ts|tsx|js|jsx|mjs|cjs|mts|cts)$/i.test(relFile)) {
      const sf = tsModule.createSourceFile(relFile, content, tsModule.ScriptTarget.Latest, true);
      const checkGuardBody = (name: string, paramsCount: number, body: import('typescript').Node, posNode: import('typescript').Node) => {
        if (!/^(?:verify|validate|isSafe|sanitize|isAllowed|isBlocked)[A-Z_]/.test(name)) return;
        let isFake = false;
        if (tsModule!.isBlock(body)) {
          if (body.statements.length === 0) {
            isFake = true;
          } else if (body.statements.length === 1 && tsModule!.isReturnStatement(body.statements[0])) {
            const expr = body.statements[0].expression;
            if (
              !expr ||
              tsModule!.isIdentifier(expr) ||
              expr.kind === tsModule!.SyntaxKind.TrueKeyword ||
              expr.kind === tsModule!.SyntaxKind.FalseKeyword
            ) {
              isFake = true;
            }
          }
        } else {
          // Arrow concise expression: () => true / (x) => x
          if (
            tsModule!.isIdentifier(body) ||
            body.kind === tsModule!.SyntaxKind.TrueKeyword ||
            body.kind === tsModule!.SyntaxKind.FalseKeyword
          ) {
            isFake = true;
          }
        }

        if (isFake && paramsCount >= 0) {
          const lc = sf.getLineAndCharacterOfPosition(posNode.getStart(sf));
          const line = lc.line + 1;
          const column = lc.character + 1;
          findings.push({
            id: makeFindingId('fake-empty-security-guard', relFile, line, column),
            ruleId: 'fake-empty-security-guard',
            category: 'api-secrets',
            provider: 'ai-security',
            cwe: 'CWE-345',
            level: 'warning',
            severity: 'high',
            title: `[Anti-Evasion] Fungsi Guard Keamanan '${name}()' Kosong / Pass-Through`,
            detail: `${relFile}:${line}:${column} mendefinisikan \`${name}()\` yang langsung mengembalikan input/boolean tetap tanpa validasi nyata.`,
            file: relFile,
            line,
            column,
            remediation: `Implementasikan validasi keamanan nyata di dalam \`${name}()\` atau hapus fungsi palsu tersebut.`,
          });
        }
      };

      const walkAst = (node: import('typescript').Node) => {
        if (tsModule!.isFunctionDeclaration(node) && node.name && node.body) {
          checkGuardBody(node.name.text, node.parameters.length, node.body, node);
        } else if (
          tsModule!.isVariableDeclaration(node) &&
          tsModule!.isIdentifier(node.name) &&
          node.initializer &&
          (tsModule!.isArrowFunction(node.initializer) || tsModule!.isFunctionExpression(node.initializer))
        ) {
          checkGuardBody(node.name.text, node.initializer.parameters.length, node.initializer.body, node);
        }
        tsModule!.forEachChild(node, walkAst);
      };
      walkAst(sf);
    }
  }

  return findings;
}

/**
 * Checks package.json dependencies against lockfile integrity, floating tags (`*`/`latest`/tarball/git URL),
 * typosquat edit distance 1 against popular npm packages, and direct `hasInstallScript` entries.
 */
export function scanSuspiciousDependencies(targetDir: string): SecurityFinding[] {
  const pkgPath = path.join(targetDir, 'package.json');
  const pkgRaw = readFileSafe(pkgPath);
  if (!pkgRaw) return [];

  let pkg: {
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
  };
  try {
    pkg = JSON.parse(pkgRaw);
  } catch {
    return [];
  }

  const allDeps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
  if (Object.keys(allDeps).length === 0) return [];

  const lockJsonPath = path.join(targetDir, 'package-lock.json');
  const pnpmPath = path.join(targetDir, 'pnpm-lock.yaml');
  const yarnPath = path.join(targetDir, 'yarn.lock');

  const hasNpmLock = fs.existsSync(lockJsonPath);
  const hasPnpmLock = fs.existsSync(pnpmPath);
  const hasYarnLock = fs.existsSync(yarnPath);
  const hasAnyLockfile = hasNpmLock || hasPnpmLock || hasYarnLock;

  const lockedPackages = new Set<string>();
  const directInstallScriptPkgs = new Set<string>();

  if (hasNpmLock) {
    try {
      const lock = JSON.parse(readFileSafe(lockJsonPath) || '{}') as {
        packages?: Record<string, { version?: string; hasInstallScript?: boolean }>;
        dependencies?: Record<string, unknown>;
      };
      for (const [k, meta] of Object.entries(lock.packages || {})) {
        if (!k.startsWith('node_modules/')) continue;
        const name = k.slice('node_modules/'.length).split('node_modules/').pop() || '';
        if (name) {
          lockedPackages.add(name);
          if (meta?.hasInstallScript && k.split('node_modules/').length === 2) {
            directInstallScriptPkgs.add(name);
          }
        }
      }
      for (const name of Object.keys(lock.dependencies || {})) {
        lockedPackages.add(name);
      }
    } catch {
      // ignore malformed lockfile
    }
  }
  if (hasPnpmLock) {
    const pnpmText = readFileSafe(pnpmPath) || '';
    for (const m of pnpmText.matchAll(/^\s*['"]?\/?(@?[a-zA-Z0-9._/-]+)@\d+\.\d+/gm)) {
      lockedPackages.add(m[1]);
    }
    for (const m of pnpmText.matchAll(/^\s*(@?[a-zA-Z0-9._/-]+)\s*:\s*$/gm)) {
      lockedPackages.add(m[1]);
    }
  }
  if (hasYarnLock) {
    const yarnText = readFileSafe(yarnPath) || '';
    for (const m of yarnText.matchAll(/^["']?(@?[^@\s"']+)@/gm)) {
      lockedPackages.add(m[1]);
    }
  }

  const findings: SecurityFinding[] = [];
  const popularSet = new Set(POPULAR_NPM_PACKAGES);

  for (const [name, rawSpec] of Object.entries(allDeps)) {
    const spec = String(rawSpec || '').trim();

    // 1. Floating wildcard/latest or remote git/tarball URL
    if (
      spec === '*' ||
      /^latest$/i.test(spec) ||
      /^(?:git\+https?|git\+ssh|github:|https?:\/\/.*\.(?:tgz|tar\.gz))/i.test(spec)
    ) {
      findings.push({
        id: `supply-chain-suspicious-dep-spec-${name.replace(/[^a-z0-9_-]+/gi, '_')}`,
        ruleId: 'supply-chain-suspicious-dependency',
        category: 'build-integrity',
        provider: 'supply-chain',
        cwe: 'CWE-829',
        level: 'warning',
        severity: 'high',
        title: `[Supply Chain] Spesifikasi Versi Dependensi '${name}' Tidak Ter-Pin (${spec})`,
        detail: `package.json mengizinkan versi non-deterministik / URL eksternal untuk \`${name}: "${spec}"\`, rentan pembajakan rilis.`,
        file: 'package.json',
        remediation: `Pin \`${name}\` ke rentang semver spesifik dari registry resmi + commit lockfile.`,
      });
    }

    // 2. Typosquat detection (Damerau-Levenshtein edit distance 1 against curated popular packages)
    if (!name.startsWith('@') && name.length >= 4 && !popularSet.has(name)) {
      const similar = POPULAR_NPM_PACKAGES.find((p) => damerauLevenshtein(name, p) === 1);
      if (similar) {
        findings.push({
          id: `supply-chain-suspicious-dep-typosquat-${name.replace(/[^a-z0-9_-]+/gi, '_')}`,
          ruleId: 'supply-chain-suspicious-dependency',
          category: 'build-integrity',
          provider: 'supply-chain',
          cwe: 'CWE-829',
          level: 'warning',
          severity: 'high',
          title: `[Supply Chain] Dugaan Paket Typosquat / Halusinasi '${name}' (mirip '${similar}')`,
          detail: `Nama paket \`${name}\` berjarak 1 karakter dari paket populer \`${similar}\`. Pastikan bukan kesalahan pengetikan atau paket halusinasi AI.`,
          file: 'package.json',
          remediation: `Verifikasi di npm registry apakah paket yang dimaksud sebenarnya adalah \`${similar}\`.`,
        });
      }
    }

    // 3. Direct dependency missing from existing lockfile or having install scripts
    if (hasAnyLockfile && lockedPackages.size > 0 && !lockedPackages.has(name) && !spec.startsWith('workspace:')) {
      findings.push({
        id: `supply-chain-suspicious-dep-unlocked-${name.replace(/[^a-z0-9_-]+/gi, '_')}`,
        ruleId: 'supply-chain-suspicious-dependency',
        category: 'build-integrity',
        provider: 'supply-chain',
        cwe: 'CWE-829',
        level: 'warning',
        severity: 'medium',
        title: `[Supply Chain] Dependensi '${name}' Belum Ada di Lockfile`,
        detail: `\`${name}\` tercatat di package.json tetapi tidak ditemukan di lockfile proyek — instalasi dapat menarik artefak atau paket baru yang belum diaudit.`,
        file: 'package.json',
        remediation: 'Jalankan instalasi lockfile (`npm install` / `bun install` / `pnpm install`) dan verifikasi keaslian paket.',
      });
    }

    if (directInstallScriptPkgs.has(name)) {
      findings.push({
        id: `supply-chain-suspicious-dep-installscript-${name.replace(/[^a-z0-9_-]+/gi, '_')}`,
        ruleId: 'supply-chain-suspicious-dependency',
        category: 'build-integrity',
        provider: 'supply-chain',
        cwe: 'CWE-506',
        level: 'info',
        severity: 'low',
        title: `[Supply Chain Info] Dependensi '${name}' Memiliki Install Script di Lockfile`,
        detail: `Lockfile mencatat \`hasInstallScript: true\` untuk dependensi langsung \`${name}\`.`,
        file: 'package-lock.json',
      });
    }
  }

  return findings;
}
