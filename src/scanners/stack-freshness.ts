import fs from 'node:fs';
import path from 'node:path';
import { exec } from 'node:child_process';
import { promisify } from 'node:util';
import type {
  SecurityFinding,
  StackFreshnessItem,
  StackFreshnessReport,
  StackProfile,
} from '../types.js';
import { DEFAULT_EXCLUDE_DIRS, readFileSafe, walkFiles } from '../utils.js';

const execAsync = promisify(exec);

interface DeprecatedPackageRule {
  pkg: string;
  replacement: string;
  reason: string;
  severity: 'warning' | 'info';
}

const DEPRECATED_PACKAGES: DeprecatedPackageRule[] = [
  {
    pkg: '@google/generative-ai',
    replacement: '@google/genai',
    reason: 'SDK Gemini lama (@google/generative-ai) sudah deprecated oleh Google dan tidak menerima fitur/keamanan baru.',
    severity: 'warning',
  },
  {
    pkg: 'aws-sdk',
    replacement: '@aws-sdk/client-* (v3)',
    reason: 'AWS SDK for JavaScript v2 telah mencapai End-of-Support (EOL).',
    severity: 'warning',
  },
  {
    pkg: 'request',
    replacement: 'native fetch() atau undici',
    reason: 'Paket request sudah lama deprecated dan tidak dipelihara.',
    severity: 'warning',
  },
  {
    pkg: 'request-promise',
    replacement: 'native fetch() atau undici',
    reason: 'Paket request-promise bergantung pada request yang sudah deprecated.',
    severity: 'warning',
  },
  {
    pkg: 'tslint',
    replacement: 'eslint + typescript-eslint',
    reason: 'TSLint sudah deprecated sejak lama.',
    severity: 'warning',
  },
  {
    pkg: 'node-sass',
    replacement: 'sass (Dart Sass)',
    reason: 'node-sass sudah deprecated dan sering gagal build pada Node modern.',
    severity: 'warning',
  },
  {
    pkg: 'moment',
    replacement: 'date-fns atau dayjs',
    reason: 'Moment.js berstatus legacy maintenance-only.',
    severity: 'info',
  },
];

const DEPRECATED_PREFIX_RULES: Array<{ prefix: string; replacement: string; reason: string }> = [
  {
    prefix: '@supabase/auth-helpers-',
    replacement: '@supabase/ssr',
    reason: 'Paket @supabase/auth-helpers-* sudah deprecated oleh Supabase.',
  },
];

interface MinVersionRule {
  pkg: string;
  minMajor: number;
  minMinor?: number;
  label: string;
  recommended: string;
}

const MIN_CORE_STACK_VERSIONS: MinVersionRule[] = [
  { pkg: 'react', minMajor: 18, label: 'React', recommended: 'React 19.x (atau minimal 18.x LTS)' },
  { pkg: 'next', minMajor: 14, label: 'Next.js', recommended: 'Next.js 15/16 (minimal 14.x aktif)' },
  { pkg: 'vue', minMajor: 3, label: 'Vue', recommended: 'Vue 3.x (Vue 2 sudah EOL)' },
  { pkg: 'nuxt', minMajor: 3, label: 'Nuxt', recommended: 'Nuxt 3/4 (Nuxt 2 sudah EOL)' },
  { pkg: 'svelte', minMajor: 4, label: 'Svelte', recommended: 'Svelte 5.x' },
  { pkg: 'vite', minMajor: 5, label: 'Vite', recommended: 'Vite 6/7/8 (versi <5 sudah EOL)' },
  { pkg: 'typescript', minMajor: 5, label: 'TypeScript', recommended: 'TypeScript 5.8+' },
  { pkg: 'tailwindcss', minMajor: 3, label: 'Tailwind CSS', recommended: 'Tailwind CSS 4.x (minimal 3.x)' },
  { pkg: 'express', minMajor: 4, label: 'Express', recommended: 'Express 4.21+ atau 5.x' },
  { pkg: '@supabase/supabase-js', minMajor: 2, label: 'Supabase JS SDK', recommended: '@supabase/supabase-js v2 terbaru' },
  { pkg: 'firebase', minMajor: 10, label: 'Firebase Web SDK', recommended: 'Firebase v11/v12' },
  { pkg: 'firebase-admin', minMajor: 11, label: 'Firebase Admin SDK', recommended: 'firebase-admin v12/v13' },
  { pkg: 'mongoose', minMajor: 7, label: 'Mongoose', recommended: 'Mongoose 8.x' },
  { pkg: 'prisma', minMajor: 5, label: 'Prisma CLI', recommended: 'Prisma 6.x' },
  { pkg: '@prisma/client', minMajor: 5, label: 'Prisma Client', recommended: '@prisma/client 6.x' },
  { pkg: 'drizzle-orm', minMajor: 0, minMinor: 30, label: 'Drizzle ORM', recommended: 'drizzle-orm >= 0.38' },
  { pkg: 'zod', minMajor: 3, label: 'Zod', recommended: 'Zod 3.24+ / 4.x' },
  { pkg: 'axios', minMajor: 1, minMinor: 6, label: 'Axios', recommended: 'Axios >= 1.7 (memperbaiki beberapa CVE CSRF/SSRF)' },
  { pkg: 'jsonwebtoken', minMajor: 9, label: 'jsonwebtoken', recommended: 'jsonwebtoken >= 9.0 (fix CVE verifikasi kunci)' },
  { pkg: 'dompurify', minMajor: 3, label: 'DOMPurify', recommended: 'DOMPurify 3.x terbaru (anti-mXSS)' },
  { pkg: 'ethers', minMajor: 6, label: 'ethers.js', recommended: 'ethers v6.x' },
  { pkg: 'stripe', minMajor: 14, label: 'Stripe SDK', recommended: 'Stripe SDK terbaru' },
];

export interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string | null;
}

export function parseLooseSemver(rawSpec: string): ParsedSemver | null {
  if (!rawSpec || typeof rawSpec !== 'string') return null;
  const spec = rawSpec.trim();
  if (
    spec === '*' ||
    spec === 'latest' ||
    spec.startsWith('workspace:') ||
    spec.startsWith('file:') ||
    spec.startsWith('link:') ||
    spec.startsWith('git') ||
    spec.startsWith('http')
  ) {
    return null;
  }
  const match = spec.match(/(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?/);
  if (!match) return null;
  return {
    major: parseInt(match[1], 10),
    minor: match[2] ? parseInt(match[2], 10) : 0,
    patch: match[3] ? parseInt(match[3], 10) : 0,
    prerelease: match[4] || null,
  };
}

function isBelowMinVersion(parsed: ParsedSemver, minMajor: number, minMinor = 0): boolean {
  if (parsed.major < minMajor) return true;
  if (parsed.major === minMajor && parsed.minor < minMinor) return true;
  return false;
}

export function inspectStackFreshnessOffline(targetDir: string): StackFreshnessReport {
  const items: StackFreshnessItem[] = [];

  // 1. Inspect package.json dependencies, devDependencies & engines.node
  const pkgPath = path.join(targetDir, 'package.json');
  if (fs.existsSync(pkgPath)) {
    const raw = readFileSafe(pkgPath);
    if (raw) {
      try {
        const pkg = JSON.parse(raw) as {
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
          engines?: { node?: string };
        };
        const allDeps: Array<[string, string, boolean]> = [
          ...Object.entries(pkg.dependencies || {}).map(([k, v]) => [k, v, false] as [string, string, boolean]),
          ...Object.entries(pkg.devDependencies || {}).map(([k, v]) => [k, v, true] as [string, string, boolean]),
        ];

        const seenPkgs = new Set<string>();
        for (const [name, spec] of allDeps) {
          if (seenPkgs.has(name)) continue;
          seenPkgs.add(name);

          // 1A. Deprecated package check
          const depRule = DEPRECATED_PACKAGES.find((r) => r.pkg === name);
          if (depRule) {
            items.push({
              id: `freshness-deprecated-${name.replace(/[^a-z0-9]+/gi, '-')}`,
              kind: 'deprecated',
              severity: depRule.severity,
              name,
              currentVersion: spec,
              recommended: depRule.replacement,
              detail: `${depRule.reason} Terpasang: \`${name}@${spec}\`.`,
              file: 'package.json',
            });
          }

          for (const pref of DEPRECATED_PREFIX_RULES) {
            if (name.startsWith(pref.prefix)) {
              items.push({
                id: `freshness-deprecated-${name.replace(/[^a-z0-9]+/gi, '-')}`,
                kind: 'deprecated',
                severity: 'warning',
                name,
                currentVersion: spec,
                recommended: pref.replacement,
                detail: `${pref.reason} Terpasang: \`${name}@${spec}\`.`,
                file: 'package.json',
              });
            }
          }

          // 1B. EOL / Severely Outdated Core Stack Major check
          const parsed = parseLooseSemver(spec);
          if (parsed) {
            const minRule = MIN_CORE_STACK_VERSIONS.find((r) => r.pkg === name);
            if (minRule && isBelowMinVersion(parsed, minRule.minMajor, minRule.minMinor || 0)) {
              items.push({
                id: `freshness-eol-${name.replace(/[^a-z0-9]+/gi, '-')}`,
                kind: 'eol',
                severity: 'warning',
                name: minRule.label,
                currentVersion: spec,
                recommended: minRule.recommended,
                detail: `${minRule.label} (${name}@${spec}) berada di bawah versi aman/aktif minimum (${minRule.minMajor}.${minRule.minMinor || 0}.x).`,
                file: 'package.json',
              });
            }

            // 1C. Prerelease (-beta/-alpha/-rc) check
            if (parsed.prerelease && /(?:alpha|beta|rc|canary|experimental)/i.test(parsed.prerelease)) {
              items.push({
                id: `freshness-prerelease-${name.replace(/[^a-z0-9]+/gi, '-')}`,
                kind: 'prerelease',
                severity: 'info',
                name,
                currentVersion: spec,
                recommended: 'Gunakan rilis stabil terbaru sebelum produksi',
                detail: `Dependensi \`${name}@${spec}\` menggunakan versi pra-rilis (${parsed.prerelease}) yang berisiko breaking change di produksi.`,
                file: 'package.json',
              });
            }
          }
        }

        // 1D. engines.node EOL check
        const nodeEngine = pkg.engines?.node;
        if (nodeEngine) {
          const parsedNode = parseLooseSemver(nodeEngine);
          if (parsedNode && parsedNode.major > 0 && parsedNode.major < 20) {
            items.push({
              id: 'freshness-eol-node-engine',
              kind: 'eol',
              severity: 'warning',
              name: 'Node.js Runtime (engines.node)',
              currentVersion: nodeEngine,
              recommended: 'Node.js >= 20 LTS / 22 LTS',
              detail: `\`engines.node: "${nodeEngine}"\` menargetkan Node.js yang sudah End-of-Life (tidak mendapat patch keamanan).`,
              file: 'package.json',
            });
          }
        }
      } catch {
        // ignore invalid JSON
      }
    }
  }

  // 2. Check .nvmrc for EOL Node version
  const nvmrcPath = path.join(targetDir, '.nvmrc');
  if (fs.existsSync(nvmrcPath)) {
    const rawNvm = (readFileSafe(nvmrcPath) || '').trim();
    const parsedNvm = parseLooseSemver(rawNvm);
    if (parsedNvm && parsedNvm.major > 0 && parsedNvm.major < 20) {
      items.push({
        id: 'freshness-eol-nvmrc',
        kind: 'eol',
        severity: 'warning',
        name: 'Node.js (.nvmrc)',
        currentVersion: rawNvm,
        recommended: '22 (LTS)',
        detail: `.nvmrc menargetkan Node.js v${parsedNvm.major} yang sudah EOL.`,
        file: '.nvmrc',
      });
    }
  }

  // 3. Inspect Supabase / Deno Edge Functions for legacy pinned URLs
  const functionsDir = path.join(targetDir, 'supabase', 'functions');
  if (fs.existsSync(functionsDir)) {
    const fnFiles = walkFiles(functionsDir, new Set(['.ts', '.tsx', '.js', '.mjs']), DEFAULT_EXCLUDE_DIRS);
    const legacyDenoStdFiles: string[] = [];
    const legacyXhrFiles: string[] = [];
    const oldSupabaseEsmFiles: Array<{ file: string; ver: string }> = [];

    for (const f of fnFiles) {
      const content = readFileSafe(f);
      if (!content) continue;
      const rel = path.relative(targetDir, f);

      if (/https?:\/\/deno\.land\/std@0\.1\d\d\./i.test(content)) {
        legacyDenoStdFiles.push(rel);
      }
      if (/https?:\/\/deno\.land\/x\/xhr@0\./i.test(content)) {
        legacyXhrFiles.push(rel);
      }
      const oldSbMatch = content.match(/https?:\/\/esm\.sh\/@supabase\/supabase-js@(2\.(?:[0-4]?\d)\.\d+)/i);
      if (oldSbMatch) {
        oldSupabaseEsmFiles.push({ file: rel, ver: oldSbMatch[1] });
      }
    }

    if (legacyDenoStdFiles.length > 0) {
      const sample = legacyDenoStdFiles.slice(0, 3).join(', ');
      items.push({
        id: 'freshness-deno-std-legacy',
        kind: 'legacy-runtime',
        severity: 'warning',
        name: 'Deno std@0.1xx (Edge Functions)',
        currentVersion: `std@0.1xx (${legacyDenoStdFiles.length} file)`,
        recommended: 'Built-in Deno.serve() & jsr:@std/*',
        detail: `${legacyDenoStdFiles.length} Supabase Edge Function masih memakai \`deno.land/std@0.1xx\` lawas (contoh: ${sample}).`,
        file: legacyDenoStdFiles[0],
      });
    }

    if (oldSupabaseEsmFiles.length > 0) {
      const sample = oldSupabaseEsmFiles
        .slice(0, 3)
        .map((x) => `${x.file} (@${x.ver})`)
        .join(', ');
      items.push({
        id: 'freshness-deno-supabase-js-outdated',
        kind: 'outdated',
        severity: 'warning',
        name: '@supabase/supabase-js (Edge Functions)',
        currentVersion: `v${oldSupabaseEsmFiles[0].ver} (${oldSupabaseEsmFiles.length} file)`,
        recommended: 'npm:@supabase/supabase-js@2 (atau @2 terbaru)',
        detail: `${oldSupabaseEsmFiles.length} Edge Function mengunci \`@supabase/supabase-js\` versi lama 2.0–2.49 (contoh: ${sample}).`,
        file: oldSupabaseEsmFiles[0].file,
      });
    }

    if (legacyXhrFiles.length > 0) {
      items.push({
        id: 'freshness-deno-xhr-polyfill',
        kind: 'deprecated',
        severity: 'info',
        name: 'deno.land/x/xhr@0.1.0',
        currentVersion: `0.1.0 (${legacyXhrFiles.length} file)`,
        recommended: 'Hapus polyfill XHR (Deno modern sudah native fetch)',
        detail: `${legacyXhrFiles.length} Edge Function masih mengimpor polyfill lawas \`deno.land/x/xhr@0.1.0\`.`,
        file: legacyXhrFiles[0],
      });
    }
  }

  // 4. Inspect Dockerfiles & docker-compose for EOL base images
  const dockerCandidates = walkFiles(targetDir, new Set(['.yml', '.yaml', '']), DEFAULT_EXCLUDE_DIRS).filter((f) => {
    const base = path.basename(f).toLowerCase();
    return base === 'dockerfile' || base.startsWith('dockerfile.') || base.startsWith('docker-compose');
  });

  const seenDockerFlags = new Set<string>();
  for (const df of dockerCandidates) {
    const content = readFileSafe(df);
    if (!content) continue;
    const rel = path.relative(targetDir, df);

    const imageRules: Array<{ regex: RegExp; label: string; minMajor: number; minMinor?: number; rec: string }> = [
      { regex: /\b(?:FROM|image:)\s+['"]?node:(\d+)(?:\.(\d+))?/gi, label: 'Docker Node.js', minMajor: 20, rec: 'node:22-alpine (LTS)' },
      { regex: /\b(?:FROM|image:)\s+['"]?postgres:(\d+)(?:\.(\d+))?/gi, label: 'Docker PostgreSQL', minMajor: 14, rec: 'postgres:16-alpine / 17-alpine' },
      { regex: /\b(?:FROM|image:)\s+['"]?python:(\d+)\.(\d+)/gi, label: 'Docker Python', minMajor: 3, minMinor: 10, rec: 'python:3.12-slim' },
      { regex: /\b(?:FROM|image:)\s+['"]?mongo:(\d+)(?:\.(\d+))?/gi, label: 'Docker MongoDB', minMajor: 6, rec: 'mongo:7 / mongo:8' },
      { regex: /\b(?:FROM|image:)\s+['"]?redis:(\d+)(?:\.(\d+))?/gi, label: 'Docker Redis', minMajor: 7, rec: 'redis:7-alpine' },
    ];

    for (const rule of imageRules) {
      let m: RegExpExecArray | null;
      while ((m = rule.regex.exec(content)) !== null) {
        const maj = parseInt(m[1], 10);
        const min = m[2] ? parseInt(m[2], 10) : 0;
        if (maj < rule.minMajor || (maj === rule.minMajor && min < (rule.minMinor || 0))) {
          const dedupKey = `${rule.label}:${maj}.${min}:${rel}`;
          if (seenDockerFlags.has(dedupKey)) continue;
          seenDockerFlags.add(dedupKey);
          items.push({
            id: `freshness-docker-eol-${rule.label.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${maj}`,
            kind: 'eol',
            severity: 'warning',
            name: rule.label,
            currentVersion: `${maj}${m[2] ? `.${m[2]}` : ''}`,
            recommended: rule.rec,
            detail: `${rel} memakai base image ${rule.label} versi ${maj}${m[2] ? `.${m[2]}` : ''} yang sudah EOL/usang.`,
            file: rel,
          });
        }
      }
    }
  }

  const warningCount = items.filter((i) => i.severity === 'warning').length;
  const infoCount = items.filter((i) => i.severity === 'info').length;
  const status: StackFreshnessReport['status'] =
    warningCount > 0 ? 'outdated' : infoCount > 0 ? 'review' : 'up-to-date';

  return {
    status,
    warningCount,
    infoCount,
    items,
  };
}

export interface LiveOutdatedPackage {
  name: string;
  current: string;
  wanted: string;
  latest: string;
  majorBehind: number;
  isDevDependency: boolean;
}

const HIGH_PRIORITY_SECURITY_PKGS = new Set([
  'react',
  'next',
  'vite',
  'express',
  'fastify',
  'hono',
  '@supabase/supabase-js',
  'firebase',
  'firebase-admin',
  'mongoose',
  'prisma',
  '@prisma/client',
  'drizzle-orm',
  'axios',
  'jsonwebtoken',
  'dompurify',
  'zod',
  'ethers',
  'stripe',
]);

export async function checkLiveOutdatedDependencies(
  targetDir: string,
  stack: StackProfile
): Promise<LiveOutdatedPackage[]> {
  const pkgPath = path.join(targetDir, 'package.json');
  if (!fs.existsSync(pkgPath)) return [];
  if (!fs.existsSync(path.join(targetDir, 'node_modules'))) return [];

  const prodDeps = new Set<string>();
  try {
    const pkgJson = JSON.parse(readFileSafe(pkgPath) || '{}') as { dependencies?: Record<string, string> };
    for (const k of Object.keys(pkgJson.dependencies || {})) prodDeps.add(k);
  } catch {
    // ignore
  }

  let cmd = 'npm outdated --json';
  if (stack.packageManager === 'pnpm') {
    cmd = 'pnpm outdated --format json';
  }

  try {
    const { stdout } = await execAsync(cmd, {
      cwd: targetDir,
      timeout: 15000,
    }).catch((err: unknown) => {
      // `npm outdated` exits 1 whenever outdated packages exist — stdout still contains valid JSON!
      const execErr = err as { stdout?: string };
      return { stdout: execErr.stdout || '' };
    });

    if (!stdout || !stdout.trim().startsWith('{')) return [];
    const parsed = JSON.parse(stdout) as Record<
      string,
      { current?: string; wanted?: string; latest?: string }
    >;

    const outdated: LiveOutdatedPackage[] = [];
    for (const [name, info] of Object.entries(parsed)) {
      if (!info?.current || !info?.latest) continue;
      const cur = parseLooseSemver(info.current);
      const lat = parseLooseSemver(info.latest);
      if (!cur || !lat) continue;
      const majorBehind = Math.max(0, lat.major - cur.major);
      if (majorBehind >= 1) {
        outdated.push({
          name,
          current: info.current,
          wanted: info.wanted || info.current,
          latest: info.latest,
          majorBehind,
          isDevDependency: !prodDeps.has(name),
        });
      }
    }

    outdated.sort((a, b) => b.majorBehind - a.majorBehind || a.name.localeCompare(b.name));
    return outdated;
  } catch {
    return [];
  }
}

export function buildStackFreshnessFindings(
  offline: StackFreshnessReport,
  liveOutdated: LiveOutdatedPackage[] = []
): { findings: SecurityFinding[]; warningCount: number } {
  const findings: SecurityFinding[] = [];
  let warningCount = 0;

  for (const item of offline.items) {
    if (item.severity === 'warning') warningCount++;
    findings.push({
      id: item.id,
      category: 'vulnerable-dependencies',
      provider: 'stack-freshness',
      cwe: 'CWE-1104',
      level: item.severity,
      title: `[Stack Freshness] ${item.name} (${item.currentVersion}) — ${
        item.kind === 'deprecated'
          ? 'Deprecated'
          : item.kind === 'eol'
          ? 'End-of-Life / Usang'
          : item.kind === 'legacy-runtime'
          ? 'Runtime Lawas'
          : item.kind === 'prerelease'
          ? 'Pra-Rilis (Beta/RC)'
          : 'Tertinggal'
      }`,
      detail: item.detail,
      file: item.file,
      remediation: `Migrasi atau perbarui ke ${item.recommended}.`,
    });
  }

  if (liveOutdated.length > 0) {
    const coreLagging = liveOutdated.filter(
      (p) => !p.isDevDependency && HIGH_PRIORITY_SECURITY_PKGS.has(p.name) && p.majorBehind >= 2
    );

    if (coreLagging.length > 0) {
      warningCount++;
      const list = coreLagging
        .slice(0, 6)
        .map((p) => `${p.name} (${p.current} → ${p.latest})`)
        .join(', ');
      findings.push({
        id: 'freshness-live-core-major-lag',
        category: 'vulnerable-dependencies',
        provider: 'stack-freshness',
        cwe: 'CWE-1104',
        level: 'warning',
        title: `[Stack Freshness] ${coreLagging.length} Paket Inti Tertinggal >= 2 Versi Major`,
        detail: `Paket inti berikut jauh tertinggal dari rilis stabil terbaru: ${list}.`,
        file: 'package.json',
        remediation: 'Rencanakan upgrade bertahap ke rilis major aktif agar tetap menerima patch keamanan.',
      });
    }

    const summaryList = liveOutdated
      .slice(0, 8)
      .map((p) => `${p.name}: ${p.current} → ${p.latest}`)
      .join(', ');
    findings.push({
      id: 'freshness-live-outdated-summary',
      category: 'vulnerable-dependencies',
      provider: 'stack-freshness',
      level: 'info',
      title: `[Stack Freshness] ${liveOutdated.length} Paket Memiliki Rilis Major Lebih Baru`,
      detail: `Daftar paket dengan major update tersedia: ${summaryList}${liveOutdated.length > 8 ? ` (+${liveOutdated.length - 8} lainnya)` : ''}.`,
      file: 'package.json',
      remediation: 'Jalankan pengecekan upgrade rutin (`npm outdated` / `bun outdated`) dan uji regresi sebelum memperbarui major version.',
    });
  }

  return { findings, warningCount };
}
