import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import type {
  SecurityFinding,
  SecurityGitSyncInfo,
  SecurityPillarResult,
  SecurityStatus,
  StackProfile,
} from '../types.js';
import {
  DEFAULT_EXCLUDE_DIRS,
  clampScore,
  getLineNumber,
  readFileSafe,
  walkFiles,
} from '../utils.js';
import { scanCiCdWorkflows, scanPackageLifecycleScripts } from './supply-chain.js';
import { scanSuspiciousDependencies } from './ai-security.js';

const execFileAsync = promisify(execFile);

const GIT_SHA_REGEX = /^[0-9a-f]{40,64}$/i;

function isSafeGitBranchName(branch: string): boolean {
  return (
    branch.length > 0 &&
    branch.length <= 255 &&
    !branch.startsWith('-') &&
    !/[\x00-\x1f\x7f\\]/.test(branch) &&
    !branch.includes('..')
  );
}

// ==============================================================================
// Sinkronisasi Git Remote Real-Time (Zero-Cache Remote Commit Inspector)
// ==============================================================================
export async function inspectGitRemoteSync(
  targetDir: string,
  skipFetch = false
): Promise<SecurityGitSyncInfo> {
  const checkedAt = new Date().toISOString();

  try {
    const { stdout: insideOut } = await execFileAsync(
      'git',
      ['rev-parse', '--is-inside-work-tree'],
      { cwd: targetDir, timeout: 3000 }
    );
    if (insideOut.trim() !== 'true') {
      return {
        isGit: false,
        syncStatus: 'not_git',
        ahead: 0,
        behind: 0,
        hasUncommittedChanges: false,
        checkedAt,
      };
    }
  } catch {
    return {
      isGit: false,
      syncStatus: 'not_git',
      ahead: 0,
      behind: 0,
      hasUncommittedChanges: false,
      checkedAt,
    };
  }

  let branch = 'HEAD';
  let localCommit = '';
  let hasUncommittedChanges = false;

  try {
    const [branchRes, headRes, statusRes] = await Promise.all([
      execFileAsync('git', ['rev-parse', '--abbrev-ref', 'HEAD'], { cwd: targetDir, timeout: 3000 }).catch(() => ({
        stdout: 'HEAD',
      })),
      execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: targetDir, timeout: 3000 }).catch(() => ({
        stdout: '',
      })),
      execFileAsync('git', ['status', '--porcelain'], { cwd: targetDir, timeout: 3000 }).catch(() => ({
        stdout: '',
      })),
    ]);
    branch = branchRes.stdout.trim() || 'HEAD';
    localCommit = headRes.stdout.trim();
    hasUncommittedChanges = statusRes.stdout.trim().length > 0;
  } catch {
    // ignore
  }

  let hasOrigin = false;
  try {
    const { stdout: remoteOut } = await execFileAsync(
      'git',
      ['config', '--get', 'remote.origin.url'],
      { cwd: targetDir, timeout: 3000 }
    );
    hasOrigin = remoteOut.trim().length > 0;
  } catch {
    hasOrigin = false;
  }

  if (!hasOrigin) {
    return {
      isGit: true,
      branch,
      localCommit: localCommit || undefined,
      remoteCommit: null,
      syncStatus: 'not_connected',
      ahead: 0,
      behind: 0,
      hasUncommittedChanges,
      checkedAt,
    };
  }

  let remoteCommit: string | null = null;
  let ahead = 0;
  let behind = 0;
  let syncStatus: SecurityGitSyncInfo['syncStatus'] = 'in_sync';

  try {
    if (!skipFetch) {
      await execFileAsync('git', ['fetch', 'origin', '--quiet'], { cwd: targetDir, timeout: 5000 }).catch(() => {});
    }

    let lsOut = '';
    if (!skipFetch) {
      if (branch !== 'HEAD' && isSafeGitBranchName(branch)) {
        const resBranch = await execFileAsync(
          'git',
          ['ls-remote', 'origin', `refs/heads/${branch}`],
          { cwd: targetDir, timeout: 5000 }
        ).catch(() => ({ stdout: '' }));
        lsOut = resBranch.stdout.trim();
      }
      if (!lsOut) {
        const resHead = await execFileAsync('git', ['ls-remote', 'origin', 'HEAD'], {
          cwd: targetDir,
          timeout: 5000,
        }).catch(() => ({ stdout: '' }));
        lsOut = resHead.stdout.trim();
      }
    } else if (branch !== 'HEAD' && isSafeGitBranchName(branch)) {
      const localRemoteRef = await execFileAsync(
        'git',
        ['rev-parse', '--verify', '-q', `refs/remotes/origin/${branch}`],
        { cwd: targetDir, timeout: 3000 }
      ).catch(() => ({ stdout: '' }));
      lsOut = localRemoteRef.stdout.trim();
    }

    if (lsOut) {
      const candidate = lsOut.split(/[\t\s]+/)[0]?.trim() || '';
      remoteCommit = GIT_SHA_REGEX.test(candidate) ? candidate : null;
    }

    if (!remoteCommit) {
      syncStatus = 'offline';
    } else if (localCommit && localCommit === remoteCommit) {
      syncStatus = 'in_sync';
    } else if (localCommit && GIT_SHA_REGEX.test(localCommit) && remoteCommit) {
      const [behindRes, aheadRes] = await Promise.all([
        execFileAsync('git', ['rev-list', '--count', `${localCommit}..${remoteCommit}`], {
          cwd: targetDir,
          timeout: 3000,
        }).catch(() => ({ stdout: '0' })),
        execFileAsync('git', ['rev-list', '--count', `${remoteCommit}..${localCommit}`], {
          cwd: targetDir,
          timeout: 3000,
        }).catch(() => ({ stdout: '0' })),
      ]);
      behind = parseInt(behindRes.stdout.trim(), 10) || 0;
      ahead = parseInt(aheadRes.stdout.trim(), 10) || 0;

      if (ahead === 0 && behind > 0) syncStatus = 'behind';
      else if (ahead > 0 && behind === 0) syncStatus = 'ahead';
      else if (ahead > 0 && behind > 0) syncStatus = 'diverged';
      else syncStatus = 'in_sync';
    }
  } catch {
    syncStatus = 'offline';
  }

  return {
    isGit: true,
    branch,
    localCommit: localCommit || undefined,
    remoteCommit,
    syncStatus,
    ahead,
    behind,
    hasUncommittedChanges,
    checkedAt,
  };
}

// ==============================================================================
// 4. Pilar: Integritas Build, Hygiene & Git Sync
// ==============================================================================
export async function auditBuildIntegrity(
  targetDir: string,
  stack: StackProfile,
  gitSync?: SecurityGitSyncInfo
): Promise<SecurityPillarResult> {
  const startTime = Date.now();
  const findings: SecurityFinding[] = [];
  let score = 100;
  let status: SecurityStatus = 'passed';

  // 1. package.json validation
  const pkgPath = path.join(targetDir, 'package.json');
  if (fs.existsSync(pkgPath)) {
    const pkgRaw = readFileSafe(pkgPath);
    try {
      const pkgJson = JSON.parse(pkgRaw || '{}') as { scripts?: Record<string, string> };
      const needsBuildScript =
        stack.languages.includes('TypeScript') ||
        stack.frameworks.some((f) =>
          ['vite', 'nextjs', 'nuxt', 'astro', 'sveltekit', 'remix', 'tanstack-start', 'nestjs'].includes(f)
        );

      if (pkgJson.scripts?.build) {
        findings.push({
          id: 'build-script-ok',
          category: 'build-integrity',
          provider: 'build',
          level: 'info',
          title: 'Script Kompilasi Divalidasi',
          detail: `Script build terdaftar: "${pkgJson.scripts.build}".`,
          file: 'package.json',
        });
      } else if (needsBuildScript) {
        findings.push({
          id: 'build-no-script',
          category: 'build-integrity',
          provider: 'build',
          level: 'warning',
          title: 'Script "build" Tidak Ditemukan di package.json',
          detail: 'Proyek TypeScript/framework web ini belum mendefinisikan script "build" di package.json.',
          file: 'package.json',
          remediation: 'Tambahkan script `"build"` pada package.json agar pipeline CI/CD dapat memverifikasi kompilasi.',
        });
        if (status === 'passed') status = 'warning';
        score -= 15;
      }
    } catch {
      findings.push({
        id: 'build-pkg-invalid',
        category: 'build-integrity',
        provider: 'build',
        level: 'critical',
        title: 'Format package.json Rusak',
        detail: 'Gagal mem-parse package.json sebagai JSON yang valid.',
        file: 'package.json',
      });
      status = 'failed';
      score = 20;
    }
  }

  // 2. TypeScript configuration (only when TS is used)
  const tsconfigPath = path.join(targetDir, 'tsconfig.json');
  if (fs.existsSync(tsconfigPath)) {
    findings.push({
      id: 'build-tsconfig-ok',
      category: 'build-integrity',
      provider: 'typescript',
      level: 'info',
      title: 'Konfigurasi TypeScript Terverifikasi',
      detail: 'tsconfig.json ditemukan untuk menjaga type-safety proyek.',
      file: 'tsconfig.json',
    });
  } else if (stack.languages.includes('TypeScript')) {
    findings.push({
      id: 'build-no-tsconfig',
      category: 'build-integrity',
      provider: 'typescript',
      level: 'warning',
      title: 'tsconfig.json Tidak Ditemukan',
      detail: 'Dependensi TypeScript terdeteksi tanpa berkas tsconfig.json.',
      remediation: 'Tambahkan tsconfig.json dengan opsi `"strict": true`.',
    });
    if (status === 'passed') status = 'warning';
    score -= 10;
  }

  // 3. .gitignore Security Hygiene Check
  const gitignorePath = path.join(targetDir, '.gitignore');
  const hasEnvFile = ['.env', '.env.local', '.env.production'].some((f) => fs.existsSync(path.join(targetDir, f)));
  const hasDevVars = fs.existsSync(path.join(targetDir, '.dev.vars'));
  if (gitSync?.isGit && (hasEnvFile || hasDevVars)) {
    const giContent = readFileSafe(gitignorePath) || '';
    const ignoresEnv = /^\s*\.env(?:\*|\.\*|(?:\.local)?)?\s*$/m.test(giContent);
    const ignoresDevVars = /^\s*\.dev\.vars\s*$/m.test(giContent);

    if (hasEnvFile && !ignoresEnv) {
      findings.push({
        id: 'build-gitignore-missing-env',
        category: 'build-integrity',
        provider: 'git',
        cwe: 'CWE-312',
        level: 'warning',
        title: 'Berkas .gitignore Belum Mengecualikan .env',
        detail: 'Proyek memiliki berkas .env* namun aturan pengecualian `.env` tidak ditemukan di .gitignore.',
        file: '.gitignore',
        remediation: 'Tambahkan `.env`, `.env.local`, dan `.env.*.local` ke berkas `.gitignore`.',
      });
      if (status === 'passed') status = 'warning';
      score -= 15;
    }

    if (hasDevVars && !ignoresDevVars) {
      findings.push({
        id: 'build-gitignore-missing-dev-vars',
        category: 'build-integrity',
        provider: 'cloudflare',
        cwe: 'CWE-312',
        level: 'warning',
        title: 'Berkas .gitignore Belum Mengecualikan .dev.vars (Cloudflare)',
        detail: 'Berkas .dev.vars ditemukan di proyek namun belum terdaftar di .gitignore.',
        file: '.gitignore',
        remediation: 'Tambahkan `.dev.vars` ke `.gitignore` agar secret Wrangler lokal tidak ikut ter-commit.',
      });
      if (status === 'passed') status = 'warning';
      score -= 15;
    }
  }

  // 4. Lovable-specific check (ONLY if Lovable framework is detected!)
  if (stack.frameworks.includes('lovable')) {
    const srcDir = path.join(targetDir, 'src');
    if (fs.existsSync(srcDir)) {
      const binaryImportRegex = /import\s+.*\s+from\s+['"].*\.(?:mp3|wav|ogg|mp4|webm|m4a)['"]/i;
      const srcCodeFiles = walkFiles(srcDir, new Set(['.ts', '.tsx', '.js', '.jsx']), DEFAULT_EXCLUDE_DIRS, false);
      for (const fullPath of srcCodeFiles) {
        const content = readFileSafe(fullPath);
        if (!content) continue;
        const m = binaryImportRegex.exec(content);
        if (m) {
          const rel = path.relative(targetDir, fullPath);
          const line = getLineNumber(content, m.index);
          findings.push({
            id: `build-media-binary-import-${path.basename(fullPath)}-${line}`,
            category: 'build-integrity',
            provider: 'lovable',
            level: 'warning',
            title: 'Pelanggaran Media Pointer Lovable Assets',
            detail: `${rel}:${line} mengimpor berkas audio/video biner langsung.`,
            file: rel,
            line,
            remediation: 'Gunakan pointer `.asset.json` alih-alih impor binary langsung dari src/.',
          });
          if (status === 'passed') status = 'warning';
          score -= 10;
        }
      }
    }
  }

  // 5. TanStack Start __root.tsx react-refresh preamble guard (only if file exists)
  const rootRouteFile = path.join(targetDir, 'src', 'routes', '__root.tsx');
  if (fs.existsSync(rootRouteFile)) {
    const rootContent = readFileSafe(rootRouteFile) || '';
    if (rootContent.includes('react-refresh') && !rootContent.includes('import.meta.env.DEV')) {
      findings.push({
        id: 'build-react-refresh-preamble',
        category: 'build-integrity',
        provider: 'tanstack-start',
        level: 'warning',
        title: 'React Refresh Preamble Berpotensi Masuk Bundle Produksi',
        detail: 'Ditemukan script refresh preamble tanpa proteksi import.meta.env.DEV pada __root.tsx.',
        file: 'src/routes/__root.tsx',
        remediation: 'Bungkus React Refresh preamble agar hanya berjalan pada mode development.',
      });
      if (status === 'passed') status = 'warning';
      score -= 10;
    }
  }

  // 6. CI/CD Workflows, Package Lifecycle & Supply-Chain Dependency Security
  for (const sf of [
    ...scanCiCdWorkflows(targetDir),
    ...scanPackageLifecycleScripts(targetDir),
    ...scanSuspiciousDependencies(targetDir),
  ]) {
    findings.push(sf);
    if (sf.level === 'critical') {
      status = 'failed';
      score -= 35;
    } else if (sf.level === 'warning') {
      if (status === 'passed') status = 'warning';
      score -= 15;
    }
  }

  // 7. Git Remote Sync Status
  if (gitSync && gitSync.isGit) {
    const shortLocal = gitSync.localCommit ? gitSync.localCommit.slice(0, 7) : 'unknown';
    const shortRemote = gitSync.remoteCommit ? gitSync.remoteCommit.slice(0, 7) : '-';
    if (gitSync.syncStatus === 'behind') {
      findings.push({
        id: 'build-git-behind-remote',
        category: 'build-integrity',
        provider: 'git',
        level: 'warning',
        title: `Repositori Lokal Tertinggal ${gitSync.behind} Commit dari Remote (${gitSync.branch})`,
        detail: `HEAD lokal (${shortLocal}) tertinggal ${gitSync.behind} commit di belakang remote (${shortRemote}).`,
        remediation: `Jalankan \`git pull origin ${gitSync.branch}\` lalu pindai ulang.`,
      });
      if (status === 'passed') status = 'warning';
      score -= 10;
    } else if (gitSync.syncStatus === 'diverged') {
      findings.push({
        id: 'build-git-diverged-remote',
        category: 'build-integrity',
        provider: 'git',
        level: 'warning',
        title: `Branch Git Lokal & Remote Divergen (${gitSync.branch})`,
        detail: `Lokal (${shortLocal}) memiliki ${gitSync.ahead} ahead dan ${gitSync.behind} behind terhadap remote (${shortRemote}).`,
        remediation: `Sinkronkan branch dengan \`git pull --rebase origin ${gitSync.branch}\`.`,
      });
      if (status === 'passed') status = 'warning';
      score -= 10;
    } else if (gitSync.syncStatus === 'ahead') {
      findings.push({
        id: 'build-git-ahead-remote',
        category: 'build-integrity',
        provider: 'git',
        level: 'info',
        title: `Sinkronisasi Git Terpantau (${gitSync.branch} @ ${shortLocal}, ${gitSync.ahead} ahead)`,
        detail: `Terdapat ${gitSync.ahead} commit lokal yang belum di-push ke remote (${shortRemote}).`,
      });
    } else if (gitSync.syncStatus === 'in_sync') {
      findings.push({
        id: 'build-git-in-sync',
        category: 'build-integrity',
        provider: 'git',
        level: 'info',
        title: `Sinkronisasi Git Remote Mutakhir (${gitSync.branch} @ ${shortLocal})`,
        detail: `Commit lokal (${shortLocal}) sinkron 100% dengan remote (${shortRemote})${
          gitSync.hasUncommittedChanges ? ' (terdapat perubahan lokal belum di-commit).' : '.'
        }`,
      });
    }
  }

  if (findings.length === 0) {
    findings.push({
      id: 'build-clean',
      category: 'build-integrity',
      provider: 'build',
      level: 'info',
      title: 'Struktur Proyek & Hygiene Valid',
      detail: 'Tidak ditemukan inkonsistensi konfigurasi build maupun hygiene Git.',
    });
  }

  return {
    id: 'build-integrity',
    name: 'Integritas Build, Hygiene & Git',
    description: 'Verifikasi build, TypeScript, .gitignore hygiene, dan sinkronisasi Git remote real-time',
    status,
    score: clampScore(score),
    summary:
      status === 'passed'
        ? 'Struktur build, hygiene .gitignore, dan sinkronisasi Git valid.'
        : status === 'warning'
        ? 'Ditemukan peringatan konfigurasi build, .gitignore, atau sinkronisasi Git.'
        : 'Ditemukan masalah kritis pada struktur build proyek.',
    findings,
    durationMs: Date.now() - startTime,
  };
}
