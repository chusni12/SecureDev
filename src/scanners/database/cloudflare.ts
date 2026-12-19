import fs from 'node:fs';
import path from 'node:path';
import { exec } from 'node:child_process';
import { promisify } from 'node:util';
import type { SecurityFinding } from '../../types.js';
import type { SubScannerResult } from './supabase.js';
import {
  CODE_EXTS,
  DEFAULT_EXCLUDE_DIRS,
  getLineNumber,
  isSafeSqlPlaceholderInterpolation,
  isTestOrFixtureFile,
  readFileSafe,
  walkFiles,
} from '../../utils.js';

const execAsync = promisify(exec);

const SENSITIVE_VAR_KEY_REGEX =
  /(?:SECRET|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_TOKEN|AUTH_TOKEN|PASSWORD|PASSWD|SERVICE_ROLE|SERVER_KEY|DATABASE_URL|MONGO(?:DB)?_URI|REDIS_URL|JWT_SECRET|WEBHOOK_SECRET|ENCRYPTION_KEY|R2_SECRET)/i;

export async function scanCloudflare(targetDir: string): Promise<SubScannerResult> {
  const findings: SecurityFinding[] = [];
  let penalty = 0;
  let hasCritical = false;
  let hasWarning = false;

  // 1. Check wrangler.toml / wrangler.jsonc / wrangler.json for secrets hardcoded in [vars]
  const wranglerCandidates = [
    path.join(targetDir, 'wrangler.toml'),
    path.join(targetDir, 'wrangler.jsonc'),
    path.join(targetDir, 'wrangler.json'),
    path.join(targetDir, 'cloudflare-worker', 'wrangler.toml'),
    path.join(targetDir, 'cloudflare-worker', 'wrangler.jsonc'),
    path.join(targetDir, 'worker', 'wrangler.toml'),
    path.join(targetDir, 'worker', 'wrangler.jsonc'),
  ].filter((p) => fs.existsSync(p));

  for (const wf of wranglerCandidates) {
    const content = readFileSafe(wf);
    if (!content) continue;
    const relFile = path.relative(targetDir, wf);

    if (wf.endsWith('.toml')) {
      const lines = content.split(/\r?\n/);
      let inVarsSection = false;
      for (let i = 0; i < lines.length; i++) {
        const clean = lines[i].replace(/#.*$/, '').trim();
        if (!clean) continue;
        const sec = clean.match(/^\[([^\]]+)\]$/);
        if (sec) {
          inVarsSection = /(?:^|\.)vars$/i.test(sec[1].trim());
          continue;
        }
        if (inVarsSection) {
          const kv = clean.match(/^([A-Za-z0-9_]+)\s*=\s*["']([^"']+)["']/);
          if (kv && SENSITIVE_VAR_KEY_REGEX.test(kv[1])) {
            const val = kv[2].trim();
            if (val.length > 0 && !/^(?:changeme|placeholder|xxx|<.*>|your[-_])/i.test(val)) {
              findings.push({
                id: `cf-wrangler-secret-var-${kv[1]}-${i + 1}`,
                category: 'database-security',
                provider: 'cloudflare',
                cwe: 'CWE-798',
                level: 'critical',
                title: `[Cloudflare] Rahasia '${kv[1]}' Tertanam di [vars] ${relFile}`,
                detail: `${relFile}:${i + 1} menyimpan nilai rahasia '${kv[1]}' di blok plaintext [vars]. Nilai di [vars] ikut ter-commit ke Git dan tampil jelas di dashboard Cloudflare.`,
                file: relFile,
                line: i + 1,
                remediation: `Hapus '${kv[1]}' dari [vars] dan simpan secara terenkripsi menggunakan \`npx wrangler secret put ${kv[1]}\`.`,
              });
              hasCritical = true;
              penalty += 35;
            }
          }
        }
      }
    } else {
      // json / jsonc
      const varsBlockRegex = /"vars"\s*:\s*\{([\s\S]*?)\}/g;
      let vm: RegExpExecArray | null;
      while ((vm = varsBlockRegex.exec(content)) !== null) {
        const block = vm[1];
        const blockStartOffset = vm.index;
        const pairRegex = /"([A-Za-z0-9_]+)"\s*:\s*"([^"]+)"/g;
        let pm: RegExpExecArray | null;
        while ((pm = pairRegex.exec(block)) !== null) {
          if (SENSITIVE_VAR_KEY_REGEX.test(pm[1])) {
            const val = pm[2].trim();
            if (val.length > 0 && !/^(?:changeme|placeholder|xxx|<.*>|your[-_])/i.test(val)) {
              const line = getLineNumber(content, blockStartOffset + pm.index);
              findings.push({
                id: `cf-wrangler-json-secret-var-${pm[1]}-${line}`,
                category: 'database-security',
                provider: 'cloudflare',
                cwe: 'CWE-798',
                level: 'critical',
                title: `[Cloudflare] Rahasia '${pm[1]}' Tertanam di "vars" ${relFile}`,
                detail: `${relFile}:${line} menyimpan rahasia sensitif '${pm[1]}' di blok plaintext "vars" Wrangler.`,
                file: relFile,
                line,
                remediation: `Hapus '${pm[1]}' dari ${relFile} dan gunakan \`npx wrangler secret put ${pm[1]}\` (serta .dev.vars untuk lokal).`,
              });
              hasCritical = true;
              penalty += 35;
            }
          }
        }
      }
    }
  }

  // 2. Check if .dev.vars is tracked in git
  try {
    const tracked = await execAsync('git ls-files .dev.vars "**/.dev.vars"', { cwd: targetDir, timeout: 3000 });
    const trackedFiles = tracked.stdout.trim().split(/\r?\n/).filter(Boolean);
    for (const tf of trackedFiles) {
      findings.push({
        id: `cf-dev-vars-git-tracked-${tf.replace(/[^a-z0-9]+/gi, '-')}`,
        category: 'database-security',
        provider: 'cloudflare',
        cwe: 'CWE-312',
        level: 'critical',
        title: `[Cloudflare] Berkas Rahasia Lokal '${tf}' Terlacak di Git`,
        detail: `${tf} berisi secret pengembangan Wrangler dan tidak boleh masuk ke repositori Git.`,
        file: tf,
        remediation: `Jalankan \`git rm --cached ${tf}\`, tambahkan \`.dev.vars\` ke \`.gitignore\`, dan rotasi secret di dalamnya.`,
      });
      hasCritical = true;
      penalty += 40;
    }
  } catch {
    // Not a git repo or git unavailable
  }

  // 3. Scan Worker / D1 / R2 / KV source code
  const codeFiles = walkFiles(targetDir, CODE_EXTS, DEFAULT_EXCLUDE_DIRS, false);
  let scannedFiles = 0;

  for (const fullPath of codeFiles) {
    const relFile = path.relative(targetDir, fullPath);
    if (isTestOrFixtureFile(relFile)) continue;
    const content = readFileSafe(fullPath);
    if (!content) continue;
    scannedFiles++;

    // 3A. Cloudflare D1 SQL Injection via template literal in .prepare(`...${...}...`) or .exec(`...${...}...`)
    const d1SqliRegex =
      /\b(?:env\.[A-Za-z0-9_]+|d1|db)\s*\.\s*(?:prepare|exec)\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`/g;
    let m: RegExpExecArray | null;
    while ((m = d1SqliRegex.exec(content)) !== null) {
      // Ensure the template string looks like SQL and is not purely safe `?` placeholder expansion
      if (
        /\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|WITH|REPLACE)\b/i.test(m[0]) &&
        !isSafeSqlPlaceholderInterpolation(content, m[0], m.index)
      ) {
        const line = getLineNumber(content, m.index);
        findings.push({
          id: `cf-d1-sqli-${path.basename(relFile)}-${line}`,
          category: 'database-security',
          provider: 'cloudflare-d1',
          cwe: 'CWE-89',
          level: 'critical',
          title: '[Cloudflare D1] SQL Injection pada .prepare() / .exec() dengan Template Literal',
          detail: `${relFile}:${line} menyisipkan variabel langsung (\`\${...}\`) ke dalam kueri SQL Cloudflare D1 tanpa parameterized binding.`,
          file: relFile,
          line,
          remediation: 'Gunakan placeholder `?` dan `.bind(val1, val2)` pada D1: `env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(userId).first()`.',
        });
        hasCritical = true;
        penalty += 35;
      }
    }

    // 3B. R2 Path Traversal: r2/bucket.get/put directly using unvalidated request pathname/param
    const r2TraversalRegex =
      /\b(?:R2|BUCKET|env\.[A-Za-z0-9_]*(?:R2|BUCKET|STORAGE)[A-Za-z0-9_]*)\s*\.\s*(?:get|put|delete)\s*\(\s*(?:url\.pathname|req\.params|c\.req\.param)/gi;
    while ((m = r2TraversalRegex.exec(content)) !== null) {
      const line = getLineNumber(content, m.index);
      findings.push({
        id: `cf-r2-key-unvalidated-${path.basename(relFile)}-${line}`,
        category: 'database-security',
        provider: 'cloudflare-r2',
        cwe: 'CWE-22',
        level: 'warning',
        title: '[Cloudflare R2] Key Objek R2 Diambil Langsung dari Path/Param Request',
        detail: `${relFile}:${line} meneruskan pathname/parameter request langsung ke operasi R2 tanpa sanitasi prefix atau cek otorisasi kepemilikan objek.`,
        file: relFile,
        line,
        remediation: 'Normalisasi key, tolak segmen `..`, dan kunci prefix berdasarkan tenant/userId terautentikasi (misal `users/${user.id}/${safeName}`).',
      });
      hasWarning = true;
      penalty += 15;
    }

    // 3C & 3D. Cloudflare Worker public R2 / storage CDN proxy hardening checks
    const isCfWorkerHandler =
      /(?:export\s+default\s*\{[\s\S]{0,160}?\bfetch\s*\(|addEventListener\s*\(\s*['"]fetch['"])/.test(content);
    if (isCfWorkerHandler) {
      const r2GetMatch =
        /\benv\s*\.\s*([A-Za-z0-9_]*(?:R2|BUCKET|STORAGE|MEDIA|ASSETS|FILES|CDN)[A-Za-z0-9_]*)\s*\.\s*get\s*\(/i.exec(
          content
        );
      const proxiesRemoteStorage =
        /\/storage\/v1\/object\/|r2\.cloudflarestorage\.com/i.test(content);

      // 3C. Public R2 proxy without path-traversal guard + prefix/auth ACL (paywall/private object bypass)
      if (r2GetMatch && /\bpathname\b/i.test(content)) {
        const hasTraversalGuard =
          /(?:includes\s*\(\s*['"]\.\.['"]\)|indexOf\s*\(\s*['"]\.\.['"]\)|\/\\\.\\\.\/|['"]\.\.['"]|safeDecodePath|sanitizeKey|isSafeKey)/i.test(
            content
          );
        const hasAccessOrPrefixGuard =
          /(?:PRIVATE_[A-Z0-9_]*PREFIX|BLOCKED_[A-Z0-9_]*PREFIX|ALLOWED_[A-Z0-9_]*PREFIX|PUBLIC_[A-Z0-9_]*PREFIX|DENY_[A-Z0-9_]*PREFIX|FORBIDDEN_[A-Z0-9_]*|isPrivate[A-Za-z0-9_]*|isBlocked[A-Za-z0-9_]*|isAllowed[A-Za-z0-9_]*|verifyApiKey|verifySignature|authorization|x-api-key|crypto\.subtle|jwt)/i.test(
            content
          );

        if (!hasTraversalGuard || !hasAccessOrPrefixGuard) {
          const line = getLineNumber(content, r2GetMatch.index);
          findings.push({
            id: `cf-worker-r2-public-unfiltered-proxy-${path.basename(relFile)}-${line}`,
            category: 'database-security',
            provider: 'cloudflare-r2',
            cwe: 'CWE-284',
            level: 'critical',
            title: '[Cloudflare R2] Worker Proxy R2 Publik Tanpa Blokir Prefix Privat / Path Traversal',
            detail: `${relFile}:${line} menyajikan objek dari bucket R2 ('env.${r2GetMatch[1]}') berdasarkan URL path tanpa verifikasi otorisasi, allowlist/blocklist prefix privat, atau sanitasi path traversal ('..'). File privat/berbayar di bucket yang sama dapat diunduh publik langsung lewat CDN.`,
            file: relFile,
            line,
            remediation:
              'Tolak segmen traversal (`..`, `%2e`, `\\`, control chars) dan terapkan allowlist prefix publik atau blocklist seluruh prefix privat (`deliverables/`, `private/`, `exclusive-content/`, dll.) yang selaras dengan API signed-URL Anda.',
          });
          hasCritical = true;
          penalty += 35;
        }
      }

      // 3D. Storage/CDN Worker serving object/upstream body without nosniff + active-content CSP/attachment guard (Stored XSS)
      if (r2GetMatch || proxiesRemoteStorage) {
        const respBodyMatch = /\bnew\s+Response\s*\(\s*[a-zA-Z0-9_?.]+\.body\b/.exec(content);
        if (respBodyMatch) {
          const hasNoSniff = /X-Content-Type-Options[\s\S]{0,40}nosniff/i.test(content);
          const hasActiveContentGuard =
            /(?:Content-Security-Policy[\s\S]{0,60}sandbox|Content-Disposition[\s\S]{0,40}attachment|text\/html[\s\S]{0,80}image\/svg\+xml)/i.test(
              content
            );
          if (!hasNoSniff || !hasActiveContentGuard) {
            const line = getLineNumber(content, respBodyMatch.index);
            findings.push({
              id: `cf-worker-cdn-missing-nosniff-csp-${path.basename(relFile)}-${line}`,
              category: 'database-security',
              provider: 'cloudflare-r2',
              cwe: 'CWE-79',
              level: 'warning',
              title: '[Cloudflare CDN] Worker Proxy Storage Tanpa Header nosniff / Sandbox CSP (Risiko Stored XSS)',
              detail: `${relFile}:${line} menyajikan body objek storage/CDN tanpa header \`X-Content-Type-Options: nosniff\` dan proteksi konten aktif (\`Content-Security-Policy: default-src 'none'; sandbox\` / \`Content-Disposition: attachment\` untuk HTML/SVG/JS).`,
              file: relFile,
              line,
              remediation:
                'Setel `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src \'none\'; sandbox`, dan paksa `Content-Disposition: attachment` + `application/octet-stream` untuk tipe HTML/SVG/JS/XML.',
            });
            hasWarning = true;
            penalty += 15;
          }
        }
      }
    }
  }

  if (findings.length === 0) {
    findings.push({
      id: 'cloudflare-clean',
      category: 'database-security',
      provider: 'cloudflare',
      level: 'info',
      title: '[Cloudflare] Audit Wrangler, D1, KV & R2 Lolos',
      detail: `Memeriksa ${wranglerCandidates.length} berkas Wrangler dan ${scannedFiles} berkas kode. Tidak ditemukan secret plaintext di [vars], .dev.vars terlacak Git, maupun celah D1 SQL injection.`,
    });
  }

  return { provider: 'cloudflare', findings, penalty, hasCritical, hasWarning };
}
