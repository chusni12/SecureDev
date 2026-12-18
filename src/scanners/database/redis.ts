import fs from 'node:fs';
import path from 'node:path';
import type { SecurityFinding, StackProfile } from '../../types.js';
import type { SubScannerResult } from './supabase.js';
import {
  CODE_EXTS,
  DEFAULT_EXCLUDE_DIRS,
  getLineNumber,
  isLocalOrPrivateHost,
  isTestOrFixtureFile,
  parseEnvFile,
  readFileSafe,
  walkFiles,
} from '../../utils.js';

export async function scanRedis(
  targetDir: string,
  stack: StackProfile
): Promise<SubScannerResult> {
  const findings: SecurityFinding[] = [];
  let penalty = 0;
  let hasCritical = false;
  let hasWarning = false;

  // 1. Check .env files for unencrypted redis:// or unauthenticated remote Redis URI
  const envFiles = ['.env', '.env.local', '.env.production', '.env.staging'];
  for (const envF of envFiles) {
    const fullPath = path.join(targetDir, envF);
    if (!fs.existsSync(fullPath)) continue;
    const content = readFileSafe(fullPath);
    if (!content) continue;

    const entries = parseEnvFile(content);
    for (const entry of entries) {
      if (!/^rediss?:\/\//i.test(entry.value)) continue;
      try {
        const parsed = new URL(entry.value);
        if (isLocalOrPrivateHost(parsed.hostname)) continue;

        if (parsed.protocol === 'redis:') {
          const isProdFile = envF === '.env.production' || envF === '.env.staging' || Boolean(stack.productionTarget);
          findings.push({
            id: `redis-plaintext-uri-${envF}-${entry.key}`,
            category: 'database-security',
            provider: 'redis',
            cwe: 'CWE-319',
            level: isProdFile ? 'critical' : 'warning',
            title: `[Redis] Koneksi Remote Tanpa TLS (redis://) pada ${envF}`,
            detail: `${envF}:${entry.line} (${entry.key}) terhubung ke host remote "${parsed.hostname}" tanpa TLS (\`redis://\`), sehingga token/session/data terkirim dalam bentuk plaintext.`,
            file: envF,
            line: entry.line,
            remediation: 'Gunakan skema terenkripsi `rediss://` (TLS) atau REST HTTPS untuk Upstash Redis.',
          });
          if (isProdFile) {
            hasCritical = true;
            penalty += 25;
          } else {
            hasWarning = true;
            penalty += 15;
          }
        }

        if (!parsed.password) {
          findings.push({
            id: `redis-no-auth-${envF}-${entry.key}`,
            category: 'database-security',
            provider: 'redis',
            cwe: 'CWE-306',
            level: 'warning',
            title: `[Redis] URI Redis Remote Tanpa Password Autentikasi (${envF})`,
            detail: `${envF}:${entry.line} (${entry.key}) mengarah ke "${parsed.hostname}" tanpa kredensial autentikasi di URI.`,
            file: envF,
            line: entry.line,
            remediation: 'Aktifkan ACL/requirepass pada server Redis dan sertakan kredensial via secret environment.',
          });
          hasWarning = true;
          penalty += 15;
        }
      } catch {
        // ignore malformed URL
      }
    }
  }

  // 2. Scan code for dangerous Redis commands (flushall / flushdb / dynamic Lua eval)
  const files = walkFiles(targetDir, CODE_EXTS, DEFAULT_EXCLUDE_DIRS, false);
  let scannedCount = 0;

  for (const fullPath of files) {
    const relFile = path.relative(targetDir, fullPath);
    if (isTestOrFixtureFile(relFile)) continue;
    const content = readFileSafe(fullPath);
    if (!content) continue;
    scannedCount++;

    const dangerousCmdRegex = /\b(?:redis|cache|redisClient|upstash)\s*\.\s*(flushall|flushdb)\s*\(/gi;
    let m: RegExpExecArray | null;
    while ((m = dangerousCmdRegex.exec(content)) !== null) {
      const line = getLineNumber(content, m.index);
      findings.push({
        id: `redis-dangerous-flush-${path.basename(relFile)}-${line}`,
        category: 'database-security',
        provider: 'redis',
        cwe: 'CWE-749',
        level: 'warning',
        title: `[Redis] Perintah Destruktif \`${m[1]}()\` Ditemukan di Kode Aplikasi`,
        detail: `${relFile}:${line} memanggil \`${m[1]}()\` yang menghapus seluruh key Redis (termasuk session, rate-limit, dan queue aktif).`,
        file: relFile,
        line,
        remediation: 'Hapus `flushall`/`flushdb` dari kode produksi; gunakan penghapusan selektif berbasis prefix/SCAN.',
      });
      hasWarning = true;
      penalty += 15;
    }

    const luaEvalRegex = /\b(?:redis|redisClient)\s*\.\s*eval\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`/gi;
    while ((m = luaEvalRegex.exec(content)) !== null) {
      const line = getLineNumber(content, m.index);
      findings.push({
        id: `redis-lua-injection-${path.basename(relFile)}-${line}`,
        category: 'database-security',
        provider: 'redis',
        cwe: 'CWE-94',
        level: 'critical',
        title: '[Redis] Potensi Lua Script Injection pada redis.eval()',
        detail: `${relFile}:${line} menyisipkan variabel langsung ke string Lua script di \`redis.eval()\`.`,
        file: relFile,
        line,
        remediation: 'Gunakan skrip Lua statis dan kirim parameter melalui array `KEYS` dan `ARGV`.',
      });
      hasCritical = true;
      penalty += 30;
    }
  }

  if (findings.length === 0) {
    findings.push({
      id: 'redis-clean',
      category: 'database-security',
      provider: 'redis',
      level: 'info',
      title: '[Redis/Upstash] Audit Keamanan Koneksi & Perintah Lolos',
      detail: `Memindai konfigurasi environment dan ${scannedCount} berkas kode. Tidak ditemukan koneksi remote non-TLS, Lua injection, maupun flush destruktif.`,
    });
  }

  return { provider: 'redis', findings, penalty, hasCritical, hasWarning };
}
