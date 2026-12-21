import fs from 'node:fs';
import path from 'node:path';
import type { SecurityFinding } from '../../types.js';
import type { SubScannerResult } from './supabase.js';
import {
  DEFAULT_EXCLUDE_DIRS,
  getLineAndColumn,
  getLineNumber,
  isSensitivePrivateTable,
  readFileSafe,
  walkFiles,
} from '../../utils.js';

export async function scanFirebase(targetDir: string): Promise<SubScannerResult> {
  const findings: SecurityFinding[] = [];
  let penalty = 0;
  let hasCritical = false;
  let hasWarning = false;

  let checkedArtifacts = 0;

  // 1. Audit firestore.rules and storage.rules
  const ruleFiles = [
    { file: path.join(targetDir, 'firestore.rules'), kind: 'Firestore' },
    { file: path.join(targetDir, 'storage.rules'), kind: 'Firebase Storage' },
  ];

  for (const { file, kind } of ruleFiles) {
    if (!fs.existsSync(file)) continue;
    const content = readFileSafe(file);
    if (!content) continue;
    checkedArtifacts++;
    const relFile = path.relative(targetDir, file);
    // Strip // and /* */ comments while preserving lines
    const clean = content
      .replace(/\/\*[\s\S]*?\*\//g, (block) => block.replace(/[^\n]/g, ' '))
      .replace(/\/\/[^\n]*/g, '');

    // 1A. allow read, write: if true; OR allow write/create/update/delete: if true;
    const openWriteRegex =
      /\ballow\s+([a-z,\s]+?)\s*:\s*if\s+(true|1\s*==\s*1)\s*;/gi;
    let m: RegExpExecArray | null;
    while ((m = openWriteRegex.exec(clean)) !== null) {
      const perms = m[1].toLowerCase();
      const line = getLineNumber(clean, m.index);
      const allowsMutation = /\b(?:write|create|update|delete)\b/.test(perms);

      // Check enclosing match block for collection name
      const before = clean.slice(Math.max(0, m.index - 220), m.index);
      const matchBlock = [...before.matchAll(/match\s+\/([a-zA-Z0-9_{}/.-]+)/g)].pop();
      const pathPattern = matchBlock ? matchBlock[1] : '';
      const collectionName = pathPattern.split('/')[0] || '';
      const isWildcardAll = pathPattern.includes('{document=**}') || pathPattern.includes('{allPaths=**}');

      if (allowsMutation || isWildcardAll || isSensitivePrivateTable(collectionName)) {
        findings.push({
          id: `firebase-open-rule-${path.basename(relFile)}-${line}`,
          category: 'database-security',
          provider: 'firebase',
          cwe: 'CWE-862',
          level: 'critical',
          title: `[${kind}] Security Rule Terbuka Total (\`allow ${perms.trim()}: if true\`)`,
          detail: `${relFile}:${line} mengizinkan akses tanpa autentikasi maupun otorisasi pada path \`/${pathPattern || '...'}\`. Siapa saja di internet dapat membaca/mengubah data!`,
          file: relFile,
          line,
          remediation: 'Batasi rule dengan autentikasi dan verifikasi kepemilikan: `allow read, write: if request.auth != null && request.auth.uid == userId;`.',
        });
        hasCritical = true;
        penalty += 40;
      }
    }

    // 1B. Test-mode temporary timestamp rules: request.time < timestamp.date(YYYY, M, D)
    const tempTimeRegex = /request\.time\s*<\s*timestamp\.date\(\s*(\d{4})\s*,\s*(\d{1,2})\s*,\s*(\d{1,2})\s*\)/g;
    while ((m = tempTimeRegex.exec(clean)) !== null) {
      const line = getLineNumber(clean, m.index);
      const expiry = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])));
      const isExpired = expiry.getTime() <= Date.now();
      findings.push({
        id: `firebase-test-mode-rule-${path.basename(relFile)}-${line}`,
        category: 'database-security',
        provider: 'firebase',
        cwe: 'CWE-284',
        level: isExpired ? 'warning' : 'critical',
        title: isExpired
          ? `[${kind}] Rule Mode Uji Coba Sudah Kedaluwarsa (${m[1]}-${m[2]}-${m[3]})`
          : `[${kind}] Rule Mode Uji Coba Masih Aktif Terbuka Hingga ${m[1]}-${m[2]}-${m[3]}`,
        detail: `${relFile}:${line} memakai rule default test-mode Firebase (\`request.time < timestamp.date(...)\`). ${
          isExpired
            ? 'Rule ini sudah kedaluwarsa sehingga semua akses client akan ditolak.'
            : 'Seluruh database/storage terbuka publik tanpa autentikasi hingga tanggal tersebut!'
        }`,
        file: relFile,
        line,
        remediation: 'Ganti rule test-mode dengan aturan otorisasi berbasis `request.auth.uid` yang spesifik per koleksi.',
      });
      if (isExpired) {
        hasWarning = true;
        penalty += 15;
      } else {
        hasCritical = true;
        penalty += 35;
      }
    }

    // 1C. allow write without ownership check on sensitive collections: if request.auth != null;
    const authOnlyWriteRegex = /\ballow\s+([a-z,\s]*\b(?:write|update|delete)\b[a-z,\s]*):\s*if\s+request\.auth\s*!=\s*null\s*;/gi;
    while ((m = authOnlyWriteRegex.exec(clean)) !== null) {
      const line = getLineNumber(clean, m.index);
      const before = clean.slice(Math.max(0, m.index - 220), m.index);
      const matchBlock = [...before.matchAll(/match\s+\/([a-zA-Z0-9_{}/.-]+)/g)].pop();
      const pathPattern = matchBlock ? matchBlock[1] : '';
      const collectionName = pathPattern.split('/')[0] || '';
      if (isSensitivePrivateTable(collectionName) || pathPattern.includes('=**')) {
        findings.push({
          id: `firebase-idor-rule-${path.basename(relFile)}-${line}`,
          category: 'database-security',
          provider: 'firebase',
          cwe: 'CWE-639',
          level: 'warning',
          title: `[${kind}] Potensi IDOR: Write Hanya Mengecek Login Tanpa Cek Kepemilikan`,
          detail: `${relFile}:${line} pada \`/${pathPattern}\` hanya memeriksa \`request.auth != null\`, sehingga user login A bisa mengubah/menghapus data milik user B.`,
          file: relFile,
          line,
          remediation: 'Tambahkan cek kepemilikan `&& request.auth.uid == resource.data.userId` (atau `request.auth.uid == userId`).',
        });
        hasWarning = true;
        penalty += 15;
      }
    }

    // 1D. Firebase Storage write/create/update without resource size & contentType guard
    if (kind === 'Firebase Storage') {
      const storageWriteRegex =
        /\ballow\s+([a-z,\s]*\b(?:write|create|update)\b[a-z,\s]*):\s*if\s+([^;]+);/gi;
      while ((m = storageWriteRegex.exec(clean)) !== null) {
        const cond = m[2].trim();
        if (/^(?:true|false|1\s*==\s*1)$/i.test(cond)) continue;
        const hasSizeCheck = /request\.resource\.size\s*[<≤]/i.test(cond);
        const hasContentTypeCheck = /request\.resource\.contentType/i.test(cond);
        if (!hasSizeCheck && !hasContentTypeCheck) {
          const { line, column } = getLineAndColumn(clean, m.index);
          findings.push({
            id: `firebase-storage-unbounded-write-${line}`,
            ruleId: 'firebase-storage-unbounded-write',
            category: 'database-security',
            provider: 'firebase',
            cwe: 'CWE-400',
            level: 'warning',
            title: '[Firebase Storage] Upload Write Tanpa Batas Ukuran (`request.resource.size`) & Content-Type',
            detail: `${relFile}:${line}:${column} mengizinkan upload/write ke Firebase Storage tanpa membatasi \`request.resource.size\` maupun \`request.resource.contentType\`, sehingga berisiko DoS kuota storage atau unggahan file berbahaya.`,
            file: relFile,
            line,
            column,
            remediation:
              'Wajibkan `request.resource.size < 5 * 1024 * 1024 && request.resource.contentType.matches(\'image/.*\')`.',
          });
          hasWarning = true;
          penalty += 15;
        }
      }
    }
  }

  // 2. Audit database.rules.json (Firebase Realtime Database)
  const rtdbPath = path.join(targetDir, 'database.rules.json');
  if (fs.existsSync(rtdbPath)) {
    const content = readFileSafe(rtdbPath);
    if (content) {
      checkedArtifacts++;
      const relFile = path.relative(targetDir, rtdbPath);
      const openRtdbRegex = /"\.(read|write)"\s*:\s*(?:true|"true")/g;
      let m: RegExpExecArray | null;
      while ((m = openRtdbRegex.exec(content)) !== null) {
        const line = getLineNumber(content, m.index);
        findings.push({
          id: `firebase-rtdb-open-${m[1]}-${line}`,
          category: 'database-security',
          provider: 'firebase-rtdb',
          cwe: 'CWE-862',
          level: 'critical',
          title: `[Firebase RTDB] Aturan ".${m[1]}": true Terbuka untuk Publik`,
          detail: `${relFile}:${line} membuka akses .${m[1]} tanpa autentikasi pada Realtime Database.`,
          file: relFile,
          line,
          remediation: 'Ganti dengan validasi autentikasi & kepemilikan seperti `"auth != null && auth.uid === $uid"`.',
        });
        hasCritical = true;
        penalty += 40;
      }
    }
  }

  // 3. Scan for committed Firebase Admin Service Account JSON files
  const jsonFiles = walkFiles(targetDir, new Set(['.json']), DEFAULT_EXCLUDE_DIRS, false, 6);
  for (const jf of jsonFiles) {
    const base = path.basename(jf).toLowerCase();
    if (base === 'package.json' || base === 'package-lock.json' || base === 'tsconfig.json') continue;
    const content = readFileSafe(jf, 256 * 1024);
    if (!content) continue;
    if (
      /"type"\s*:\s*"service_account"/.test(content) &&
      /"private_key"\s*:\s*"-----BEGIN PRIVATE KEY-----/.test(content) &&
      /gserviceaccount\.com/.test(content)
    ) {
      const relFile = path.relative(targetDir, jf);
      findings.push({
        id: `firebase-service-account-json-${path.basename(relFile)}`,
        category: 'database-security',
        provider: 'firebase',
        cwe: 'CWE-798',
        level: 'critical',
        title: `[Firebase / GCP] File Kunci Service Account Admin Ditemukan di Proyek (${relFile})`,
        detail: `${relFile} memuat kunci privat Firebase/GCP Admin SDK (\`private_key\`). Jika bocor atau ter-commit ke Git, penyerang mendapat akses penuh ke seluruh proyek Firebase.`,
        file: relFile,
        remediation: 'Hapus berkas JSON ini dari repositori, tambahkan ke `.gitignore`, rotasi key di GCP IAM Console, dan muat kredensial melalui environment variable / Secret Manager.',
      });
      hasCritical = true;
      penalty += 50;
    }
  }

  if (findings.length === 0) {
    findings.push({
      id: 'firebase-clean',
      category: 'database-security',
      provider: 'firebase',
      level: 'info',
      title: '[Firebase] Audit Rules & Service Account Lolos',
      detail:
        checkedArtifacts > 0
          ? `Memeriksa ${checkedArtifacts} berkas aturan Firebase dan seluruh JSON proyek. Tidak ditemukan rule terbuka atau service account key bocor.`
          : 'Tidak ditemukan kebocoran Firebase Admin service account JSON. Pastikan firestore.rules/storage.rules ikut disimpan di repositori agar dapat diaudit.',
    });
  }

  return { provider: 'firebase', findings, penalty, hasCritical, hasWarning };
}
