import path from 'node:path';
import type { SecurityFinding } from '../../types.js';
import type { SubScannerResult } from './supabase.js';
import {
  CODE_EXTS,
  DEFAULT_EXCLUDE_DIRS,
  getLineNumber,
  isTestOrFixtureFile,
  readFileSafe,
  walkFiles,
} from '../../utils.js';

export async function scanMongoDB(targetDir: string): Promise<SubScannerResult> {
  const findings: SecurityFinding[] = [];
  let penalty = 0;
  let hasCritical = false;
  let hasWarning = false;

  const files = walkFiles(targetDir, CODE_EXTS, DEFAULT_EXCLUDE_DIRS, false);
  let scannedCount = 0;

  for (const fullPath of files) {
    const relFile = path.relative(targetDir, fullPath);
    if (isTestOrFixtureFile(relFile)) continue;

    const content = readFileSafe(fullPath);
    if (!content) continue;
    scannedCount++;

    // 1. NoSQL Injection via $where / $function / $accumulator
    const whereRegex = /['"`]\$(?:where|function|accumulator)['"`]\s*:|\$where\s*:/g;
    let m: RegExpExecArray | null;
    while ((m = whereRegex.exec(content)) !== null) {
      const line = getLineNumber(content, m.index);
      findings.push({
        id: `mongo-nosql-where-${path.basename(relFile)}-${line}`,
        category: 'database-security',
        provider: 'mongodb',
        cwe: 'CWE-943',
        level: 'critical',
        title: '[MongoDB] Operator JavaScript Berbahaya ($where / $function) Terdeteksi',
        detail: `${relFile}:${line} menggunakan operator MongoDB yang mengeksekusi JavaScript di server database, sangat rentan terhadap NoSQL Injection & DoS.`,
        file: relFile,
        line,
        remediation: 'Ganti `$where`/`$function` dengan operator query standar MongoDB (`$eq`, `$in`, `$expr`) dan validasi tipe input secara ketat (Zod/Joi).',
      });
      hasCritical = true;
      penalty += 30;
    }

    // 2. Direct req.body / req.query / req.params passed into Mongo/Mongoose query methods
    const directQueryRegex =
      /\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|findOneAndReplace|updateOne|updateMany|deleteOne|deleteMany|countDocuments|aggregate|replaceOne)\s*\(\s*(?:req|request|ctx\.request)\.(?:body|query|params)\b/g;
    while ((m = directQueryRegex.exec(content)) !== null) {
      const line = getLineNumber(content, m.index);
      findings.push({
        id: `mongo-direct-req-input-${path.basename(relFile)}-${line}`,
        category: 'database-security',
        provider: 'mongodb',
        cwe: 'CWE-943',
        level: 'critical',
        title: '[MongoDB] NoSQL Injection: Objek Request Langsung Masuk ke Query Database',
        detail: `${relFile}:${line} meneruskan \`req.body\`/\`req.query\`/\`req.params\` langsung ke operasi MongoDB/Mongoose. Penyerang dapat menyisipkan operator seperti \`{ "$ne": null }\` atau \`{ "$gt": "" }\` untuk bypass auth/filter.`,
        file: relFile,
        line,
        remediation: 'Validasi & ekstrak field spesifik secara eksplisit (misal dengan Zod/Joi), paksa tipe primitif (`String(...)`), atau gunakan sanitasi seperti `express-mongo-sanitize`.',
      });
      hasCritical = true;
      penalty += 30;
    }

    // 3. Unescaped $regex with request/user variable (ReDoS / injection)
    const regexInjection = /\$regex\s*:\s*(?:new\s+RegExp\s*\(\s*)?(?:req|request)\.(?:body|query|params)\b/g;
    while ((m = regexInjection.exec(content)) !== null) {
      const line = getLineNumber(content, m.index);
      findings.push({
        id: `mongo-regex-injection-${path.basename(relFile)}-${line}`,
        category: 'database-security',
        provider: 'mongodb',
        cwe: 'CWE-1333',
        level: 'warning',
        title: '[MongoDB] Potensi ReDoS & Injection via $regex dari Input User',
        detail: `${relFile}:${line} meneruskan input request langsung ke operator \`$regex\` tanpa escape karakter regex.`,
        file: relFile,
        line,
        remediation: 'Escape karakter spesial regex sebelum dimasukkan ke `$regex` (misal `input.replace(/[.*+?^${}()|[\\]\\\\]/g, "\\\\$&")`) dan batasi panjang input.',
      });
      hasWarning = true;
      penalty += 15;
    }

    // 4. TLS / Certificate validation disabled on MongoDB connection
    const tlsDisabledRegex =
      /(?:mongodb(?:\+srv)?:\/\/[^\s'"`]*[?&](?:tls|ssl)=false|tlsAllowInvalidCertificates\s*[:=]\s*true|tlsInsecure\s*[:=]\s*true|sslValidate\s*[:=]\s*false)/gi;
    while ((m = tlsDisabledRegex.exec(content)) !== null) {
      const line = getLineNumber(content, m.index);
      findings.push({
        id: `mongo-tls-disabled-${path.basename(relFile)}-${line}`,
        category: 'database-security',
        provider: 'mongodb',
        cwe: 'CWE-295',
        level: 'critical',
        title: '[MongoDB] Enkripsi TLS atau Validasi Sertifikat Koneksi Dimatikan',
        detail: `${relFile}:${line} menonaktifkan TLS atau verifikasi sertifikat MongoDB (\`tls=false\` / \`tlsAllowInvalidCertificates: true\`), membuka celah Man-in-the-Middle (MitM).`,
        file: relFile,
        line,
        remediation: 'Aktifkan TLS (`tls=true`) dan hapus opsi `tlsAllowInvalidCertificates` / `tlsInsecure` untuk lingkungan non-lokal.',
      });
      hasCritical = true;
      penalty += 25;
    }

    // 5. Mongoose strictQuery: false or strict: false
    const mongooseStrictFalse =
      /mongoose\.set\s*\(\s*['"`]strictQuery['"`]\s*,\s*false\s*\)|new\s+(?:mongoose\.)?Schema\s*\([\s\S]{0,400}?\bstrict\s*:\s*false\b/g;
    while ((m = mongooseStrictFalse.exec(content)) !== null) {
      const line = getLineNumber(content, m.index);
      findings.push({
        id: `mongo-mongoose-strict-false-${path.basename(relFile)}-${line}`,
        category: 'database-security',
        provider: 'mongodb',
        cwe: 'CWE-915',
        level: 'warning',
        title: '[MongoDB] Mongoose Mode Strict Dinonaktifkan (Mass Assignment / Operator Risk)',
        detail: `${relFile}:${line} mengatur \`strictQuery: false\` atau \`strict: false\`, sehingga field/operator tak dikenal dapat lolos masuk ke query atau dokumen.`,
        file: relFile,
        line,
        remediation: 'Aktifkan `mongoose.set("strictQuery", true)` dan hindari `strict: false` pada skema dokumen sensitif.',
      });
      hasWarning = true;
      penalty += 10;
    }
  }

  if (findings.length === 0) {
    findings.push({
      id: 'mongodb-clean',
      category: 'database-security',
      provider: 'mongodb',
      level: 'info',
      title: '[MongoDB] Audit NoSQL Injection & Konfigurasi Koneksi Lolos',
      detail: `Memindai ${scannedCount} berkas kode. Tidak ditemukan operator $where, injeksi req.body/query langsung, maupun TLS nonaktif.`,
    });
  }

  return { provider: 'mongodb', findings, penalty, hasCritical, hasWarning };
}
