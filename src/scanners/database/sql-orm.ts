import fs from 'node:fs';
import path from 'node:path';
import type { SecurityFinding, StackProfile } from '../../types.js';
import type { SubScannerResult } from './supabase.js';
import {
  CODE_EXTS,
  DEFAULT_EXCLUDE_DIRS,
  getLineAndColumn,
  getLineNumber,
  isSafeSqlPlaceholderInterpolation,
  isTestOrFixtureFile,
  readFileSafe,
  walkFiles,
} from '../../utils.js';

export async function scanSqlAndOrm(
  targetDir: string,
  stack: StackProfile
): Promise<SubScannerResult> {
  const findings: SecurityFinding[] = [];
  let penalty = 0;
  let hasCritical = false;
  let hasWarning = false;

  // 1. Audit Prisma schema (hardcoded datasource URL)
  const prismaSchemaPath = path.join(targetDir, 'prisma', 'schema.prisma');
  if (fs.existsSync(prismaSchemaPath)) {
    const schema = readFileSafe(prismaSchemaPath);
    if (schema) {
      const hardcodedUrl = /url\s*=\s*"((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|sqlserver|cockroachdb):\/\/[^"]+)"/i.exec(
        schema
      );
      if (hardcodedUrl) {
        const line = getLineNumber(schema, hardcodedUrl.index);
        findings.push({
          id: `prisma-hardcoded-db-url-${line}`,
          category: 'database-security',
          provider: 'prisma',
          cwe: 'CWE-798',
          level: 'critical',
          title: '[Prisma] Connection String Database Hardcoded di prisma/schema.prisma',
          detail: `prisma/schema.prisma:${line} menulis langsung URI database alih-alih menggunakan \`env("DATABASE_URL")\`.`,
          file: 'prisma/schema.prisma',
          line,
          remediation: 'Ubah menjadi `url = env("DATABASE_URL")` dan simpan kredensial di environment variable / secret manager.',
        });
        hasCritical = true;
        penalty += 35;
      }
    }
  }

  // 2. Scan code files for SQL injection & unsafe ORM/TLS configurations
  const files = walkFiles(targetDir, CODE_EXTS, DEFAULT_EXCLUDE_DIRS, false);
  let scannedCount = 0;

  for (const fullPath of files) {
    const relFile = path.relative(targetDir, fullPath);
    if (isTestOrFixtureFile(relFile)) continue;
    const content = readFileSafe(fullPath);
    if (!content) continue;
    scannedCount++;

    let m: RegExpExecArray | null;

    // 2A. Prisma $queryRawUnsafe / $executeRawUnsafe with dynamic input
    const prismaUnsafeRegex =
      /\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(\s*(?:`[^`]*\$\{[^}]+\}[^`]*`|['"][^'"]*['"]\s*\+)/g;
    while ((m = prismaUnsafeRegex.exec(content)) !== null) {
      const line = getLineNumber(content, m.index);
      findings.push({
        id: `prisma-raw-unsafe-sqli-${path.basename(relFile)}-${line}`,
        category: 'database-security',
        provider: 'prisma',
        cwe: 'CWE-89',
        level: 'critical',
        title: '[Prisma] SQL Injection via $queryRawUnsafe / $executeRawUnsafe',
        detail: `${relFile}:${line} menggabungkan variabel langsung ke dalam \`$queryRawUnsafe\` / \`$executeRawUnsafe\`.`,
        file: relFile,
        line,
        remediation: 'Gunakan tagged template \`prisma.$queryRaw\`SELECT ... WHERE id = \${id}\`\` yang otomatis di-parameterize, atau passing parameter terpisah.',
      });
      hasCritical = true;
      penalty += 35;
    }

    // 2B. Drizzle sql.raw(`...${...}...`)
    const drizzleRawRegex = /\bsql\.raw\s*\(\s*(?:`[^`]*\$\{[^}]+\}[^`]*`|['"][^'"]*['"]\s*\+)/g;
    while ((m = drizzleRawRegex.exec(content)) !== null) {
      const line = getLineNumber(content, m.index);
      findings.push({
        id: `drizzle-sql-raw-sqli-${path.basename(relFile)}-${line}`,
        category: 'database-security',
        provider: 'drizzle',
        cwe: 'CWE-89',
        level: 'critical',
        title: '[Drizzle ORM] SQL Injection via sql.raw() dengan Interpolasi Variabel',
        detail: `${relFile}:${line} menggunakan \`sql.raw()\` dengan string interpolation. \`sql.raw\` tidak melakukan escaping parameter!`,
        file: relFile,
        line,
        remediation: 'Gunakan tagged template \`sql\`SELECT ... WHERE id = \${userId}\`\` atau query builder Drizzle (`eq()`, `and()`).',
      });
      hasCritical = true;
      penalty += 35;
    }

    // 2C. Raw SQL template interpolation in pg/mysql/mysql2/sqlite/knex/sequelize/turso/libsql
    // Exclude safe tagged templates like sql`...` and Prisma.$queryRaw`...`
    const genericSqliRegex =
      /\.(?:query|execute|raw|exec|all|get|run)\s*\(\s*`[^`]*(?:\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|MERGE)\b)[^`]*\$\{[^}]+\}[^`]*`/gi;
    while ((m = genericSqliRegex.exec(content)) !== null) {
      // Skip if this is explicitly a Cloudflare D1 .prepare/.exec (handled by cloudflare scanner)
      if (/\benv\.[A-Za-z0-9_]+\.exec\s*\(/.test(content.slice(Math.max(0, m.index - 25), m.index + 20))) {
        continue;
      }
      if (isSafeSqlPlaceholderInterpolation(content, m[0], m.index)) {
        continue;
      }
      const line = getLineNumber(content, m.index);
      findings.push({
        id: `sql-raw-interpolation-${path.basename(relFile)}-${line}`,
        category: 'database-security',
        provider: 'sql-orm',
        cwe: 'CWE-89',
        level: 'critical',
        title: '[SQL/ORM] Potensi SQL Injection via Template Literal di Query Database',
        detail: `${relFile}:${line} menyisipkan ekspresi \`\${...}\` langsung ke dalam perintah SQL di \`.query()\`/\`.execute()\`/\`.raw()\`.`,
        file: relFile,
        line,
        remediation: 'Gunakan parameterized query (`$1, $2` untuk PostgreSQL, `?` untuk MySQL/SQLite/LibSQL, atau query builder ORM).',
      });
      hasCritical = true;
      penalty += 35;
    }

    // 2D. TypeORM synchronize: true (unconditional)
    if (stack.orms.includes('typeorm') || /DataSource|createConnection|TypeOrmModule/.test(content)) {
      const syncRegex = /\bsynchronize\s*:\s*true\b/g;
      while ((m = syncRegex.exec(content)) !== null) {
        const line = getLineNumber(content, m.index);
        findings.push({
          id: `typeorm-synchronize-true-${path.basename(relFile)}-${line}`,
          category: 'database-security',
          provider: 'typeorm',
          cwe: 'CWE-665',
          level: 'warning',
          title: '[TypeORM] Opsi `synchronize: true` Aktif Tanpa Guard Environment',
          detail: `${relFile}:${line} mengaktifkan \`synchronize: true\`. Di lingkungan produksi, TypeORM dapat men-DROP atau mengubah kolom/tabel secara otomatis sehingga memicu kehilangan data.`,
          file: relFile,
          line,
          remediation: 'Set `synchronize: process.env.NODE_ENV !== "production"` atau matikan (`false`) dan gunakan migrasi TypeORM.',
        });
        hasWarning = true;
        penalty += 15;
      }
    }

    // 2E. Disabled SSL/TLS verification on DB connections
    const dbSslWeakRegex =
      /(?:sslmode=disable\b|ssl\s*:\s*\{\s*rejectUnauthorized\s*:\s*false\s*\})/gi;
    while ((m = dbSslWeakRegex.exec(content)) !== null) {
      const line = getLineNumber(content, m.index);
      const isSslModeDisable = /sslmode=disable/i.test(m[0]);
      findings.push({
        id: `sql-ssl-disabled-${path.basename(relFile)}-${line}`,
        category: 'database-security',
        provider: 'sql-orm',
        cwe: 'CWE-295',
        level: 'warning',
        title: isSslModeDisable
          ? '[SQL/ORM] Koneksi Database Menonaktifkan SSL (`sslmode=disable`)'
          : '[SQL/ORM] Validasi Sertifikat TLS Database Dimatikan (`rejectUnauthorized: false`)',
        detail: `${relFile}:${line} menonaktifkan enkripsi atau validasi sertifikat TLS koneksi database, sehingga rentan terhadap intersepsi (MitM).`,
        file: relFile,
        line,
        remediation: isSslModeDisable
          ? 'Gunakan `sslmode=require` atau `sslmode=verify-full` untuk koneksi database non-lokal.'
          : 'Aktifkan `rejectUnauthorized: true` dan sertakan CA certificate penyedia database Anda.',
      });
      hasWarning = true;
      penalty += 15;
    }

    // 2F. ORM Mass Assignment via direct unvalidated req.body in Prisma/Drizzle/TypeORM writes
    const massAssignRegex =
      /\.(?:create|update|upsert|createMany|updateMany|values|set|save)\s*\(\s*(?:\{\s*(?:[\s\S]{0,120}?\bdata\s*:\s*|create\s*:\s*|update\s*:\s*)?req\.body\b|\breq\.body\b)\s*[,)}]/g;
    while ((m = massAssignRegex.exec(content)) !== null) {
      const preWindow = content.slice(Math.max(0, m.index - 400), m.index + m[0].length);
      const hasSchemaValidation =
        /(?:z\.object|safeParse\s*\(\s*req\.body|parse\s*\(\s*req\.body|validate\w*\s*\(\s*req\.body|schema\.validate)/i.test(
          preWindow
        );
      if (hasSchemaValidation) continue;
      const { line, column } = getLineAndColumn(content, m.index);
      findings.push({
        id: `orm-mass-assignment-${path.basename(relFile)}-${line}`,
        ruleId: 'orm-mass-assignment',
        category: 'database-security',
        provider: 'sql-orm',
        cwe: 'CWE-915',
        level: 'warning',
        title: '[SQL/ORM] Mass Assignment via Pemberian Langsung `req.body` ke Query Write',
        detail: `${relFile}:${line}:${column} meneruskan \`req.body\` mentah langsung ke operasi mutasi ORM (\`.create()\`/\`.update()\`/\`.values()\`/\`.save()\`) tanpa validasi skema allowlist field, sehingga penyerang dapat memodifikasi kolom sensitif (\`role\`, \`isAdmin\`, \`balance\`).`,
        file: relFile,
        line,
        column,
        remediation:
          'Parse `req.body` dengan skema ketat (mis. `const parsed = UpdateProfileSchema.parse(req.body)`) atau petakan kolom yang diizinkan secara eksplisit.',
      });
      hasWarning = true;
      penalty += 15;
    }
  }

  if (findings.length === 0) {
    const label = [
      ...stack.orms.filter((o) => o !== 'mongoose'),
      ...stack.databases.filter((d) =>
        ['postgresql', 'mysql', 'sqlite', 'turso', 'neon', 'planetscale'].includes(d)
      ),
    ].join(', ') || 'SQL/ORM';

    findings.push({
      id: 'sql-orm-clean',
      category: 'database-security',
      provider: 'sql-orm',
      level: 'info',
      title: `[SQL/ORM] Audit Query Safety & TLS (${label}) Lolos`,
      detail: `Memindai ${scannedCount} berkas kode. Tidak ditemukan interpolasi SQL injection, Prisma/Drizzle unsafe raw, atau konfigurasi SSL lemah.`,
    });
  }

  return { provider: 'sql-orm', findings, penalty, hasCritical, hasWarning };
}
