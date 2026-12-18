import fs from 'node:fs';
import path from 'node:path';
import type { SecurityFinding, StackProfile } from '../../types.js';
import type { SubScannerResult } from './supabase.js';
import {
  CODE_EXTS,
  DEFAULT_EXCLUDE_DIRS,
  getLineNumber,
  isTestOrFixtureFile,
  readFileSafe,
  walkFiles,
} from '../../utils.js';

const WEAK_DB_PASSWORDS = new Set([
  'postgres',
  'root',
  'admin',
  'password',
  'pass',
  'secret',
  '1234',
  '12345',
  '123456',
  '12345678',
  'changeme',
  'test',
  'dev',
  'example',
]);

const DB_EXPOSED_PORTS = new Map<string, string>([
  ['5432', 'PostgreSQL'],
  ['27017', 'MongoDB'],
  ['3306', 'MySQL/MariaDB'],
  ['6379', 'Redis'],
  ['9200', 'Elasticsearch'],
  ['1433', 'SQL Server'],
  ['5984', 'CouchDB'],
]);

export async function scanCloudAndInfra(
  targetDir: string,
  stack: StackProfile
): Promise<SubScannerResult> {
  const findings: SecurityFinding[] = [];
  let penalty = 0;
  let hasCritical = false;
  let hasWarning = false;

  // 1. Docker Compose Audit
  const composeFiles = [
    'docker-compose.yml',
    'docker-compose.yaml',
    'compose.yml',
    'compose.yaml',
  ]
    .map((f) => path.join(targetDir, f))
    .filter((p) => fs.existsSync(p));

  for (const cf of composeFiles) {
    const content = readFileSafe(cf);
    if (!content) continue;
    const relFile = path.relative(targetDir, cf);
    const lines = content.split(/\r?\n/);

    for (let i = 0; i < lines.length; i++) {
      const lineText = lines[i];
      if (/^\s*#/.test(lineText)) continue;

      // 1A. Exposed DB port bound to 0.0.0.0 or all interfaces ("5432:5432" instead of "127.0.0.1:5432:5432")
      const portMatch = lineText.match(/^\s*-\s*['"]?(?:(0\.0\.0\.0):)?(\d{4,5}):(\d{4,5})['"]?/);
      if (portMatch) {
        const containerPort = portMatch[3];
        const dbName = DB_EXPOSED_PORTS.get(containerPort);
        if (dbName) {
          findings.push({
            id: `docker-db-port-exposed-${containerPort}-${i + 1}`,
            category: 'database-security',
            provider: 'docker',
            cwe: 'CWE-668',
            level: 'warning',
            title: `[Docker] Port ${dbName} (${containerPort}) Terbuka ke Semua Interface (0.0.0.0)`,
            detail: `${relFile}:${i + 1} mem-publish port ${dbName} tanpa mengikat ke \`127.0.0.1\`. Pada server/VPS dengan Docker, port ini melewati firewall UFW dan bisa diakses publik.`,
            file: relFile,
            line: i + 1,
            remediation: `Ikat port hanya ke localhost (\`"127.0.0.1:${portMatch[2]}:${containerPort}"\`) atau hapus mapping \`ports\` dan gunakan Docker internal network.`,
          });
          hasWarning = true;
          penalty += 15;
        }
      }

      // 1B. POSTGRES_HOST_AUTH_METHOD: trust
      if (/POSTGRES_HOST_AUTH_METHOD\s*[:=]\s*['"]?trust['"]?/i.test(lineText)) {
        findings.push({
          id: `docker-pg-trust-auth-${i + 1}`,
          category: 'database-security',
          provider: 'docker',
          cwe: 'CWE-306',
          level: 'critical',
          title: '[Docker] PostgreSQL Menggunakan `POSTGRES_HOST_AUTH_METHOD=trust` (Tanpa Password)',
          detail: `${relFile}:${i + 1} menonaktifkan autentikasi password PostgreSQL.`,
          file: relFile,
          line: i + 1,
          remediation: 'Hapus `POSTGRES_HOST_AUTH_METHOD=trust` dan gunakan `POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}` dengan `scram-sha-256`.',
        });
        hasCritical = true;
        penalty += 35;
      }

      // 1C. Weak/default hardcoded DB passwords in compose
      const pwMatch = lineText.match(
        /(POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|MYSQL_PASSWORD|MONGO_INITDB_ROOT_PASSWORD|REDIS_PASSWORD)\s*[:=]\s*['"]?([^'"\s#$]+)['"]?/i
      );
      if (pwMatch) {
        const key = pwMatch[1];
        const val = pwMatch[2].trim().toLowerCase();
        if (WEAK_DB_PASSWORDS.has(val) || val.length < 8) {
          findings.push({
            id: `docker-weak-db-password-${key}-${i + 1}`,
            category: 'database-security',
            provider: 'docker',
            cwe: 'CWE-521',
            level: 'critical',
            title: `[Docker] Password Database Lemah/Default Hardcoded (${key})`,
            detail: `${relFile}:${i + 1} menyetel ${key} dengan nilai lemah/default langsung di berkas Compose.`,
            file: relFile,
            line: i + 1,
            remediation: `Gunakan substitusi variabel environment (\`${key}: \${${key}:?required}\`) dengan password kuat acak minimal 16 karakter.`,
          });
          hasCritical = true;
          penalty += 30;
        }
      }
    }
  }

  // 2. Dockerfile Audit
  const dockerfilePath = path.join(targetDir, 'Dockerfile');
  if (fs.existsSync(dockerfilePath)) {
    const content = readFileSafe(dockerfilePath);
    if (content) {
      const relFile = path.relative(targetDir, dockerfilePath);
      // Secret baked into ENV or ARG
      const envSecretRegex =
        /^\s*(?:ENV|ARG)\s+([A-Za-z0-9_]*(?:SECRET|PASSWORD|PRIVATE_KEY|API_KEY|ACCESS_TOKEN|SERVICE_ROLE|DATABASE_URL)[A-Za-z0-9_]*)\s*[=\s]\s*['"]?([^\s'"$]+)['"]?/gim;
      let m: RegExpExecArray | null;
      while ((m = envSecretRegex.exec(content)) !== null) {
        if (!/^(?:changeme|placeholder|example|dummy)/i.test(m[2])) {
          const line = getLineNumber(content, m.index);
          findings.push({
            id: `docker-dockerfile-secret-${m[1]}-${line}`,
            category: 'database-security',
            provider: 'docker',
            cwe: 'CWE-798',
            level: 'critical',
            title: `[Docker] Rahasia '${m[1]}' Tertanam di Layer Image Dockerfile`,
            detail: `${relFile}:${line} menyimpan nilai rahasia melalui ENV/ARG sehingga permanen terbaca via \`docker history\`.`,
            file: relFile,
            line,
            remediation: 'Inject secret saat runtime (`docker run -e` / Docker Secrets) atau gunakan BuildKit `--mount=type=secret`.',
          });
          hasCritical = true;
          penalty += 35;
        }
      }

      // Check missing non-root USER in final stage
      const stages = content.split(/^\s*FROM\s+/im);
      const finalStage = stages[stages.length - 1] || '';
      if (stages.length > 1 && !/^\s*USER\s+(?!root\b|0\b)/im.test(finalStage)) {
        findings.push({
          id: 'docker-runs-as-root',
          category: 'database-security',
          provider: 'docker',
          cwe: 'CWE-250',
          level: 'warning',
          title: '[Docker] Container Berjalan Sebagai Root (Tanpa Instruksi USER Non-Root)',
          detail: `${relFile} tidak menetapkan \`USER\` non-root di stage akhir. Jika aplikasi dieksploitasi, penyerang memiliki hak root di dalam container.`,
          file: relFile,
          remediation: 'Tambahkan `USER node` (untuk image Node.js) atau buat user non-root khusus sebelum `CMD`/`ENTRYPOINT`.',
        });
        hasWarning = true;
        penalty += 10;
      }
    }
  }

  // 3. AWS (DynamoDB / S3) & Terraform Audit
  if (stack.clouds.includes('aws') || stack.clouds.includes('terraform') || stack.databases.includes('dynamodb') || stack.databases.includes('s3')) {
    const codeFiles = walkFiles(targetDir, CODE_EXTS, DEFAULT_EXCLUDE_DIRS, false);
    for (const fullPath of codeFiles) {
      const relFile = path.relative(targetDir, fullPath);
      if (isTestOrFixtureFile(relFile)) continue;
      const content = readFileSafe(fullPath);
      if (!content) continue;

      let m: RegExpExecArray | null;

      // 3A. S3 Public-Read-Write / Public-Read ACL
      const s3AclRegex = /\bACL\s*:\s*['"`](public-read-write|public-read|authenticated-read)['"`]/g;
      while ((m = s3AclRegex.exec(content)) !== null) {
        const line = getLineNumber(content, m.index);
        const isWrite = m[1] === 'public-read-write';
        findings.push({
          id: `aws-s3-public-acl-${path.basename(relFile)}-${line}`,
          category: 'database-security',
          provider: 'aws-s3',
          cwe: 'CWE-732',
          level: isWrite ? 'critical' : 'warning',
          title: `[AWS S3] ACL Objek/Bucket Publik (\`${m[1]}\`) Terdeteksi`,
          detail: `${relFile}:${line} menetapkan ACL \`${m[1]}\` pada objek S3.`,
          file: relFile,
          line,
          remediation: 'Gunakan bucket privat + S3 Block Public Access, dan sajikan file melalui Pre-Signed URL atau CloudFront OAC.',
        });
        if (isWrite) {
          hasCritical = true;
          penalty += 35;
        } else {
          hasWarning = true;
          penalty += 15;
        }
      }

      // 3B. DynamoDB Expression Injection via template literal
      const dynamoExprRegex =
        /\b(?:FilterExpression|KeyConditionExpression|UpdateExpression|ConditionExpression)\s*:\s*`[^`]*\$\{[^}]+\}[^`]*`/g;
      while ((m = dynamoExprRegex.exec(content)) !== null) {
        const line = getLineNumber(content, m.index);
        findings.push({
          id: `aws-dynamodb-expr-injection-${path.basename(relFile)}-${line}`,
          category: 'database-security',
          provider: 'aws-dynamodb',
          cwe: 'CWE-943',
          level: 'critical',
          title: '[AWS DynamoDB] Potensi Expression Injection via Template Literal',
          detail: `${relFile}:${line} menyisipkan variabel langsung ke dalam ekspresi DynamoDB alih-alih menggunakan ExpressionAttributeValues.`,
          file: relFile,
          line,
          remediation: 'Gunakan placeholder `:val` dan `#attr` bersama `ExpressionAttributeValues` & `ExpressionAttributeNames`.',
        });
        hasCritical = true;
        penalty += 30;
      }
    }

    // 3C. Terraform (.tf) & IAM/Bucket policy JSON checks
    const iacFiles = walkFiles(targetDir, new Set(['.tf', '.json', '.yml', '.yaml']), DEFAULT_EXCLUDE_DIRS, false, 6);
    for (const fullPath of iacFiles) {
      const base = path.basename(fullPath).toLowerCase();
      if (base === 'package.json' || base === 'package-lock.json' || base === 'tsconfig.json') continue;
      const content = readFileSafe(fullPath, 512 * 1024);
      if (!content) continue;
      const relFile = path.relative(targetDir, fullPath);

      if (fullPath.endsWith('.tf')) {
        const tfPublicAcl = /\bacl\s*=\s*"(public-read-write|public-read)"/g;
        let m: RegExpExecArray | null;
        while ((m = tfPublicAcl.exec(content)) !== null) {
          const line = getLineNumber(content, m.index);
          findings.push({
            id: `tf-s3-public-acl-${path.basename(relFile)}-${line}`,
            category: 'database-security',
            provider: 'terraform',
            cwe: 'CWE-732',
            level: m[1] === 'public-read-write' ? 'critical' : 'warning',
            title: `[Terraform] S3 Bucket ACL Publik (\`${m[1]}\`)`,
            detail: `${relFile}:${line} membuka akses publik pada bucket S3.`,
            file: relFile,
            line,
            remediation: 'Gunakan `acl = "private"` dan aktifkan `aws_s3_bucket_public_access_block`.',
          });
          if (m[1] === 'public-read-write') {
            hasCritical = true;
            penalty += 35;
          } else {
            hasWarning = true;
            penalty += 15;
          }
        }
      }

      // Overly permissive IAM statement: Effect Allow + Action "*" + Resource "*"
      if (
        /"Effect"\s*:\s*"Allow"/.test(content) &&
        /"Action"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])/.test(content) &&
        /"Resource"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])/.test(content)
      ) {
        const idx = content.indexOf('"Effect"');
        const line = getLineNumber(content, Math.max(0, idx));
        findings.push({
          id: `aws-iam-wildcard-admin-${path.basename(relFile)}-${line}`,
          category: 'database-security',
          provider: 'aws',
          cwe: 'CWE-732',
          level: 'critical',
          title: '[AWS IAM] Policy Wildcard Penuh (`Action: "*"` & `Resource: "*"`)',
          detail: `${relFile}:${line} memberikan izin administrator tak terbatas (\`Allow * on *\`) yang melanggar prinsip Least Privilege.`,
          file: relFile,
          line,
          remediation: 'Batasi `Action` ke operasi spesifik yang dibutuhkan dan kunci `Resource` ke ARN tertentu.',
        });
        hasCritical = true;
        penalty += 35;
      }
    }
  }

  if (findings.length === 0) {
    findings.push({
      id: 'cloud-infra-clean',
      category: 'database-security',
      provider: 'infra',
      level: 'info',
      title: '[Cloud & Docker Infra] Audit Container, IAM & Storage Lolos',
      detail: 'Tidak ditemukan port database publik, password default Docker, secret di Dockerfile, maupun policy IAM/S3 wildcard berbahaya.',
    });
  }

  return { provider: 'cloud-infra', findings, penalty, hasCritical, hasWarning };
}
