import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import type {
  SecurityFinding,
  SecurityPillarResult,
  SecurityStatus,
  StackProfile,
} from '../types.js';
import {
  CODE_EXTS,
  DEFAULT_EXCLUDE_DIRS,
  clampScore,
  getLineNumber,
  isLocalOrPrivateHost,
  isTestOrFixtureFile,
  parseDisabledJwtEdgeFunctions,
  parseEnvFile,
  readFileSafe,
  validateSupabaseJwt,
  walkFiles,
} from '../utils.js';
import { scanAstTaintFlows } from './ast-taint.js';
import { scanEndpointSecurityMatrix } from './endpoint-matrix.js';
import { scanGitHistorySecrets } from './supply-chain.js';
import { auditAiEraSecurity } from './ai-security.js';

const execFileAsync = promisify(execFile);

interface SecretPattern {
  id: string;
  name: string;
  provider: string;
  cwe: string;
  regex: RegExp;
  level: 'critical' | 'warning';
  remediation: string;
}

const HARDCODED_SECRET_PATTERNS: SecretPattern[] = [
  {
    id: 'postgres-uri',
    name: 'PostgreSQL Connection String dengan Kredensial',
    provider: 'postgresql',
    cwe: 'CWE-798',
    regex: /postgres(?:ql)?:\/\/[^:\s'"`${}]+:[^@\s'"`${}]+@[^\s'"`]+/gi,
    level: 'critical',
    remediation: 'Hapus URI PostgreSQL berpassword dari source code dan gunakan environment variable server (DATABASE_URL).',
  },
  {
    id: 'mongodb-uri',
    name: 'MongoDB Connection String dengan Kredensial',
    provider: 'mongodb',
    cwe: 'CWE-798',
    regex: /mongodb(?:\+srv)?:\/\/[^:\s'"`${}]+:[^@\s'"`${}]+@[^\s'"`]+/gi,
    level: 'critical',
    remediation: 'Hapus URI MongoDB Atlas/Server dari kode dan muat melalui environment variable MONGODB_URI.',
  },
  {
    id: 'mysql-uri',
    name: 'MySQL / MariaDB Connection String dengan Kredensial',
    provider: 'mysql',
    cwe: 'CWE-798',
    regex: /mysql2?:\/\/[^:\s'"`${}]+:[^@\s'"`${}]+@[^\s'"`]+/gi,
    level: 'critical',
    remediation: 'Simpan kredensial MySQL pada secret environment variable, bukan hardcoded di source code.',
  },
  {
    id: 'redis-uri',
    name: 'Redis Connection String dengan Password',
    provider: 'redis',
    cwe: 'CWE-798',
    regex: /rediss?:\/\/[^:\s'"`${}]*:[^@\s'"`${}]+@[^\s'"`]+/gi,
    level: 'critical',
    remediation: 'Hapus password Redis dari source code dan gunakan environment variable REDIS_URL.',
  },
  {
    id: 'aws-access-key',
    name: 'AWS Access Key ID (AKIA...)',
    provider: 'aws',
    cwe: 'CWE-798',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    level: 'critical',
    remediation: 'Segera revoke AWS Access Key di IAM Console dan gunakan IAM Role / OIDC / Secrets Manager.',
  },
  {
    id: 'private-key',
    name: 'Private RSA/EC/OpenSSH/PGP Key',
    provider: 'crypto',
    cwe: 'CWE-321',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----(?:\\n|\r?\n)[A-Za-z0-9+/=]{12,}/g,
    level: 'critical',
    remediation: 'Hapus private key dari repositori, rotasi sertifikat/key, dan muat dari Secret Manager.',
  },
  {
    id: 'github-token',
    name: 'GitHub Personal Access Token',
    provider: 'github',
    cwe: 'CWE-798',
    regex: /\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}|gho_[A-Za-z0-9]{36})\b/g,
    level: 'critical',
    remediation: 'Revoke GitHub token segera di GitHub Settings > Developer Settings dan gunakan GitHub Actions Secrets.',
  },
  {
    id: 'cloudflare-api-key',
    name: 'Cloudflare Global API Key / Token Hardcoded',
    provider: 'cloudflare',
    cwe: 'CWE-798',
    regex: /CLOUDFLARE_(?:API_KEY|API_TOKEN)\s*[:=]\s*['"][A-Za-z0-9_\-]{32,}['"]/gi,
    level: 'critical',
    remediation: 'Gunakan Scoped Cloudflare API Token melalui Wrangler/CI secrets, jangan di-hardcode.',
  },
  {
    id: 'midtrans-server-key',
    name: 'Midtrans Server Key Hardcoded',
    provider: 'midtrans',
    cwe: 'CWE-798',
    regex: /(?:SB-Mid-server-|Mid-server-)[A-Za-z0-9_\-]{12,}/g,
    level: 'critical',
    remediation: 'Pindahkan Midtrans Server Key ke secret backend/worker. Hanya expose Client Key ke browser.',
  },
  {
    id: 'stripe-secret-key',
    name: 'Stripe Secret / Restricted Key',
    provider: 'stripe',
    cwe: 'CWE-798',
    regex: /\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{20,}\b/g,
    level: 'critical',
    remediation: 'Rotasi Stripe key dan simpan hanya di environment backend; gunakan publishable key (pk_...) di frontend.',
  },
  {
    id: 'xendit-secret-key',
    name: 'Xendit Secret API Key',
    provider: 'xendit',
    cwe: 'CWE-798',
    regex: /\bxnd_(?:production|development)_[A-Za-z0-9]{24,}\b/g,
    level: 'critical',
    remediation: 'Simpan Xendit Secret Key di server environment variable dan rotasi key yang terlanjur terekspos.',
  },
  {
    id: 'openai-key',
    name: 'OpenAI Secret API Key',
    provider: 'openai',
    cwe: 'CWE-798',
    regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{40,}\b/g,
    level: 'critical',
    remediation: 'Revoke OpenAI API Key dan simpan di backend gateway/environment variable.',
  },
  {
    id: 'anthropic-key',
    name: 'Anthropic Claude API Key',
    provider: 'anthropic',
    cwe: 'CWE-798',
    regex: /\bsk-ant-api03-[A-Za-z0-9_\-]{40,}\b/g,
    level: 'critical',
    remediation: 'Revoke Anthropic API Key dan muat melalui environment backend.',
  },
  {
    id: 'groq-key',
    name: 'Groq API Key',
    provider: 'groq',
    cwe: 'CWE-798',
    regex: /\bgsk_[A-Za-z0-9]{40,}\b/g,
    level: 'critical',
    remediation: 'Pindahkan Groq API Key ke environment backend dan lakukan rotasi.',
  },
  {
    id: 'sendgrid-key',
    name: 'SendGrid API Key',
    provider: 'sendgrid',
    cwe: 'CWE-798',
    regex: /\bSG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{30,}\b/g,
    level: 'critical',
    remediation: 'Rotasi SendGrid API Key dan simpan di secret environment server.',
  },
  {
    id: 'slack-token',
    name: 'Slack Bot/User/App Token',
    provider: 'slack',
    cwe: 'CWE-798',
    regex: /\bxox[baprs]-[0-9]{10,}-[0-9A-Za-z-]{16,}\b/g,
    level: 'critical',
    remediation: 'Revoke token Slack dan muat melalui secret environment server.',
  },
  {
    id: 'discord-webhook',
    name: 'Discord Webhook URL Hardcoded',
    provider: 'discord',
    cwe: 'CWE-798',
    regex: /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_\-]{30,}/g,
    level: 'warning',
    remediation: 'Pindahkan Discord Webhook URL ke environment variable agar tidak disalahgunakan untuk spam.',
  },
];

const PUBLIC_ENV_PREFIX_REGEX = /^(?:VITE_|NEXT_PUBLIC_|NUXT_PUBLIC_|PUBLIC_|EXPO_PUBLIC_|REACT_APP_)/;
const SENSITIVE_ENV_KEY_REGEX =
  /(?:SERVICE_ROLE|SERVER_KEY|SECRET_KEY|PRIVATE_KEY|DATABASE_URL|MONGODB_URI|MONGO_URI|POSTGRES_URL|MYSQL_URL|REDIS_URL|DB_PASSWORD|ADMIN_SECRET|JWT_SECRET|AWS_SECRET|CLOUDFLARE_API_TOKEN|ENCRYPTION_KEY|WEBHOOK_SECRET)/i;

function isLikelyClientFile(relFile: string, stack: StackProfile): boolean {
  const norm = relFile.replace(/\\/g, '/').toLowerCase();
  if (
    /^(?:server|api|backend|worker|cloudflare-worker|functions|supabase\/functions|prisma|scripts|migrations)\//.test(norm) ||
    /\/(?:api|server|actions)\//.test(norm) ||
    /\.server\.[a-z]+$/.test(norm) ||
    /route\.[tj]sx?$/.test(norm)
  ) {
    return false;
  }
  if (
    /^(?:public|client\/src|web\/src|frontend\/src|components|pages|app)\//.test(norm) ||
    norm.endsWith('.tsx') ||
    norm.endsWith('.jsx') ||
    norm.endsWith('.vue') ||
    norm.endsWith('.svelte') ||
    norm.endsWith('.html')
  ) {
    return true;
  }
  const hasFrontendFw = stack.frameworks.some((f) =>
    ['vite', 'nextjs', 'nuxt', 'astro', 'sveltekit', 'remix', 'tanstack-start', 'lovable'].includes(f)
  );
  const hasBackendOnly =
    !hasFrontendFw && stack.frameworks.some((f) => ['express', 'fastify', 'hono', 'nestjs', 'node'].includes(f));
  if (hasBackendOnly) return false;
  return norm.startsWith('src/');
}

export async function auditApiSecrets(
  targetDir: string,
  stack: StackProfile,
  options: { skipGitHistory?: boolean; historyDepth?: number } = {}
): Promise<SecurityPillarResult> {
  const startTime = Date.now();
  const findings: SecurityFinding[] = [];
  let score = 100;
  let status: SecurityStatus = 'passed';

  const markCritical = (penalty = 30) => {
    status = 'failed';
    score = Math.min(score, 100 - penalty);
  };

  const markWarning = (penalty = 15) => {
    if (status === 'passed') status = 'warning';
    score = Math.min(score, 100 - penalty);
  };

  const reportedFindingsSet = new Set<string>();
  const pushUniqueFinding = (finding: SecurityFinding) => {
    const dedupKey = `${finding.id}::${finding.file || ''}::${finding.line || 0}`;
    if (reportedFindingsSet.has(dedupKey)) return;
    reportedFindingsSet.add(dedupKey);
    findings.push(finding);
  };

  const prodDomain = stack.productionTarget;
  const scanExts = new Set([...CODE_EXTS, '.html', '.json', '.jsonc', '.toml', '.yaml', '.yml']);
  const allProjectFiles = walkFiles(targetDir, scanExts, DEFAULT_EXCLUDE_DIRS, false);

  const jwtFinderRegex = /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
  let scannedFilesCount = 0;

  for (const filePath of allProjectFiles) {
    const relFile = path.relative(targetDir, filePath);
    const base = path.basename(filePath).toLowerCase();
    if (base === 'package-lock.json' || base === 'pnpm-lock.yaml' || base === 'yarn.lock' || base === 'bun.lock') {
      continue;
    }
    if (isTestOrFixtureFile(relFile)) continue;

    const content = readFileSafe(filePath, 1024 * 1024);
    if (!content) continue;
    scannedFilesCount++;

    const isClient = isLikelyClientFile(relFile, stack);
    const isCodeFile = CODE_EXTS.has(path.extname(filePath).toLowerCase()) || filePath.endsWith('.html');

    // 1. Universal Hardcoded Secret Patterns
    for (const pat of HARDCODED_SECRET_PATTERNS) {
      pat.regex.lastIndex = 0;
      const m = pat.regex.exec(content);
      if (m) {
        // Ignore obvious template placeholders inside connection URIs
        if (/(?:<password>|your[-_]|placeholder|example\.com|changeme)/i.test(m[0])) continue;
        const line = getLineNumber(content, m.index);
        pushUniqueFinding({
          id: `secret-${pat.id}-${path.basename(relFile)}-${line}`,
          category: 'api-secrets',
          provider: pat.provider,
          cwe: pat.cwe,
          level: pat.level,
          title: `Bocoran Kredensial Hardcoded: ${pat.name}`,
          detail: `Terdeteksi kredensial sensitif tertanam di ${relFile}:${line}.`,
          file: relFile,
          line,
          remediation: pat.remediation,
        });
        if (pat.level === 'critical') markCritical(70);
        else markWarning(20);
      }
    }

    // 2. Supabase Service Role & Expired JWT checks
    if (isClient) {
      const clientSecretRefRegex =
        /(?:(?:import\.meta\.env\.|process\.env\.|\benv\.|Deno\.env\.get\s*\(\s*['"]|\[\s*['"])(?:VITE_|NEXT_PUBLIC_|NUXT_PUBLIC_|PUBLIC_|REACT_APP_)?(?:SUPABASE_SERVICE_ROLE_KEY|DATABASE_URL|MONGODB_URI|REDIS_URL|AWS_SECRET_ACCESS_KEY|FIREBASE_PRIVATE_KEY)\b)/g;
      const srMatch = clientSecretRefRegex.exec(content);
      if (srMatch) {
        const line = getLineNumber(content, srMatch.index);
        pushUniqueFinding({
          id: `client-server-secret-ref-${path.basename(relFile)}-${line}`,
          category: 'api-secrets',
          provider: 'client-bundle',
          cwe: 'CWE-200',
          level: 'critical',
          title: 'Referensi Secret Server/Database di Kode Client Frontend',
          detail: `Terdeteksi referensi variabel rahasia server pada kode browser ${relFile}:${line} (${srMatch[0]}).`,
          file: relFile,
          line,
          remediation:
            'Hapus kredensial server/database dari kode frontend dan pindahkan operasi istimewa ke API Backend / Edge Function / Worker.',
        });
        markCritical(70);
      }
    }

    jwtFinderRegex.lastIndex = 0;
    let jwtMatch: RegExpExecArray | null;
    while ((jwtMatch = jwtFinderRegex.exec(content)) !== null) {
      const validation = validateSupabaseJwt(jwtMatch[0]);
      const line = getLineNumber(content, jwtMatch.index);
      if (validation.isValidJwt && validation.role === 'service_role') {
        pushUniqueFinding({
          id: `hardcoded-service-role-jwt-${path.basename(relFile)}-${line}`,
          category: 'api-secrets',
          provider: 'supabase',
          cwe: 'CWE-798',
          level: 'critical',
          title: isClient
            ? 'Kebocoran Token JWT Supabase Service Role di Kode Client'
            : 'Supabase Service Role JWT Hardcoded di Source Code',
          detail: `Ditemukan JWT dengan claim role="service_role" tertanam langsung di ${relFile}:${line}.`,
          file: relFile,
          line,
          remediation: 'Segera rotasi Service Role Key di dashboard Supabase dan muat hanya dari secret environment server.',
        });
        markCritical(75);
      } else if (isClient && validation.isValidJwt && validation.isIssuerSupabase && validation.isExpired) {
        pushUniqueFinding({
          id: `client-expired-jwt-${path.basename(relFile)}-${line}`,
          category: 'api-secrets',
          provider: 'supabase',
          cwe: 'CWE-613',
          level: 'critical',
          title: 'Token Supabase Hardcoded Kedaluwarsa di Kode Client',
          detail: `JWT Supabase di ${relFile}:${line} sudah kedaluwarsa sejak ${validation.expDateIso}.`,
          file: relFile,
          line,
          remediation: 'Ganti token hardcoded dengan environment variable Anon Key yang aktif.',
        });
        markCritical(60);
      }
    }

    // 3. Payment sandbox keys in client code when production target exists
    if (isClient && prodDomain) {
      const sbClientMatch = content.match(/SB-Mid-client-[A-Za-z0-9_\-]{10,}/);
      if (sbClientMatch && sbClientMatch.index !== undefined) {
        const line = getLineNumber(content, sbClientMatch.index);
        pushUniqueFinding({
          id: `client-midtrans-sandbox-${path.basename(relFile)}-${line}`,
          category: 'api-secrets',
          provider: 'midtrans',
          level: 'warning',
          title: 'Midtrans Sandbox Client Key (SB-) Ditemukan di Kode Client',
          detail: `Key sandbox ditemukan di ${relFile}:${line} padahal proyek menargetkan produksi (${prodDomain}).`,
          file: relFile,
          line,
          remediation: 'Gunakan Client Key produksi melalui environment variable produksi.',
        });
        markWarning(20);
      }
      const stripeTestPkMatch = content.match(/\bpk_test_[0-9a-zA-Z]{20,}/);
      if (stripeTestPkMatch && stripeTestPkMatch.index !== undefined) {
        const line = getLineNumber(content, stripeTestPkMatch.index);
        pushUniqueFinding({
          id: `client-stripe-sandbox-${path.basename(relFile)}-${line}`,
          category: 'api-secrets',
          provider: 'stripe',
          level: 'warning',
          title: 'Stripe Test Publishable Key (pk_test_) Ditemukan di Kode Client',
          detail: `Key testing Stripe ditemukan di ${relFile}:${line} pada proyek dengan target produksi (${prodDomain}).`,
          file: relFile,
          line,
          remediation: 'Gunakan pk_live_... melalui environment variable produksi.',
        });
        markWarning(20);
      }
    }

    // 4. Universal Web, Auth & Crypto SAST checks (code files only)
    if (isCodeFile) {
      // 4A. NODE_TLS_REJECT_UNAUTHORIZED = '0'
      const tlsOff =
        /(?:process\.env\.NODE_TLS_REJECT_UNAUTHORIZED|process\.env\[['"]NODE_TLS_REJECT_UNAUTHORIZED['"]\])\s*=\s*['"`]?0['"`]?/g.exec(
          content
        );
      if (tlsOff) {
        const line = getLineNumber(content, tlsOff.index);
        pushUniqueFinding({
          id: `web-tls-verification-disabled-${path.basename(relFile)}-${line}`,
          category: 'api-secrets',
          provider: 'web-sast',
          cwe: 'CWE-295',
          level: 'critical',
          title: 'Verifikasi Sertifikat TLS Global Dimatikan (NODE_TLS_REJECT_UNAUTHORIZED=0)',
          detail: `${relFile}:${line} menonaktifkan validasi sertifikat HTTPS untuk seluruh proses Node.js, membuka celah Man-in-the-Middle.`,
          file: relFile,
          line,
          remediation: 'Hapus `NODE_TLS_REJECT_UNAUTHORIZED=0` dan gunakan CA certificate valid (`NODE_EXTRA_CA_CERTS`).',
        });
        markCritical(60);
      }

      // 4B. Hardcoded JWT signing secret
      const jwtHardcodedSecret =
        /\bjwt\.(?:sign|verify)\s*\([^,\n]+,\s*['"`]([A-Za-z0-9!@#$%^&*_\-]{4,})['"`]/g.exec(content);
      if (jwtHardcodedSecret) {
        const line = getLineNumber(content, jwtHardcodedSecret.index);
        pushUniqueFinding({
          id: `auth-jwt-hardcoded-secret-${path.basename(relFile)}-${line}`,
          category: 'api-secrets',
          provider: 'web-sast',
          cwe: 'CWE-798',
          level: 'critical',
          title: 'JWT Secret Hardcoded di jwt.sign() / jwt.verify()',
          detail: `${relFile}:${line} menggunakan string literal statis sebagai kunci signing/verifikasi JWT. Penyerang yang melihat kode dapat memalsukan token admin.`,
          file: relFile,
          line,
          remediation: 'Muat secret dari `process.env.JWT_SECRET` (minimal 256-bit acak) dan gagal-cepat (fail-fast) jika env kosong.',
        });
        markCritical(70);
      }

      // 4C. jwt.decode() used without jwt.verify() in same file
      if (/\bjwt\.decode\s*\(/.test(content) && !/\bjwt\.verify\s*\(/.test(content)) {
        const idx = content.search(/\bjwt\.decode\s*\(/);
        const line = getLineNumber(content, idx);
        pushUniqueFinding({
          id: `auth-jwt-decode-unverified-${path.basename(relFile)}-${line}`,
          category: 'api-secrets',
          provider: 'web-sast',
          cwe: 'CWE-347',
          level: 'warning',
          title: 'Penggunaan jwt.decode() Tanpa jwt.verify() (Signature Tidak Diverifikasi)',
          detail: `${relFile}:${line} men-decode payload JWT tanpa memverifikasi tanda tangan kriptografisnya. Penyerang dapat memalsukan claim user/role.`,
          file: relFile,
          line,
          remediation: 'Gunakan `jwt.verify(token, secretOrPublicKey, { algorithms: [...] })` untuk autentikasi dan otorisasi.',
        });
        markWarning(20);
      }

      // 4D. CORS wildcard '*' combined with credentials: true
      const corsWildcardCreds =
        /(?:origin\s*:\s*(?:['"`]\*['"`]|true)[\s\S]{0,160}?credentials\s*:\s*true|credentials\s*:\s*true[\s\S]{0,160}?origin\s*:\s*(?:['"`]\*['"`]|true)|Access-Control-Allow-Origin['"`]?\s*[:=,]\s*['"`]\*['"`][\s\S]{0,180}?Access-Control-Allow-Credentials['"`]?\s*[:=,]\s*['"`]true['"`])/i.exec(
          content
        );
      if (corsWildcardCreds) {
        const line = getLineNumber(content, corsWildcardCreds.index);
        pushUniqueFinding({
          id: `web-cors-wildcard-credentials-${path.basename(relFile)}-${line}`,
          category: 'api-secrets',
          provider: 'web-sast',
          cwe: 'CWE-942',
          level: 'critical',
          title: 'Konfigurasi CORS Berbahaya: Wildcard Origin (*) dengan Credentials Aktif',
          detail: `${relFile}:${line} mengizinkan semua origin sekaligus mengaktifkan \`credentials: true\`, membuka celah pencurian data lintas situs (cross-origin credential theft).`,
          file: relFile,
          line,
          remediation: 'Tentukan allowlist domain origin secara eksplisit (`origin: ["https://app.domainanda.com"]`).',
        });
        markCritical(55);
      }

      // 4E. Dangerous eval() / new Function()
      const evalMatch =
        /(?:(?<![.\w`'"])eval\s*\(\s*(?!['"`\s)])|(?<![`'"])new\s+Function\s*\(\s*[^)'"`\s])/g.exec(content);
      if (evalMatch) {
        const line = getLineNumber(content, evalMatch.index);
        pushUniqueFinding({
          id: `web-dangerous-eval-${path.basename(relFile)}-${line}`,
          category: 'api-secrets',
          provider: 'web-sast',
          cwe: 'CWE-95',
          level: 'warning',
          title: 'Eksekusi Kode Dinamis Berbahaya (`eval` / `new Function`)',
          detail: `${relFile}:${line} memanggil \`eval()\` atau \`new Function()\`, berisiko Remote Code Execution / XSS jika menerima input eksternal.`,
          file: relFile,
          line,
          remediation: 'Ganti dengan parser aman (`JSON.parse`, lookup map, atau AST evaluator terbatas).',
        });
        markWarning(15);
      }

      // 4F. XSS sinks without DOMPurify / sanitizer in file (skip static <style> CSS & static string literals)
      if (!/(?:DOMPurify|sanitizeHtml|sanitize\(|xss\()/i.test(content)) {
        const xssRegex = /(?:dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*([\s\S]{1,220}?)\s*\}\s*\}|\bv-html\s*=\s*["']([^"']+)["'])/g;
        let xssMatch: RegExpExecArray | null;
        while ((xssMatch = xssRegex.exec(content)) !== null) {
          const beforeTag = content.slice(Math.max(0, xssMatch.index - 80), xssMatch.index);
          // Skip <style dangerouslySetInnerHTML={{ __html: ... }} /> (CSS keyframes / shadcn ChartStyle)
          if (/<style\b[^>]*$/i.test(beforeTag)) continue;
          const expr = (xssMatch[1] || xssMatch[2] || '').trim();
          // Skip escaped JSON-LD <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(...).replace(/</g, ...) }} />
          if (/<script\b[^>]*application\/ld\+json[^>]*$/i.test(beforeTag) && /JSON\.stringify[\s\S]*\.replace\s*\(\s*\/</i.test(expr)) {
            continue;
          }
          // Skip completely static single/double/template literals with zero ${...} interpolation
          const isStaticSingleOrDouble = /^(['"])(?:\\.|(?!\1)[\s\S])*\1$/.test(expr);
          const isStaticTemplate = /^`(?:\\.|[^`$]|\$(?!\{))*`$/.test(expr);
          if (isStaticSingleOrDouble || isStaticTemplate) continue;

          const line = getLineNumber(content, xssMatch.index);
          pushUniqueFinding({
            id: `web-xss-unsanitized-html-${path.basename(relFile)}-${line}`,
            category: 'api-secrets',
            provider: 'web-sast',
            cwe: 'CWE-79',
            level: 'warning',
            title: 'Potensi XSS: Render HTML Dinamis Tanpa Sanitasi (DOMPurify)',
            detail: `${relFile}:${line} merender HTML dinamis (${xssMatch[0].replace(/\s+/g, ' ').slice(0, 60)}...) tanpa terdeteksi fungsi sanitasi di berkas tersebut.`,
            file: relFile,
            line,
            remediation: 'Sanitasi HTML dengan `DOMPurify.sanitize(html)` sebelum merender, atau render menggunakan elemen JSX biasa.',
          });
          markWarning(15);
          break;
        }
      }

      // 4G. JSON-LD unescaped JSON.stringify inside application/ld+json script tag (XSS breakout)
      const jsonLdMatch =
        /<script\b[^>]*type\s*=\s*["']application\/ld\+json["'][^>]*>\s*\{\s*JSON\.stringify\s*\([^)]+\)\s*\}\s*<\/script>/gi.exec(
          content
        );
      if (jsonLdMatch) {
        const line = getLineNumber(content, jsonLdMatch.index);
        pushUniqueFinding({
          id: `web-xss-jsonld-breakout-${path.basename(relFile)}-${line}`,
          category: 'api-secrets',
          provider: 'web-sast',
          cwe: 'CWE-79',
          level: 'warning',
          title: 'Potensi Stored XSS: JSON.stringify() Mentah di Dalam <script type="application/ld+json">',
          detail: `${relFile}:${line} merender \`JSON.stringify(...)\` langsung di dalam tag \`<script type="application/ld+json">\` tanpa meng-escape karakter \`<\`. Input user yang memuat \`</script><script>...\` dapat mengeksekusi XSS di SSR.`,
          file: relFile,
          line,
          remediation: 'Escape `<`, `>`, `&` pada output JSON-LD: `JSON.stringify(data).replace(/</g, "\\\\u003c").replace(/>/g, "\\\\u003e").replace(/&/g, "\\\\u0026")`.',
        });
        markWarning(15);
      }

      // 4H. Weak PRNG Math.random() used directly for password / secret / token generation
      const weakRandSecret =
        /\b(?:password|secret|apiKey|resetToken|authToken|sessionToken)\s*[:=]\s*[^\n;]{0,60}Math\.random\s*\(/gi.exec(
          content
        );
      if (weakRandSecret) {
        const line = getLineNumber(content, weakRandSecret.index);
        pushUniqueFinding({
          id: `crypto-weak-math-random-${path.basename(relFile)}-${line}`,
          category: 'api-secrets',
          provider: 'web-sast',
          cwe: 'CWE-330',
          level: 'warning',
          title: 'Penggunaan Math.random() (Non-CSPRNG) untuk Password / Token Rahasia',
          detail: `${relFile}:${line} memakai \`Math.random()\` untuk membuat password/secret/token. \`Math.random()\` dapat ditebak dan tidak aman secara kriptografis.`,
          file: relFile,
          line,
          remediation: 'Gunakan CSPRNG seperti `crypto.getRandomValues(new Uint8Array(24))` atau `crypto.randomBytes(24)`.',
        });
        markWarning(15);
      }

      // 4I. Fail-open authentication / API-key secret guard
      const failOpenMatch =
        /\bif\s*\(\s*!\s*(?:expected|apiKey|secret|webhookSecret|internalKey|authToken|[a-zA-Z0-9_]*(?:ApiKey|Secret|WebhookKey|InternalKey|AuthKey))\s*\)\s*(?:\{\s*)?return\s*(?:\{\s*ok\s*:\s*true\b|true\b|next\s*\(\s*\))/g.exec(
          content
        );
      if (failOpenMatch) {
        const line = getLineNumber(content, failOpenMatch.index);
        pushUniqueFinding({
          id: `auth-fail-open-secret-${path.basename(relFile)}-${line}`,
          category: 'api-secrets',
          provider: 'web-sast',
          cwe: 'CWE-287',
          level: 'critical',
          title: 'Autentikasi Fail-Open: Endpoint Terbuka Publik Saat Env Secret Kosong',
          detail: `${relFile}:${line} mengembalikan status lolos (allow/ok) ketika variabel secret/API key tidak terkonfigurasi, sehingga endpoint privat dapat diakses tanpa autentikasi.`,
          file: relFile,
          line,
          remediation: 'Ubah menjadi fail-closed: kembalikan HTTP 500/401 ketika secret/API key server belum dikonfigurasi.',
        });
        markCritical(60);
      }

      // 4J. User Authorization JWT overriding Supabase service_role admin client
      const svcJwtOverrideMatch =
        /\bcreateClient\s*\(\s*[^,\n]+,\s*[a-zA-Z0-9_.]*service(?:_?role)?_?key\b[\s\S]{0,160}?headers\s*:\s*\{\s*['"]?Authorization['"]?\s*:\s*(?!['"`]Bearer\s+\$\{[^}]*service)/gi.exec(
          content
        );
      if (svcJwtOverrideMatch) {
        const line = getLineNumber(content, svcJwtOverrideMatch.index);
        pushUniqueFinding({
          id: `supabase-service-client-jwt-override-${path.basename(relFile)}-${line}`,
          category: 'api-secrets',
          provider: 'supabase',
          cwe: 'CWE-863',
          level: 'warning',
          title: '[Supabase] Header Authorization User Menimpa Client service_role',
          detail: `${relFile}:${line} menyuntikkan header Authorization user ke \`createClient(..., serviceKey, { global: { headers } })\` sehingga konteks admin turun menjadi role \`authenticated\` dan memicu kegagalan update/RLS terselubung.`,
          file: relFile,
          line,
          remediation: 'Pisahkan dua client: gunakan client ANON untuk `auth.getUser(token)` dan client `service_role` murni tanpa override header `Authorization` untuk operasi DB terotorisasi.',
        });
        markWarning(15);
      }

      // 4K. Unencoded payment/order/tx parameter interpolated directly into fetch() URL
      const rawUrlParamMatch =
        /\bfetch\s*\(\s*`[^`]*\$\{\s*(?:order_id|orderId|tx_hash|txHash|payment_id|paymentId|invoice_id|invoiceId|transaction_id|transactionId)\s*\}/g.exec(
          content
        );
      if (rawUrlParamMatch) {
        const line = getLineNumber(content, rawUrlParamMatch.index);
        pushUniqueFinding({
          id: `web-ssrf-unencoded-url-param-${path.basename(relFile)}-${line}`,
          category: 'api-secrets',
          provider: 'web-sast',
          cwe: 'CWE-918',
          level: 'warning',
          title: 'Potensi Replay / URL Parameter Pollution pada fetch() Pembayaran',
          detail: `${relFile}:${line} menyisipkan ID pesanan/transaksi langsung ke URL \`fetch()\` tanpa \`encodeURIComponent()\` maupun validasi format ketat, berisiko replay (\`ID?r=1\` / \`&param=\`) atau path traversal.`,
          file: relFile,
          line,
          remediation: 'Validasi format ID dengan regex ketat (misal \`/^[A-Za-z0-9_-]{8,36}$/\` atau \`/^0x[0-9a-fA-F]{64}$/\`), gunakan \`encodeURIComponent()\`, dan kunci idempotensi pada ID kanonik dari respons provider.',
        });
        markWarning(15);
      }

      // 4L. Open redirect check missing backslash rejection (/\evil.com bypass)
      const backslashRedirectRegex =
        /\.startsWith\(\s*['"]\/['"]\s*\)\s*&&\s*![a-zA-Z0-9_?.]+\.startsWith\(\s*['"]\/\/['"]\s*\)/g;
      const backslashMatch = backslashRedirectRegex.exec(content);
      if (backslashMatch) {
        const surrounding = content.slice(backslashMatch.index, backslashMatch.index + 220);
        if (!surrounding.includes('\\\\') && !surrounding.includes('/\\\\')) {
          const line = getLineNumber(content, backslashMatch.index);
          pushUniqueFinding({
            id: `web-open-redirect-backslash-${path.basename(relFile)}-${line}`,
            category: 'api-secrets',
            provider: 'web-sast',
            cwe: 'CWE-601',
            level: 'warning',
            title: 'Potensi Open Redirect via Bypass Backslash (/\\evil.com)',
            detail: `${relFile}:${line} hanya memeriksa awalan \`/\` dan menolak \`//\`, tetapi belum menolak \`/\\\` yang oleh browser dinormalisasi menjadi redirect lintas domain.`,
            file: relFile,
            line,
            remediation: 'Gunakan regex ketat `/^\\/(?!\\/|\\\\)/` untuk memastikan redirect selalu path lokal relatif.',
          });
          markWarning(15);
        }
      }

      // 4M. Multi-role table queried with .single() / .maybeSingle() without filtering a specific role (PGRST116 auth lockout)
      const multiRoleSingleRegex =
        /\.from\(\s*['"](?:user_roles|account_roles|member_roles)['"]\s*\)([\s\S]{0,220}?)\.(?:single|maybeSingle)\s*\(\s*\)/g;
      let mrMatch: RegExpExecArray | null;
      while ((mrMatch = multiRoleSingleRegex.exec(content)) !== null) {
        const chain = mrMatch[1];
        if (!/\.(?:eq|in)\(\s*['"]role['"]|\.limit\(\s*1\s*\)/i.test(chain)) {
          const line = getLineNumber(content, mrMatch.index);
          pushUniqueFinding({
            id: `auth-multi-role-single-lockout-${path.basename(relFile)}-${line}`,
            category: 'api-secrets',
            provider: 'supabase',
            cwe: 'CWE-863',
            level: 'warning',
            title: '[Supabase] Query Tabel Multi-Role Memakai .single()/.maybeSingle() Tanpa Filter Role',
            detail: `${relFile}:${line} memanggil \`.single()\`/\`.maybeSingle()\` pada tabel multi-role tanpa filter \`.eq('role', ...)\`/\`.in('role', ...)\`. Jika user memiliki lebih dari 1 role (misal user + admin), PostgREST mengembalikan error PGRST116 sehingga pengecekan otorisasi gagal atau terkunci.`,
            file: relFile,
            line,
            remediation:
              'Ambil seluruh baris role sebagai array lalu cek `roles.some(...)`, atau filter spesifik `.in("role", ["admin", "moderator"])` / `.eq("role", "admin")`.',
          });
          markWarning(15);
          break;
        }
      }

      // 4N. Server-side approval / invite handler letting non-admin (moderator/staff) assign unbounded role
      const normRel = relFile.replace(/\\/g, '/').toLowerCase();
      const isServerHandlerFile =
        /(?:^|\/)(?:supabase\/functions|routes\/api|pages\/api|app\/api|server|backend|controllers|handlers|cloudflare-worker|workers?)\//.test(
          normRel
        );
      if (
        isServerHandlerFile &&
        /(?:['"]moderator['"]|['"]staff['"]|['"]editor['"])/i.test(content)
      ) {
        const unboundedRoleAssign =
          /\brole\s*:\s*(?:pendingUser|pending|applicant|invite|invitation|body|payload|input|req\.body)\s*\.\s*role\b/.exec(
            content
          );
        if (unboundedRoleAssign) {
          const hasRoleAllowlist =
            /(?:ALLOWED_[A-Z0-9_]*ROLES|VALID_[A-Z0-9_]*ROLES|NON_ADMIN_ROLES|(?:pendingUser|pending|applicant|invite|invitation|body|payload|input|targetRole)[a-zA-Z0-9_?.]*\s*(?:===|!==)\s*['"]admin['"]|new\s+Set\s*\(\s*\[[^\]]*['"](?:user|member|seniman|kolektor|buyer|seller)['"])/i.test(
              content
            );
          if (!hasRoleAllowlist) {
            const line = getLineNumber(content, unboundedRoleAssign.index);
            pushUniqueFinding({
              id: `auth-role-approval-escalation-${path.basename(relFile)}-${line}`,
              category: 'api-secrets',
              provider: 'web-sast',
              cwe: 'CWE-269',
              level: 'critical',
              title: 'Potensi Eskalasi Role (Moderator -> Admin) pada Handler Approval Tanpa Allowlist Role',
              detail: `${relFile}:${line} mengizinkan moderator/staff mengeksekusi approval dan menyalin kolom \`role\` dinamis langsung dari data pending/payload tanpa allowlist role non-admin.`,
              file: relFile,
              line,
              remediation:
                'Batasi role yang boleh disetujui dengan allowlist eksplisit (misal `ALLOWED_APPROVAL_ROLES = new Set(["user", "member"])`) dan tolak tegas `admin`/`superadmin` dengan HTTP 403.',
            });
            markCritical(55);
          }
        }
      }

      // 4O. Server-side SSR / API proxy fetching a DB/stored URL without host allowlist or private-IP SSRF validation
      if (isServerHandlerFile) {
        const storedUrlFetchRegex =
          /\bfetch\s*\(\s*([a-zA-Z0-9_?.]+\.)?(cover_url|image_url|avatar_url|thumbnail_url|banner_url|webhook_url|callback_url|redirect_url|source_url|target_url|media_url|coverUrl|imageUrl|avatarUrl|thumbnailUrl|webhookUrl|callbackUrl|targetUrl|upstreamUrl)\b/g;
        let ssrfMatch: RegExpExecArray | null;
        while ((ssrfMatch = storedUrlFetchRegex.exec(content)) !== null) {
          const objPrefix = ssrfMatch[1] || '';
          const varName = ssrfMatch[2];
          // If it's a bare local variable (not obj.prop), skip if constructed directly from a trusted https:// or server-base template literal
          if (!objPrefix) {
            const trustedTemplateRe = new RegExp(
              `(?:const|let|var)\\s+${varName}\\s*=\\s*\`(?:https:\\/\\/|\\$\\{[a-zA-Z0-9_.?]*(?:Base|Url|Origin|Host|Endpoint|SUPABASE)[a-zA-Z0-9_.?]*\\}\\/)`,
              'i'
            );
            if (trustedTemplateRe.test(content)) continue;
          }
          const hasHostValidation =
            /(?:ALLOWED_[A-Z0-9_]*HOSTS?|SAFE_[A-Z0-9_]*HOSTS?|isAllowedHost|isSafeUrl|resolveSafe[A-Za-z0-9_]*Url|isPrivateIp|isLocalOrPrivateHost|\.hostname\s*===|\.hostname\.endsWith\()/i.test(
              content
            );
          if (!hasHostValidation) {
            const line = getLineNumber(content, ssrfMatch.index);
            pushUniqueFinding({
              id: `web-ssr-stored-url-ssrf-${path.basename(relFile)}-${line}`,
              category: 'api-secrets',
              provider: 'web-sast',
              cwe: 'CWE-918',
              level: 'warning',
              title: 'Potensi SSRF Server-Side: fetch() Langsung ke URL Tersimpan Tanpa Allowlist Host',
              detail: `${relFile}:${line} memanggil \`fetch()\` langsung ke URL media/webhook dari database/payload tanpa memvalidasi allowlist hostname atau memblokir alamat jaringan internal/metadata cloud.`,
              file: relFile,
              line,
              remediation:
                'Parse URL dengan `new URL()`, wajibkan `https:`, cocokkan `hostname` terhadap allowlist host resmi (atau blokir IP loopback/private/link-local `169.254.169.254`), dan pasang timeout via `AbortSignal.timeout()`.',
            });
            markWarning(15);
            break;
          }
        }
      }

      // 4P. Supabase auth.getClaims() checking truthiness of claims without verifying claims.sub or authenticated role (anon JWT bypass)
      const getClaimsMatch = /\.auth\.getClaims\s*\(/g.exec(content);
      if (getClaimsMatch) {
        const after = content.slice(getClaimsMatch.index, getClaimsMatch.index + 320);
        const checksClaimsObjectOnly = /!\s*[a-zA-Z0-9_?.]+\.claims\b(?!\s*\??\.\s*sub\b)/.test(after);
        const verifiesSubOrRole = /claims\??\.sub\b|claims\??\.role\s*===?\s*['"]authenticated['"]/.test(after);
        if (checksClaimsObjectOnly && !verifiesSubOrRole) {
          const line = getLineNumber(content, getClaimsMatch.index);
          pushUniqueFinding({
            id: `auth-getclaims-anon-bypass-${path.basename(relFile)}-${line}`,
            category: 'api-secrets',
            provider: 'supabase',
            cwe: 'CWE-287',
            level: 'critical',
            title: '[Supabase] Bypass Autentikasi Anon JWT pada auth.getClaims() Tanpa Cek claims.sub',
            detail: `${relFile}:${line} memanggil \`auth.getClaims()\` dan hanya memeriksa keberadaan objek \`claims\` tanpa memvalidasi \`claims.sub\` atau \`claims.role === 'authenticated'\`. Token publik \`SUPABASE_ANON_KEY\` adalah JWT valid sehingga lolos autentikasi tanpa login.`,
            file: relFile,
            line,
            remediation: 'Gunakan `await supabase.auth.getUser(token)` atau pastikan `claims.role === "authenticated"` dan `Boolean(claims.sub)`.',
          });
          markCritical(60);
        }
      }

      // 4Q. Fail-open auth block wrapped inside `if (supabaseUrl && serviceRoleKey)` with no else / early guard
      if (isServerHandlerFile) {
        const envWrapMatch =
          /\bif\s*\(\s*supabaseUrl\s*&&\s*(?:supabaseServiceKey|serviceRoleKey|serviceKey)\s*\)\s*\{([\s\S]{0,1200}?)\n\s*\}(?!\s*else\b)/.exec(
            content
          );
        if (
          envWrapMatch &&
          /(?:auth\.getUser|Unauthorized|isAllowed|isAuthorized)/i.test(envWrapMatch[1]) &&
          !/if\s*\(\s*!\s*supabaseUrl\s*\|\|\s*!\s*(?:supabaseServiceKey|serviceRoleKey|serviceKey)/.test(
            content.slice(0, envWrapMatch.index)
          )
        ) {
          const line = getLineNumber(content, envWrapMatch.index);
          pushUniqueFinding({
            id: `auth-fail-open-env-wrap-${path.basename(relFile)}-${line}`,
            category: 'api-secrets',
            provider: 'web-sast',
            cwe: 'CWE-287',
            level: 'critical',
            title: 'Autentikasi Fail-Open: Blok Verifikasi Auth Terlewati Saat Env Supabase Kosong',
            detail: `${relFile}:${line} membungkus seluruh verifikasi autentikasi di dalam \`if (supabaseUrl && serviceRoleKey) { ... }\` tanpa cabang \`else\` maupun guard fail-closed sebelumnya, sehingga endpoint terbuka tanpa auth bila env tidak diset.`,
            file: relFile,
            line,
            remediation: 'Tambahkan guard fail-closed di awal handler: `if (!supabaseUrl || !serviceRoleKey) return new Response("Server configuration error", { status: 500 });`.',
          });
          markCritical(60);
        }

        // 4R. Outbound URL preview/proxy with SSRF host check but default redirect following (3xx SSRF bypass)
        if (
          /(?:isBlockedHost|ALLOWED_FETCH_DOMAINS|ALLOWED_HOSTS)\b/.test(content) &&
          /\bfetch\s*\(/.test(content) &&
          !/redirect\s*:\s*['"](?:manual|error)['"]/.test(content) &&
          !relFile.toLowerCase().includes('ogcoverhelper')
        ) {
          const fetchIdx = content.search(/\bfetch\s*\(/);
          const line = getLineNumber(content, fetchIdx);
          pushUniqueFinding({
            id: `web-ssrf-redirect-follow-${path.basename(relFile)}-${line}`,
            category: 'api-secrets',
            provider: 'web-sast',
            cwe: 'CWE-918',
            level: 'warning',
            title: 'Potensi Bypass SSRF via HTTP 3xx Redirect pada fetch() Server-Side',
            detail: `${relFile}:${line} menerapkan validasi host SSRF sebelum \`fetch()\`, tetapi tidak menyetel \`redirect: "manual"\` atau \`redirect: "error"\`. Redirect 302 dari domain yang diizinkan dapat mengarahkan request ke \`169.254.169.254\` atau \`127.0.0.1\`.`,
            file: relFile,
            line,
            remediation: 'Setel `redirect: "error"` atau `redirect: "manual"` dan validasi ulang setiap header `Location` terhadap allowlist host & blokir IP privat.',
          });
          markWarning(15);
        }
      }

      // 4S. Hardcoded admin unlock code / default admin password fallback (JS/TS/Python)
      const hardcodedAdminBackdoor =
        /(?:(?:const|let|var)\s+(?:adminCode|adminSecret|adminPassword|backdoorCode|masterCode|superAdminPassword)\s*=\s*['"](?!changeme|placeholder|example|your[-_])[^'"\s]{4,}['"]|(?:ADMIN_PASSWORD|ADMIN_PASS|ADMIN_SECRET|GATEWAY_ADMIN_PASSWORD)[\s\S]{0,45}?(?:\|\||\?\?|,\s*)\s*['"](?!changeme|placeholder|example|your[-_])[^'"\s]{4,}['"])/.exec(
          content
        );
      if (hardcodedAdminBackdoor) {
        const line = getLineNumber(content, hardcodedAdminBackdoor.index);
        pushUniqueFinding({
          id: `auth-hardcoded-admin-backdoor-${path.basename(relFile)}-${line}`,
          category: 'api-secrets',
          provider: 'web-sast',
          cwe: 'CWE-798',
          level: 'critical',
          title: 'Kode / Password Admin Hardcoded atau Default Fallback Terdeteksi',
          detail: `${relFile}:${line} menanamkan kode akses/password admin statis atau nilai fallback default langsung di source code.`,
          file: relFile,
          line,
          remediation: 'Hapus kode/password admin hardcoded dan wajibkan autentikasi berbasis role DB atau environment secret fail-closed tanpa fallback default.',
        });
        markCritical(65);
      }

      // 4T. Storage key authorization using loose substring `.includes(userId)` (spoofable via path segment)
      if (isServerHandlerFile && /(?:sign-read|get-signed-url|getSignedUrl|S3Client|\bR2\b|BUCKET|storage)/i.test(relFile + '\n' + content)) {
        const includesUserRegex =
          /\b(?:lowerKey|key|storageKey|objectKey|fileKey)\s*\.\s*includes\s*\(\s*(?:user\.id|callingUser\.id|authUser\.id|row\.user_id|userId)\b/g;
        const looseInc = includesUserRegex.exec(content);
        if (looseInc) {
          const line = getLineNumber(content, looseInc.index);
          pushUniqueFinding({
            id: `storage-key-substring-ownership-${path.basename(relFile)}-${line}`,
            category: 'api-secrets',
            provider: 'web-sast',
            cwe: 'CWE-284',
            level: 'warning',
            title: '[Storage ACL] Validasi Key Storage Memakai Substring .includes() (Risiko Key Spoofing)',
            detail: `${relFile}:${line} memvalidasi kepemilikan object storage dengan \`key.includes(...)\` alih-alih jangkar prefix (\`startsWith(\`\${userId}/\`) \`). Penyerang dapat menyisipkan ID user lain di dalam nama file atau folder miliknya.`,
            file: relFile,
            line,
            remediation: 'Gunakan pencocokan prefix berjangkar `startsWith(`${userId}/`)` atau batas segmen eksplisit sesuai struktur folder upload resmi.',
          });
          markWarning(15);
        }
      }

      // 4U. Serverless / Edge Function returning `{ error: ... }` with HTTP `status: 200` (masks auth/validation failures)
      if (isServerHandlerFile) {
        const http200ErrorMatch =
          /\bnew\s+Response\s*\(\s*JSON\.stringify\s*\(\s*\{[^}]{0,160}\berror\s*:[^}]{0,160}\}\s*\)\s*,\s*\{[^}]{0,160}\bstatus\s*:\s*200\b/.exec(
            content
          );
        if (http200ErrorMatch) {
          const line = getLineNumber(content, http200ErrorMatch.index);
          pushUniqueFinding({
            id: `api-http-200-error-masking-${path.basename(relFile)}-${line}`,
            category: 'api-secrets',
            provider: 'web-sast',
            cwe: 'CWE-390',
            level: 'warning',
            title: 'Endpoint Mengembalikan Payload { error } dengan Status HTTP 200 OK',
            detail: `${relFile}:${line} mengembalikan respons error API dengan \`status: 200\`, sehingga client dan sistem monitoring menganggap permintaan gagal sebagai sukses.`,
            file: relFile,
            line,
            remediation: 'Kembalikan status HTTP yang semantik sesuai kegagalan (`400`, `401`, `403`, `422`, atau `500`), bukan `200`.',
          });
          markWarning(10);
        }
      }
    }
  }

  // 5. Supabase Webhook Edge Functions verify_jwt check
  const supabaseConfigToml = path.join(targetDir, 'supabase', 'config.toml');
  const supabaseFunctionsDir = path.join(targetDir, 'supabase', 'functions');
  if (fs.existsSync(supabaseConfigToml) && fs.existsSync(supabaseFunctionsDir)) {
    const tomlContent = readFileSafe(supabaseConfigToml);
    if (tomlContent) {
      const disabledJwtSet = parseDisabledJwtEdgeFunctions(tomlContent);
      try {
        const fnDirs = fs.readdirSync(supabaseFunctionsDir, { withFileTypes: true });
        for (const entry of fnDirs) {
          if (!entry.isDirectory() || entry.name.startsWith('_')) continue;
          const fnEntryPath = path.join(supabaseFunctionsDir, entry.name, 'index.ts');
          if (!fs.existsSync(fnEntryPath)) continue;

          if (/-webhook$/i.test(entry.name) && !disabledJwtSet.has(entry.name)) {
            pushUniqueFinding({
              id: `edge-webhook-missing-verify-jwt-false-${entry.name}`,
              category: 'api-secrets',
              provider: 'supabase',
              level: 'warning',
              title: `[Supabase] Webhook Edge Function '${entry.name}' Belum Mematikan verify_jwt`,
              detail: `Webhook ${entry.name} tidak terdaftar dengan \`verify_jwt = false\` di supabase/config.toml sehingga gateway dapat menolak payload webhook (401).`,
              file: 'supabase/config.toml',
              remediation: `Tambahkan \`[functions.${entry.name}]\` dengan \`verify_jwt = false\` di supabase/config.toml dan verifikasi HMAC signature di handler.`,
            });
            markWarning(15);
            continue;
          }

          // Pure internal/cron/trigger Edge Functions authenticated via INTERNAL_API_KEY or x-webhook-secret
          // (without user JWT auth.getUser) require `verify_jwt = false` so gateway doesn't reject non-JWT keys with 401.
          if (!disabledJwtSet.has(entry.name)) {
            const fnCode = readFileSafe(fnEntryPath);
            if (fnCode) {
              const usesNonJwtInternalSecret =
                /(?:INTERNAL_API_KEY|x-webhook-secret|x-internal-key|verifyInternalAuth\s*\()/.test(fnCode);
              const acceptsUserJwt = /\.auth\.getUser\s*\(/.test(fnCode);
              if (usesNonJwtInternalSecret && !acceptsUserJwt) {
                pushUniqueFinding({
                  id: `edge-internal-key-verify-jwt-mismatch-${entry.name}`,
                  category: 'api-secrets',
                  provider: 'supabase',
                  cwe: 'CWE-287',
                  level: 'warning',
                  title: `[Supabase] Edge Function Internal '${entry.name}' Belum Disetel verify_jwt = false`,
                  detail: `${entry.name} memverifikasi caller via \`INTERNAL_API_KEY\` / \`x-webhook-secret\` (non-JWT), tetapi tidak memiliki \`verify_jwt = false\` di supabase/config.toml sehingga gateway Supabase akan menolak trigger/cron dengan 401 Invalid JWT.`,
                  file: 'supabase/config.toml',
                  remediation: `Tambahkan \`[functions.${entry.name}]\` dengan \`verify_jwt = false\` di supabase/config.toml dan pastikan autentikasi fail-closed constant-time tetap aktif di handler.`,
                });
                markWarning(10);
              }
            }
          }
        }
      } catch {
        // ignore
      }
    }
  }

  // 6. .env* Git-Tracking & Credential Audit
  const envFilesToScan = ['.env', '.env.local', '.env.production', '.env.staging', '.env.development'];
  try {
    const gitTracked = await execFileAsync('git', ['ls-files', '--', ...envFilesToScan], {
      cwd: targetDir,
      timeout: 3000,
    });
    if (gitTracked.stdout && gitTracked.stdout.trim().length > 0) {
      const trackedList = gitTracked.stdout.trim().split(/\r?\n/).filter(Boolean);
      for (const trackedEnv of trackedList) {
        const fullTrackedPath = path.join(targetDir, trackedEnv);
        let containsNonPublicSecrets = false;
        const trackedContent = readFileSafe(fullTrackedPath);
        if (trackedContent) {
          const entries = parseEnvFile(trackedContent);
          containsNonPublicSecrets = entries.some(
            (e) => !PUBLIC_ENV_PREFIX_REGEX.test(e.key) || SENSITIVE_ENV_KEY_REGEX.test(e.key)
          );
        }
        if (trackedEnv === '.env' || trackedEnv === '.env.local' || containsNonPublicSecrets) {
          pushUniqueFinding({
            id: `secret-env-git-tracked-${trackedEnv}`,
            category: 'api-secrets',
            provider: 'env',
            cwe: 'CWE-312',
            level: 'critical',
            title: `Berkas Rahasia ${trackedEnv} Terlacak di Git Repository`,
            detail: `Berkas ${trackedEnv} berisiko membocorkan rahasia/kredensial database ke riwayat Git.`,
            file: trackedEnv,
            remediation: `Jalankan \`git rm --cached ${trackedEnv}\`, tambahkan ke \`.gitignore\`, dan rotasi secret yang sudah ter-commit.`,
          });
          markCritical(65);
        }
      }
    }
  } catch {
    // not a git repo
  }

  const hasSupabaseAnonAnywhere = envFilesToScan.some((f) => {
    const content = readFileSafe(path.join(targetDir, f));
    if (!content) return false;
    return parseEnvFile(content).some(
      (e) => /(?:VITE_|NEXT_PUBLIC_|PUBLIC_)?SUPABASE_ANON_KEY$/.test(e.key) && e.value.trim().length > 0
    );
  });

  for (const envF of envFilesToScan) {
    const envContent = readFileSafe(path.join(targetDir, envF));
    if (!envContent) continue;

    const entries = parseEnvFile(envContent);
    const isDevOnlyEnv = envF === '.env.development';
    const isStrictProdEnv =
      envF === '.env.production' || envF === '.env.staging' || (envF === '.env' && Boolean(prodDomain));

    // Supabase URL & Anon Key validation (supports VITE_, NEXT_PUBLIC_, PUBLIC_, plain)
    const urlEntry = entries.find((e) => /^(?:VITE_|NEXT_PUBLIC_|NUXT_PUBLIC_|PUBLIC_)?SUPABASE_URL$/.test(e.key));
    const anonEntry = entries.find((e) =>
      /^(?:VITE_|NEXT_PUBLIC_|NUXT_PUBLIC_|PUBLIC_)?SUPABASE_ANON_KEY$/.test(e.key)
    );
    let parsedUrlProjectRef: string | undefined;

    if (urlEntry) {
      const rawUrl = urlEntry.value;
      const isPlaceholder =
        !rawUrl || /your[-_]project|<.*>|placeholder|example\.com|changeme|xxxx/i.test(rawUrl);

      if (isPlaceholder) {
        pushUniqueFinding({
          id: `env-supabase-url-placeholder-${envF}`,
          category: 'api-secrets',
          provider: 'supabase',
          level: isDevOnlyEnv ? 'warning' : 'critical',
          title: `${urlEntry.key} Masih Placeholder/Kosong (${envF})`,
          detail: `${envF}:${urlEntry.line} tidak mengarah ke instance Supabase aktif ("${rawUrl}").`,
          file: envF,
          line: urlEntry.line,
          remediation: 'Isi dengan URL HTTPS resmi project Supabase Anda (https://<project-ref>.supabase.co).',
        });
        if (isDevOnlyEnv) markWarning(15);
        else markCritical(70);
      } else {
        try {
          const parsed = new URL(rawUrl);
          if (!isDevOnlyEnv && isLocalOrPrivateHost(parsed.hostname)) {
            pushUniqueFinding({
              id: `prod-mismatch-supabase-localhost-${envF}`,
              category: 'api-secrets',
              provider: 'supabase',
              level: 'critical',
              title: `Konfigurasi Supabase Mengarah ke Localhost/IP Privat (${envF})`,
              detail: `${envF}:${urlEntry.line} menyetel ${urlEntry.key} ke "${rawUrl}".`,
              file: envF,
              line: urlEntry.line,
              remediation: 'Ubah ke instance Supabase Cloud produksi resmi (https://<project-ref>.supabase.co).',
            });
            markCritical(70);
          } else if (!isDevOnlyEnv && parsed.protocol !== 'https:') {
            pushUniqueFinding({
              id: `env-supabase-url-insecure-http-${envF}`,
              category: 'api-secrets',
              provider: 'supabase',
              cwe: 'CWE-319',
              level: 'critical',
              title: `${urlEntry.key} Tidak Menggunakan HTTPS (${envF})`,
              detail: `URL "${rawUrl}" pada ${envF}:${urlEntry.line} menggunakan ${parsed.protocol}.`,
              file: envF,
              line: urlEntry.line,
              remediation: 'Gunakan URL HTTPS resmi.',
            });
            markCritical(65);
          } else {
            const officialMatch = parsed.hostname.match(/^([a-z0-9-]+)\.supabase\.(co|in)$/i);
            if (officialMatch) parsedUrlProjectRef = officialMatch[1];
          }
        } catch {
          pushUniqueFinding({
            id: `env-supabase-url-malformed-${envF}`,
            category: 'api-secrets',
            provider: 'supabase',
            level: 'critical',
            title: `Format ${urlEntry.key} Tidak Valid (${envF})`,
            detail: `Nilai "${rawUrl}" pada ${envF}:${urlEntry.line} bukan URL valid.`,
            file: envF,
            line: urlEntry.line,
            remediation: 'Perbaiki menjadi format https://<project-ref>.supabase.co.',
          });
          markCritical(70);
        }
      }
    }

    if (anonEntry) {
      const jwtCheck = validateSupabaseJwt(anonEntry.value);
      if (!jwtCheck.isValidJwt) {
        pushUniqueFinding({
          id: `env-anon-jwt-invalid-${envF}`,
          category: 'api-secrets',
          provider: 'supabase',
          level: 'critical',
          title: `${anonEntry.key} Bukan JWT Valid (${envF})`,
          detail: `Validasi JWT gagal pada ${envF}:${anonEntry.line}: ${jwtCheck.errorReason}`,
          file: envF,
          line: anonEntry.line,
          remediation: 'Salin ulang Anon Public Key dari Supabase Dashboard > Settings > API.',
        });
        markCritical(70);
      } else {
        if (jwtCheck.role === 'service_role') {
          pushUniqueFinding({
            id: `env-anon-contains-service-role-${envF}`,
            category: 'api-secrets',
            provider: 'supabase',
            cwe: 'CWE-200',
            level: 'critical',
            title: `Service Role Key Dimasukkan ke ${anonEntry.key} (${envF})`,
            detail: `JWT di ${envF}:${anonEntry.line} memiliki role="service_role" yang berbahaya jika terekspos ke browser!`,
            file: envF,
            line: anonEntry.line,
            remediation: 'Segera ganti dengan JWT ber-role "anon" dan rotasi Service Role Key Anda.',
          });
          markCritical(85);
        } else if (jwtCheck.isExpired) {
          pushUniqueFinding({
            id: `env-anon-jwt-expired-${envF}`,
            category: 'api-secrets',
            provider: 'supabase',
            level: 'critical',
            title: `${anonEntry.key} Sudah Kedaluwarsa (${envF})`,
            detail: `JWT di ${envF}:${anonEntry.line} kedaluwarsa pada ${jwtCheck.expDateIso}.`,
            file: envF,
            line: anonEntry.line,
            remediation: 'Perbarui Anon Key dengan token aktif dari Supabase Dashboard.',
          });
          markCritical(75);
        } else if (jwtCheck.isExpiringSoon) {
          pushUniqueFinding({
            id: `env-anon-jwt-expiring-soon-${envF}`,
            category: 'api-secrets',
            provider: 'supabase',
            level: 'warning',
            title: `${anonEntry.key} Akan Segera Kedaluwarsa (${envF})`,
            detail: `JWT di ${envF}:${anonEntry.line} kedaluwarsa pada ${jwtCheck.expDateIso} (< 7 hari).`,
            file: envF,
            line: anonEntry.line,
            remediation: 'Siapkan rotasi Anon Key sebelum tanggal kedaluwarsa.',
          });
          markWarning(15);
        }

        if (parsedUrlProjectRef && jwtCheck.ref && parsedUrlProjectRef !== jwtCheck.ref) {
          pushUniqueFinding({
            id: `env-supabase-ref-mismatch-${envF}`,
            category: 'api-secrets',
            provider: 'supabase',
            level: 'critical',
            title: `Project Ref URL dan Anon Key Tidak Cocok (${envF})`,
            detail: `URL merujuk ke project "${parsedUrlProjectRef}", sedangkan JWT milik project "${jwtCheck.ref}".`,
            file: envF,
            line: anonEntry.line,
            remediation: 'Pastikan SUPABASE_URL dan SUPABASE_ANON_KEY berasal dari project yang sama.',
          });
          markCritical(75);
        }
      }
    } else if (urlEntry && !isDevOnlyEnv && (!hasSupabaseAnonAnywhere || envF === '.env.production')) {
      pushUniqueFinding({
        id: `env-missing-anon-key-${envF}`,
        category: 'api-secrets',
        provider: 'supabase',
        level: 'critical',
        title: `SUPABASE_ANON_KEY Tidak Ditemukan (${envF})`,
        detail: `${envF} mendefinisikan ${urlEntry.key} tanpa SUPABASE_ANON_KEY.`,
        file: envF,
        line: urlEntry.line,
        remediation: 'Tambahkan SUPABASE_ANON_KEY yang valid pada berkas environment ini.',
      });
      markCritical(65);
    }

    // Universal checks per env entry
    for (const entry of entries) {
      // Public prefix exposing server/database secret
      if (PUBLIC_ENV_PREFIX_REGEX.test(entry.key) && SENSITIVE_ENV_KEY_REGEX.test(entry.key)) {
        pushUniqueFinding({
          id: `env-public-secret-expose-${envF}-${entry.key}`,
          category: 'api-secrets',
          provider: 'env',
          cwe: 'CWE-200',
          level: 'critical',
          title: `Variabel Rahasia Server Ter-expose ke Browser via Prefix Publik (${entry.key})`,
          detail: `Variabel ${entry.key} di ${envF}:${entry.line} memiliki prefix publik (VITE_/NEXT_PUBLIC_/dll.) sehingga ikut masuk ke bundle JavaScript browser.`,
          file: envF,
          line: entry.line,
          remediation: `Hapus prefix publik dari ${entry.key} dan gunakan hanya di server/API route/Worker.`,
        });
        markCritical(80);
      }

      // Database URI pointing to localhost in strict production env
      if (
        isStrictProdEnv &&
        /^(?:DATABASE_URL|MONGODB_URI|MONGO_URI|POSTGRES_URL|MYSQL_URL|REDIS_URL)$/i.test(entry.key) &&
        /^(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql2?|rediss?):\/\/(?:[^@]*@)?(?:localhost|127\.0\.0\.1|0\.0\.0\.0)/i.test(
          entry.value
        )
      ) {
        pushUniqueFinding({
          id: `env-prod-db-localhost-${envF}-${entry.key}`,
          category: 'api-secrets',
          provider: 'env',
          level: 'critical',
          title: `${entry.key} Mengarah ke Localhost pada Konfigurasi Produksi (${envF})`,
          detail: `${envF}:${entry.line} menyetel ${entry.key} ke localhost/127.0.0.1 pada environment produksi.`,
          file: envF,
          line: entry.line,
          remediation: `Arahkan ${entry.key} ke host database produksi terenkripsi (TLS/SSL).`,
        });
        markCritical(70);
      }

      // Sandbox payment keys in non-dev env
      if (!isDevOnlyEnv) {
        const isMidtransSandboxVal =
          /^SB-(?:Mid-)?/i.test(entry.value) && /MIDTRANS|SB-Mid-/i.test(`${entry.key}=${entry.value}`);
        const isMidtransProdFlagFalse =
          /(?:VITE_)?MIDTRANS_IS_PRODUCTION$/i.test(entry.key) && entry.value.toLowerCase() === 'false';

        if (isMidtransSandboxVal || isMidtransProdFlagFalse) {
          const level = isStrictProdEnv ? 'critical' : 'warning';
          pushUniqueFinding({
            id: `prod-mismatch-midtrans-sandbox-${envF}-${entry.key}`,
            category: 'api-secrets',
            provider: 'midtrans',
            level,
            title: `Kredensial Midtrans Mode Sandbox di ${envF}`,
            detail: `${entry.key} pada ${envF}:${entry.line} menggunakan konfigurasi Sandbox.`,
            file: envF,
            line: entry.line,
            remediation: 'Ganti dengan Midtrans Production Key resmi dan set MIDTRANS_IS_PRODUCTION=true.',
          });
          if (level === 'critical') markCritical(60);
          else markWarning(20);
        }

        if (/^(?:sk|rk|pk)_test_[0-9a-zA-Z]{16,}/.test(entry.value)) {
          const level = isStrictProdEnv ? 'critical' : 'warning';
          pushUniqueFinding({
            id: `prod-mismatch-stripe-sandbox-${envF}-${entry.key}`,
            category: 'api-secrets',
            provider: 'stripe',
            level,
            title: `Kredensial Stripe Mode Test/Sandbox di ${envF}`,
            detail: `${entry.key} pada ${envF}:${entry.line} menggunakan Stripe test key.`,
            file: envF,
            line: entry.line,
            remediation: 'Ganti dengan Stripe Live Key (pk_live_... / sk_live_...) untuk produksi.',
          });
          if (level === 'critical') markCritical(60);
          else markWarning(20);
        }
      }
    }
  }

  // 7. Production Bundle Leak Inspector (Vite / Next.js / Nuxt / Astro / Generic dist/build)
  const clientBundleDirs = [
    path.join(targetDir, '.output', 'public'),
    path.join(targetDir, '.next', 'static'),
    path.join(targetDir, 'dist'),
    path.join(targetDir, 'client', 'dist'),
    path.join(targetDir, 'build'),
  ];
  const serverBundleDirs = [path.join(targetDir, '.output', 'server')];
  const bundleExts = new Set(['.js', '.mjs', '.cjs', '.html', '.json']);
  const bundleExclude = new Set(['node_modules', '.git']);
  const inspectedBundleFiles = new Set<string>();

  const scanBundleFile = (fullOut: string, isClientBundle: boolean) => {
    if (inspectedBundleFiles.has(fullOut)) return;
    inspectedBundleFiles.add(fullOut);

    const outContent = readFileSafe(fullOut, 3 * 1024 * 1024);
    if (!outContent) return;
    const relOut = path.relative(targetDir, fullOut);

    if (
      /(?:https?:\/\/)?(?:127\.0\.0\.1|localhost):54321\b/.test(outContent) ||
      (/\b54321\b/.test(outContent) && /supabase|auth\/v1|rest\/v1/i.test(outContent))
    ) {
      pushUniqueFinding({
        id: `prod-bundle-leak-54321-${relOut}`,
        category: 'api-secrets',
        provider: 'bundle',
        level: 'critical',
        title: 'Bocoran Port Supabase Lokal (54321) di Bundle Produksi',
        detail: `Bundle ${relOut} memuat referensi port lokal 54321.`,
        file: relOut,
        remediation: 'Pastikan .env.production menggunakan URL produksi lalu jalankan rebuild.',
      });
      markCritical(75);
    }

    if (
      /(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql2?|rediss?):\/\/[^:\s'"`]+:[^@\s'"`]+@[^\s'"`]+/i.test(outContent)
    ) {
      pushUniqueFinding({
        id: `prod-bundle-leak-db-uri-${relOut}`,
        category: 'api-secrets',
        provider: 'bundle',
        cwe: 'CWE-200',
        level: 'critical',
        title: 'Bocoran String Koneksi Database Berpassword di Bundle Produksi',
        detail: `Berkas bundle ${relOut} memuat connection string database (Postgres/MongoDB/MySQL/Redis) lengkap dengan password!`,
        file: relOut,
        remediation: 'Hapus URI database dari kode client/bundle, rotasi password database segera, dan rebuild.',
      });
      markCritical(85);
    }

    if (isClientBundle) {
      if (/(?:https?|wss?):\/\/127\.0\.0\.1(?::\d{2,5})?\b/.test(outContent)) {
        pushUniqueFinding({
          id: `prod-bundle-leak-127-${relOut}`,
          category: 'api-secrets',
          provider: 'bundle',
          level: 'warning',
          title: 'Referensi Endpoint Localhost (127.0.0.1) di Bundle Browser',
          detail: `Client bundle ${relOut} memuat alamat 127.0.0.1 yang tidak dapat diakses pengguna publik.`,
          file: relOut,
          remediation: 'Periksa variabel environment publik lalu rebuild produksi.',
        });
        markWarning(20);
      }

      jwtFinderRegex.lastIndex = 0;
      let bJwt: RegExpExecArray | null;
      while ((bJwt = jwtFinderRegex.exec(outContent)) !== null) {
        const check = validateSupabaseJwt(bJwt[0]);
        if (check.isValidJwt && check.role === 'service_role') {
          pushUniqueFinding({
            id: `prod-bundle-leak-service-role-${relOut}`,
            category: 'api-secrets',
            provider: 'supabase',
            cwe: 'CWE-200',
            level: 'critical',
            title: 'Kebocoran Supabase Service Role Key di Bundle Browser Produksi',
            detail: `JWT role="service_role" ditemukan di dalam hasil build browser ${relOut}.`,
            file: relOut,
            remediation: 'Hapus variabel publik berisi service_role key, rotasi key, dan rebuild.',
          });
          markCritical(85);
          break;
        }
      }

      if (
        /(?:SB-Mid-server-|Mid-server-)[A-Za-z0-9_\-]{12,}/.test(outContent) ||
        /\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{20,}\b/.test(outContent) ||
        /\bsk-(?:proj-|ant-api03-)[A-Za-z0-9_\-]{35,}\b/.test(outContent) ||
        /\bAKIA[0-9A-Z]{16}\b/.test(outContent)
      ) {
        pushUniqueFinding({
          id: `prod-bundle-leak-server-secret-${relOut}`,
          category: 'api-secrets',
          provider: 'bundle',
          cwe: 'CWE-200',
          level: 'critical',
          title: 'Kebocoran Server Secret Key (Payment/LLM/AWS) di Bundle Browser',
          detail: `Client bundle ${relOut} memuat secret key yang seharusnya hanya ada di server.`,
          file: relOut,
          remediation: 'Pindahkan secret key ke backend/worker, rotasi key, dan rebuild.',
        });
        markCritical(85);
      }
    }
  };

  // Avoid scanning our own CLI's compiled dist/ if it's purely a Node CLI/library with no frontend framework
  const hasFrontendOrWebBundle =
    stack.frameworks.some((f) =>
      ['vite', 'nextjs', 'nuxt', 'astro', 'sveltekit', 'remix', 'tanstack-start', 'lovable'].includes(f)
    ) || fs.existsSync(path.join(targetDir, 'index.html'));

  if (hasFrontendOrWebBundle) {
    for (const outDir of clientBundleDirs) {
      for (const f of walkFiles(outDir, bundleExts, bundleExclude, true)) {
        scanBundleFile(f, true);
      }
    }
    for (const srvOutDir of serverBundleDirs) {
      for (const f of walkFiles(srvOutDir, bundleExts, bundleExclude, true)) {
        scanBundleFile(f, false);
      }
    }
  }

  // Run AST Dataflow Taint Engine, Endpoint Security Matrix & Git History Secret Scanner
  const extraFindings: SecurityFinding[] = [
    ...(await scanAstTaintFlows(targetDir)),
    ...(await auditAiEraSecurity(targetDir)),
    ...scanEndpointSecurityMatrix(targetDir),
    ...(options.skipGitHistory
      ? []
      : await scanGitHistorySecrets(targetDir, { historyDepth: options.historyDepth })),
  ];
  for (const ef of extraFindings) {
    pushUniqueFinding(ef);
    if (ef.level === 'critical') markCritical(45);
    else if (ef.level === 'warning') markWarning(15);
  }

  if (findings.length === 0) {
    findings.push({
      id: 'secret-clean',
      category: 'api-secrets',
      provider: 'universal',
      level: 'info',
      title: 'Pemindaian Rahasia, Auth SAST & Bundle Produksi Bersih',
      detail: `Memindai ${scannedFilesCount} berkas kode/konfigurasi, berkas .env*, dan ${inspectedBundleFiles.size} berkas bundle. Tidak ditemukan bocoran kredensial maupun celah auth/web SAST.`,
    });
  }

  return {
    id: 'api-secrets',
    name: 'Rahasia API, Auth & Web Security',
    description:
      'Deteksi rahasia lintas DB/Cloud/LLM/Payment, validasi .env & JWT, Web/Auth SAST (CORS/XSS/TLS/eval), dan inspeksi bundle produksi',
    status,
    score: clampScore(score),
    summary:
      status === 'passed'
        ? `Lolos audit: ${scannedFilesCount} berkas kode/config, .env*, dan ${inspectedBundleFiles.size} berkas bundle bersih.`
        : status === 'warning'
        ? 'Ditemukan peringatan keamanan web/auth atau konfigurasi kredensial yang perlu ditinjau.'
        : 'Ditemukan celah kritis berupa bocoran kredensial, rahasia di client/bundle, atau miskonfigurasi auth/TLS.',
    findings,
    durationMs: Date.now() - startTime,
  };
}
