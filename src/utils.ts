import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import type { SecurityPillarId, SecurityPillarInput } from './types.js';

export const SCRDEV_VERSION = '3.0.1';
export const SCRDEV_AUTHOR = 'chusni12';
export const SCRDEV_LICENSE = 'Apache-2.0';
export const SCRDEV_REPO_URL = 'https://github.com/chusni12/SecureDev';

export const DEFAULT_EXCLUDE_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.temp',
  '.tmp',
  '.next',
  '.nuxt',
  '.output',
  '.svelte-kit',
  '.astro',
  '.wrangler',
  '.vercel',
  'coverage',
  'android',
  'ios',
  'twa-android',
  '__pycache__',
  '.venv',
  'venv',
  'vendor',
  'target',
]);

export const CODE_EXTS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.mts',
  '.cts',
  '.vue',
  '.svelte',
  '.astro',
  '.py',
  '.go',
  '.php',
  '.rb',
]);

export const CONFIG_AND_CODE_EXTS = new Set([
  ...CODE_EXTS,
  '.json',
  '.jsonc',
  '.html',
  '.toml',
  '.yaml',
  '.yml',
]);

export function stripAnsi(text: string): string {
  return text.replace(/\x1b\[[0-9;]*m/g, '');
}

/**
 * Copies text to the OS clipboard using built-in platform tools (zero dependencies).
 * Uses UTF-8 safe PowerShell Set-Clipboard on Windows, pbcopy on macOS, and wl-copy/xclip/xsel on Linux.
 */
export function copyToClipboard(text: string): { ok: boolean; method?: string; error?: string } {
  const platform = process.platform;
  try {
    if (platform === 'win32') {
      const ps = spawnSync(
        'powershell.exe',
        [
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          '[Console]::InputEncoding = [System.Text.Encoding]::UTF8; $v = [Console]::In.ReadToEnd(); Set-Clipboard -Value $v',
        ],
        { input: text, encoding: 'utf-8', timeout: 5000 }
      );
      if (ps.status === 0) return { ok: true, method: 'PowerShell Set-Clipboard' };

      const clip = spawnSync('clip', [], { input: text, encoding: 'utf-8', timeout: 3000 });
      if (clip.status === 0) return { ok: true, method: 'clip' };
      return { ok: false, error: ps.stderr || clip.stderr || 'Gagal mengakses clipboard Windows.' };
    }

    if (platform === 'darwin') {
      const res = spawnSync('pbcopy', [], { input: text, encoding: 'utf-8', timeout: 3000 });
      if (res.status === 0) return { ok: true, method: 'pbcopy' };
      return { ok: false, error: res.stderr || 'Gagal menjalankan pbcopy.' };
    }

    // Linux / WSL
    const linuxCmds: Array<[string, string[]]> = [
      ['wl-copy', []],
      ['xclip', ['-selection', 'clipboard']],
      ['xsel', ['--clipboard', '--input']],
      ['clip.exe', []],
    ];
    for (const [cmd, args] of linuxCmds) {
      const res = spawnSync(cmd, args, { input: text, encoding: 'utf-8', timeout: 3000 });
      if (res.status === 0) return { ok: true, method: cmd };
    }
    return { ok: false, error: 'Tidak ditemukan utilitas clipboard (wl-copy / xclip / xsel).' };
  } catch (err: unknown) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

const PROJECT_MANIFEST_MARKERS = [
  'package.json',
  'supabase',
  'wrangler.toml',
  'wrangler.jsonc',
  'wrangler.json',
  'firebase.json',
  'firestore.rules',
  'prisma',
  'docker-compose.yml',
  'docker-compose.yaml',
  'compose.yml',
  'Dockerfile',
  'go.mod',
  'requirements.txt',
  'pyproject.toml',
  'Cargo.toml',
  'composer.json',
];

function hasProjectManifest(dir: string): boolean {
  return PROJECT_MANIFEST_MARKERS.some((marker) => fs.existsSync(path.join(dir, marker)));
}

/**
 * Automatically unwraps single-child GitHub ZIP wrapper directories
 * (e.g. `my-repo-main/my-repo-main/package.json` -> `my-repo-main/my-repo-main`).
 */
export function resolveEffectiveProjectRoot(rawDir: string): {
  resolvedPath: string;
  unwrappedFrom?: string;
} {
  const abs = path.resolve(rawDir || process.cwd());
  if (!fs.existsSync(abs)) return { resolvedPath: abs };
  if (hasProjectManifest(abs)) return { resolvedPath: abs };

  try {
    const entries = fs
      .readdirSync(abs, { withFileTypes: true })
      .filter((e) => !e.name.startsWith('.') && e.name !== '__MACOSX');
    const subdirs = entries.filter((e) => e.isDirectory());
    if (subdirs.length === 1) {
      const child = path.join(abs, subdirs[0].name);
      if (hasProjectManifest(child)) {
        return { resolvedPath: child, unwrappedFrom: abs };
      }
    }
  } catch {
    // ignore
  }
  return { resolvedPath: abs };
}

export function normalizePillarId(input: string): SecurityPillarId | null {
  const cleaned = input.trim().toLowerCase() as SecurityPillarInput;
  if (cleaned === 'database-rls' || cleaned === 'database-security') return 'database-security';
  if (cleaned === 'api-secrets') return 'api-secrets';
  if (cleaned === 'vulnerable-dependencies') return 'vulnerable-dependencies';
  if (cleaned === 'build-integrity') return 'build-integrity';
  return null;
}

export function getLineNumber(content: string, index: number): number {
  if (index <= 0) return 1;
  let line = 1;
  const limit = Math.min(index, content.length);
  for (let i = 0; i < limit; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

export function getLineAndColumn(content: string, index: number): { line: number; column: number } {
  if (index <= 0) return { line: 1, column: 1 };
  let line = 1;
  let lastNewline = -1;
  const limit = Math.min(index, content.length);
  for (let i = 0; i < limit; i++) {
    if (content.charCodeAt(i) === 10) {
      line++;
      lastNewline = i;
    }
  }
  return { line, column: limit - lastNewline };
}

export function makeFindingId(
  prefix: string,
  relFile: string,
  line?: number,
  column?: number
): string {
  const safePath = relFile
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
    .replace(/[^a-zA-Z0-9._-]+/g, '_');
  const loc = line && line > 0 ? (column && column > 0 ? `-${line}-${column}` : `-${line}`) : '';
  return `${prefix}-${safePath}${loc}`;
}

export function clampScore(score: number): number {
  return Math.max(0, Math.min(100, Math.round(score)));
}

export function readFileSafe(filePath: string, maxBytes = 2 * 1024 * 1024): string | null {
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile() || stat.size > maxBytes) return null;
    return fs.readFileSync(filePath, 'utf-8');
  } catch {
    return null;
  }
}

export function walkFiles(
  dir: string,
  exts: Set<string>,
  excludeDirs: Set<string> = DEFAULT_EXCLUDE_DIRS,
  allowDotDirs = false,
  maxDepth = 12
): string[] {
  const results: string[] = [];
  if (!fs.existsSync(dir)) return results;

  function recurse(currentDir: string, depth: number) {
    if (depth > maxDepth) return;
    try {
      const items = fs.readdirSync(currentDir, { withFileTypes: true });
      for (const item of items) {
        const fullPath = path.join(currentDir, item.name);
        if (item.isDirectory()) {
          if (excludeDirs.has(item.name)) continue;
          if (!allowDotDirs && item.name.startsWith('.')) continue;
          recurse(fullPath, depth + 1);
        } else if (item.isFile()) {
          const ext = path.extname(item.name).toLowerCase();
          if (exts.size === 0 || exts.has(ext)) {
            results.push(fullPath);
          }
        }
      }
    } catch {
      // Skip unreadable directories
    }
  }

  recurse(dir, 0);
  return results;
}

export function isTestOrFixtureFile(relPath: string): boolean {
  const norm = relPath.replace(/\\/g, '/').toLowerCase();
  return (
    /(?:^|\/)(?:__tests__|__mocks__|test|tests|fixtures|mocks)\//.test(norm) ||
    /\.(?:test|spec)\.[a-z0-9]+$/.test(norm)
  );
}

export interface EnvEntry {
  key: string;
  value: string;
  line: number;
}

export function parseEnvFile(content: string): EnvEntry[] {
  const entries: EnvEntry[] = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i].trim();
    if (!rawLine || rawLine.startsWith('#')) continue;

    const lineWithoutExport = rawLine.startsWith('export ')
      ? rawLine.slice(7).trim()
      : rawLine;

    const eqIndex = lineWithoutExport.indexOf('=');
    if (eqIndex <= 0) continue;

    const key = lineWithoutExport.slice(0, eqIndex).trim();
    let value = lineWithoutExport.slice(eqIndex + 1).trim();

    if (
      (value.startsWith('"') && value.endsWith('"') && value.length >= 2) ||
      (value.startsWith("'") && value.endsWith("'") && value.length >= 2)
    ) {
      value = value.slice(1, -1);
    } else {
      const inlineCommentIdx = value.search(/\s+#/);
      if (inlineCommentIdx !== -1) {
        value = value.slice(0, inlineCommentIdx).trim();
      }
    }

    entries.push({ key, value, line: i + 1 });
  }

  return entries;
}

export function maskSecret(value: string): string {
  if (value.length <= 10) return '***';
  return `${value.slice(0, 6)}...${value.slice(-4)}`;
}

export interface DecodedJwtResult {
  valid: boolean;
  reason?: string;
  header?: Record<string, unknown>;
  payload?: Record<string, unknown>;
}

function decodeBase64UrlJson(segment: string): Record<string, unknown> | null {
  try {
    if (!/^[A-Za-z0-9_-]+$/.test(segment)) return null;
    const normalized = segment.replace(/-/g, '+').replace(/_/g, '/');
    const padLen = (4 - (normalized.length % 4)) % 4;
    const padded = normalized + '='.repeat(padLen);
    const decoded = Buffer.from(padded, 'base64').toString('utf-8');
    const parsed: unknown = JSON.parse(decoded);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      return null;
    }
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

export function decodeJwt(token: string): DecodedJwtResult {
  const trimmed = token.trim();
  const parts = trimmed.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    return { valid: false, reason: 'Token tidak terdiri dari 3 segmen JWT (header.payload.signature).' };
  }
  if (!/^[A-Za-z0-9_-]+$/.test(parts[2])) {
    return { valid: false, reason: 'Segmen signature JWT mengandung karakter tidak valid.' };
  }

  const header = decodeBase64UrlJson(parts[0]);
  if (!header || typeof header.alg !== 'string' || header.alg.length === 0) {
    return { valid: false, reason: 'Header JWT tidak valid atau tidak memiliki field "alg".' };
  }
  if (header.typ && String(header.typ).toUpperCase() !== 'JWT') {
    return { valid: false, reason: `Header JWT "typ" tidak valid (${String(header.typ)}).` };
  }

  const payload = decodeBase64UrlJson(parts[1]);
  if (!payload) {
    return { valid: false, reason: 'Payload JWT tidak dapat di-decode sebagai JSON yang valid.' };
  }

  return { valid: true, header, payload };
}

export interface SupabaseJwtValidation {
  isValidJwt: boolean;
  isIssuerSupabase: boolean;
  isExpired: boolean;
  isExpiringSoon: boolean;
  role?: string;
  ref?: string;
  expDateIso?: string;
  errorReason?: string;
}

export function validateSupabaseJwt(token: string): SupabaseJwtValidation {
  const decoded = decodeJwt(token);
  if (!decoded.valid || !decoded.payload) {
    return {
      isValidJwt: false,
      isIssuerSupabase: false,
      isExpired: false,
      isExpiringSoon: false,
      errorReason: decoded.reason || 'Format JWT tidak valid.',
    };
  }

  const payload = decoded.payload;
  const iss = typeof payload.iss === 'string' ? payload.iss : '';
  const isIssuerSupabase = iss === 'supabase';
  const role = typeof payload.role === 'string' ? payload.role : undefined;
  const ref = typeof payload.ref === 'string' ? payload.ref : undefined;

  let isExpired = false;
  let isExpiringSoon = false;
  let expDateIso: string | undefined;

  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
    return {
      isValidJwt: true,
      isIssuerSupabase,
      isExpired: false,
      isExpiringSoon: false,
      role,
      ref,
      errorReason: 'Payload JWT tidak memiliki claim "exp" (expiration timestamp) yang valid.',
    };
  }

  const expMs = payload.exp * 1000;
  expDateIso = new Date(expMs).toISOString();
  const now = Date.now();
  if (expMs <= now) {
    isExpired = true;
  } else if (expMs - now < 7 * 24 * 60 * 60 * 1000) {
    isExpiringSoon = true;
  }

  return {
    isValidJwt: true,
    isIssuerSupabase,
    isExpired,
    isExpiringSoon,
    role,
    ref,
    expDateIso,
  };
}

export function isLocalOrPrivateHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (h === 'localhost' || h === '127.0.0.1' || h === '0.0.0.0' || h === '::1') {
    return true;
  }
  if (/^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h)) {
    return true;
  }
  const m172 = h.match(/^172\.(\d+)\./);
  if (m172) {
    const secondOctet = parseInt(m172[1], 10);
    if (secondOctet >= 16 && secondOctet <= 31) return true;
  }
  return false;
}

export function detectProductionDomainConfigured(targetDir: string): string | null {
  const wranglerJsonc = path.join(targetDir, 'wrangler.jsonc');
  if (fs.existsSync(wranglerJsonc)) {
    const content = readFileSafe(wranglerJsonc);
    if (content) {
      const patternMatch = content.match(/"pattern"\s*:\s*"([^"]+)"/);
      if (patternMatch && !/localhost|127\.0\.0\.1/i.test(patternMatch[1])) {
        return patternMatch[1];
      }
      const zoneMatch = content.match(/"zone_name"\s*:\s*"([^"]+)"/);
      if (zoneMatch && !/localhost|127\.0\.0\.1/i.test(zoneMatch[1])) {
        return zoneMatch[1];
      }
    }
  }

  const wranglerToml = path.join(targetDir, 'wrangler.toml');
  if (fs.existsSync(wranglerToml)) {
    const content = readFileSafe(wranglerToml);
    if (content) {
      const routeMatch = content.match(/pattern\s*=\s*["']([^"']+)["']/);
      if (routeMatch && !/localhost|127\.0\.0\.1/i.test(routeMatch[1])) {
        return routeMatch[1];
      }
    }
  }

  if (fs.existsSync(path.join(targetDir, 'vercel.json'))) return 'vercel-production';
  if (fs.existsSync(path.join(targetDir, 'netlify.toml'))) return 'netlify-production';
  if (fs.existsSync(path.join(targetDir, 'fly.toml'))) return 'fly-production';
  if (fs.existsSync(path.join(targetDir, 'render.yaml'))) return 'render-production';
  if (fs.existsSync(path.join(targetDir, 'railway.json'))) return 'railway-production';
  if (fs.existsSync(path.join(targetDir, '.env.production'))) return '.env.production';

  return null;
}

// ==============================================================================
// SQL Comment Stripper, Statement Splitter & Policy Helpers
// ==============================================================================

export function stripSqlCommentsPreserveLines(sql: string): string {
  const out: string[] = [];
  let i = 0;
  const len = sql.length;

  while (i < len) {
    const ch = sql[i];
    const next = i + 1 < len ? sql[i + 1] : '';

    if (ch === "'") {
      out.push(ch);
      i++;
      while (i < len) {
        out.push(sql[i]);
        if (sql[i] === "'" && i + 1 < len && sql[i + 1] === "'") {
          out.push(sql[i + 1]);
          i += 2;
          continue;
        }
        if (sql[i] === "'") {
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    if (ch === '"') {
      out.push(ch);
      i++;
      while (i < len) {
        out.push(sql[i]);
        if (sql[i] === '"' && i + 1 < len && sql[i + 1] === '"') {
          out.push(sql[i + 1]);
          i += 2;
          continue;
        }
        if (sql[i] === '"') {
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    if (ch === '$') {
      const rest = sql.slice(i);
      const tagMatch = rest.match(/^\$([A-Za-z0-9_]*)\$/);
      if (tagMatch) {
        const tag = tagMatch[0];
        const endIdx = sql.indexOf(tag, i + tag.length);
        if (endIdx !== -1) {
          out.push(sql.slice(i, endIdx + tag.length));
          i = endIdx + tag.length;
          continue;
        }
      }
    }

    if (ch === '-' && next === '-') {
      while (i < len && sql[i] !== '\n') {
        out.push(' ');
        i++;
      }
      continue;
    }

    if (ch === '/' && next === '*') {
      out.push(' ', ' ');
      i += 2;
      while (i < len) {
        if (sql[i] === '*' && i + 1 < len && sql[i + 1] === '/') {
          out.push(' ', ' ');
          i += 2;
          break;
        }
        out.push(sql[i] === '\n' ? '\n' : ' ');
        i++;
      }
      continue;
    }

    out.push(ch);
    i++;
  }

  return out.join('');
}

export interface SqlStatement {
  sql: string;
  startLine: number;
}

export function splitSqlStatementsWithLines(cleanSql: string): SqlStatement[] {
  const statements: SqlStatement[] = [];
  let start = 0;
  let currentLine = 1;
  let stmtStartLine = 1;
  let i = 0;
  const len = cleanSql.length;

  const pushStatement = (endIdx: number) => {
    const raw = cleanSql.slice(start, endIdx);
    const trimmed = raw.trim();
    if (trimmed.length > 0) {
      const leadingNonWs = raw.search(/\S/);
      const offsetLines = leadingNonWs > 0 ? getLineNumber(raw, leadingNonWs) - 1 : 0;
      statements.push({
        sql: trimmed,
        startLine: stmtStartLine + offsetLines,
      });
    }
  };

  while (i < len) {
    const ch = cleanSql[i];

    if (ch === '\n') {
      currentLine++;
      i++;
      continue;
    }

    if (ch === "'") {
      i++;
      while (i < len) {
        if (cleanSql[i] === '\n') currentLine++;
        if (cleanSql[i] === "'" && i + 1 < len && cleanSql[i + 1] === "'") {
          i += 2;
          continue;
        }
        if (cleanSql[i] === "'") {
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    if (ch === '"') {
      i++;
      while (i < len) {
        if (cleanSql[i] === '\n') currentLine++;
        if (cleanSql[i] === '"' && i + 1 < len && cleanSql[i + 1] === '"') {
          i += 2;
          continue;
        }
        if (cleanSql[i] === '"') {
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    if (ch === '$') {
      const tagMatch = cleanSql.slice(i).match(/^\$([A-Za-z0-9_]*)\$/);
      if (tagMatch) {
        const tag = tagMatch[0];
        const endIdx = cleanSql.indexOf(tag, i + tag.length);
        if (endIdx !== -1) {
          for (let k = i; k < endIdx + tag.length; k++) {
            if (cleanSql[k] === '\n') currentLine++;
          }
          i = endIdx + tag.length;
          continue;
        }
      }
    }

    if (ch === ';') {
      pushStatement(i);
      start = i + 1;
      stmtStartLine = currentLine;
    }

    i++;
  }

  if (start < len) {
    pushStatement(len);
  }

  return statements;
}

export function normalizeSqlTableName(rawTable: string): { schema: string; table: string; full: string } {
  const cleaned = rawTable.replace(/["`]/g, '').trim().toLowerCase();
  const parts = cleaned.split('.');
  if (parts.length === 2) {
    return { schema: parts[0], table: parts[1], full: `${parts[0]}.${parts[1]}` };
  }
  return { schema: 'public', table: cleaned, full: `public.${cleaned}` };
}

export function extractBalancedParenExpr(sql: string, keywordRegex: RegExp): string | undefined {
  const match = keywordRegex.exec(sql);
  if (!match) return undefined;

  let idx = match.index + match[0].length;
  while (idx < sql.length && /\s/.test(sql[idx])) idx++;
  if (sql[idx] !== '(') return undefined;

  let depth = 0;
  const start = idx + 1;
  let inSingleQuote = false;

  for (let i = idx; i < sql.length; i++) {
    const ch = sql[i];
    if (ch === "'") {
      if (inSingleQuote && sql[i + 1] === "'") {
        i++;
        continue;
      }
      inSingleQuote = !inSingleQuote;
      continue;
    }
    if (inSingleQuote) continue;
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) {
        return sql.slice(start, i).trim();
      }
    }
  }
  return undefined;
}

export function stripOuterParens(expr: string): string {
  let current = expr.trim();
  while (current.startsWith('(') && current.endsWith(')')) {
    let depth = 0;
    let wrapsWhole = true;
    let inSingleQuote = false;
    for (let i = 0; i < current.length; i++) {
      const ch = current[i];
      if (ch === "'") {
        if (inSingleQuote && current[i + 1] === "'") {
          i++;
          continue;
        }
        inSingleQuote = !inSingleQuote;
        continue;
      }
      if (inSingleQuote) continue;
      if (ch === '(') depth++;
      else if (ch === ')') {
        depth--;
        if (depth === 0 && i < current.length - 1) {
          wrapsWhole = false;
          break;
        }
      }
    }
    if (!wrapsWhole) break;
    current = current.slice(1, -1).trim();
  }
  return current;
}

export function isAlwaysTrueExpr(expr?: string): boolean {
  if (!expr) return false;
  const normalized = stripOuterParens(expr).replace(/\s+/g, ' ').trim().toLowerCase();
  if (/^(?:true|1\s*=\s*1|'t'::boolean|not\s+false)$/.test(normalized)) {
    return true;
  }
  if (/\bor\s+(?:\(\s*)?(?:true|1\s*=\s*1)(?:\s*\))?$/i.test(normalized)) {
    return true;
  }
  return false;
}

export function hasOwnerOrAuthFilter(expr?: string): boolean {
  if (!expr) return false;
  return /(?:auth\.uid\s*\(|auth\.role\s*\(|auth\.jwt\s*\(|current_setting\s*\(|is_admin|is_staff|is_moderator|has_role|user_id|owner_id|author_id|buyer_id|seller_id|creator_id|sender_id|recipient_id)/i.test(
    expr
  );
}

const SENSITIVE_PRIVATE_TABLES = new Set([
  'profiles',
  'users',
  'orders',
  'order_items',
  'user_items',
  'user_events',
  'user_event_tickets',
  'user_vouchers',
  'payments',
  'payment_transactions',
  'transactions',
  'kuas_transactions',
  'withdrawals',
  'payouts',
  'invoices',
  'carts',
  'cart_items',
  'messages',
  'chats',
  'private_chats',
  'notifications',
  'wallets',
  'balances',
  'subscriptions',
  'api_keys',
  'tokens',
  'audit_logs',
  'commissions',
  'commission_orders',
  'bookings',
  'addresses',
  'bank_accounts',
  'guest_orders',
  'otp_codes',
  'verification_codes',
  'sessions',
  'credentials',
  'system_settings',
  'internal_settings',
  'admin_settings',
  'payment_settings',
  'webhook_secrets',
  'secrets',
  'secret_configs',
  'pending_users',
  'staff_invitations',
  'admin_invitations',
]);

const PUBLIC_LOOKUP_TABLES = new Set(['user_links']);

export function isSensitivePrivateTable(tableName: string): boolean {
  const lower = tableName.toLowerCase();
  if (PUBLIC_LOOKUP_TABLES.has(lower)) return false;
  if (SENSITIVE_PRIVATE_TABLES.has(lower)) return true;
  return /^(?:user_|private_|payment|order|wallet|withdraw|payout|invoice|transaction|chat|message|token|secret|otp|bank_|auth_|account_)/i.test(
    lower
  );
}

export function stripSqlSingleQuotedLiterals(sql: string): string {
  return sql.replace(/'(?:''|[^'])*'/g, "''");
}

const SAFE_INLINE_PLACEHOLDER_EXPR_RE =
  /^(?:[a-zA-Z0-9_?.$[\]()\s]+\.(?:map\s*\(\s*(?:\([^)]*\)|[a-zA-Z0-9_$]+)\s*=>\s*(?:['"]\?['"]|`\$\$\{[^}]+\}`)\s*\)|fill\s*\(\s*['"]\?['"]\s*\))\s*\.join\s*\(\s*['"]\s*,\s*['"]\s*\)|new\s+Array\s*\([^)]+\)\.fill\s*\(\s*['"]\?['"]\s*\)\.join\s*\(\s*['"]\s*,\s*['"]\s*\)|Array(?:\.from)?\s*\([^)]+\)\.(?:fill\s*\(\s*['"]\?['"]\s*\)|map\s*\([^)]*=>\s*['"]\?['"]\s*\))\.join\s*\(\s*['"]\s*,\s*['"]\s*\))$/;

/**
 * Returns true ONLY when every `${...}` interpolation inside a SQL template literal
 * is a proven safe parameterized placeholder list (`?` / `$1,$2` via `.map(() => '?').join(',')`
 * or `.fill('?').join(',')`), never a raw value or identifier.
 */
export function isSafeSqlPlaceholderInterpolation(
  fullFileContent: string,
  sqlMatchText: string,
  matchIndex: number
): boolean {
  const exprs: string[] = [];
  const interpRe = /\$\{([^}]+)\}/g;
  let im: RegExpExecArray | null;
  while ((im = interpRe.exec(sqlMatchText)) !== null) {
    exprs.push(im[1].trim());
  }
  if (exprs.length === 0) return false;

  const lookbehind = fullFileContent.slice(Math.max(0, matchIndex - 1500), matchIndex);

  for (const expr of exprs) {
    if (SAFE_INLINE_PLACEHOLDER_EXPR_RE.test(expr)) continue;
    if (/^[a-zA-Z_$][a-zA-Z0-9_$]*$/.test(expr)) {
      const declRe = new RegExp(
        `(?:const|let|var)\\s+${expr}\\s*=\\s*([^;\\n]+)`,
        'g'
      );
      let lastAssigned = '';
      let dm: RegExpExecArray | null;
      while ((dm = declRe.exec(lookbehind)) !== null) {
        lastAssigned = dm[1].trim();
      }
      if (lastAssigned && SAFE_INLINE_PLACEHOLDER_EXPR_RE.test(lastAssigned)) {
        continue;
      }
    }
    return false;
  }

  return true;
}

export function parseDisabledJwtEdgeFunctions(tomlContent: string): Set<string> {
  const disabled = new Set<string>();
  const lines = tomlContent.split(/\r?\n/);
  let currentFn: string | null = null;

  for (const rawLine of lines) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line) continue;

    const sectionMatch = line.match(/^\[([^\]]+)\]$/);
    if (sectionMatch) {
      const sectionName = sectionMatch[1].trim();
      const fnMatch = sectionName.match(/^functions\.([A-Za-z0-9_-]+)$/);
      currentFn = fnMatch ? fnMatch[1] : null;
      continue;
    }

    if (currentFn && /^verify_jwt\s*=\s*false\b/i.test(line)) {
      disabled.add(currentFn);
    }
  }

  return disabled;
}
