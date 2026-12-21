import fs from 'node:fs';
import path from 'node:path';
import type { SecurityFinding } from '../../types.js';
import {
  DEFAULT_EXCLUDE_DIRS,
  extractBalancedParenExpr,
  getLineAndColumn,
  getLineNumber,
  hasOwnerOrAuthFilter,
  isAlwaysTrueExpr,
  isSensitivePrivateTable,
  isTestOrFixtureFile,
  normalizeSqlTableName,
  readFileSafe,
  splitSqlStatementsWithLines,
  stripSqlCommentsPreserveLines,
  stripSqlSingleQuotedLiterals,
  walkFiles,
} from '../../utils.js';

export interface SubScannerResult {
  provider: string;
  findings: SecurityFinding[];
  penalty: number;
  hasCritical: boolean;
  hasWarning: boolean;
}

export async function scanSupabase(targetDir: string): Promise<SubScannerResult> {
  const findings: SecurityFinding[] = [];
  let penalty = 0;
  let hasCritical = false;
  let hasWarning = false;

  const migrationsDir = path.join(targetDir, 'supabase', 'migrations');
  let sqlFiles: string[] = [];

  if (fs.existsSync(migrationsDir)) {
    sqlFiles = walkFiles(migrationsDir, new Set(['.sql']), DEFAULT_EXCLUDE_DIRS, false);
    sqlFiles.sort((a, b) => path.basename(a).localeCompare(path.basename(b)));
  }

  if (sqlFiles.length === 0) {
    const fallbackDirs = [path.join(targetDir, 'supabase'), path.join(targetDir, 'scripts', 'sql')];
    for (const dir of fallbackDirs) {
      if (fs.existsSync(dir)) {
        try {
          const entries = fs.readdirSync(dir, { withFileTypes: true });
          for (const entry of entries) {
            if (entry.isFile() && entry.name.endsWith('.sql')) {
              sqlFiles.push(path.join(dir, entry.name));
            }
          }
        } catch {
          // ignore
        }
      }
    }
    sqlFiles.sort((a, b) => path.basename(a).localeCompare(path.basename(b)));
  }

  if (sqlFiles.length === 0) {
    findings.push({
      id: 'supabase-no-migrations',
      category: 'database-security',
      provider: 'supabase',
      level: 'warning',
      title: '[Supabase] Tidak Ada Berkas Migrasi SQL Ditemukan',
      detail: 'Proyek terdeteksi memakai Supabase, tetapi direktori supabase/migrations tidak memuat berkas SQL untuk diaudit RLS-nya.',
      remediation: 'Sinkronkan skema dengan `supabase db pull` dan simpan migrasi di `supabase/migrations/` agar RLS terverifikasi.',
    });
    hasWarning = true;
    penalty += 15;
  }

  interface TableRlsState {
    table: string;
    full: string;
    file: string;
    line: number;
    createdInMigration: boolean;
    rlsEnabled: boolean;
    rlsDisabledExplicitly: boolean;
    disableFile?: string;
    disableLine?: number;
  }

  interface PolicyState {
    name: string;
    table: string;
    fullTable: string;
    command: 'ALL' | 'SELECT' | 'INSERT' | 'UPDATE' | 'DELETE';
    roles: string[];
    usingExpr?: string;
    withCheckExpr?: string;
    file: string;
    line: number;
  }

  interface SecurityDefinerFnState {
    name: string;
    hasSearchPath: boolean;
    file: string;
    line: number;
  }

  interface DroppedColumnState {
    table: string;
    column: string;
    file: string;
    line: number;
  }

  interface ColumnRegressionFinding {
    id: string;
    file: string;
    line: number;
    table: string;
    column: string;
    snippet: string;
  }

  interface TriggerSafetyFinding {
    name: string;
    file: string;
    line: number;
  }

  interface TriggerSecDefinerTrapState {
    name: string;
    file: string;
    line: number;
  }

  interface PrivilegedRpcState {
    name: string;
    hasInternalAuthCheck: boolean;
    file: string;
    line: number;
  }

  interface AuthMetaBypassState {
    name: string;
    field: string;
    file: string;
    line: number;
  }

  interface BalanceRaceRpcState {
    name: string;
    column: string;
    file: string;
    line: number;
  }

  interface NegativePriceMintState {
    name: string;
    param: string;
    column: string;
    file: string;
    line: number;
  }

  interface BolaRpcState {
    name: string;
    param: string;
    file: string;
    line: number;
  }

  interface OverloadSignatureState {
    sig: string;
    file: string;
    line: number;
  }

  interface HardcodedJwtFnState {
    name: string;
    file: string;
    line: number;
  }

  interface StorageBucketState {
    id: string;
    isPublic: boolean;
    file: string;
    line: number;
  }

  function normalizeSqlParamSignature(rawParams: string): string {
    const trimmed = rawParams.trim();
    if (!trimmed) return '()';
    const parts: string[] = [];
    let depth = 0;
    let current = '';
    for (let i = 0; i < trimmed.length; i++) {
      const ch = trimmed[i];
      if (ch === '(') depth++;
      else if (ch === ')') depth = Math.max(0, depth - 1);
      if (ch === ',' && depth === 0) {
        parts.push(current.trim());
        current = '';
      } else {
        current += ch;
      }
    }
    if (current.trim()) parts.push(current.trim());

    const types = parts
      .map((p) => {
        // Strip DEFAULT / := value
        let cleaned = p.replace(/\s+(?:DEFAULT|:=)[\s\S]*$/i, '').trim();
        // Strip IN / OUT / INOUT / VARIADIC mode
        cleaned = cleaned.replace(/^(?:IN|OUT|INOUT|VARIADIC)\s+/i, '').trim();
        const tokens = cleaned.split(/\s+/).filter(Boolean);
        if (tokens.length === 0) return '';
        // If multi-token and first token is not a SQL multi-word type keyword, drop param name
        const typeStartKeywords = new Set([
          'double', 'character', 'time', 'timestamp', 'bit', 'numeric', 'decimal',
          'integer', 'int', 'int4', 'int8', 'bigint', 'smallint', 'text', 'varchar',
          'uuid', 'boolean', 'bool', 'json', 'jsonb', 'bytea', 'date', 'interval', 'real', 'float',
        ]);
        const typeTokens =
          tokens.length >= 2 && !typeStartKeywords.has(tokens[0].toLowerCase().replace(/\[.*\]$/, ''))
            ? tokens.slice(1)
            : tokens;
        const normType = typeTokens
          .join(' ')
          .toLowerCase()
          .replace(/\(\s*\d+(?:\s*,\s*\d+)?\s*\)/g, '')
          .replace(/^int4$/, 'integer')
          .replace(/^int$/, 'integer')
          .replace(/^int8$/, 'bigint')
          .replace(/^bool$/, 'boolean')
          .replace(/^character varying$/, 'varchar')
          .replace(/^timestamp with time zone$/, 'timestamptz')
          .trim();
        return normType;
      })
      .filter(Boolean);

    return `(${types.join(', ')})`;
  }

  const tables = new Map<string, TableRlsState>();
  const activePolicies = new Map<string, PolicyState>();
  const secDefinerFunctions = new Map<string, SecurityDefinerFnState>();
  const droppedColumns = new Map<string, DroppedColumnState>();
  const columnRegressionFindings: ColumnRegressionFinding[] = [];
  const viewColumnRegressions = new Map<string, ColumnRegressionFinding>();
  const triggerSafetyMap = new Map<string, TriggerSafetyFinding>();
  const triggerSecDefinerAuthUidMap = new Map<string, TriggerSecDefinerTrapState>();
  const privilegedRpcMap = new Map<string, PrivilegedRpcState>();
  const authMetaBypassMap = new Map<string, AuthMetaBypassState>();
  const balanceRaceRpcMap = new Map<string, BalanceRaceRpcState>();
  const negativePriceMintMap = new Map<string, NegativePriceMintState>();
  const bolaRpcMap = new Map<string, BolaRpcState>();
  const secDefinerOverloads = new Map<string, Map<string, OverloadSignatureState>>();
  const hardcodedJwtFnMap = new Map<string, HardcodedJwtFnState>();
  const storageBucketStateMap = new Map<string, StorageBucketState>();
  const revokedFromPublicSet = new Set<string>();

  for (const filePath of sqlFiles) {
    const rawContent = readFileSafe(filePath);
    if (!rawContent) continue;
    const relFile = path.relative(targetDir, filePath);
    const cleanSql = stripSqlCommentsPreserveLines(rawContent);
    const statements = splitSqlStatementsWithLines(cleanSql);

    for (const stmt of statements) {
      const sql = stmt.sql;

      // 1. CREATE TABLE
      if (
        /^CREATE\s+(?:OR\s+REPLACE\s+)?(?:UNLOGGED\s+)?TABLE\b/i.test(sql) &&
        !/^CREATE\s+(?:TEMP|TEMPORARY)\s+TABLE\b/i.test(sql)
      ) {
        const m = sql.match(
          /^CREATE\s+(?:OR\s+REPLACE\s+)?(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?((?:"?[a-zA-Z0-9_]+"?\.)?"?[a-zA-Z0-9_]+"?)/i
        );
        if (m) {
          const norm = normalizeSqlTableName(m[1]);
          if (norm.schema === 'public' && !tables.has(norm.full)) {
            tables.set(norm.full, {
              table: norm.table,
              full: norm.full,
              file: relFile,
              line: stmt.startLine,
              createdInMigration: true,
              rlsEnabled: false,
              rlsDisabledExplicitly: false,
            });
          }
        }
        continue;
      }

      // 2. DROP TABLE
      if (/^DROP\s+TABLE\b/i.test(sql)) {
        const m = sql.match(
          /^DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?((?:"?[a-zA-Z0-9_]+"?\.)?"?[a-zA-Z0-9_]+"?)/i
        );
        if (m) {
          const norm = normalizeSqlTableName(m[1]);
          tables.delete(norm.full);
          for (const key of activePolicies.keys()) {
            if (key.startsWith(`${norm.full}::`)) activePolicies.delete(key);
          }
        }
        continue;
      }

      // 3. ALTER TABLE ... ENABLE/DISABLE RLS
      const rlsEnableMatch = sql.match(
        /^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?((?:"?[a-zA-Z0-9_]+"?\.)?"?[a-zA-Z0-9_]+"?)[\s\S]*\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b/i
      );
      if (rlsEnableMatch) {
        const norm = normalizeSqlTableName(rlsEnableMatch[1]);
        if (norm.schema === 'public') {
          const existing = tables.get(norm.full);
          if (existing) {
            existing.rlsEnabled = true;
            existing.rlsDisabledExplicitly = false;
          } else {
            tables.set(norm.full, {
              table: norm.table,
              full: norm.full,
              file: relFile,
              line: stmt.startLine,
              createdInMigration: false,
              rlsEnabled: true,
              rlsDisabledExplicitly: false,
            });
          }
        }
        continue;
      }

      const rlsDisableMatch = sql.match(
        /^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?((?:"?[a-zA-Z0-9_]+"?\.)?"?[a-zA-Z0-9_]+"?)[\s\S]*\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b/i
      );
      if (rlsDisableMatch) {
        const norm = normalizeSqlTableName(rlsDisableMatch[1]);
        if (norm.schema === 'public') {
          const existing = tables.get(norm.full);
          if (existing) {
            existing.rlsEnabled = false;
            existing.rlsDisabledExplicitly = true;
            existing.disableFile = relFile;
            existing.disableLine = stmt.startLine;
          } else {
            tables.set(norm.full, {
              table: norm.table,
              full: norm.full,
              file: relFile,
              line: stmt.startLine,
              createdInMigration: false,
              rlsEnabled: false,
              rlsDisabledExplicitly: true,
              disableFile: relFile,
              disableLine: stmt.startLine,
            });
          }
        }
        continue;
      }

      // 4. DO $$ ... DROP POLICY ... pg_policies
      if (/^DO\s+\$/i.test(sql) && /pg_policies/i.test(sql) && /DROP\s+POLICY/i.test(sql)) {
        const singleTableMatch = sql.match(/tablename\s*=\s*'([a-zA-Z0-9_]+)'/gi);
        if (singleTableMatch) {
          for (const tm of singleTableMatch) {
            const nameMatch = tm.match(/'([a-zA-Z0-9_]+)'/);
            if (nameMatch) {
              const targetFull = `public.${nameMatch[1].toLowerCase()}`;
              for (const key of activePolicies.keys()) {
                if (key.startsWith(`${targetFull}::`)) activePolicies.delete(key);
              }
            }
          }
        }
        const inListMatch = sql.match(/tablename\s+IN\s*\(([^)]+)\)/i);
        if (inListMatch) {
          const items = inListMatch[1].match(/'([a-zA-Z0-9_]+)'/g) || [];
          for (const quoted of items) {
            const targetFull = `public.${quoted.replace(/'/g, '').toLowerCase()}`;
            for (const key of activePolicies.keys()) {
              if (key.startsWith(`${targetFull}::`)) activePolicies.delete(key);
            }
          }
        }
        continue;
      }

      // 4B. DO $$ ... pg_proc ... ALTER FUNCTION ... SET search_path
      if (
        /^DO\s+\$/i.test(sql) &&
        /pg_proc/i.test(sql) &&
        /ALTER\s+FUNCTION/i.test(sql) &&
        /SET\s+search_path/i.test(sql)
      ) {
        for (const fn of secDefinerFunctions.values()) fn.hasSearchPath = true;
        continue;
      }

      // 5. DROP POLICY
      const dropPolicyMatch = sql.match(
        /^DROP\s+POLICY\s+(?:IF\s+EXISTS\s+)?("[^"]+"|[a-zA-Z0-9_]+)\s+ON\s+((?:"?[a-zA-Z0-9_]+"?\.)?"?[a-zA-Z0-9_]+"?)/i
      );
      if (dropPolicyMatch) {
        const policyName = dropPolicyMatch[1].replace(/^"|"$/g, '').toLowerCase();
        const norm = normalizeSqlTableName(dropPolicyMatch[2]);
        activePolicies.delete(`${norm.full}::${policyName}`);
        continue;
      }

      // 6. CREATE POLICY
      const createPolicyMatch = sql.match(
        /^CREATE\s+POLICY\s+("[^"]+"|[a-zA-Z0-9_]+)\s+ON\s+((?:"?[a-zA-Z0-9_]+"?\.)?"?[a-zA-Z0-9_]+"?)([\s\S]*)$/i
      );
      if (createPolicyMatch) {
        const policyName = createPolicyMatch[1].replace(/^"|"$/g, '');
        const norm = normalizeSqlTableName(createPolicyMatch[2]);
        const body = createPolicyMatch[3];
        const forMatch = body.match(/\bFOR\s+(ALL|SELECT|INSERT|UPDATE|DELETE)\b/i);
        const command = (forMatch ? forMatch[1].toUpperCase() : 'ALL') as PolicyState['command'];
        const toMatch = body.match(/\bTO\s+([a-zA-Z0-9_,\s]+?)(?=\s+(?:USING|WITH\s+CHECK)\b|$)/i);
        const roles = toMatch
          ? toMatch[1].split(',').map((r) => r.trim().toLowerCase()).filter(Boolean)
          : ['public'];

        activePolicies.set(`${norm.full}::${policyName.toLowerCase()}`, {
          name: policyName,
          table: norm.table,
          fullTable: norm.full,
          command,
          roles,
          usingExpr: extractBalancedParenExpr(body, /\bUSING\b/i),
          withCheckExpr: extractBalancedParenExpr(body, /\bWITH\s+CHECK\b/i),
          file: relFile,
          line: stmt.startLine,
        });
        continue;
      }

      // 7. ALTER POLICY
      const alterPolicyMatch = sql.match(
        /^ALTER\s+POLICY\s+("[^"]+"|[a-zA-Z0-9_]+)\s+ON\s+((?:"?[a-zA-Z0-9_]+"?\.)?"?[a-zA-Z0-9_]+"?)([\s\S]*)$/i
      );
      if (alterPolicyMatch) {
        const policyName = alterPolicyMatch[1].replace(/^"|"$/g, '');
        const norm = normalizeSqlTableName(alterPolicyMatch[2]);
        const body = alterPolicyMatch[3];
        const key = `${norm.full}::${policyName.toLowerCase()}`;

        const existing = activePolicies.get(key) || {
          name: policyName,
          table: norm.table,
          fullTable: norm.full,
          command: 'ALL' as const,
          roles: ['public'],
          file: relFile,
          line: stmt.startLine,
        };

        const toMatch = body.match(/\bTO\s+([a-zA-Z0-9_,\s]+?)(?=\s+(?:USING|WITH\s+CHECK)\b|$)/i);
        if (toMatch) {
          existing.roles = toMatch[1].split(',').map((r) => r.trim().toLowerCase()).filter(Boolean);
        }
        const newUsing = extractBalancedParenExpr(body, /\bUSING\b/i);
        if (newUsing !== undefined) existing.usingExpr = newUsing;
        const newWithCheck = extractBalancedParenExpr(body, /\bWITH\s+CHECK\b/i);
        if (newWithCheck !== undefined) existing.withCheckExpr = newWithCheck;

        existing.file = relFile;
        existing.line = stmt.startLine;
        activePolicies.set(key, existing);
        continue;
      }

      // 8. CREATE [OR REPLACE] FUNCTION
      const fnMatch = sql.match(
        /^CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+((?:"?[a-zA-Z0-9_]+"?\.)?"?[a-zA-Z0-9_]+"?)\s*\(/i
      );
      if (fnMatch) {
        const normFn = normalizeSqlTableName(fnMatch[1]);
        const outerAttr = sql.replace(/\$([A-Za-z0-9_]*)\$[\s\S]*?\$\1\$/g, ' ');
        const isSecDefiner = /\bSECURITY\s+DEFINER\b/i.test(outerAttr);

        if (isSecDefiner) {
          secDefinerFunctions.set(normFn.full, {
            name: normFn.full,
            hasSearchPath: /\bSET\s+search_path\b/i.test(outerAttr),
            file: relFile,
            line: stmt.startLine,
          });
        } else {
          secDefinerFunctions.delete(normFn.full);
        }

        if (/\bRETURNS\s+trigger\b/i.test(outerAttr)) {
          if (
            isSecDefiner &&
            /\bauth\.uid\s*\(/i.test(sql) &&
            /\bRAISE\s+EXCEPTION\b/i.test(sql) &&
            !/\bcurrent_user\b/i.test(sql)
          ) {
            triggerSecDefinerAuthUidMap.set(normFn.full, { name: normFn.full, file: relFile, line: stmt.startLine });
          } else {
            triggerSecDefinerAuthUidMap.delete(normFn.full);
          }

          const doesSecondaryOps =
            /INSERT\s+INTO\s+(?:public\.)?notifications|net\.http_post|http_post|send-push|send-notification/i.test(sql);
          const hasExceptionHandler = /EXCEPTION\s+WHEN\s+OTHERS\s+THEN/i.test(sql);
          if (doesSecondaryOps && !hasExceptionHandler) {
            triggerSafetyMap.set(normFn.full, { name: normFn.full, file: relFile, line: stmt.startLine });
          } else {
            triggerSafetyMap.delete(normFn.full);
          }
        }

        if (/^(?:add|credit|mint|grant|set)_[a-z0-9_]*(?:balance|kuas|wallet|role|admin|credits)$/i.test(normFn.table)) {
          if (isSecDefiner) {
            privilegedRpcMap.set(normFn.full, {
              name: normFn.full,
              hasInternalAuthCheck: /(?:\bauth\.uid\s*\(|\bis_admin\s*\(|\bcurrent_user\b|\bauth\.role\s*\()/i.test(sql),
              file: relFile,
              line: stmt.startLine,
            });
          } else {
            privilegedRpcMap.delete(normFn.full);
          }
        }

        // 8C. Trusting user-writable raw_user_meta_data for verification/admin/role flags in SECURITY DEFINER
        const authMetaBypassMatch = sql.match(
          /\braw_user_meta_data\s*->>?\s*['"](email_verified(?:_via_otp)?|phone_verified(?:_via_otp)?|is_verified|verified|is_admin|is_super_admin|role|admin)['"]/i
        );
        if (isSecDefiner && authMetaBypassMatch) {
          authMetaBypassMap.set(normFn.full, {
            name: normFn.full,
            field: authMetaBypassMatch[1],
            file: relFile,
            line: stmt.startLine,
          });
        } else {
          authMetaBypassMap.delete(normFn.full);
        }

        // 8D. Balance/Wallet deduction in SECURITY DEFINER RPC without FOR UPDATE lock or atomic WHERE balance >= guard
        const isTriggerFn = /\bRETURNS\s+trigger\b/i.test(outerAttr);
        const rawParamList = extractBalancedParenExpr(outerAttr, new RegExp(`${normFn.table.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`, 'i')) || '';
        const normSig = normalizeSqlParamSignature(rawParamList);

        // Track active SECURITY DEFINER function signatures to catch orphaned overloads
        if (isSecDefiner && !isTriggerFn) {
          let sigMap = secDefinerOverloads.get(normFn.full);
          if (!sigMap) {
            sigMap = new Map<string, OverloadSignatureState>();
            secDefinerOverloads.set(normFn.full, sigMap);
          }
          sigMap.set(normSig, { sig: normSig, file: relFile, line: stmt.startLine });
        } else if (!isSecDefiner) {
          secDefinerOverloads.get(normFn.full)?.delete(normSig);
        }

        const balanceDeductMatch = sql.match(
          /\bSET\b[\s\S]{0,220}?\b(kuas_balance|available_balance|wallet_balance|balance|total_points|points|credits)\s*=\s*(?:COALESCE\s*\(\s*)?\1\s*-\s*([a-zA-Z_][a-zA-Z0-9_]*)/i
        );
        if (isSecDefiner && !isTriggerFn && balanceDeductMatch) {
          const col = balanceDeductMatch[1];
          const deductedExpr = balanceDeductMatch[2];
          const hasForUpdateLock = /\bFOR\s+(?:NO\s+KEY\s+)?UPDATE\b/i.test(sql);
          const hasAtomicBalanceGuard = new RegExp(
            `(?:WHERE|AND)[\\s\\S]{0,160}?(?:COALESCE\\s*\\(\\s*)?\\b${col}\\b[\\s\\S]{0,30}?>=`,
            'i'
          ).test(sql);
          if (!hasForUpdateLock && !hasAtomicBalanceGuard) {
            balanceRaceRpcMap.set(normFn.full, {
              name: normFn.full,
              column: col,
              file: relFile,
              line: stmt.startLine,
            });
          } else {
            balanceRaceRpcMap.delete(normFn.full);
          }

          // 8E. Negative client price/amount minting: subtracting client param directly from balance/points without > 0 check
          const isClientPriceParam =
            /^(?:p_|_)?(?:price|amount|cost|fee|kuas_amount|kuasku_cost|points|qty|quantity)$/i.test(deductedExpr) &&
            new RegExp(`\\b${deductedExpr}\\b`, 'i').test(rawParamList);
          if (isClientPriceParam) {
            const hasPositiveCheck = new RegExp(
              `\\b${deductedExpr}\\b\\s*(?:<=\\s*0|<\\s*(?:[1-9]\\d*|v_min[a-z0-9_]*|min_[a-z0-9_]*)|>\\s*0|>=\\s*(?:[1-9]\\d*|v_min[a-z0-9_]*|min_[a-z0-9_]*))|\\b(?:ABS|GREATEST)\\s*\\(\\s*[^)]*\\b${deductedExpr}\\b`,
              'i'
            ).test(sql);
            if (!hasPositiveCheck) {
              negativePriceMintMap.set(normFn.full, {
                name: normFn.full,
                param: deductedExpr,
                column: col,
                file: relFile,
                line: stmt.startLine,
              });
            } else {
              negativePriceMintMap.delete(normFn.full);
            }
          } else {
            negativePriceMintMap.delete(normFn.full);
          }
        } else {
          balanceRaceRpcMap.delete(normFn.full);
          negativePriceMintMap.delete(normFn.full);
        }

        // 8F. Cross-user BOLA/IDOR: SECURITY DEFINER payment/wallet/private-account RPC taking p_user_id without auth.uid()/is_admin check
        const userParamMatch = rawParamList.match(/\b(p_user_id|target_user_id|_user_id)\b/i);
        const isSensitiveUserRpc =
          /^(?:process|purchase|spend|deduct|debit|withdraw|cancel|redeem|use|claim|update|delete)_|^get_[a-z0-9_]*(?:balance|voucher|wallet|private|payment|withdraw|kuas|points)/i.test(
            normFn.table
          );
        if (isSecDefiner && !isTriggerFn && userParamMatch && isSensitiveUserRpc) {
          const hasAuthOwnershipGuard = /(?:\bauth\.uid\s*\(|\bis_admin\s*\(|\bcurrent_user\b|\bauth\.role\s*\()/i.test(sql);
          if (!hasAuthOwnershipGuard) {
            bolaRpcMap.set(normFn.full, {
              name: normFn.full,
              param: userParamMatch[1],
              file: relFile,
              line: stmt.startLine,
            });
          } else {
            bolaRpcMap.delete(normFn.full);
          }
        } else {
          bolaRpcMap.delete(normFn.full);
        }
        // 8G. Hardcoded Bearer JWT literal inside active SQL function / HTTP trigger
        if (/['"]Bearer\s+eyJ[A-Za-z0-9_.\-]{8,}['"]/i.test(sql)) {
          hardcodedJwtFnMap.set(normFn.full, {
            name: normFn.full,
            file: relFile,
            line: stmt.startLine,
          });
        } else {
          hardcodedJwtFnMap.delete(normFn.full);
        }
        continue;
      }

      // 8A. DROP FUNCTION
      const dropFnMatch = sql.match(
        /^DROP\s+FUNCTION\s+(?:IF\s+EXISTS\s+)?((?:"?[a-zA-Z0-9_]+"?\.)?"?[a-zA-Z0-9_]+"?)(?:\s*\(([^)]*)\))?/i
      );
      if (dropFnMatch) {
        const normFn = normalizeSqlTableName(dropFnMatch[1]);
        if (dropFnMatch[2] !== undefined) {
          const droppedSig = normalizeSqlParamSignature(dropFnMatch[2]);
          const sigMap = secDefinerOverloads.get(normFn.full);
          if (sigMap) {
            sigMap.delete(droppedSig);
            if (sigMap.size === 0) secDefinerOverloads.delete(normFn.full);
          }
        } else {
          secDefinerOverloads.delete(normFn.full);
        }
        if (!secDefinerOverloads.has(normFn.full)) {
          secDefinerFunctions.delete(normFn.full);
          triggerSafetyMap.delete(normFn.full);
          triggerSecDefinerAuthUidMap.delete(normFn.full);
          privilegedRpcMap.delete(normFn.full);
          authMetaBypassMap.delete(normFn.full);
          balanceRaceRpcMap.delete(normFn.full);
          negativePriceMintMap.delete(normFn.full);
          bolaRpcMap.delete(normFn.full);
          hardcodedJwtFnMap.delete(normFn.full);
        }
        continue;
      }

      // 8B. REVOKE ON FUNCTION FROM PUBLIC
      const revokeFnRegex =
        /REVOKE\s+(?:ALL(?:\s+PRIVILEGES)?|EXECUTE)\s+ON\s+FUNCTION\s+((?:"?[a-zA-Z0-9_]+"?\.)?"?[a-zA-Z0-9_]+"?)\s*(?:\([^)]*\))?\s+FROM\s+([^;]+)/gi;
      let revokeMatch: RegExpExecArray | null;
      while ((revokeMatch = revokeFnRegex.exec(sql)) !== null) {
        const normFn = normalizeSqlTableName(revokeMatch[1]);
        if (/\bPUBLIC\b/i.test(revokeMatch[2])) {
          revokedFromPublicSet.add(normFn.full);
        }
      }

      // 9. ALTER FUNCTION ... SET search_path
      const alterFnMatch = sql.match(
        /^ALTER\s+FUNCTION\s+((?:"?[a-zA-Z0-9_]+"?\.)?"?[a-zA-Z0-9_]+"?)\s*\([\s\S]*\bSET\s+search_path\b/i
      );
      if (alterFnMatch) {
        const normFn = normalizeSqlTableName(alterFnMatch[1]);
        const existingFn = secDefinerFunctions.get(normFn.full);
        if (existingFn) existingFn.hasSearchPath = true;
        continue;
      }

      // 10. ALTER TABLE ... DROP COLUMN & ADD COLUMN Tracker
      const alterTableMatch = sql.match(
        /^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?((?:"?[a-zA-Z0-9_]+"?\.)?"?[a-zA-Z0-9_]+"?)([\s\S]*)$/i
      );
      if (alterTableMatch) {
        const norm = normalizeSqlTableName(alterTableMatch[1]);
        const alterBody = alterTableMatch[2];

        const dropColClauseRegex = /\bDROP\s+COLUMN\s+(?:IF\s+EXISTS\s+)?("?[a-zA-Z0-9_]+"?)/gi;
        let dropColMatch: RegExpExecArray | null;
        while ((dropColMatch = dropColClauseRegex.exec(alterBody)) !== null) {
          const colName = dropColMatch[1].replace(/"/g, '').toLowerCase();
          droppedColumns.set(`${norm.full}::${colName}`, {
            table: norm.full,
            column: colName,
            file: relFile,
            line: stmt.startLine,
          });
        }

        const addColClauseRegex = /\bADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?("?[a-zA-Z0-9_]+"?)\s+[a-zA-Z]/gi;
        let addColMatch: RegExpExecArray | null;
        while ((addColMatch = addColClauseRegex.exec(alterBody)) !== null) {
          const colName = addColMatch[1].replace(/"/g, '').toLowerCase();
          if (colName !== 'constraint' && colName !== 'primary' && colName !== 'unique' && colName !== 'foreign' && colName !== 'check') {
            droppedColumns.delete(`${norm.full}::${colName}`);
          }
        }
      }

      // 11. Track storage.buckets public flag chronologically (INSERT / UPDATE)
      if (/\bstorage\.buckets\b/i.test(sql)) {
        const insertBucketMatch = sql.match(
          /^INSERT\s+INTO\s+storage\.buckets\s*\(([^)]+)\)\s*VALUES\s*([\s\S]+?)(?:\s+ON\s+CONFLICT([\s\S]*))?$/i
        );
        if (insertBucketMatch) {
          const cols = insertBucketMatch[1].split(',').map((c) => c.replace(/["`\s]/g, '').toLowerCase());
          const idIdx = cols.indexOf('id');
          const pubIdx = cols.indexOf('public');
          const valuesPart = insertBucketMatch[2];
          const conflictPart = insertBucketMatch[3] || '';
          const conflictPubMatch = conflictPart.match(/\bpublic\s*=\s*(true|false)\b/i);

          const tupleRegex = /\(([^()]+)\)/g;
          let tm: RegExpExecArray | null;
          while ((tm = tupleRegex.exec(valuesPart)) !== null) {
            const rawVals = tm[1].split(',').map((v) => v.trim());
            const rawId = idIdx >= 0 ? rawVals[idIdx] : rawVals[0];
            if (!rawId) continue;
            const bucketId = rawId.replace(/^'|'$/g, '').toLowerCase();
            if (!bucketId || bucketId.includes('(')) continue;
            let isPub = false;
            if (pubIdx >= 0 && rawVals[pubIdx]) {
              isPub = /^true$/i.test(rawVals[pubIdx]);
            }
            if (conflictPubMatch) {
              isPub = conflictPubMatch[1].toLowerCase() === 'true';
            }
            storageBucketStateMap.set(bucketId, { id: bucketId, isPublic: isPub, file: relFile, line: stmt.startLine });
          }
        }

        const updateBucketMatch = sql.match(
          /^UPDATE\s+storage\.buckets\s+SET\s+[\s\S]*?\bpublic\s*=\s*(true|false)\b[\s\S]*?\bWHERE\s+([\s\S]+)$/i
        );
        if (updateBucketMatch) {
          const isPub = updateBucketMatch[1].toLowerCase() === 'true';
          const whereClause = updateBucketMatch[2];
          const eqMatch = whereClause.match(/\bid\s*=\s*'([^']+)'/i);
          if (eqMatch) {
            const bucketId = eqMatch[1].toLowerCase();
            storageBucketStateMap.set(bucketId, { id: bucketId, isPublic: isPub, file: relFile, line: stmt.startLine });
          }
          const inMatch = whereClause.match(/\bid\s+IN\s*\(([^)]+)\)/i);
          if (inMatch) {
            const items = inMatch[1].match(/'([^']+)'/g) || [];
            for (const q of items) {
              const bucketId = q.replace(/'/g, '').toLowerCase();
              storageBucketStateMap.set(bucketId, { id: bucketId, isPublic: isPub, file: relFile, line: stmt.startLine });
            }
          }
        }
      }

      // 12. PostgreSQL 42703 undefined_column regression scanner
      if (droppedColumns.size > 0 && !/DROP\s+COLUMN/i.test(sql)) {
        const sqlNoStrings = stripSqlSingleQuotedLiterals(sql);
        const viewMatch = sqlNoStrings.match(
          /^CREATE\s+(?:OR\s+REPLACE\s+)?VIEW\s+((?:"?[a-zA-Z0-9_]+"?\.)?"?[a-zA-Z0-9_]+"?)/i
        );
        const viewFull = viewMatch ? normalizeSqlTableName(viewMatch[1]).full : null;
        if (viewFull) {
          for (const key of viewColumnRegressions.keys()) {
            if (key.startsWith(`${viewFull}::`)) viewColumnRegressions.delete(key);
          }
        }

        const sqlReservedAliases = new Set([
          'set', 'where', 'on', 'as', 'left', 'right', 'inner', 'outer', 'full',
          'cross', 'join', 'values', 'select', 'returning', 'order', 'group', 'limit',
        ]);

        for (const [colKey] of droppedColumns.entries()) {
          const [tblFull, colName] = colKey.split('::');
          const shortTbl = tblFull.replace('public.', '');
          const touchesTable = new RegExp(
            `(?:FROM|JOIN|INTO|UPDATE)\\s+(?:public\\.)?${shortTbl}\\b(?:\\s+(?:AS\\s+)?([a-zA-Z0-9_]+))?`,
            'i'
          ).exec(sqlNoStrings);
          if (!touchesTable) continue;

          const rawAlias = touchesTable[1]?.toLowerCase();
          const alias = rawAlias && !sqlReservedAliases.has(rawAlias) ? rawAlias : null;

          const qualifiedRefs = [
            `(?:^|[^a-zA-Z0-9_.])${shortTbl}\\.${colName}\\b`,
            ...(alias ? [`(?:^|[^a-zA-Z0-9_.])${alias}\\.${colName}\\b`] : []),
            `INSERT\\s+INTO\\s+(?:public\\.)?${shortTbl}\\s*\\([^)]*\\b${colName}\\b`,
            `UPDATE\\s+(?:public\\.)?${shortTbl}\\b[\\s\\S]{0,120}?\\bSET\\b[\\s\\S]{0,400}?\\b${colName}\\s*=`,
          ];
          if (new RegExp(qualifiedRefs.join('|'), 'i').test(sqlNoStrings)) {
            const item: ColumnRegressionFinding = {
              id: `db-column-regression-${colName}-${path.basename(relFile)}-${stmt.startLine}`,
              file: relFile,
              line: stmt.startLine,
              table: tblFull,
              column: colName,
              snippet: sql.slice(0, 160).replace(/\s+/g, ' '),
            };
            if (viewFull) viewColumnRegressions.set(`${viewFull}::${colKey}`, item);
            else columnRegressionFindings.push(item);
          }
        }
      }
    }
  }

  let rlsEnabledCount = 0;
  let rlsMissingCount = 0;
  let rlsDisabledCount = 0;

  for (const tbl of tables.values()) {
    if (tbl.rlsEnabled) {
      rlsEnabledCount++;
    } else if (tbl.rlsDisabledExplicitly) {
      rlsDisabledCount++;
      findings.push({
        id: `rls-disabled-${tbl.table}`,
        category: 'database-security',
        provider: 'supabase',
        cwe: 'CWE-862',
        level: 'critical',
        title: `[Supabase] RLS Dinonaktifkan pada Tabel '${tbl.full}'`,
        detail: `Perintah DISABLE ROW LEVEL SECURITY pada ${tbl.disableFile || tbl.file}:${tbl.disableLine || tbl.line} membuat tabel terbuka tanpa isolasi baris.`,
        file: tbl.disableFile || tbl.file,
        line: tbl.disableLine || tbl.line,
        remediation: `Aktifkan kembali RLS: ALTER TABLE ${tbl.full} ENABLE ROW LEVEL SECURITY;`,
      });
      hasCritical = true;
      penalty += 35;
    } else if (tbl.createdInMigration) {
      rlsMissingCount++;
      findings.push({
        id: `rls-missing-${tbl.table}`,
        category: 'database-security',
        provider: 'supabase',
        cwe: 'CWE-862',
        level: 'critical',
        title: `[Supabase] Tabel '${tbl.full}' Tidak Mengaktifkan RLS`,
        detail: `CREATE TABLE pada ${tbl.file}:${tbl.line} tidak diikuti oleh ALTER TABLE ${tbl.full} ENABLE ROW LEVEL SECURITY.`,
        file: tbl.file,
        line: tbl.line,
        remediation: `Tambahkan migrasi: ALTER TABLE ${tbl.full} ENABLE ROW LEVEL SECURITY; beserta policy berbasis auth.uid().`,
      });
      hasCritical = true;
      penalty += 25;
    }
  }

  let dangerousPolicyCount = 0;
  const PRIVATE_STORAGE_BUCKET_RE =
    /^(?:artwork-files|final[_-]artworks|deliverables|support-attachments|exclusive-content|private|invoices|kyc|receipts|user-documents|confidential)$/i;

  for (const pol of activePolicies.values()) {
    if (pol.roles.length > 0 && pol.roles.every((r) => r === 'service_role')) continue;

    // 6S. Storage.objects active policy checks (vacuous OR owner_id + inverted anon SELECT on private buckets)
    if (pol.fullTable === 'storage.objects') {
      if (pol.command === 'INSERT' || pol.command === 'UPDATE' || pol.command === 'ALL') {
        const writeExpr = pol.withCheckExpr || pol.usingExpr || '';
        const hasVacuousOwnerOr =
          /\bOR\s+(?:\(\s*)?(?:storage\.objects\.)?owner(?:_id)?\s*=\s*(?:\(\s*SELECT\s+)?auth\.uid\s*\(\s*\)\s*(?:\)\s*)?(?:::\s*text)?/i.test(
            writeExpr
          );
        if (hasVacuousOwnerOr) {
          dangerousPolicyCount++;
          findings.push({
            id: `db-storage-vacuous-owner-id-policy-${pol.name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
            category: 'database-security',
            provider: 'supabase',
            cwe: 'CWE-284',
            level: 'critical',
            title: `[Supabase Storage] Policy '${pol.name}' Memakai 'OR owner_id = auth.uid()' (Isolasi Folder Batal)`,
            detail: `Policy ${pol.command} "${pol.name}" (${pol.file}:${pol.line}) menggabungkan cek folder dengan \`OR owner_id = auth.uid()::text\`. Supabase Storage mengisi \`NEW.owner_id = auth.uid()\` sebelum mengevaluasi \`WITH CHECK\`, sehingga user bisa mengunggah/memindah file ke folder korban mana pun.`,
            file: pol.file,
            line: pol.line,
            remediation: `Hapus klausa \`OR owner_id = auth.uid()::text\` dan wajibkan kecocokan segmen path \`(storage.foldername(name))[1] = auth.uid()::text\` pada \`USING\` dan \`WITH CHECK\`.`,
          });
          hasCritical = true;
          penalty += 35;
        }
      }

      if ((pol.command === 'SELECT' || pol.command === 'ALL') && pol.roles.includes('anon')) {
        const expr = pol.usingExpr || '';
        const bucketMatch = expr.match(/\bbucket_id\s*=\s*'([^']+)'/i);
        if (bucketMatch && PRIVATE_STORAGE_BUCKET_RE.test(bucketMatch[1]) && !hasOwnerOrAuthFilter(expr)) {
          dangerousPolicyCount++;
          findings.push({
            id: `db-storage-private-bucket-anon-read-${bucketMatch[1]}-${pol.name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
            category: 'database-security',
            provider: 'supabase',
            cwe: 'CWE-284',
            level: 'critical',
            title: `[Supabase Storage] Policy PERMISSIVE Memberi Akses SELECT Anon ke Bucket Privat '${bucketMatch[1]}'`,
            detail: `Policy "${pol.name}" (${pol.file}:${pol.line}) untuk role \`anon\` pada \`storage.objects\` menggunakan \`USING (bucket_id = '${bucketMatch[1]}')\` yang justru MEMBERI izin baca publik (bukan menolak).`,
            file: pol.file,
            line: pol.line,
            remediation: `Jalankan \`DROP POLICY IF EXISTS "${pol.name}" ON storage.objects;\` dan pastikan bucket '${bucketMatch[1]}' disetel \`public = false\`.`,
          });
          hasCritical = true;
          penalty += 35;
        }
      }
      continue;
    }

    if (pol.fullTable.startsWith('storage.')) continue;

    const usingAlwaysTrue = isAlwaysTrueExpr(pol.usingExpr);
    const checkAlwaysTrue = isAlwaysTrueExpr(pol.withCheckExpr);
    const hasFilter = hasOwnerOrAuthFilter(pol.usingExpr) || hasOwnerOrAuthFilter(pol.withCheckExpr);
    const isPrivateTable = isSensitivePrivateTable(pol.table);

    if ((usingAlwaysTrue || checkAlwaysTrue) && !hasFilter) {
      const clauseLabel =
        usingAlwaysTrue && checkAlwaysTrue
          ? 'USING (true) & WITH CHECK (true)'
          : usingAlwaysTrue
          ? 'USING (true)'
          : 'WITH CHECK (true)';

      if (isPrivateTable || pol.command === 'ALL' || pol.command === 'UPDATE' || pol.command === 'DELETE') {
        dangerousPolicyCount++;
        findings.push({
          id: `rls-dangerous-policy-${pol.table}-${pol.name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
          category: 'database-security',
          provider: 'supabase',
          cwe: 'CWE-284',
          level: 'critical',
          title: `[Supabase] Policy RLS Berbahaya (${pol.command}) pada Tabel '${pol.fullTable}'`,
          detail: `Policy "${pol.name}" (${pol.file}:${pol.line}) menggunakan ${clauseLabel} untuk role [${pol.roles.join(', ')}] tanpa filter kepemilikan auth.uid() = user_id.`,
          file: pol.file,
          line: pol.line,
          remediation: `Ganti policy permisif ini dengan isolasi pemilik USING (auth.uid() = user_id) / WITH CHECK (auth.uid() = user_id) atau batasi ke service_role.`,
        });
        hasCritical = true;
        penalty += 25;
      } else if (pol.command === 'INSERT') {
        dangerousPolicyCount++;
        const isAnon = pol.roles.includes('public') || pol.roles.includes('anon');
        findings.push({
          id: `rls-open-insert-${pol.table}-${pol.name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
          category: 'database-security',
          provider: 'supabase',
          cwe: 'CWE-284',
          level: isAnon ? 'critical' : 'warning',
          title: `[Supabase] Policy INSERT Terbuka (${clauseLabel}) pada '${pol.fullTable}'`,
          detail: `Policy "${pol.name}" (${pol.file}:${pol.line}) mengizinkan INSERT tanpa validasi auth.uid() untuk role [${pol.roles.join(', ')}].`,
          file: pol.file,
          line: pol.line,
          remediation: `Batasi INSERT agar memvalidasi auth.uid() = user_id atau alihkan mutasi ke RPC/Edge Function tervalidasi.`,
        });
        if (isAnon) {
          hasCritical = true;
          penalty += 20;
        } else {
          hasWarning = true;
          penalty += 10;
        }
      }
    }

    // 6B. Moderator / non-admin staff UPDATE/ALL policy on user/approval/role table without WITH CHECK locking role column
    const isRoleBearingApprovalTable =
      /^(?:pending_users|user_roles|profiles|users|accounts|staff_invitations|invitations)$/i.test(pol.table);
    if (
      isRoleBearingApprovalTable &&
      (pol.command === 'UPDATE' || pol.command === 'ALL') &&
      /(?:'moderator'|'staff'|'editor'|'support'|'manager'|\bis_moderator\b|\bis_staff\b)/i.test(pol.usingExpr || '')
    ) {
      const wc = pol.withCheckExpr || '';
      const restrictsRole =
        wc.length > 0 &&
        !isAlwaysTrueExpr(wc) &&
        (/\brole\b/i.test(wc) || /\bis_admin\s*\(/i.test(wc) && !/(?:'moderator'|'staff'|'editor')/i.test(wc));
      if (!restrictsRole) {
        dangerousPolicyCount++;
        findings.push({
          id: `db-rls-moderator-role-escalation-${pol.table}-${pol.name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
          category: 'database-security',
          provider: 'supabase',
          cwe: 'CWE-269',
          level: 'critical',
          title: `[Supabase] Eskalasi Role pada Policy ${pol.command} '${pol.fullTable}' Tanpa WITH CHECK Pembatas Role`,
          detail: `Policy "${pol.name}" (${pol.file}:${pol.line}) memberi izin ${pol.command} ke moderator/staff pada '${pol.fullTable}' tanpa klausa \`WITH CHECK\` yang membatasi nilai kolom \`role\`, sehingga moderator dapat menaikkan akun menjadi \`admin\`.`,
          file: pol.file,
          line: pol.line,
          remediation: `Tambahkan \`WITH CHECK (... AND role IN ('user', ...))\` agar role non-admin tidak dapat mengubah target menjadi \`admin\`/\`superadmin\`.`,
        });
        hasCritical = true;
        penalty += 30;
      }
    }
  }

  let publicPrivateBucketCount = 0;
  for (const b of storageBucketStateMap.values()) {
    if (b.isPublic && PRIVATE_STORAGE_BUCKET_RE.test(b.id)) {
      publicPrivateBucketCount++;
      findings.push({
        id: `db-storage-private-bucket-public-flag-${b.id}`,
        category: 'database-security',
        provider: 'supabase',
        cwe: 'CWE-200',
        level: 'critical',
        title: `[Supabase Storage] Bucket Privat '${b.id}' Masih Berstatus public = true`,
        detail: `Status kronologis terakhir bucket '${b.id}' (${b.file}:${b.line}) adalah \`public = true\`. Endpoint \`/storage/v1/object/public/${b.id}/...\` mem-bypass seluruh policy SELECT RLS \`storage.objects\` sehingga file privat/berbayar dapat diunduh tanpa autentikasi.`,
        file: b.file,
        line: b.line,
        remediation: `Jalankan \`UPDATE storage.buckets SET public = false WHERE id = '${b.id}';\` dan sajikan file lewat signed URL terotorisasi.`,
      });
      hasCritical = true;
      penalty += 35;
    }
  }

  for (const fn of secDefinerFunctions.values()) {
    if (!fn.hasSearchPath) {
      findings.push({
        id: `db-sec-definer-search-path-${fn.name.replace(/[^a-z0-9]+/gi, '-')}`,
        category: 'database-security',
        provider: 'supabase',
        cwe: 'CWE-426',
        level: 'warning',
        title: `[Supabase] Fungsi SECURITY DEFINER '${fn.name}' Tanpa SET search_path`,
        detail: `Fungsi pada ${fn.file}:${fn.line} menggunakan SECURITY DEFINER tanpa mengunci SET search_path = public, pg_temp.`,
        file: fn.file,
        line: fn.line,
        remediation: `Tambahkan \`SET search_path = public, pg_temp\` pada definisi fungsi ${fn.name}.`,
      });
      hasWarning = true;
      penalty += 5;
    }
  }

  for (const trap of triggerSecDefinerAuthUidMap.values()) {
    findings.push({
      id: `db-trigger-sec-definer-auth-uid-${trap.name.replace(/[^a-z0-9]+/gi, '-')}`,
      category: 'database-security',
      provider: 'supabase',
      cwe: 'CWE-269',
      level: 'warning',
      title: `[Supabase] Trigger '${trap.name}' SECURITY DEFINER Memakai auth.uid() Tanpa Cek current_user`,
      detail: `Trigger pada ${trap.file}:${trap.line} memakai SECURITY DEFINER sambil memblokir mutasi berdasar auth.uid(), berisiko memblokir RPC sah.`,
      file: trap.file,
      line: trap.line,
      remediation: `Ubah trigger menjadi \`SECURITY INVOKER\` dan periksa \`current_user IN ('authenticated', 'anon')\`.`,
    });
    hasWarning = true;
    penalty += 10;
  }

  let unrevokedRpcCount = 0;
  for (const rpc of privilegedRpcMap.values()) {
    if (!rpc.hasInternalAuthCheck && !revokedFromPublicSet.has(rpc.name)) {
      unrevokedRpcCount++;
      findings.push({
        id: `db-rpc-unrevoked-privileged-${rpc.name.replace(/[^a-z0-9]+/gi, '-')}`,
        category: 'database-security',
        provider: 'supabase',
        cwe: 'CWE-269',
        level: 'critical',
        title: `[Supabase] RPC Istimewa SECURITY DEFINER '${rpc.name}' Belum Di-REVOKE dari PUBLIC`,
        detail: `Fungsi '${rpc.name}' pada ${rpc.file}:${rpc.line} tidak memiliki REVOKE EXECUTE FROM PUBLIC maupun cek auth.uid/is_admin.`,
        file: rpc.file,
        line: rpc.line,
        remediation: `Jalankan \`REVOKE ALL ON FUNCTION ${rpc.name}(...) FROM PUBLIC, anon, authenticated; GRANT EXECUTE ON FUNCTION ${rpc.name}(...) TO service_role;\`.`,
      });
      hasCritical = true;
      penalty += 35;
    }
  }

  for (const amb of authMetaBypassMap.values()) {
    findings.push({
      id: `db-auth-raw-user-meta-bypass-${amb.name.replace(/[^a-z0-9]+/gi, '-')}`,
      category: 'database-security',
      provider: 'supabase',
      cwe: 'CWE-290',
      level: 'critical',
      title: `[Supabase] Fungsi SECURITY DEFINER '${amb.name}' Mempercayai raw_user_meta_data ('${amb.field}')`,
      detail: `Fungsi pada ${amb.file}:${amb.line} membaca claim sensitif '${amb.field}' dari \`raw_user_meta_data\` yang bisa diisi bebas oleh client saat signup/updateUser, membuka bypass verifikasi OTP/email atau eskalasi role.`,
      file: amb.file,
      line: amb.line,
      remediation: `Jangan pernah gunakan \`raw_user_meta_data\` untuk status verifikasi/role. Gunakan \`raw_app_meta_data\` (hanya bisa ditulis service_role) atau kolom server-verified seperti \`email_confirmed_at\`.`,
    });
    hasCritical = true;
    penalty += 35;
  }

  for (const race of balanceRaceRpcMap.values()) {
    findings.push({
      id: `db-rpc-balance-race-${race.name.replace(/[^a-z0-9]+/gi, '-')}`,
      category: 'database-security',
      provider: 'supabase',
      cwe: 'CWE-362',
      level: 'warning',
      title: `[Supabase] Potensi Race Condition / Double-Spend pada RPC '${race.name}' (${race.column})`,
      detail: `Fungsi SECURITY DEFINER pada ${race.file}:${race.line} mengurangi kolom '${race.column}' tanpa penguncian baris (\`FOR UPDATE\`) maupun syarat atomik \`WHERE ${race.column} >= ...\`, sehingga request paralel dapat menyebabkan saldo negatif/double-spend.`,
      file: race.file,
      line: race.line,
      remediation: `Tambahkan \`SELECT ... FOR UPDATE\` sebelum pengecekan saldo atau ubah \`UPDATE\` menjadi atomik \`WHERE id = ... AND ${race.column} >= p_amount RETURNING ${race.column}\` + pasang constraint \`CHECK (${race.column} >= 0)\`.`,
    });
    hasWarning = true;
    penalty += 15;
  }

  for (const npm of negativePriceMintMap.values()) {
    findings.push({
      id: `db-rpc-negative-price-mint-${npm.name.replace(/[^a-z0-9]+/gi, '-')}`,
      category: 'database-security',
      provider: 'supabase',
      cwe: 'CWE-20',
      level: 'critical',
      title: `[Supabase] Potensi Cetak Saldo via Harga/Nominal Negatif di RPC '${npm.name}'`,
      detail: `Fungsi SECURITY DEFINER pada ${npm.file}:${npm.line} mengurangi kolom '${npm.column}' langsung memakai parameter client '${npm.param}' tanpa validasi \`${npm.param} > 0\`. Mengirim nilai negatif (misal \`-1000000\`) akan mencetak saldo/poin gratis.`,
      file: npm.file,
      line: npm.line,
      remediation: `Abaikan harga dari client dan hitung dari katalog/tabel DB di sisi server, atau wajibkan validasi \`IF ${npm.param} IS NULL OR ${npm.param} <= 0 THEN RAISE EXCEPTION 'Invalid amount'; END IF;\`.`,
    });
    hasCritical = true;
    penalty += 35;
  }

  let bolaRpcCount = 0;
  for (const bola of bolaRpcMap.values()) {
    if (!revokedFromPublicSet.has(bola.name)) {
      bolaRpcCount++;
      findings.push({
        id: `db-rpc-bola-unverified-user-param-${bola.name.replace(/[^a-z0-9]+/gi, '-')}`,
        category: 'database-security',
        provider: 'supabase',
        cwe: 'CWE-639',
        level: 'critical',
        title: `[Supabase] Potensi BOLA/IDOR pada RPC '${bola.name}' (Parameter '${bola.param}' Tanpa Cek auth.uid())`,
        detail: `Fungsi SECURITY DEFINER pada ${bola.file}:${bola.line} menerima '${bola.param}' tanpa memeriksa \`auth.uid()\`/\`is_admin()\` dan belum di-REVOKE dari PUBLIC, sehingga user lain/anon dapat mengintip atau menguras akun korban.`,
        file: bola.file,
        line: bola.line,
        remediation: `Wajibkan \`IF auth.uid() IS NULL OR (${bola.param} IS DISTINCT FROM auth.uid() AND NOT public.is_admin(auth.uid())) THEN RAISE EXCEPTION 'Forbidden'; END IF;\` serta \`REVOKE ALL FROM PUBLIC, anon;\`.`,
      });
      hasCritical = true;
      penalty += 35;
    }
  }

  const benignOverloadAllowlist = new Set(['public.is_admin', 'public.has_role', 'public.get_user_role']);
  for (const [fnName, sigMap] of secDefinerOverloads.entries()) {
    if (sigMap.size >= 2 && !benignOverloadAllowlist.has(fnName)) {
      const sigs = Array.from(sigMap.values());
      const latest = sigs[sigs.length - 1];
      findings.push({
        id: `db-rpc-orphaned-overload-${fnName.replace(/[^a-z0-9]+/gi, '-')}`,
        category: 'database-security',
        provider: 'supabase',
        cwe: 'CWE-284',
        level: 'warning',
        title: `[Supabase] Function Overload Ganda Aktif pada RPC '${fnName}' (${sigMap.size} signature)`,
        detail: `Fungsi SECURITY DEFINER '${fnName}' memiliki ${sigMap.size} overload aktif (${sigs.map((s) => `${s.sig} @ ${s.file}:${s.line}`).join(' | ')}). Di PostgreSQL, overload lama tidak otomatis tertimpa dan bisa tetap dipanggil penyerang untuk bypass pengamanan terbaru.`,
        file: latest.file,
        line: latest.line,
        remediation: `Audit semua signature '${fnName}' dan jalankan \`DROP FUNCTION IF EXISTS ${fnName}(<signature_lama>);\` untuk overload yang sudah tidak dipakai.`,
      });
      hasWarning = true;
      penalty += 10;
    }
  }

  for (const jwtFn of hardcodedJwtFnMap.values()) {
    findings.push({
      id: `db-sql-hardcoded-bearer-jwt-${jwtFn.name.replace(/[^a-z0-9]+/gi, '-')}`,
      category: 'database-security',
      provider: 'supabase',
      cwe: 'CWE-798',
      level: 'critical',
      title: `[Supabase] Bearer JWT Hardcoded di Dalam Fungsi SQL '${jwtFn.name}'`,
      detail: `Fungsi '${jwtFn.name}' pada ${jwtFn.file}:${jwtFn.line} menanamkan literal \`Bearer <jwt>\` langsung di body SQL (misal pada panggilan \`net.http_post\`), yang membocorkan kredensial ke migrasi Git atau menyebabkan error autentikasi permanen jika token terpotong/kedaluwarsa.`,
      file: jwtFn.file,
      line: jwtFn.line,
      remediation: `Hapus literal Bearer JWT dari SQL dan muat kunci internal secara aman dari Supabase Vault (\`vault.decrypted_secrets\`).`,
    });
    hasCritical = true;
    penalty += 35;
  }

  const allColumnRegressions = [...columnRegressionFindings, ...viewColumnRegressions.values()];
  for (const cr of allColumnRegressions) {
    findings.push({
      id: cr.id,
      category: 'database-security',
      provider: 'supabase',
      level: 'critical',
      title: `[Supabase] Error 42703: Referensi Kolom Terhapus ('${cr.table}.${cr.column}')`,
      detail: `Migrasi ${cr.file}:${cr.line} mereferensikan kolom terhapus '${cr.column}' pada '${cr.table}'.\nKutipan SQL: ${cr.snippet}`,
      file: cr.file,
      line: cr.line,
      remediation: `Ganti referensi kolom '${cr.column}' dengan kolom yang masih aktif.`,
    });
    hasCritical = true;
    penalty += 35;
  }

  for (const tf of triggerSafetyMap.values()) {
    findings.push({
      id: `db-trigger-unhandled-rollback-${tf.name.replace(/[^a-z0-9]+/gi, '-')}-${tf.line}`,
      category: 'database-security',
      provider: 'supabase',
      level: 'warning',
      title: `[Supabase] Trigger '${tf.name}' Berisiko Menggagalkan Transaksi Utama`,
      detail: `Trigger pada ${tf.file}:${tf.line} melakukan operasi notifikasi/HTTP tanpa \`EXCEPTION WHEN OTHERS THEN\`.`,
      file: tf.file,
      line: tf.line,
      remediation: `Bungkus operasi sampingan dalam blok \`BEGIN ... EXCEPTION WHEN OTHERS THEN RAISE WARNING ...; END;\`.`,
    });
    hasWarning = true;
    penalty += 10;
  }

  // Dynamic frontend check for any columns explicitly dropped in migrations
  if (droppedColumns.size > 0) {
    const srcDir = path.join(targetDir, 'src');
    if (fs.existsSync(srcDir)) {
      const srcFiles = walkFiles(srcDir, new Set(['.ts', '.tsx', '.js', '.jsx']), DEFAULT_EXCLUDE_DIRS);
      for (const sf of srcFiles) {
        const srcContent = readFileSafe(sf);
        if (!srcContent) continue;
        const relSrc = path.relative(targetDir, sf);
        for (const dropped of droppedColumns.values()) {
          const shortTbl = dropped.table.replace(/^public\./, '');
          const qRegex = new RegExp(
            `\\.from\\(\\s*['"]${shortTbl}['"](?:\\s+as\\s+[a-zA-Z0-9_]+)?\\s*\\)(?:[\\s\\S]{0,350}?)\\.(select|insert|update|upsert)\\(\\s*(?:['"\`]([^'"\`]+)['"\`]|\\{([\\s\\S]*?)\\})`,
            'g'
          );
          let m: RegExpExecArray | null;
          while ((m = qRegex.exec(srcContent)) !== null) {
            const method = m[1];
            const payload = (m[2] || m[3] || '').toLowerCase();
            if (new RegExp(`\\b${dropped.column}\\b`).test(payload)) {
              const line = getLineNumber(srcContent, m.index);
              findings.push({
                id: `client-dropped-column-${shortTbl}-${dropped.column}-${path.basename(relSrc)}-${line}`,
                category: 'database-security',
                provider: 'supabase',
                level: 'critical',
                title: `[Supabase] Query Client Memanggil Kolom Terhapus ('${shortTbl}.${dropped.column}')`,
                detail: `${relSrc}:${line} mengeksekusi .from('${shortTbl}').${method}(...) dengan kolom '${dropped.column}' yang sudah di-DROP di ${dropped.file}:${dropped.line}.`,
                file: relSrc,
                line,
                remediation: `Hapus referensi kolom '${dropped.column}' dari kueri/mutasi client.`,
              });
              hasCritical = true;
              penalty += 30;
            }
          }
        }
      }
    }
  }

  // Audit client & Edge Function Supabase PostgREST filter injection (.or(`...${x}...`) / .filter(..., `...${x}...`))
  const postgrestScanRoots = [
    path.join(targetDir, 'src'),
    path.join(targetDir, 'supabase', 'functions'),
  ].filter((d) => fs.existsSync(d));
  for (const rootDir of postgrestScanRoots) {
    const tsFiles = walkFiles(rootDir, new Set(['.ts', '.tsx', '.js', '.jsx']), DEFAULT_EXCLUDE_DIRS, false);
    for (const tf of tsFiles) {
      const relSrc = path.relative(targetDir, tf);
      if (isTestOrFixtureFile(relSrc)) continue;
      const srcContent = readFileSafe(tf);
      if (!srcContent) continue;
      const pgRegex = /\.(?:or|filter)\s*\([^)]*?`[^`]*\$\{([^}]+)\}[^`]*`[^)]*\)/g;
      let m: RegExpExecArray | null;
      while ((m = pgRegex.exec(srcContent)) !== null) {
        const expr = m[1];
        if (/(?:encodeURIComponent|escapePostgrest|sanitize|Number\(|parseInt|z\.|SAFE_)/i.test(expr)) {
          continue;
        }
        const { line, column } = getLineAndColumn(srcContent, m.index);
        findings.push({
          id: `supabase-postgrest-filter-injection-${path.basename(relSrc)}-${line}`,
          ruleId: 'supabase-postgrest-filter-injection',
          category: 'database-security',
          provider: 'supabase',
          cwe: 'CWE-89',
          level: 'critical',
          title: '[Supabase] Potensi PostgREST Filter Injection pada .or() / .filter()',
          detail: `${relSrc}:${line}:${column} menyisipkan variabel tidak tervalidasi \`\${${expr.trim()}}\` langsung ke PostgREST \`.or()\`/\`.filter()\`, sehingga penyerang dapat menyuntikkan operator logika/koma PostgREST.`,
          file: relSrc,
          line,
          column,
          remediation:
            'Gunakan method builder terparameterisasi (`.eq()`, `.ilike()`, `.in()`) atau bersihkan karakter operator PostgREST (`.,():"`) sebelum interpolasi.',
        });
        hasCritical = true;
        penalty += 30;
      }
    }
  }

  // Audit Edge Functions (atomic multi-step mutations & signing secret env name consistency)
  const fnRoot = path.join(targetDir, 'supabase', 'functions');
  if (fs.existsSync(fnRoot)) {
    const fnFiles = walkFiles(fnRoot, new Set(['.ts', '.js']), DEFAULT_EXCLUDE_DIRS, false).filter(
      (f) => path.basename(f) === 'index.ts' || path.basename(f) === 'index.js'
    );
    const signingSecretsByStem = new Map<string, Map<string, Set<string>>>();

    for (const fnPath of fnFiles) {
      const fnContent = readFileSafe(fnPath);
      if (!fnContent) continue;
      const relFn = path.relative(targetDir, fnPath);
      const fnDirName = path.basename(path.dirname(fnPath));

      // Rule S1: Sequential multi-step claim/consume .update() + downstream .insert() without rollback or atomic RPC
      if (/(?:order|checkout|claim|redeem|coupon|voucher|payment|wallet|kuas)/i.test(fnDirName + '\n' + fnContent.slice(0, 600))) {
        const updateMatches = [
          ...fnContent.matchAll(/\.from\s*\(\s*['"][a-z0-9_]+['"]\s*\)[\s\S]{0,200}?\.update\s*\(/gi),
        ];
        const insertMatches = [
          ...fnContent.matchAll(/\.from\s*\(\s*['"](?:orders|transactions|kuas_transactions|withdrawals)['"]\s*\)[\s\S]{0,200}?\.insert\s*\(/gi),
        ];
        const hasRollbackOrAtomicRpc =
          /(?:rollback|compensat|restoreClaim|revert|await\s+\w+\.rpc\s*\()/i.test(fnContent);
        if (updateMatches.length >= 2 && insertMatches.length >= 1 && !hasRollbackOrAtomicRpc) {
          const line = getLineNumber(fnContent, insertMatches[0].index ?? 0);
          findings.push({
            id: `edge-non-atomic-multi-mutation-${fnDirName}-${line}`,
            category: 'database-security',
            provider: 'supabase',
            cwe: 'CWE-362',
            level: 'warning',
            title: `[Supabase] Mutasi Berantai Non-Atomik Tanpa Rollback pada Edge Function '${fnDirName}'`,
            detail: `${relFn}:${line} menjalankan ${updateMatches.length} mutasi .update() sebelum .insert() order/transaksi tanpa helper rollback kompensasi maupun RPC transaksi tunggal. Kegagalan di tengah dapat membakar kupon/item user tanpa order tercipta.`,
            file: relFn,
            line,
            remediation: 'Bungkus seluruh klaim + pembuatan order dalam 1 PostgreSQL RPC atomik (`BEGIN ... COMMIT`), atau tambahkan rollback kompensasi bila `.insert()` gagal.',
          });
          hasWarning = true;
          penalty += 15;
        }
      }

      // Rule S2: Collect HMAC / Webhook / Guest signing secret names to detect cross-function env mismatches
      const envSecretRegex = /Deno\.env\.get\s*\(\s*['"]([A-Z0-9_]*(?:HMAC|SIGNING|GUEST|WEBHOOK)[A-Z0-9_]*_SECRET)['"]\s*\)/g;
      let sm: RegExpExecArray | null;
      while ((sm = envSecretRegex.exec(fnContent)) !== null) {
        const varName = sm[1];
        const normalizedStem = varName.replace(/(?:_(?:PAYMENT|AUTH|TOKEN|SIGNING|HMAC))+(?=_SECRET$)/g, '');
        if (!signingSecretsByStem.has(normalizedStem)) {
          signingSecretsByStem.set(normalizedStem, new Map());
        }
        const variants = signingSecretsByStem.get(normalizedStem)!;
        if (!variants.has(varName)) variants.set(varName, new Set());
        variants.get(varName)!.add(relFn);
      }
    }

    for (const [stem, variants] of signingSecretsByStem.entries()) {
      if (variants.size > 1) {
        const summary = [...variants.entries()]
          .map(([name, files]) => `${name} (${[...files].join(', ')})`)
          .join(' vs ');
        findings.push({
          id: `edge-signing-secret-env-desync-${stem.toLowerCase()}`,
          category: 'database-security',
          provider: 'supabase',
          cwe: 'CWE-345',
          level: 'warning',
          title: `[Supabase] Nama Env Secret Signing Tidak Konsisten Antar Edge Function (${stem})`,
          detail: `Ditemukan variasi nama environment secret yang merujuk alur sama: ${summary}. Penandatangan dan verifikator bisa memakai secret berbeda (atau salah satunya kosong/fail).`,
          file: [...variants.values()][0] ? [...[...variants.values()][0]][0] : undefined,
          remediation: 'Samakan tepat 1 nama environment secret (misal `GUEST_PAYMENT_HMAC_SECRET`) di seluruh Edge Function pembuat dan verifikator token.',
        });
        hasWarning = true;
        penalty += 15;
      }
    }
  }

  if (
    sqlFiles.length > 0 &&
    rlsDisabledCount === 0 &&
    rlsMissingCount === 0 &&
    dangerousPolicyCount === 0 &&
    publicPrivateBucketCount === 0 &&
    unrevokedRpcCount === 0 &&
    authMetaBypassMap.size === 0 &&
    negativePriceMintMap.size === 0 &&
    bolaRpcCount === 0 &&
    hardcodedJwtFnMap.size === 0 &&
    allColumnRegressions.length === 0
  ) {
    findings.push({
      id: 'supabase-rls-clean',
      category: 'database-security',
      provider: 'supabase',
      level: 'info',
      title: '[Supabase] Cakupan Row-Level Security Memenuhi Standar',
      detail: `Terverifikasi ${sqlFiles.length} berkas migrasi SQL. Seluruh ${rlsEnabledCount} tabel aktif mengaktifkan RLS tanpa policy permisif berbahaya.`,
    });
  }

  return { provider: 'supabase', findings, penalty, hasCritical, hasWarning };
}
