// Copyright 2026 chusni12 — https://github.com/chusni12/SecureDev
// SPDX-License-Identifier: Apache-2.0

import path from 'node:path';
import type { SecurityFinding } from '../types.js';
import {
  DEFAULT_EXCLUDE_DIRS,
  isTestOrFixtureFile,
  readFileSafe,
  walkFiles,
} from '../utils.js';

const TS_JS_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts']);

const TAINT_SOURCE_REGEX =
  /(?:\breq(?:uest)?\.(?:json|text|body|query|params|headers|cookies)\b|\b(?:searchParams|url\.searchParams)\.get\s*\(|\bnew\s+URL\s*\([^)]+\)\.searchParams|\bc\.req\.(?:json|query|param|header|cookie)\s*\()/;

const ENV_SOURCE_REGEX = /\b(?:process\.env(?:\.[A-Za-z0-9_]+|\[['"][^'"]+['"]\])|Deno\.env\.get\s*\()/;

const SANITIZER_REGEX =
  /(?:\b(?:z\.object|safeParse|parseInt|Number\(|Boolean\(|encodeURIComponent|isBlockedHost|isSafeUrl|resolveSafe|sanitize|ALLOWED_|allowlist|whitelist|normalizeAndValidateKey)\b|\bstartsWith\s*\()/i;

type AstSinkKind = 'cmdi' | 'code-eval' | 'ssrf' | 'path-traversal' | 'sqli';

interface HelperSinkSummary {
  paramIndex: number;
  sinkKind: AstSinkKind;
  sinkExpr: string;
}

const CMDI_SINK_REGEX = /^(?:exec|execSync|execFile|spawn|spawnSync|child_process\.(?:exec|execSync|spawn|spawnSync))$/;
const CODE_EVAL_SINK_REGEX = /^(?:eval|Function|vm\.(?:runInNewContext|runInThisContext))$/;
const FS_SINK_REGEX = /^(?:fs\.(?:readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync|rm|rmSync)|Deno\.(?:readFile|writeFile|remove))$/;
const SQL_SINK_REGEX = /^(?:sql\.raw|[A-Za-z0-9_$.]+\.\$(?:queryRawUnsafe|executeRawUnsafe)|[A-Za-z0-9_$.]+\.(?:query|execute|raw))$/;

function isServerSecurityCandidate(relFile: string, content: string): boolean {
  const norm = relFile.replace(/\\/g, '/').toLowerCase();
  if (norm.includes('src/scanners/') || norm.includes('/scanners/')) return false;
  if (
    norm.startsWith('supabase/functions/') ||
    norm.startsWith('cloudflare-worker/') ||
    norm.includes('/api/') ||
    norm.startsWith('functions/') ||
    norm.startsWith('server/') ||
    norm.endsWith('server.ts') ||
    norm.endsWith('worker.js') ||
    norm.endsWith('worker.ts')
  ) {
    return true;
  }
  return /(?:Deno\.serve|export\s+default\s*\{\s*async\s+fetch|createServer|app\.(?:get|post|put|patch|delete)\()/i.test(
    content
  );
}

/**
 * Runs TypeScript Compiler AST taint tracking on server/Edge/Worker JS & TS files.
 * Supports request sources (`req.body/query/params/headers/cookies`, `searchParams`),
 * `process.env` into code-eval/cmdi sinks, intra-file helper propagation, and 1-based line:column reporting.
 * Degrades gracefully when `typescript` is not installed at runtime.
 */
export async function scanAstTaintFlows(targetDir: string): Promise<SecurityFinding[]> {
  let tsModule: typeof import('typescript') | null = null;
  try {
    tsModule = await import('typescript');
  } catch {
    return [];
  }
  if (!tsModule?.createSourceFile) return [];

  const findings: SecurityFinding[] = [];
  const seenIds = new Set<string>();
  const files = walkFiles(targetDir, TS_JS_EXTS, DEFAULT_EXCLUDE_DIRS, false);

  for (const fullPath of files) {
    const relFile = path.relative(targetDir, fullPath).replace(/\\/g, '/');
    if (isTestOrFixtureFile(relFile)) continue;
    const content = readFileSafe(fullPath);
    if (!content || !isServerSecurityCandidate(relFile, content)) continue;
    if (!TAINT_SOURCE_REGEX.test(content) && !ENV_SOURCE_REGEX.test(content)) continue;

    const sf = tsModule.createSourceFile(
      relFile,
      content,
      tsModule.ScriptTarget.Latest,
      true
    );

    const hasAllowlistGuard = /(?:ALLOWED_[A-Z0-9_]*HOSTS?|isBlockedHost|isSafeUrl|resolveSafe)/i.test(content);
    const hasPathContainment = /(?:path\.resolve[\s\S]{0,160}startsWith\(|sanitizeInputPath)/i.test(content);

    const collectExprIdentifiers = (node: import('typescript').Node): string[] => {
      const ids: string[] = [];
      const walk = (n: import('typescript').Node) => {
        if (tsModule!.isIdentifier(n)) ids.push(n.text);
        tsModule!.forEachChild(n, walk);
      };
      walk(node);
      return ids;
    };

    const getPos = (node: import('typescript').Node): { line: number; column: number } => {
      const lc = sf.getLineAndCharacterOfPosition(node.getStart(sf));
      return { line: lc.line + 1, column: lc.character + 1 };
    };

    const addUnique = (finding: SecurityFinding) => {
      if (!seenIds.has(finding.id)) {
        seenIds.add(finding.id);
        findings.push(finding);
      }
    };

    const classifySinkExpr = (exprText: string, node: import('typescript').CallExpression): AstSinkKind | null => {
      if (CMDI_SINK_REGEX.test(exprText)) return 'cmdi';
      if (CODE_EVAL_SINK_REGEX.test(exprText)) return 'code-eval';
      if (exprText === 'fetch' && !hasAllowlistGuard) return 'ssrf';
      if (FS_SINK_REGEX.test(exprText) && !hasPathContainment) return 'path-traversal';
      if (SQL_SINK_REGEX.test(exprText)) {
        // Ignore Cloudflare D1 env.DB.prepare() / safe string literals with bound args
        const firstArg = node.arguments[0];
        if (!firstArg) return null;
        if (tsModule!.isStringLiteral(firstArg) || tsModule!.isNoSubstitutionTemplateLiteral(firstArg)) {
          return null;
        }
        return 'sqli';
      }
      return null;
    };

    const emitSinkFinding = (
      kind: AstSinkKind,
      exprText: string,
      argText: string,
      line: number,
      column: number,
      viaHelper?: string
    ) => {
      const viaNote = viaHelper ? ` via helper \`${viaHelper}()\`` : '';
      if (kind === 'cmdi') {
        addUnique({
          id: `ast-taint-cmdi-${path.basename(relFile)}-${line}`,
          ruleId: 'ast-taint-cmdi',
          category: 'api-secrets',
          provider: 'ast-taint',
          cwe: 'CWE-78',
          level: 'critical',
          title: '[AST Taint] Command Injection dari Input Request ke Eksekusi Shell',
          detail: `${relFile}:${line}:${column} mengalirkan input tidak tervalidasi${viaNote} ke \`${exprText}()\` melalui AST dataflow.`,
          file: relFile,
          line,
          column,
          remediation: 'Hindari pemanggilan shell dengan input user; gunakan allowlist command eksplisit dan `execFile`/`spawn` tanpa shell.',
        });
      } else if (kind === 'code-eval') {
        addUnique({
          id: `ast-taint-code-eval-${path.basename(relFile)}-${line}`,
          ruleId: 'ast-taint-code-eval',
          category: 'api-secrets',
          provider: 'ast-taint',
          cwe: 'CWE-94',
          level: 'critical',
          title: '[AST Taint] Eksekusi Kode Dinamis dari Data Eksternal',
          detail: `${relFile}:${line}:${column} menyalurkan data tainted${viaNote} ke \`${exprText}()\`.`,
          file: relFile,
          line,
          column,
          remediation: 'Hapus `eval`/`Function`/`vm.runIn*`; gunakan parser statis atau logika terstruktur.',
        });
      } else if (kind === 'ssrf') {
        const isSelfOriginEnvUrl =
          /^`\$\{(?:supabaseUrl|SUPABASE_URL|origin|baseUrl)\}\//i.test(argText) ||
          /^new\s+Request\s*\(\s*request\b/i.test(argText);
        if (!isSelfOriginEnvUrl) {
          addUnique({
            id: `ast-taint-ssrf-${path.basename(relFile)}-${line}`,
            ruleId: 'ast-taint-ssrf',
            category: 'api-secrets',
            provider: 'ast-taint',
            cwe: 'CWE-918',
            level: 'warning',
            title: '[AST Taint] Aliran Input Request ke Outbound fetch() Tanpa Guard SSRF',
            detail: `${relFile}:${line}:${column} meneruskan variabel dari input request${viaNote} ke \`fetch(${argText.slice(0, 60)})\` tanpa helper allowlist host atau pemblokiran IP privat.`,
            file: relFile,
            line,
            column,
            remediation: 'Validasi URL lewat `new URL()`, wajibkan `https:`, cocokkan allowlist host resmi / blokir IP privat (`isBlockedHost`), dan set `redirect: "error"`.',
          });
        }
      } else if (kind === 'path-traversal') {
        addUnique({
          id: `ast-taint-path-traversal-${path.basename(relFile)}-${line}`,
          ruleId: 'ast-taint-path-traversal',
          category: 'api-secrets',
          provider: 'ast-taint',
          cwe: 'CWE-22',
          level: 'warning',
          title: '[AST Taint] Akses File Menggunakan Path dari Input Request Tanpa Verifikasi Containment',
          detail: `${relFile}:${line}:${column} memanggil \`${exprText}()\`${viaNote} dengan path dari request tanpa \`path.resolve()\` + pemeriksaan awalan direktori.`,
          file: relFile,
          line,
          column,
          remediation: 'Normalisasi dengan `path.resolve(baseDir, input)` dan pastikan hasilnya diawali `baseDir + path.sep`.',
        });
      } else if (kind === 'sqli') {
        addUnique({
          id: `ast-taint-sqli-${path.basename(relFile)}-${line}`,
          ruleId: 'ast-taint-sqli',
          category: 'api-secrets',
          provider: 'ast-taint',
          cwe: 'CWE-89',
          level: 'critical',
          title: '[AST Taint] SQL Injection dari Input Request ke Raw SQL Query',
          detail: `${relFile}:${line}:${column} menyalurkan input request${viaNote} langsung ke raw SQL sink \`${exprText}()\` tanpa parameterization.`,
          file: relFile,
          line,
          column,
          remediation: 'Gunakan parameterized query (`$1, ?`), Prisma tagged `$queryRaw\`...\``, atau Drizzle `sql\`...\`` alih-alih interpolasi/concat string.',
        });
      }
    };

    // Pass 1: Summarize intra-file helper functions whose parameters reach dangerous sinks
    const helperSinks = new Map<string, HelperSinkSummary[]>();
    const collectHelperSummary = (
      fnName: string,
      params: import('typescript').NodeArray<import('typescript').ParameterDeclaration>,
      body: import('typescript').Node
    ) => {
      const paramNames = new Map<string, number>();
      params.forEach((p, idx) => {
        if (tsModule!.isIdentifier(p.name)) {
          paramNames.set(p.name.text, idx);
        }
      });
      if (paramNames.size === 0) return;

      const localToParamIdx = new Map<string, number>(paramNames);
      const summaries: HelperSinkSummary[] = [];

      const walkBody = (n: import('typescript').Node) => {
        if (tsModule!.isVariableDeclaration(n) && n.initializer && tsModule!.isIdentifier(n.name)) {
          const initText = n.initializer.getText(sf);
          if (!SANITIZER_REGEX.test(initText)) {
            for (const id of collectExprIdentifiers(n.initializer)) {
              if (localToParamIdx.has(id)) {
                localToParamIdx.set(n.name.text, localToParamIdx.get(id)!);
                break;
              }
            }
          }
        }
        if (tsModule!.isCallExpression(n)) {
          const exprText = n.expression.getText(sf);
          const sinkKind = classifySinkExpr(exprText, n);
          if (sinkKind) {
            // For ssrf/sqli, only inspect first argument (the URL/SQL string)
            const targetArgs =
              sinkKind === 'ssrf' || sinkKind === 'sqli'
                ? n.arguments.slice(0, 1)
                : [...n.arguments];
            for (const arg of targetArgs) {
              const argText = arg.getText(sf);
              if (SANITIZER_REGEX.test(argText)) continue;
              for (const id of collectExprIdentifiers(arg)) {
                if (localToParamIdx.has(id)) {
                  const pIdx = localToParamIdx.get(id)!;
                  if (!summaries.some((s) => s.paramIndex === pIdx && s.sinkKind === sinkKind)) {
                    summaries.push({ paramIndex: pIdx, sinkKind, sinkExpr: exprText });
                  }
                  break;
                }
              }
            }
          }
        }
        tsModule!.forEachChild(n, walkBody);
      };

      walkBody(body);
      if (summaries.length > 0) {
        helperSinks.set(fnName, summaries);
      }
    };

    const discoverHelpers = (node: import('typescript').Node) => {
      if (tsModule!.isFunctionDeclaration(node) && node.name && node.body) {
        collectHelperSummary(node.name.text, node.parameters, node.body);
      } else if (
        tsModule!.isVariableDeclaration(node) &&
        tsModule!.isIdentifier(node.name) &&
        node.initializer &&
        (tsModule!.isArrowFunction(node.initializer) || tsModule!.isFunctionExpression(node.initializer))
      ) {
        collectHelperSummary(node.name.text, node.initializer.parameters, node.initializer.body);
      }
      tsModule!.forEachChild(node, discoverHelpers);
    };
    discoverHelpers(sf);

    // Pass 2: Forward taint propagation across variables & assignments + sink matching
    const taintedVars = new Set<string>();
    const envTaintedVars = new Set<string>();

    const propagateInit = (targetNames: string[], initNode: import('typescript').Expression) => {
      const initText = initNode.getText(sf);
      if (SANITIZER_REGEX.test(initText)) return;
      const exprIds = collectExprIdentifiers(initNode);

      const isReqTaint =
        TAINT_SOURCE_REGEX.test(initText) || exprIds.some((id) => taintedVars.has(id));
      const isEnvTaint =
        !isReqTaint && (ENV_SOURCE_REGEX.test(initText) || exprIds.some((id) => envTaintedVars.has(id)));

      if (isReqTaint) {
        for (const name of targetNames) taintedVars.add(name);
      } else if (isEnvTaint) {
        for (const name of targetNames) envTaintedVars.add(name);
      }
    };

    const visit = (node: import('typescript').Node) => {
      if (tsModule!.isVariableDeclaration(node) && node.initializer) {
        const names: string[] = [];
        if (tsModule!.isIdentifier(node.name)) {
          names.push(node.name.text);
        } else if (tsModule!.isObjectBindingPattern(node.name)) {
          for (const el of node.name.elements) {
            if (tsModule!.isIdentifier(el.name)) names.push(el.name.text);
          }
        } else if (tsModule!.isArrayBindingPattern(node.name)) {
          for (const el of node.name.elements) {
            if (tsModule!.isBindingElement(el) && tsModule!.isIdentifier(el.name)) {
              names.push(el.name.text);
            }
          }
        }
        if (names.length > 0) propagateInit(names, node.initializer);
      } else if (
        tsModule!.isBinaryExpression(node) &&
        node.operatorToken.kind === tsModule!.SyntaxKind.EqualsToken &&
        tsModule!.isIdentifier(node.left)
      ) {
        propagateInit([node.left.text], node.right);
      }

      if (tsModule!.isCallExpression(node)) {
        const exprText = node.expression.getText(sf);
        const { line, column } = getPos(node);
        const sinkKind = classifySinkExpr(exprText, node);

        if (sinkKind) {
          const relevantArgs =
            sinkKind === 'ssrf' || sinkKind === 'sqli'
              ? node.arguments.slice(0, 1)
              : [...node.arguments];
          const firstArg = relevantArgs[0];
          const argText = firstArg ? firstArg.getText(sf) : '';
          const relevantIds = relevantArgs.flatMap((a) => collectExprIdentifiers(a));

          const usesReqTaint =
            relevantIds.some((id) => taintedVars.has(id)) ||
            (TAINT_SOURCE_REGEX.test(argText) && !SANITIZER_REGEX.test(argText));
          const usesEnvTaint =
            (sinkKind === 'code-eval' || sinkKind === 'cmdi') &&
            (relevantIds.some((id) => envTaintedVars.has(id)) ||
              (ENV_SOURCE_REGEX.test(argText) && !SANITIZER_REGEX.test(argText)));

          if (usesReqTaint || usesEnvTaint) {
            emitSinkFinding(sinkKind, exprText, argText, line, column);
          }
        } else {
          // Inter-procedural intra-file call into a summarized helper function
          const summaries = helperSinks.get(exprText);
          if (summaries) {
            for (const s of summaries) {
              const callArg = node.arguments[s.paramIndex];
              if (!callArg) continue;
              const callArgText = callArg.getText(sf);
              if (SANITIZER_REGEX.test(callArgText)) continue;
              const callArgIds = collectExprIdentifiers(callArg);
              const usesReqTaint =
                callArgIds.some((id) => taintedVars.has(id)) ||
                TAINT_SOURCE_REGEX.test(callArgText);
              const usesEnvTaint =
                (s.sinkKind === 'code-eval' || s.sinkKind === 'cmdi') &&
                (callArgIds.some((id) => envTaintedVars.has(id)) ||
                  ENV_SOURCE_REGEX.test(callArgText));
              if (usesReqTaint || usesEnvTaint) {
                emitSinkFinding(s.sinkKind, s.sinkExpr, callArgText, line, column, exprText);
              }
            }
          }
        }
      }

      tsModule!.forEachChild(node, visit);
    };

    visit(sf);
  }

  return findings;
}
