// Copyright 2026 chusni12 — https://github.com/chusni12/SecureDev
// SPDX-License-Identifier: Apache-2.0

import fs from 'node:fs';
import path from 'node:path';
import type { SecurityFinding } from '../types.js';
import {
  DEFAULT_EXCLUDE_DIRS,
  isTestOrFixtureFile,
  makeFindingId,
  readFileSafe,
  walkFiles,
} from '../utils.js';

const TS_JS_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts']);

const TAINT_SOURCE_REGEX =
  /(?:\breq(?:uest)?\.(?:json|text|body|query|params|headers|cookies)\b|\b(?:searchParams|url\.searchParams)\.get\s*\(|\bnew\s+URL\s*\([^)]+\)\.searchParams|\bc\.req\.(?:json|query|param|header|cookie)\s*\(|\bheaders\s*\(\s*\)\.get\s*\(|\brequest\.headers\.get\s*\(|\bevent\.queryStringParameters\b|\bformData\s*\(\s*\))/;

const ENV_SOURCE_REGEX = /\b(?:process\.env(?:\.[A-Za-z0-9_]+|\[['"][^'"]+['"]\])|Deno\.env\.get\s*\()/;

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

const TRUSTED_IMPORTED_SSRF_GUARDS = new Set([
  'isBlockedHost',
  'isSafeUrl',
  'isAllowedHost',
  'assertSafeUrl',
  'validateExternalUrl',
]);

const TRUSTED_IMPORTED_PATH_GUARDS = new Set([
  'sanitizeInputPath',
  'resolveSafePath',
  'resolveSafe',
  'assertSafePath',
]);

const PRIMITIVE_CAST_SANITIZERS = new Set(['parseInt', 'parseFloat', 'Number', 'Boolean', 'encodeURIComponent']);

function isServerSecurityCandidate(relFile: string, content: string, isOwnScrdevRepo: boolean): boolean {
  const norm = relFile.replace(/\\/g, '/').toLowerCase();
  if (isOwnScrdevRepo && (norm.startsWith('src/scanners/') || norm.includes('/src/scanners/'))) {
    return false;
  }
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
  return /(?:Deno\.serve|export\s+default\s*\{\s*async\s+fetch|createServer|app\.(?:get|post|put|patch|delete)\(|export\s+async\s+function\s+(?:GET|POST|PUT|PATCH|DELETE|handler)\b|\bevent\.queryStringParameters\b)/i.test(
    content
  );
}

function resolveRelativeTsImport(fromFileAbs: string, specifier: string): string | null {
  const base = path.resolve(path.dirname(fromFileAbs), specifier.replace(/\.[mc]?js$/i, ''));
  const candidates = [
    base,
    `${base}.ts`,
    `${base}.tsx`,
    `${base}.mts`,
    `${base}.js`,
    `${base}.mjs`,
    path.join(base, 'index.ts'),
    path.join(base, 'index.tsx'),
    path.join(base, 'index.js'),
  ];
  for (const c of candidates) {
    try {
      if (fs.existsSync(c) && fs.statSync(c).isFile()) {
        return path.resolve(c);
      }
    } catch {
      // ignore
    }
  }
  return null;
}

/**
 * Runs TypeScript Compiler AST taint tracking on server/Edge/Worker JS & TS files.
 * Evaluates AST structure (never raw text comments) for guard & sanitizer verification,
 * generates collision-free IDs using full path + line + column, and tracks intra-file helpers.
 */
export async function scanAstTaintFlows(targetDir: string): Promise<SecurityFinding[]> {
  let tsModule: typeof import('typescript') | null = null;
  try {
    tsModule = await import('typescript');
  } catch {
    return [];
  }
  if (!tsModule?.createSourceFile) return [];

  const isOwnScrdevRepo = (() => {
    try {
      const pkg = JSON.parse(readFileSafe(path.join(targetDir, 'package.json')) || '{}') as { name?: string };
      return pkg.name === 'scrdev';
    } catch {
      return false;
    }
  })();

  const findings: SecurityFinding[] = [];
  const seenIds = new Set<string>();
  const files = walkFiles(targetDir, TS_JS_EXTS, DEFAULT_EXCLUDE_DIRS, false);

  // Pre-pass: Build cross-file exported helper sink summaries for relative module imports
  const moduleExportSinks = new Map<string, Map<string, HelperSinkSummary[]>>();
  for (const fullPath of files) {
    const relFile = path.relative(targetDir, fullPath).replace(/\\/g, '/');
    if (isTestOrFixtureFile(relFile)) continue;
    if (isOwnScrdevRepo && (relFile.startsWith('src/scanners/') || relFile.includes('/src/scanners/'))) continue;
    const content = readFileSafe(fullPath);
    if (!content) continue;
    if (!/\bexport\b/.test(content)) continue;

    const sfPre = tsModule.createSourceFile(relFile, content, tsModule.ScriptTarget.Latest, true);
    const expMap = new Map<string, HelperSinkSummary[]>();

    const collectIds = (node: import('typescript').Node): string[] => {
      const ids: string[] = [];
      const walk = (n: import('typescript').Node) => {
        if (tsModule!.isIdentifier(n)) ids.push(n.text);
        tsModule!.forEachChild(n, walk);
      };
      walk(node);
      return ids;
    };

    const inspectExportedFn = (
      exportName: string,
      params: import('typescript').NodeArray<import('typescript').ParameterDeclaration>,
      body: import('typescript').Node
    ) => {
      const paramNames = new Map<string, number>();
      params.forEach((p, idx) => {
        if (tsModule!.isIdentifier(p.name)) paramNames.set(p.name.text, idx);
      });
      if (paramNames.size === 0) return;

      const localToParam = new Map<string, number>(paramNames);
      const summaries: HelperSinkSummary[] = [];

      const walkBody = (n: import('typescript').Node) => {
        if (tsModule!.isVariableDeclaration(n) && n.initializer && tsModule!.isIdentifier(n.name)) {
          for (const id of collectIds(n.initializer)) {
            if (localToParam.has(id)) {
              localToParam.set(n.name.text, localToParam.get(id)!);
              break;
            }
          }
        }
        if (tsModule!.isCallExpression(n)) {
          const exprText = n.expression.getText(sfPre);
          let kind: AstSinkKind | null = null;
          if (CMDI_SINK_REGEX.test(exprText)) kind = 'cmdi';
          else if (CODE_EVAL_SINK_REGEX.test(exprText)) kind = 'code-eval';
          else if (exprText === 'fetch') kind = 'ssrf';
          else if (FS_SINK_REGEX.test(exprText)) kind = 'path-traversal';
          else if (SQL_SINK_REGEX.test(exprText)) {
            const firstArg = n.arguments[0];
            if (firstArg && !tsModule!.isStringLiteral(firstArg) && !tsModule!.isNoSubstitutionTemplateLiteral(firstArg)) {
              kind = 'sqli';
            }
          }
          if (kind) {
            const targetArgs = kind === 'ssrf' || kind === 'sqli' ? n.arguments.slice(0, 1) : [...n.arguments];
            for (const arg of targetArgs) {
              for (const id of collectIds(arg)) {
                if (localToParam.has(id)) {
                  const pIdx = localToParam.get(id)!;
                  if (!summaries.some((s) => s.paramIndex === pIdx && s.sinkKind === kind)) {
                    summaries.push({ paramIndex: pIdx, sinkKind: kind, sinkExpr: exprText });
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
      if (summaries.length > 0) expMap.set(exportName, summaries);
    };

    tsModule.forEachChild(sfPre, (stmt) => {
      const hasExportMod = tsModule!.canHaveModifiers(stmt)
        ? tsModule!.getModifiers(stmt)?.some((m) => m.kind === tsModule!.SyntaxKind.ExportKeyword)
        : false;
      if (!hasExportMod) return;
      const isDefaultMod = tsModule!.canHaveModifiers(stmt)
        ? tsModule!.getModifiers(stmt)?.some((m) => m.kind === tsModule!.SyntaxKind.DefaultKeyword)
        : false;
      if (tsModule!.isFunctionDeclaration(stmt) && stmt.body) {
        const expName = isDefaultMod ? 'default' : stmt.name?.text;
        if (expName) inspectExportedFn(expName, stmt.parameters, stmt.body);
      } else if (tsModule!.isVariableStatement(stmt)) {
        for (const decl of stmt.declarationList.declarations) {
          if (
            tsModule!.isIdentifier(decl.name) &&
            decl.initializer &&
            (tsModule!.isArrowFunction(decl.initializer) || tsModule!.isFunctionExpression(decl.initializer))
          ) {
            inspectExportedFn(decl.name.text, decl.initializer.parameters, decl.initializer.body);
          }
        }
      }
    });

    if (expMap.size > 0) {
      moduleExportSinks.set(path.resolve(fullPath), expMap);
    }
  }

  for (const fullPath of files) {
    const relFile = path.relative(targetDir, fullPath).replace(/\\/g, '/');
    if (isTestOrFixtureFile(relFile)) continue;
    const content = readFileSafe(fullPath);
    if (!content || !isServerSecurityCandidate(relFile, content, isOwnScrdevRepo)) continue;
    if (!TAINT_SOURCE_REGEX.test(content) && !ENV_SOURCE_REGEX.test(content)) continue;

    const sf = tsModule.createSourceFile(
      relFile,
      content,
      tsModule.ScriptTarget.Latest,
      true
    );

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

    // Inspect AST nodes inside a node without matching comments or arbitrary string trivia
    const inspectAstProperties = (root: import('typescript').Node) => {
      let hasNewUrl = false;
      let hasHostOrProtoProp = false;
      let hasAllowlistMembershipCall = false;
      let hasControlCheck = false;
      let hasThrowOrRejectReturn = false;
      let hasPathResolveOrNorm = false;
      let hasStartsWithOrRelative = false;
      let hasTrivialPassThroughOnly = false;
      const calledIdentifiers: string[] = [];

      if (tsModule!.isBlock(root) && root.statements.length === 1) {
        const onlyStmt = root.statements[0];
        if (
          tsModule!.isReturnStatement(onlyStmt) &&
          onlyStmt.expression &&
          (tsModule!.isIdentifier(onlyStmt.expression) ||
            onlyStmt.expression.kind === tsModule!.SyntaxKind.TrueKeyword ||
            onlyStmt.expression.kind === tsModule!.SyntaxKind.FalseKeyword)
        ) {
          hasTrivialPassThroughOnly = true;
        }
      }

      const walk = (n: import('typescript').Node) => {
        if (tsModule!.isNewExpression(n) && tsModule!.isIdentifier(n.expression) && n.expression.text === 'URL') {
          hasNewUrl = true;
        }
        if (tsModule!.isPropertyAccessExpression(n)) {
          const prop = n.name.text;
          if (prop === 'hostname' || prop === 'host' || prop === 'origin' || prop === 'protocol') {
            hasHostOrProtoProp = true;
          }
          if (prop === 'resolve' || prop === 'normalize') {
            const leftText = n.expression.getText(sf);
            if (leftText === 'path' || leftText.endsWith('.path')) {
              hasPathResolveOrNorm = true;
            }
          }
        }
        if (tsModule!.isCallExpression(n)) {
          const expr = n.expression;
          if (tsModule!.isIdentifier(expr)) {
            calledIdentifiers.push(expr.text);
          } else if (tsModule!.isPropertyAccessExpression(expr)) {
            const method = expr.name.text;
            calledIdentifiers.push(method);
            if (method === 'has' || method === 'includes') {
              const recv = expr.expression.getText(sf);
              if (/ALLOWED|ALLOWLIST|HOST|ORIGIN|isIP/i.test(recv) || hasHostOrProtoProp) {
                hasAllowlistMembershipCall = true;
              }
            }
            if (method === 'startsWith' || method === 'relative') {
              hasStartsWithOrRelative = true;
            }
          }
        }
        if (
          tsModule!.isIfStatement(n) ||
          tsModule!.isConditionalExpression(n) ||
          tsModule!.isThrowStatement(n)
        ) {
          hasControlCheck = true;
        }
        if (tsModule!.isThrowStatement(n) || tsModule!.isReturnStatement(n)) {
          hasThrowOrRejectReturn = true;
        }
        if (
          tsModule!.isBinaryExpression(n) &&
          (n.operatorToken.kind === tsModule!.SyntaxKind.EqualsEqualsEqualsToken ||
            n.operatorToken.kind === tsModule!.SyntaxKind.ExclamationEqualsEqualsToken ||
            n.operatorToken.kind === tsModule!.SyntaxKind.EqualsEqualsToken ||
            n.operatorToken.kind === tsModule!.SyntaxKind.ExclamationEqualsToken)
        ) {
          hasControlCheck = true;
        }
        tsModule!.forEachChild(n, walk);
      };
      walk(root);

      return {
        hasNewUrl,
        hasHostOrProtoProp,
        hasAllowlistMembershipCall,
        hasControlCheck,
        hasThrowOrRejectReturn,
        hasPathResolveOrNorm,
        hasStartsWithOrRelative,
        hasTrivialPassThroughOnly,
        calledIdentifiers,
      };
    };

    // Pass 0: Identify imported guards & cross-file relative sinks, plus verify locally declared guards
    const verifiedUrlGuards = new Set<string>();
    const verifiedPathGuards = new Set<string>();
    const verifiedSchemaValidators = new Set<string>();
    const importedHelperSinks = new Map<string, HelperSinkSummary[]>();

    const discoverImportsAndGuards = (node: import('typescript').Node) => {
      if (tsModule!.isImportDeclaration(node) && tsModule!.isStringLiteral(node.moduleSpecifier)) {
        const modSpec = node.moduleSpecifier.text;
        if (modSpec.startsWith('.')) {
          const resolved = resolveRelativeTsImport(fullPath, modSpec);
          if (resolved && moduleExportSinks.has(resolved)) {
            const modMap = moduleExportSinks.get(resolved)!;
            if (node.importClause?.name && modMap.has('default')) {
              importedHelperSinks.set(node.importClause.name.text, modMap.get('default')!);
            }
            const nb = node.importClause?.namedBindings;
            if (nb && tsModule!.isNamedImports(nb)) {
              for (const spec of nb.elements) {
                const importedName = spec.propertyName ? spec.propertyName.text : spec.name.text;
                const localName = spec.name.text;
                if (modMap.has(importedName)) {
                  importedHelperSinks.set(localName, modMap.get(importedName)!);
                }
              }
            }
          }
        }
      }
      if (tsModule!.isImportDeclaration(node) && node.importClause?.namedBindings) {
        const nb = node.importClause.namedBindings;
        if (tsModule!.isNamedImports(nb)) {
          for (const spec of nb.elements) {
            const localName = spec.name.text;
            const importedName = spec.propertyName ? spec.propertyName.text : localName;
            if (TRUSTED_IMPORTED_SSRF_GUARDS.has(importedName) || TRUSTED_IMPORTED_SSRF_GUARDS.has(localName)) {
              verifiedUrlGuards.add(localName);
            }
            if (TRUSTED_IMPORTED_PATH_GUARDS.has(importedName) || TRUSTED_IMPORTED_PATH_GUARDS.has(localName)) {
              verifiedPathGuards.add(localName);
            }
          }
        }
      }

      const registerFnGuard = (
        fnName: string,
        params: import('typescript').NodeArray<import('typescript').ParameterDeclaration>,
        body: import('typescript').Node
      ) => {
        if (params.length === 0) return;
        const info = inspectAstProperties(body);
        if (info.hasTrivialPassThroughOnly) return;

        // SSRF guard requires real URL/host/IP inspection + conditional rejection
        if (
          info.hasControlCheck &&
          (info.hasNewUrl || info.hasHostOrProtoProp) &&
          (info.hasAllowlistMembershipCall || info.hasHostOrProtoProp)
        ) {
          verifiedUrlGuards.add(fnName);
        }
        // Path guard requires path.resolve/normalize + startsWith/relative containment check
        if (info.hasPathResolveOrNorm && info.hasStartsWithOrRelative && info.hasControlCheck) {
          verifiedPathGuards.add(fnName);
        }
      };

      if (tsModule!.isFunctionDeclaration(node) && node.name && node.body) {
        registerFnGuard(node.name.text, node.parameters, node.body);
      } else if (tsModule!.isVariableDeclaration(node) && tsModule!.isIdentifier(node.name) && node.initializer) {
        if (tsModule!.isArrowFunction(node.initializer) || tsModule!.isFunctionExpression(node.initializer)) {
          registerFnGuard(node.name.text, node.initializer.parameters, node.initializer.body);
        } else {
          // Schema declaration (e.g. const MySchema = z.object(...))
          const initText = node.initializer.getText(sf);
          if (/^(?:z\.|zod\.|yup\.|joi\.|v\.|valibot\.)/i.test(initText)) {
            verifiedSchemaValidators.add(node.name.text);
          }
        }
      }
      tsModule!.forEachChild(node, discoverImportsAndGuards);
    };
    discoverImportsAndGuards(sf);

    const isAstSanitizerCall = (expr: import('typescript').Expression): 'general' | 'ssrf' | 'path' | null => {
      if (!tsModule!.isCallExpression(expr)) return null;
      const callee = expr.expression;
      const calleeText = callee.getText(sf);
      if (PRIMITIVE_CAST_SANITIZERS.has(calleeText)) return 'general';
      if (verifiedUrlGuards.has(calleeText)) return 'ssrf';
      if (verifiedPathGuards.has(calleeText)) return 'path';
      if (tsModule!.isPropertyAccessExpression(callee)) {
        const method = callee.name.text;
        const recv = callee.expression.getText(sf);
        if ((method === 'parse' || method === 'safeParse' || method === 'validate') &&
            (verifiedSchemaValidators.has(recv) || /^(?:z|zod|yup|Schema|schema)/i.test(recv))) {
          return 'general';
        }
      }
      return null;
    };

    const classifySinkExpr = (exprText: string, node: import('typescript').CallExpression): AstSinkKind | null => {
      if (CMDI_SINK_REGEX.test(exprText)) return 'cmdi';
      if (CODE_EVAL_SINK_REGEX.test(exprText)) return 'code-eval';
      if (exprText === 'fetch') return 'ssrf';
      if (FS_SINK_REGEX.test(exprText)) return 'path-traversal';
      if (SQL_SINK_REGEX.test(exprText)) {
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
          id: makeFindingId('ast-taint-cmdi', relFile, line, column),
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
          id: makeFindingId('ast-taint-code-eval', relFile, line, column),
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
            id: makeFindingId('ast-taint-ssrf', relFile, line, column),
            ruleId: 'ast-taint-ssrf',
            category: 'api-secrets',
            provider: 'ast-taint',
            cwe: 'CWE-918',
            level: 'warning',
            title: '[AST Taint] Aliran Input Request ke Outbound fetch() Tanpa Guard SSRF',
            detail: `${relFile}:${line}:${column} meneruskan variabel dari input request${viaNote} ke \`fetch(${argText.slice(0, 60)})\` tanpa helper allowlist host yang tervalidasi pada variabel target.`,
            file: relFile,
            line,
            column,
            remediation: 'Validasi URL lewat `new URL()`, wajibkan `https:`, cocokkan allowlist host resmi / blokir IP privat via fungsi guard yang dipanggil sebelum `fetch()`, dan set `redirect: "error"`.',
          });
        }
      } else if (kind === 'path-traversal') {
        addUnique({
          id: makeFindingId('ast-taint-path-traversal', relFile, line, column),
          ruleId: 'ast-taint-path-traversal',
          category: 'api-secrets',
          provider: 'ast-taint',
          cwe: 'CWE-22',
          level: 'warning',
          title: '[AST Taint] Akses File Menggunakan Path dari Input Request Tanpa Verifikasi Containment',
          detail: `${relFile}:${line}:${column} memanggil \`${exprText}()\`${viaNote} dengan path dari request tanpa pemanggilan guard \`path.resolve()\` + pemeriksaan awalan direktori.`,
          file: relFile,
          line,
          column,
          remediation: 'Normalisasi dengan `path.resolve(baseDir, input)` dan pastikan hasilnya diawali `baseDir + path.sep` pada jalur eksekusi.',
        });
      } else if (kind === 'sqli') {
        addUnique({
          id: makeFindingId('ast-taint-sqli', relFile, line, column),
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
    const helperSinks = new Map<string, HelperSinkSummary[]>(importedHelperSinks);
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
      const localSsrfSafe = new Set<string>();
      const localPathSafe = new Set<string>();
      const summaries: HelperSinkSummary[] = [];

      const walkBody = (n: import('typescript').Node) => {
        if (tsModule!.isVariableDeclaration(n) && n.initializer && tsModule!.isIdentifier(n.name)) {
          const san = isAstSanitizerCall(n.initializer);
          if (san === 'general') return;
          if (san === 'ssrf') localSsrfSafe.add(n.name.text);
          if (san === 'path') localPathSafe.add(n.name.text);
          if (!san) {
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
            const targetArgs =
              sinkKind === 'ssrf' || sinkKind === 'sqli'
                ? n.arguments.slice(0, 1)
                : [...n.arguments];
            for (const arg of targetArgs) {
              if (isAstSanitizerCall(arg) !== null) continue;
              const ids = collectExprIdentifiers(arg);
              if (sinkKind === 'ssrf' && ids.some((id) => localSsrfSafe.has(id))) continue;
              if (sinkKind === 'path-traversal' && ids.some((id) => localPathSafe.has(id))) continue;
              for (const id of ids) {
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

    // Pass 2: Forward taint propagation + AST guard/sanitizer tracking + sink matching
    const taintedVars = new Set<string>();
    const envTaintedVars = new Set<string>();
    const ssrfSafeVars = new Set<string>();
    const pathSafeVars = new Set<string>();
    const urlParsedVars = new Map<string, string>(); // u -> original tainted var
    const pathResolvedVars = new Map<string, string>(); // resolved -> original tainted var

    const propagateInit = (targetNames: string[], initNode: import('typescript').Expression) => {
      const san = isAstSanitizerCall(initNode);
      if (san === 'general') {
        for (const name of targetNames) {
          taintedVars.delete(name);
          envTaintedVars.delete(name);
        }
        return;
      }
      if (san === 'ssrf') {
        for (const name of targetNames) ssrfSafeVars.add(name);
        return;
      }
      if (san === 'path') {
        for (const name of targetNames) pathSafeVars.add(name);
        return;
      }

      // Check `const u = new URL(taintedVar)`
      if (
        tsModule!.isNewExpression(initNode) &&
        tsModule!.isIdentifier(initNode.expression) &&
        initNode.expression.text === 'URL' &&
        initNode.arguments?.[0]
      ) {
        const argIds = collectExprIdentifiers(initNode.arguments[0]);
        const taintedOrigin = argIds.find((id) => taintedVars.has(id));
        if (taintedOrigin && targetNames[0]) {
          urlParsedVars.set(targetNames[0], taintedOrigin);
        }
      }

      // Check `const resolved = path.resolve(baseDir, taintedVar)`
      if (tsModule!.isCallExpression(initNode) && tsModule!.isPropertyAccessExpression(initNode.expression)) {
        const exprText = initNode.expression.getText(sf);
        if (exprText === 'path.resolve' || exprText === 'path.normalize') {
          const argIds = initNode.arguments.flatMap((a) => collectExprIdentifiers(a));
          const taintedOrigin = argIds.find((id) => taintedVars.has(id));
          if (taintedOrigin && targetNames[0]) {
            pathResolvedVars.set(targetNames[0], taintedOrigin);
          }
        }
      }

      const initText = initNode.getText(sf);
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

    const extractBindingNames = (binding: import('typescript').BindingName): string[] => {
      const names: string[] = [];
      const walkPat = (n: import('typescript').BindingName | import('typescript').ArrayBindingElement) => {
        if (tsModule!.isIdentifier(n)) {
          names.push(n.text);
        } else if (tsModule!.isObjectBindingPattern(n) || tsModule!.isArrayBindingPattern(n)) {
          for (const el of n.elements) {
            if (tsModule!.isBindingElement(el)) walkPat(el.name);
          }
        }
      };
      walkPat(binding);
      return names;
    };

    const visit = (node: import('typescript').Node) => {
      if (tsModule!.isVariableDeclaration(node) && node.initializer) {
        const names = extractBindingNames(node.name);
        if (names.length > 0) propagateInit(names, node.initializer);
      } else if (
        tsModule!.isBinaryExpression(node) &&
        node.operatorToken.kind === tsModule!.SyntaxKind.EqualsToken &&
        tsModule!.isIdentifier(node.left)
      ) {
        propagateInit([node.left.text], node.right);
      } else if (tsModule!.isIfStatement(node)) {
        // Inline AST guard checks in IfStatement conditions with rejecting return/throw branch
        const condInfo = inspectAstProperties(node.expression);
        const branchInfo = inspectAstProperties(node.thenStatement);
        const condIds = collectExprIdentifiers(node.expression);

        if (branchInfo.hasThrowOrRejectReturn) {
          // Inline SSRF guard: e.g. `if (!ALLOWED_HOSTS.has(u.hostname)) return 403;`
          const calledVerifiedUrlGuard = condInfo.calledIdentifiers.some((id) => verifiedUrlGuards.has(id));
          if (
            calledVerifiedUrlGuard ||
            (condInfo.hasHostOrProtoProp && (condInfo.hasAllowlistMembershipCall || condInfo.hasControlCheck))
          ) {
            for (const id of condIds) {
              ssrfSafeVars.add(id);
              const origin = urlParsedVars.get(id);
              if (origin) ssrfSafeVars.add(origin);
            }
          }
          // Inline Path guard: e.g. `if (!resolved.startsWith(base + path.sep)) return 403;`
          const calledVerifiedPathGuard = condInfo.calledIdentifiers.some((id) => verifiedPathGuards.has(id));
          if (calledVerifiedPathGuard || condInfo.hasStartsWithOrRelative) {
            for (const id of condIds) {
              if (pathResolvedVars.has(id) || calledVerifiedPathGuard) {
                pathSafeVars.add(id);
                const origin = pathResolvedVars.get(id);
                if (origin) pathSafeVars.add(origin);
              }
            }
          }
        }
      }

      if (tsModule!.isCallExpression(node)) {
        const exprText = node.expression.getText(sf);

        // Standalone assertion guard call statement: `assertSafeUrl(target);`
        if (verifiedUrlGuards.has(exprText)) {
          for (const arg of node.arguments) {
            for (const id of collectExprIdentifiers(arg)) ssrfSafeVars.add(id);
          }
        }
        if (verifiedPathGuards.has(exprText)) {
          for (const arg of node.arguments) {
            for (const id of collectExprIdentifiers(arg)) pathSafeVars.add(id);
          }
        }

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

          // Per-argument AST sanitization check
          const isSanitizedDirectly = firstArg !== undefined && isAstSanitizerCall(firstArg) !== null;
          if (!isSanitizedDirectly) {
            const isGuardedForSink =
              (sinkKind === 'ssrf' &&
                relevantIds.length > 0 &&
                relevantIds.every((id) => ssrfSafeVars.has(id) || !taintedVars.has(id)) &&
                relevantIds.some((id) => ssrfSafeVars.has(id))) ||
              (sinkKind === 'path-traversal' &&
                relevantIds.length > 0 &&
                relevantIds.every((id) => pathSafeVars.has(id) || !taintedVars.has(id)) &&
                relevantIds.some((id) => pathSafeVars.has(id)));

            const usesReqTaint =
              !isGuardedForSink &&
              (relevantIds.some((id) => taintedVars.has(id)) || TAINT_SOURCE_REGEX.test(argText));
            const usesEnvTaint =
              (sinkKind === 'code-eval' || sinkKind === 'cmdi') &&
              (relevantIds.some((id) => envTaintedVars.has(id)) || ENV_SOURCE_REGEX.test(argText));

            if (usesReqTaint || usesEnvTaint) {
              emitSinkFinding(sinkKind, exprText, argText, line, column);
            }
          }
        } else {
          // Inter-procedural intra-file call into a summarized helper function
          const summaries = helperSinks.get(exprText);
          if (summaries) {
            for (const s of summaries) {
              const callArg = node.arguments[s.paramIndex];
              if (!callArg || isAstSanitizerCall(callArg) !== null) continue;
              const callArgText = callArg.getText(sf);
              const callArgIds = collectExprIdentifiers(callArg);
              if (s.sinkKind === 'ssrf' && callArgIds.some((id) => ssrfSafeVars.has(id))) continue;
              if (s.sinkKind === 'path-traversal' && callArgIds.some((id) => pathSafeVars.has(id))) continue;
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
