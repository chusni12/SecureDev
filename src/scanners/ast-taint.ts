// Copyright 2026 chusni12 — https://github.com/chusni12/SecureDev
// SPDX-License-Identifier: Apache-2.0

import path from 'node:path';
import type { SecurityFinding } from '../types.js';
import {
  DEFAULT_EXCLUDE_DIRS,
  getLineNumber,
  isTestOrFixtureFile,
  readFileSafe,
  walkFiles,
} from '../utils.js';

const TS_JS_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts']);

const TAINT_SOURCE_REGEX =
  /(?:\breq(?:uest)?\.(?:json|text|body|query|params|headers)\b|\b(?:searchParams|url\.searchParams)\.get\s*\(|\bc\.req\.(?:json|query|param|header)\s*\()/;

const SANITIZER_REGEX =
  /(?:\b(?:z\.object|safeParse|parseInt|Number\(|Boolean\(|encodeURIComponent|isBlockedHost|resolveSafe|sanitize|ALLOWED_|allowlist|whitelist|normalizeAndValidateKey)\b|\bstartsWith\s*\()/i;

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
    const relFile = path.relative(targetDir, fullPath);
    if (isTestOrFixtureFile(relFile)) continue;
    const content = readFileSafe(fullPath);
    if (!content || !isServerSecurityCandidate(relFile, content)) continue;
    if (!TAINT_SOURCE_REGEX.test(content)) continue;

    const sf = tsModule.createSourceFile(
      relFile,
      content,
      tsModule.ScriptTarget.Latest,
      true
    );

    const taintedVars = new Set<string>();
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

    const visit = (node: import('typescript').Node) => {
      // Track tainted variable assignments & object destructuring from req.json()/body/query/params
      if (tsModule!.isVariableDeclaration(node) && node.initializer) {
        const initText = node.initializer.getText(sf);
        const directTaint =
          TAINT_SOURCE_REGEX.test(initText) && !SANITIZER_REGEX.test(initText);
        const propagatedTaint = collectExprIdentifiers(node.initializer).some((id) =>
          taintedVars.has(id)
        );
        if (directTaint || (propagatedTaint && !SANITIZER_REGEX.test(initText))) {
          if (tsModule!.isIdentifier(node.name)) {
            taintedVars.add(node.name.text);
          } else if (tsModule!.isObjectBindingPattern(node.name)) {
            for (const el of node.name.elements) {
              if (tsModule!.isIdentifier(el.name)) {
                taintedVars.add(el.name.text);
              }
            }
          }
        }
      }

      // Check dangerous AST CallExpression sinks with tainted arguments
      if (tsModule!.isCallExpression(node)) {
        const exprText = node.expression.getText(sf);
        const firstArg = node.arguments[0];
        const argText = firstArg ? firstArg.getText(sf) : '';
        const allArgIds = node.arguments.flatMap((a) => collectExprIdentifiers(a));
        const usesTaint =
          allArgIds.some((id) => taintedVars.has(id)) ||
          (TAINT_SOURCE_REGEX.test(argText) && !SANITIZER_REGEX.test(argText));

        if (usesTaint) {
          const line = getLineNumber(content, node.getStart(sf));
          const addUnique = (finding: SecurityFinding) => {
            if (!seenIds.has(finding.id)) {
              seenIds.add(finding.id);
              findings.push(finding);
            }
          };

          // Sink 1: OS Command Execution
          if (/^(?:exec|execSync|execFile|spawn|spawnSync|child_process\.(?:exec|spawn))$/.test(exprText)) {
            addUnique({
              id: `ast-taint-cmdi-${path.basename(relFile)}-${line}`,
              category: 'api-secrets',
              provider: 'ast-taint',
              cwe: 'CWE-78',
              level: 'critical',
              title: '[AST Taint] Command Injection dari Input Request ke Eksekusi Shell',
              detail: `${relFile}:${line} mengalirkan input request tidak tervalidasi ke \`${exprText}()\` melalui AST dataflow.`,
              file: relFile,
              line,
              remediation: 'Hindari pemanggilan shell dengan input user; gunakan allowlist command eksplisit dan `spawnFile` tanpa shell.',
            });
          }

          // Sink 2: Dynamic Code Evaluation
          if (/^(?:eval|Function|vm\.runInNewContext|vm\.runInThisContext)$/.test(exprText)) {
            addUnique({
              id: `ast-taint-code-eval-${path.basename(relFile)}-${line}`,
              category: 'api-secrets',
              provider: 'ast-taint',
              cwe: 'CWE-94',
              level: 'critical',
              title: '[AST Taint] Eksekusi Kode Dinamis dari Data Request',
              detail: `${relFile}:${line} menyalurkan variabel tainted ke \`${exprText}()\`.`,
              file: relFile,
              line,
              remediation: 'Hapus `eval`/`Function`; gunakan parser statis atau logika terstruktur.',
            });
          }

          // Sink 3: Outbound SSRF fetch() — only taint on argument[0] (the URL/Request target), not JSON body
          if (exprText === 'fetch' && !hasAllowlistGuard && firstArg) {
            const urlArgIds = collectExprIdentifiers(firstArg);
            const urlIsTainted =
              urlArgIds.some((id) => taintedVars.has(id)) ||
              (TAINT_SOURCE_REGEX.test(argText) && !SANITIZER_REGEX.test(argText));
            const isSelfOriginEnvUrl =
              /^`\$\{(?:supabaseUrl|SUPABASE_URL|origin|baseUrl)\}\//i.test(argText) ||
              /^new\s+Request\s*\(\s*request\b/i.test(argText);
            if (urlIsTainted && !isSelfOriginEnvUrl) {
              addUnique({
                id: `ast-taint-ssrf-${path.basename(relFile)}-${line}`,
                category: 'api-secrets',
                provider: 'ast-taint',
                cwe: 'CWE-918',
                level: 'warning',
                title: '[AST Taint] Aliran Input Request ke Outbound fetch() Tanpa Guard SSRF',
                detail: `${relFile}:${line} meneruskan variabel dari input request ke \`fetch(${argText.slice(0, 60)})\` tanpa helper allowlist host atau pemblokiran IP privat.`,
                file: relFile,
                line,
                remediation: 'Validasi URL lewat `new URL()`, wajibkan `https:`, cocokkan allowlist host resmi / blokir IP privat (`isBlockedHost`), dan set `redirect: "error"`.',
              });
            }
          }

          // Sink 4: Filesystem Path Traversal
          if (/^(?:fs\.(?:readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync|rm|rmSync)|Deno\.(?:readFile|writeFile|remove))$/.test(exprText) && !hasPathContainment) {
            addUnique({
              id: `ast-taint-path-traversal-${path.basename(relFile)}-${line}`,
              category: 'api-secrets',
              provider: 'ast-taint',
              cwe: 'CWE-22',
              level: 'warning',
              title: '[AST Taint] Akses File Menggunakan Path dari Input Request Tanpa Verifikasi Containment',
              detail: `${relFile}:${line} memanggil \`${exprText}()\` dengan path dari request tanpa \`path.resolve()\` + pemeriksaan awalan direktori.`,
              file: relFile,
              line,
              remediation: 'Normalisasi dengan `path.resolve(baseDir, input)` dan pastikan hasilnya diawali `baseDir + path.sep`.',
            });
          }
        }
      }

      tsModule!.forEachChild(node, visit);
    };

    visit(sf);
  }

  return findings;
}
