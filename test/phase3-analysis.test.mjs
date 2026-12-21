// Copyright 2026 chusni12 — https://github.com/chusni12/SecureDev
// SPDX-License-Identifier: Apache-2.0

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  formatSarifReport,
  formatTerminalReport,
  runSecurityAudit,
  stripAnsi,
} from '../dist/index.js';

function makeTmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('Fase 3: Intra-file AST taint tracks req.cookies, searchParams & hoisted helper calls with startColumn & dedup', async () => {
  const tmp = makeTmpDir('scrdev-p3-ast-');
  try {
    fs.writeFileSync(
      path.join(tmp, 'package.json'),
      JSON.stringify({ name: 'p3-ast', dependencies: { express: '^5.0.0' }, scripts: { build: 'echo ok' } })
    );
    fs.mkdirSync(path.join(tmp, 'server'), { recursive: true });
    fs.writeFileSync(
      path.join(tmp, 'server', 'worker.ts'),
      `import express from 'express';
import { execSync } from 'node:child_process';
const app = express();

app.get('/api/run', (req: any, res: any) => {
  const cmd = req.cookies?.jobCmd;
  const result = invokeJob(cmd);
  res.status(200).send(result);
});

function invokeJob(commandArg: string) {
  return execSync('echo ' + commandArg);
}
`
    );

    const report = await runSecurityAudit(tmp, { skipDeps: true, skipGitFetch: true, skipGitHistory: true });
    const all = report.pillars.flatMap((p) => p.findings);
    const cmdi = all.filter((f) => f.ruleId === 'ast-taint-cmdi');
    assert.equal(cmdi.length, 1, `Expected 1 deduplicated ast-taint-cmdi finding, got ${cmdi.length}`);
    assert.equal(cmdi[0].file, 'server/worker.ts');
    assert.ok(cmdi[0].line && cmdi[0].line > 0);
    assert.ok(cmdi[0].column && cmdi[0].column > 0, 'Expected 1-based column on AST finding');
    assert.match(cmdi[0].detail, /invokeJob\(\)/);

    const term = stripAnsi(formatTerminalReport(report));
    assert.ok(term.includes(`server/worker.ts:${cmdi[0].line}:${cmdi[0].column}`), 'Terminal output should include file:line:col');

    const sarif = JSON.parse(formatSarifReport(report));
    const astResult = sarif.runs[0].results.find((r) => r.ruleId === 'ast-taint-cmdi');
    assert.ok(astResult);
    assert.equal(astResult.locations[0].physicalLocation.artifactLocation.uri, 'server/worker.ts');
    assert.equal(astResult.locations[0].physicalLocation.region.startLine, cmdi[0].line);
    assert.equal(astResult.locations[0].physicalLocation.region.startColumn, cmdi[0].column);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Fase 3: AST taint handles process.env -> eval, searchParams -> SQL raw, and skips safe parameterized queries', async () => {
  const tmp = makeTmpDir('scrdev-p3-eval-');
  try {
    fs.writeFileSync(
      path.join(tmp, 'package.json'),
      JSON.stringify({ name: 'p3-eval', dependencies: { pg: '^8.13.0' }, scripts: { build: 'echo ok' } })
    );
    fs.mkdirSync(path.join(tmp, 'server'), { recursive: true });
    fs.writeFileSync(
      path.join(tmp, 'server', 'eval-safe-fetch.ts'),
      `export default {
  async fetch(request: Request, env: any): Promise<Response> {
    const url = new URL(request.url);
    const id = url.searchParams.get('id');
    // Safe parameterized pg query should NOT trigger ast-taint-sqli even when bind param comes from searchParams
    await env.POOL.query('SELECT * FROM users WHERE id = $1', [id]);
    // Safe process.env fetch URL should NOT trigger ast-taint-ssrf
    await fetch(process.env.UPSTREAM_URL + '/health');
    // Dangerous process.env into eval MUST still be flagged
    const expr = process.env.DYNAMIC_EXPR || '1';
    eval(expr);
    return new Response('ok');
  },
};
`
    );

    const report = await runSecurityAudit(tmp, { skipDeps: true, skipGitFetch: true, skipGitHistory: true });
    const all = report.pillars.flatMap((p) => p.findings);
    const actionable = all.filter((f) => f.level === 'critical' || f.level === 'warning');
    assert.ok(actionable.some((f) => f.ruleId === 'ast-taint-code-eval'), 'Expected ast-taint-code-eval finding');
    assert.ok(!actionable.some((f) => f.ruleId === 'ast-taint-sqli'), 'Parameterized query must NOT trigger ast-taint-sqli');
    assert.ok(!actionable.some((f) => f.ruleId === 'ast-taint-ssrf'), 'process.env URL in fetch must NOT trigger ast-taint-ssrf');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
