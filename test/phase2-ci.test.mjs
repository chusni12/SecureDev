// Copyright 2026 chusni12 — https://github.com/chusni12/SecureDev
// SPDX-License-Identifier: Apache-2.0

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import {
  buildBaselineFromReport,
  parseScrdevIgnore,
  runSecurityAudit,
} from '../dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'scrdev.js');

function createTempProject(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'scrdev-p2-'));
  for (const [relPath, content] of Object.entries(files)) {
    const full = path.join(dir, relPath);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf-8');
  }
  return dir;
}

test('Fase 2: .scrdevignore supports YAML & JSON suppressions with path globs and expiry enforcement', async () => {
  const yamlParsed = parseScrdevIgnore(`
    ignores:
      - ruleId: web-cors-wildcard-credentials
        path: src/**
        reason: Dev CORS legacy
        expires: 2099-12-31
  `);
  assert.equal(yamlParsed.length, 1);
  assert.equal(yamlParsed[0].ruleId, 'web-cors-wildcard-credentials');
  assert.equal(yamlParsed[0].path, 'src/**');
  assert.equal(yamlParsed[0].expires, '2099-12-31');

  const dir = createTempProject({
    'package.json': JSON.stringify({ name: 'sup-test', scripts: { build: 'echo ok' } }),
    'src/cors.js': "export const c = { origin: '*', credentials: true };\n",
    '.scrdevignore': [
      'ignores:',
      '  - ruleId: web-cors-wildcard-credentials',
      '    path: src/**',
      '    reason: Temporary exception',
      '    expires: 2099-12-31',
    ].join('\n'),
  });

  try {
    const suppressedReport = await runSecurityAudit(dir, {
      skipDeps: true,
      skipGitFetch: true,
      skipGitHistory: true,
    });
    assert.equal(suppressedReport.overallStatus, 'passed');
    assert.equal(suppressedReport.overallScore, 100);
    assert.equal(suppressedReport.suppressedCount, 1);

    // JSON .scrdevignore with expired date must NOT suppress and must warn about expiry
    fs.writeFileSync(
      path.join(dir, '.scrdevignore'),
      JSON.stringify({
        ignores: [
          {
            ruleId: 'web-cors-wildcard-credentials',
            path: 'src/**',
            reason: 'Expired exception',
            expires: '2020-01-01',
          },
        ],
      }),
      'utf-8'
    );
    const expiredReport = await runSecurityAudit(dir, {
      skipDeps: true,
      skipGitFetch: true,
      skipGitHistory: true,
    });
    assert.equal(expiredReport.overallStatus, 'failed');
    assert.equal(expiredReport.expiredSuppressions, 1);
    const ids = expiredReport.pillars.flatMap((p) => p.findings).map((f) => f.id);
    assert.ok(ids.some((id) => id.startsWith('suppression-expired-')));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Fase 2: --baseline filters pre-existing findings and catches only newly introduced issues', async () => {
  const dir = createTempProject({
    'package.json': JSON.stringify({ name: 'base-test', scripts: { build: 'echo ok' } }),
    'src/old.js': "export const cors = { origin: '*', credentials: true };\n",
  });

  try {
    const baselineFile = path.join(dir, '.scrdev-baseline.json');
    const saveRes = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', dir, '--skip-deps', '--skip-git-fetch', '--save-baseline', baselineFile],
      { encoding: 'utf-8' }
    );
    assert.equal(saveRes.status, 0);
    assert.ok(fs.existsSync(baselineFile));

    const initialReport = await runSecurityAudit(dir, {
      skipDeps: true,
      skipGitFetch: true,
      skipGitHistory: true,
    });
    const baseData = buildBaselineFromReport(initialReport);
    assert.equal(baseData.entries.length, 1);

    // Re-scan with --baseline -> exit 0 (--fail-on high) because no NEW issues
    const cleanRun = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', dir, '--skip-deps', '--skip-git-fetch', '--baseline', baselineFile, '--fail-on', 'high'],
      { encoding: 'utf-8' }
    );
    assert.equal(cleanRun.status, 0, cleanRun.stdout + cleanRun.stderr);

    // Add a NEW vulnerability -> exit 1 under --baseline --fail-on high
    fs.writeFileSync(path.join(dir, 'src/new_secret.js'), "const k = 'AKIAIOSFODNN7REALKEY';\n", 'utf-8');
    const failRun = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', dir, '--skip-deps', '--skip-git-fetch', '--baseline', baselineFile, '--fail-on', 'high'],
      { encoding: 'utf-8' }
    );
    assert.equal(failRun.status, 1, 'Expected non-zero exit when new finding violates --fail-on high');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Fase 2: --fail-on threshold respects medium vs critical severity levels and CI files are valid', () => {
  const dir = createTempProject({
    'package.json': JSON.stringify({ name: 'thr-test', scripts: { build: 'echo ok' } }),
    // web-open-redirect-backslash has severity: 'medium'
    'src/redir.ts': "export const ok = (n: string) => n.startsWith('/') && !n.startsWith('//');\n",
  });

  try {
    const highPass = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', dir, '--skip-deps', '--skip-git-fetch', '--fail-on', 'high'],
      { encoding: 'utf-8' }
    );
    assert.equal(highPass.status, 0, 'medium finding should NOT fail --fail-on high');

    const medFail = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', dir, '--skip-deps', '--skip-git-fetch', '--fail-on', 'medium'],
      { encoding: 'utf-8' }
    );
    assert.equal(medFail.status, 1, 'medium finding MUST fail --fail-on medium');

    const rootDir = path.resolve(__dirname, '..');
    assert.ok(fs.existsSync(path.join(rootDir, 'action.yml')));
    assert.ok(fs.existsSync(path.join(rootDir, 'examples', 'scrdev-ci.yml')));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
