// Copyright 2026 chusni12 — https://github.com/chusni12/SecureDev
// SPDX-License-Identifier: Apache-2.0

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  RULE_REGISTRY,
  formatSarifReport,
  getRuleById,
  runSecurityAudit,
} from '../dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = path.join(__dirname, 'rule-fixtures');
const BENCHMARK_DIR = path.join(__dirname, 'fp-benchmark');

test('Rule Registry schema completeness & uniqueness', () => {
  assert.ok(RULE_REGISTRY.length >= 50, `Expected comprehensive rule registry, got ${RULE_REGISTRY.length}`);
  const seenIds = new Set();
  for (const rule of RULE_REGISTRY) {
    assert.ok(rule.id && !seenIds.has(rule.id), `Duplicate or empty rule id: ${rule.id}`);
    seenIds.add(rule.id);
    assert.ok(rule.title.length >= 6, `Short/missing title on ${rule.id}`);
    assert.ok(['low', 'medium', 'high', 'critical'].includes(rule.severity), `Invalid severity on ${rule.id}`);
    assert.match(rule.cwe, /^CWE-\d+$/, `Invalid CWE format on ${rule.id}: ${rule.cwe}`);
    assert.ok(Array.isArray(rule.owasp) && rule.owasp.length > 0, `Missing OWASP mapping on ${rule.id}`);
    assert.ok(Array.isArray(rule.compliance) && rule.compliance.length > 0, `Missing compliance on ${rule.id}`);
    assert.ok(rule.description.length >= 10, `Missing description on ${rule.id}`);
    assert.ok(rule.remediation.length >= 8, `Missing remediation on ${rule.id}`);
    assert.ok(Array.isArray(rule.idPrefixes) && rule.idPrefixes.length > 0, `Missing idPrefixes on ${rule.id}`);
  }
});

test('Per-rule fixtures (vulnerable triggers rule + SARIF metadata; safe passes clean)', async (t) => {
  assert.ok(fs.existsSync(FIXTURES_DIR), 'Missing test/rule-fixtures directory');
  const ruleDirs = fs
    .readdirSync(FIXTURES_DIR, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();

  assert.ok(ruleDirs.length >= 35, `Expected >= 35 per-rule fixture directories, found ${ruleDirs.length}`);

  for (const ruleId of ruleDirs) {
    await t.test(`rule fixture: ${ruleId}`, async () => {
      const ruleMeta = getRuleById(ruleId);
      assert.ok(ruleMeta, `Fixture folder "${ruleId}" must have an entry in RULE_REGISTRY`);

      const vulnDir = path.join(FIXTURES_DIR, ruleId, 'vulnerable');
      const safeDir = path.join(FIXTURES_DIR, ruleId, 'safe');
      assert.ok(fs.existsSync(vulnDir), `Missing vulnerable/ dir for ${ruleId}`);
      assert.ok(fs.existsSync(safeDir), `Missing safe/ dir for ${ruleId}`);

      const vulnReport = await runSecurityAudit(vulnDir, {
        skipDeps: true,
        skipGitFetch: true,
        skipGitHistory: true,
      });
      const vulnFindings = vulnReport.pillars
        .flatMap((p) => p.findings)
        .filter((f) => f.level !== 'info');

      const matched = vulnFindings.filter((f) => f.ruleId === ruleId);
      assert.ok(
        matched.length >= 1,
        `Expected rule "${ruleId}" in vulnerable/ fixture, got findings: ${vulnFindings.map((f) => `${f.ruleId}(${f.id})`).join(', ')}`
      );

      // Verify structured metadata propagation & SARIF output
      const first = matched[0];
      assert.equal(first.severity, ruleMeta.severity);
      assert.ok(first.cwe, `Missing CWE on finding for ${ruleId}`);
      assert.ok(Array.isArray(first.owasp) && first.owasp.length > 0, `Missing OWASP on finding for ${ruleId}`);
      assert.equal(first.stackCategory, ruleMeta.stackCategory);

      const sarif = JSON.parse(formatSarifReport(vulnReport));
      const sarifRuleIds = sarif.runs[0].tool.driver.rules.map((r) => r.id);
      assert.ok(sarifRuleIds.includes(ruleId), `SARIF rules missing "${ruleId}" in ${sarifRuleIds.join(', ')}`);
      const sarifRule = sarif.runs[0].tool.driver.rules.find((r) => r.id === ruleId);
      assert.ok(sarifRule.properties['security-severity'], `Missing security-severity in SARIF rule ${ruleId}`);

      // Verify safe/ fixture does NOT trigger the rule and stays clean
      const safeReport = await runSecurityAudit(safeDir, {
        skipDeps: true,
        skipGitFetch: true,
        skipGitHistory: true,
      });
      const safeActionable = safeReport.pillars
        .flatMap((p) => p.findings)
        .filter((f) => f.level !== 'info');
      assert.ok(
        !safeActionable.some((f) => f.ruleId === ruleId),
        `False positive: safe/ fixture for "${ruleId}" still triggered "${ruleId}"`
      );
      assert.equal(
        safeReport.overallStatus,
        'passed',
        `safe/ fixture for "${ruleId}" had unexpected warnings/criticals: ${JSON.stringify(safeActionable, null, 2)}`
      );
      assert.equal(safeReport.overallScore, 100);

      // Verify optional evasion/ fixture STILL triggers ruleId despite obfuscation/aliases/comments
      const evasionDir = path.join(FIXTURES_DIR, ruleId, 'evasion');
      if (fs.existsSync(evasionDir)) {
        const evasionReport = await runSecurityAudit(evasionDir, {
          skipDeps: true,
          skipGitFetch: true,
          skipGitHistory: true,
        });
        const evasionFindings = evasionReport.pillars
          .flatMap((p) => p.findings)
          .filter((f) => f.level !== 'info');
        assert.ok(
          evasionFindings.some((f) => f.ruleId === ruleId),
          `Evasion bypass: evasion/ fixture for "${ruleId}" evaded detection`
        );
      }
    });
  }
});

test('False-positive benchmark across realistic clean multi-stack sample projects', async () => {
  assert.ok(fs.existsSync(BENCHMARK_DIR), 'Missing test/fp-benchmark directory');
  const projectDirs = fs
    .readdirSync(BENCHMARK_DIR, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();

  assert.ok(projectDirs.length >= 4, `Expected >= 4 FP benchmark projects, found ${projectDirs.length}`);
  const resultsSummary = [];

  for (const name of projectDirs) {
    const dir = path.join(BENCHMARK_DIR, name);
    const start = Date.now();
    const report = await runSecurityAudit(dir, {
      skipDeps: true,
      skipGitFetch: true,
      skipGitHistory: true,
    });
    const elapsedMs = Date.now() - start;
    const actionable = report.pillars
      .flatMap((p) => p.findings)
      .filter((f) => f.level !== 'info');

    assert.equal(
      actionable.length,
      0,
      `FP Benchmark failed on "${name}": ${JSON.stringify(actionable, null, 2)}`
    );
    assert.equal(report.overallScore, 100, `Expected 100/100 on clean benchmark "${name}"`);
    assert.equal(report.overallStatus, 'passed');
    resultsSummary.push(`${name}: score=100 checks=${report.summary.totalChecks} time=${elapsedMs}ms`);
  }

  console.log(`[ScrDev FP Benchmark] ${resultsSummary.join(' | ')}`);
});
