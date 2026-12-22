// Copyright 2026 chusni12 — https://github.com/chusni12/SecureDev
// SPDX-License-Identifier: Apache-2.0

import type {
  ComplianceControlSummary,
  RuleSeverity,
  SecurityAuditReport,
  SecurityFinding,
} from './types.js';
import { mapLevelToSeverity, resolveRuleMetadata } from './rule-registry.js';

const CWE_COMPLIANCE_MAP: Record<string, string[]> = {
  'CWE-20': ['OWASP-ASVS-V5.1', 'OWASP-API3', 'NIST-SSDF-PW.5'],
  'CWE-22': ['OWASP-ASVS-V12.3', 'OWASP-API8', 'BSSN-AppSec'],
  'CWE-78': ['OWASP-ASVS-V5.3', 'NIST-SSDF-PW.5', 'ISO-27001-A.8.28'],
  'CWE-79': ['OWASP-ASVS-V5.3', 'OWASP-API8', 'BSSN-AppSec'],
  'CWE-89': ['OWASP-ASVS-V5.3', 'OWASP-API8', 'NIST-SSDF-PW.5', 'BSSN-AppSec'],
  'CWE-94': ['OWASP-ASVS-V5.2', 'NIST-SSDF-PW.5', 'ISO-27001-A.8.28'],
  'CWE-200': ['OWASP-ASVS-V14.3', 'OWASP-API3', 'ISO-27001-A.8.12'],
  'CWE-250': ['OWASP-ASVS-V1.1', 'NIST-SSDF-PO.3', 'ISO-27001-A.8.2'],
  'CWE-269': ['OWASP-ASVS-V4.1', 'OWASP-API5', 'BSSN-AppSec'],
  'CWE-284': ['OWASP-ASVS-V4.1', 'OWASP-API1', 'ISO-27001-A.5.15', 'BSSN-AppSec'],
  'CWE-287': ['OWASP-ASVS-V2.1', 'OWASP-API2', 'BSSN-AppSec'],
  'CWE-295': ['OWASP-ASVS-V9.1', 'NIST-SSDF-PW.9'],
  'CWE-312': ['OWASP-ASVS-V6.4', 'NIST-SSDF-PW.4', 'ISO-27001-A.8.24'],
  'CWE-338': ['OWASP-ASVS-V6.3', 'NIST-SSDF-PW.5'],
  'CWE-345': ['OWASP-ASVS-V6.2', 'OWASP-API2'],
  'CWE-347': ['OWASP-ASVS-V3.5', 'OWASP-API2'],
  'CWE-362': ['OWASP-ASVS-V11.1', 'OWASP-API4', 'BSSN-AppSec'],
  'CWE-390': ['OWASP-ASVS-V7.4', 'OWASP-API8'],
  'CWE-506': ['NIST-SSDF-PS.1', 'OWASP-ASVS-V14.2', 'ISO-27001-A.8.25'],
  'CWE-601': ['OWASP-ASVS-V5.1', 'OWASP-API8'],
  'CWE-639': ['OWASP-ASVS-V4.2', 'OWASP-API1', 'BSSN-AppSec'],
  'CWE-693': ['OWASP-ASVS-V14.4', 'OWASP-API8', 'BSSN-AppSec'],
  'CWE-778': ['OWASP-ASVS-V7.1', 'OWASP-API10', 'ISO-27001-A.8.15', 'BSSN-AppSec'],
  'CWE-798': ['OWASP-ASVS-V2.10', 'NIST-SSDF-PW.4', 'ISO-27001-A.8.24', 'BSSN-AppSec'],
  'CWE-829': ['NIST-SSDF-PW.4', 'OWASP-ASVS-V14.2'],
  'CWE-918': ['OWASP-ASVS-V12.6', 'OWASP-API7', 'BSSN-AppSec'],
  'CWE-942': ['OWASP-ASVS-V14.5', 'OWASP-API8'],
  'CWE-1395': ['NIST-SSDF-PW.4', 'OWASP-ASVS-V14.2', 'ISO-27001-A.8.8'],
};

function inferComplianceForFinding(f: SecurityFinding): string[] {
  if (f.compliance && f.compliance.length > 0) return f.compliance;
  if (f.cwe && CWE_COMPLIANCE_MAP[f.cwe]) return CWE_COMPLIANCE_MAP[f.cwe];
  if (f.category === 'database-security') return ['OWASP-ASVS-V4.1', 'OWASP-API1'];
  if (f.category === 'api-secrets') return ['OWASP-ASVS-V6.4', 'NIST-SSDF-PW.4'];
  if (f.category === 'vulnerable-dependencies') return ['NIST-SSDF-PW.4', 'OWASP-ASVS-V14.2'];
  return ['NIST-SSDF-PW.7', 'ISO-27001-A.8'];
}

function computeDeterministicRiskScore(f: SecurityFinding): { riskScore: number; riskFactors: string[] } {
  const factors: string[] = [];
  const effSeverity: RuleSeverity = f.severity || mapLevelToSeverity(f.level);
  let score =
    effSeverity === 'critical' ? 70 : effSeverity === 'high' ? 55 : effSeverity === 'medium' ? 35 : 15;
  factors.push(`severity:${effSeverity}(${score})`);

  const normFile = (f.file || '').replace(/\\/g, '/').toLowerCase();
  if (
    /(?:^|\/)(?:api|routes|server|functions|supabase\/functions|cloudflare-worker|worker|middleware)\b/.test(
      normFile
    )
  ) {
    score += 15;
    factors.push('request-surface(+15)');
  }

  const ruleKey = (f.ruleId || f.id).toLowerCase();
  if (
    /(?:auth-|rls-missing|rls-dangerous-policy|secret-hardcoded|ast-taint-|pr-target|prod-bundle)/.test(
      ruleKey
    )
  ) {
    score += 10;
    factors.push('direct-exploit-or-secret(+10)');
  }

  if (f.category === 'vulnerable-dependencies' && /(?:critical|kev|rce)/i.test(f.detail)) {
    score += 10;
    factors.push('high-impact-cve(+10)');
  }

  return {
    riskScore: Math.max(1, Math.min(100, score)),
    riskFactors: factors,
  };
}

/** Annotates actionable findings with RuleMetadata (ruleId, severity, OWASP, stackCategory), deterministic riskScore, & compliance tags. */
export function applyComplianceMapping(report: SecurityAuditReport): SecurityAuditReport {
  const frameworkControls = new Map<string, { count: number; controls: Set<string> }>();

  for (const pillar of report.pillars) {
    for (const f of pillar.findings) {
      if (f.level === 'info') {
        f.riskScore = 0;
        continue;
      }
      const meta = resolveRuleMetadata(f);
      if (meta) {
        f.ruleId = meta.id;
        f.severity = meta.severity;
        f.owasp = meta.owasp;
        f.stackCategory = meta.stackCategory;
        f.description = f.description || meta.description;
        if (!f.cwe) f.cwe = meta.cwe;
        if (!f.remediation) f.remediation = meta.remediation;
      } else {
        f.ruleId = f.ruleId || f.id;
        f.severity = f.severity || mapLevelToSeverity(f.level);
      }

      const risk = computeDeterministicRiskScore(f);
      f.riskScore = risk.riskScore;
      f.riskFactors = risk.riskFactors;

      const tags =
        meta && meta.compliance.length > 0
          ? [...new Set([...meta.compliance, ...(f.compliance || [])])]
          : inferComplianceForFinding(f);
      f.compliance = tags;
      for (const tag of tags) {
        const prefix = tag.split('-').slice(0, 2).join('-');
        if (!frameworkControls.has(prefix)) {
          frameworkControls.set(prefix, { count: 0, controls: new Set() });
        }
        const entry = frameworkControls.get(prefix)!;
        entry.count += 1;
        entry.controls.add(tag);
      }
    }
    // Sort findings deterministically by descending riskScore (highest-risk actionable findings first)
    pillar.findings.sort((a, b) => (b.riskScore ?? 0) - (a.riskScore ?? 0));
  }

  const complianceSummary: ComplianceControlSummary[] = [...frameworkControls.entries()].map(
    ([framework, info]) => ({
      framework,
      failedFindings: info.count,
      controls: [...info.controls].sort(),
    })
  );

  return {
    ...report,
    complianceSummary,
  };
}

function severityToSarifScore(severity?: RuleSeverity): string {
  switch (severity) {
    case 'critical':
      return '9.5';
    case 'high':
      return '7.5';
    case 'medium':
      return '5.0';
    default:
      return '2.5';
  }
}

/** Formats a ScrDev report as standard SARIF v2.1.0 JSON using structured RuleMetadata. */
export function formatSarifReport(report: SecurityAuditReport): string {
  const rulesMap = new Map<
    string,
    {
      id: string;
      name: string;
      shortDescription: { text: string };
      fullDescription: { text: string };
      help: { text: string };
      defaultConfiguration: { level: 'error' | 'warning' | 'note' };
      properties: {
        tags: string[];
        'security-severity': string;
        precision: string;
        stackCategory?: string;
        cwe?: string;
      };
    }
  >();

  const results: Array<{
    ruleId: string;
    level: 'error' | 'warning' | 'note';
    message: { text: string };
    locations?: Array<{
      physicalLocation: {
        artifactLocation: { uri: string };
        region?: { startLine: number; startColumn?: number };
      };
    }>;
    suppressions?: Array<{
      kind: 'external' | 'inSource';
      justification?: string;
    }>;
  }> = [];

  for (const pillar of report.pillars) {
    for (const f of pillar.findings) {
      if (f.level === 'info') continue;
      const meta = resolveRuleMetadata(f);
      const sarifRuleId = meta?.id || f.ruleId || (f.cwe ? `${f.cwe}/${f.id}` : f.id);
      const sarifLevel: 'error' | 'warning' | 'note' =
        f.level === 'critical' || f.severity === 'critical' || f.severity === 'high'
          ? 'error'
          : 'warning';

      if (!rulesMap.has(sarifRuleId)) {
        rulesMap.set(sarifRuleId, {
          id: sarifRuleId,
          name: meta?.title || f.title,
          shortDescription: { text: meta?.title || f.title },
          fullDescription: { text: meta?.description || f.description || f.detail },
          help: { text: f.remediation || meta?.remediation || f.detail },
          defaultConfiguration: { level: sarifLevel },
          properties: {
            tags: [
              'security',
              f.category,
              ...(f.cwe ? [f.cwe] : []),
              ...(f.owasp || meta?.owasp || []),
              ...(f.compliance || []),
            ],
            'security-severity': severityToSarifScore(f.severity || meta?.severity),
            precision: 'high',
            ...(meta?.stackCategory || f.stackCategory
              ? { stackCategory: meta?.stackCategory || f.stackCategory }
              : {}),
            ...(f.cwe ? { cwe: f.cwe } : {}),
          },
        });
      }

      results.push({
        ruleId: sarifRuleId,
        level: sarifLevel,
        message: { text: `${f.detail}${f.remediation ? `\nFix: ${f.remediation}` : ''}` },
        ...(f.file
          ? {
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: f.file.replace(/\\/g, '/') },
                    ...(f.line && f.line > 0
                      ? {
                          region: {
                            startLine: f.line,
                            ...(f.column && f.column > 0 ? { startColumn: f.column } : {}),
                          },
                        }
                      : {}),
                  },
                },
              ],
            }
          : {}),
      });
    }
  }

  for (const sup of report.suppressedDetails || []) {
    results.push({
      ruleId: sup.ruleId,
      level: 'note',
      message: { text: sup.title || `Suppressed finding ${sup.ruleId}` },
      ...(sup.file
        ? { locations: [{ physicalLocation: { artifactLocation: { uri: sup.file.replace(/\\/g, '/') } } }] }
        : {}),
      suppressions: [
        {
          kind: 'external',
          ...(sup.reason ? { justification: `${sup.reason}${sup.expires ? ` (expires: ${sup.expires})` : ''}` } : {}),
        },
      ],
    });
  }

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'ScrDev',
            version: report.version,
            informationUri: report.repository || 'https://github.com/chusni12/SecureDev',
            organization: report.author || 'chusni12',
            rules: [...rulesMap.values()],
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
