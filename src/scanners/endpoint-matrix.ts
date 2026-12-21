// Copyright 2026 chusni12 — https://github.com/chusni12/SecureDev
// SPDX-License-Identifier: Apache-2.0

import fs from 'node:fs';
import path from 'node:path';
import type { SecurityFinding } from '../types.js';
import {
  CODE_EXTS,
  DEFAULT_EXCLUDE_DIRS,
  getLineNumber,
  isTestOrFixtureFile,
  readFileSafe,
  walkFiles,
} from '../utils.js';

const PRIVILEGED_ENDPOINT_NAME_REGEX =
  /(?:approve|reject|disburse|withdraw|payout|refund|role|ban|suspend|delete-user|admin|settle)/i;

const AUDIT_TRAIL_REGEX =
  /(?:audit_log|audit_logs|activity_log|activity_logs|admin_logs|security_logs|logAdminAction|writeAuditLog|insert\s*\(\s*\{[^}]*(?:actor_id|admin_id|action|reviewed_by|processed_by))/i;

const INPUT_VALIDATION_REGEX =
  /(?:\bz\.object\b|\bsafeParse\b|\bparse\s*\(|\bvalidate[A-Z]|\btypeof\s+[a-zA-Z0-9_?.]+\s*[!=]==?\s*['"](?:string|number|boolean|object)['"]|\bNumber\.isFinite\b|\bNumber\.isInteger\b|\.test\s*\(|\bUUID_RE\b|\bisValid)/;

function isApiEndpointFile(relFile: string): boolean {
  const norm = relFile.replace(/\\/g, '/').toLowerCase();
  if (norm.includes('src/scanners/')) return false;
  return (
    /^supabase\/functions\/[^/]+\/index\.(?:ts|js)$/.test(norm) ||
    /^src\/routes\/api\/.+\.(?:ts|js)$/.test(norm) ||
    /^(?:src\/)?app\/api\/.+\/route\.(?:ts|js)$/.test(norm) ||
    /^(?:src\/)?pages\/api\/.+\.(?:ts|js)$/.test(norm)
  );
}

/**
 * Audits HTTP & Edge endpoints as an ASVS Security Matrix:
 * 1) Payload validation before DB mutations (CWE-20)
 * 2) Forensic audit trail on privileged/financial actions (CWE-778)
 */
export function scanEndpointSecurityMatrix(targetDir: string): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const files = walkFiles(targetDir, CODE_EXTS, DEFAULT_EXCLUDE_DIRS, false);

  for (const fullPath of files) {
    const relFile = path.relative(targetDir, fullPath);
    if (isTestOrFixtureFile(relFile) || !isApiEndpointFile(relFile)) continue;

    const content = readFileSafe(fullPath);
    if (!content) continue;

    const norm = relFile.replace(/\\/g, '/');
    const endpointName = norm.includes('supabase/functions/')
      ? path.basename(path.dirname(fullPath))
      : path.basename(fullPath);

    // Exclude webhook receivers verified by signature from user schema/audit matrix
    if (/-webhook$/i.test(endpointName)) continue;

    const parsesBody = /(?:await\s+req(?:uest)?\.json\s*\(|req\.body\b)/.test(content);
    const hasDbMutation = /\.(?:insert|update|upsert|delete)\s*\(|\brpc\s*\(/.test(content);

    // 1. Mutating endpoint reading JSON/body directly into DB without schema/type guards
    if (parsesBody && hasDbMutation && !INPUT_VALIDATION_REGEX.test(content)) {
      const jsonIdx = content.search(/(?:await\s+req(?:uest)?\.json\s*\(|req\.body\b)/);
      const line = getLineNumber(content, jsonIdx >= 0 ? jsonIdx : 0);
      findings.push({
        id: `endpoint-matrix-missing-schema-validation-${endpointName}-${line}`,
        category: 'api-secrets',
        provider: 'endpoint-matrix',
        cwe: 'CWE-20',
        level: 'warning',
        title: `[Endpoint Matrix] Mutasi Endpoint '${endpointName}' Tanpa Validasi Skema / Tipe Input`,
        detail: `${relFile}:${line} mem-parsing body request lalu menulis ke database tanpa guard validasi skema (Zod/type/bounds/regex check) yang terdeteksi.`,
        file: relFile,
        line,
        remediation: 'Validasi seluruh payload input dengan skema Zod atau `typeof`/batas nilai eksplisit sebelum mengeksekusi mutasi database.',
      });
    }

    // 2. Privileged/financial admin endpoint without forensic audit trail logging (CWE-778)
    if (
      !/^notify-/i.test(endpointName) &&
      PRIVILEGED_ENDPOINT_NAME_REGEX.test(endpointName) &&
      hasDbMutation &&
      !AUDIT_TRAIL_REGEX.test(content)
    ) {
      const mutIdx = content.search(/\.(?:insert|update|upsert|delete)\s*\(/);
      const line = getLineNumber(content, mutIdx >= 0 ? mutIdx : 0);
      findings.push({
        id: `endpoint-matrix-missing-audit-log-${endpointName}-${line}`,
        category: 'api-secrets',
        provider: 'endpoint-matrix',
        cwe: 'CWE-778',
        level: 'warning',
        title: `[Endpoint Matrix] Aksi Sensitif '${endpointName}' Tanpa Forensic Audit Log (CWE-778)`,
        detail: `${relFile}:${line} melakukan perubahan status istimewa/keuangan/approval tanpa pencatatan jejak audit persisten (\`audit_logs\` / \`activity_logs\` / \`reviewed_by\`). Standar ASVS/BSSN mewajibkan rekam jejak forensik untuk setiap aksi admin dan pencairan dana.`,
        file: relFile,
        line,
        remediation: 'Catat `actor_id`, `action`, `target_id`, dan timestamp ke tabel `audit_logs` / `activity_logs` atau simpan `reviewed_by` di database setiap eksekusi berhasil.',
      });
    }
  }

  return findings;
}
