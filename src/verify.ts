// Copyright 2026 chusni12 — https://github.com/chusni12/SecureDev
// SPDX-License-Identifier: Apache-2.0

import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import type { LiveVerifyCheckResult, LiveVerifyReport, SecurityStatus } from './types.js';
import {
  SCRDEV_AUTHOR,
  SCRDEV_LICENSE,
  SCRDEV_REPO_URL,
  SCRDEV_VERSION,
} from './utils.js';

const execFileAsync = promisify(execFile);

export interface VerifyTargetOptions {
  url?: string;
  projectPath?: string;
  checkCloud?: boolean;
  rlsSandbox?: boolean;
  timeoutMs?: number;
}

/**
 * Performs read-only live HTTP security verification (headers, CORS reflection,
 * sensitive `.env`/`.git` exposure) and optional read-only Supabase cloud drift checks.
 */
export async function verifyLiveTarget(options: VerifyTargetOptions): Promise<LiveVerifyReport> {
  const checks: LiveVerifyCheckResult[] = [];
  let penalty = 0;
  let hasCritical = false;
  let hasWarning = false;
  const timeoutMs = options.timeoutMs ?? 8000;

  if (options.url) {
    let parsed: URL;
    try {
      parsed = new URL(options.url);
      if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
        throw new Error('Only HTTP/HTTPS URLs are supported');
      }
    } catch (err) {
      throw new Error(`URL target tidak valid: ${err instanceof Error ? err.message : String(err)}`);
    }

    const origin = parsed.origin;

    // 1. Live Security Headers check
    try {
      const resp = await fetch(parsed.toString(), {
        method: 'GET',
        headers: { 'User-Agent': `ScrDev-Verify/${SCRDEV_VERSION}` },
        signal: AbortSignal.timeout(timeoutMs),
      });
      const h = resp.headers;
      const missing: string[] = [];
      if (!h.get('x-content-type-options')?.toLowerCase().includes('nosniff')) missing.push('X-Content-Type-Options: nosniff');
      if (!h.get('x-frame-options') && !h.get('content-security-policy')?.toLowerCase().includes('frame-ancestors')) {
        missing.push('X-Frame-Options / CSP frame-ancestors');
      }
      if (!h.get('content-security-policy')) missing.push('Content-Security-Policy');
      if (parsed.protocol === 'https:' && !h.get('strict-transport-security')) missing.push('Strict-Transport-Security');
      if (!h.get('referrer-policy')) missing.push('Referrer-Policy');

      if (missing.length > 0) {
        checks.push({
          id: 'live-missing-security-headers',
          level: 'warning',
          title: `Live Security Headers Belum Lengkap (${missing.length} header)`,
          detail: `Target ${parsed.toString()} (HTTP ${resp.status}) tidak mengembalikan header: ${missing.join(', ')}.`,
          cwe: 'CWE-693',
          compliance: ['OWASP-ASVS-V14.4', 'NIST-SSDF-PW.9'],
          remediation: 'Pasang seluruh HTTP security header pada reverse proxy, Cloudflare Worker, atau web server konfigurasi.',
        });
        hasWarning = true;
        penalty += 15;
      } else {
        checks.push({
          id: 'live-security-headers-ok',
          level: 'info',
          title: 'Live HTTP Security Headers Terverifikasi Aktif',
          detail: `Seluruh baseline security headers aktif pada ${parsed.toString()} (HTTP ${resp.status}).`,
        });
      }
    } catch (err) {
      checks.push({
        id: 'live-headers-probe-error',
        level: 'warning',
        title: 'Gagal Menghubungi Target HTTP',
        detail: `Probe live ke ${parsed.toString()} gagal: ${err instanceof Error ? err.message : String(err)}`,
      });
      hasWarning = true;
      penalty += 10;
    }

    // 2. CORS Origin Reflection check
    try {
      const evilOrigin = 'https://evil-scrdev-probe.invalid';
      const corsResp = await fetch(parsed.toString(), {
        method: 'GET',
        headers: {
          Origin: evilOrigin,
          'User-Agent': `ScrDev-Verify/${SCRDEV_VERSION}`,
        },
        signal: AbortSignal.timeout(timeoutMs),
      });
      const acao = corsResp.headers.get('access-control-allow-origin') || '';
      const acac = corsResp.headers.get('access-control-allow-credentials') || '';
      if ((acao === evilOrigin || acao === '*') && acac.toLowerCase() === 'true') {
        checks.push({
          id: 'live-cors-reflection-with-credentials',
          level: 'critical',
          title: 'Live CORS Merefleksikan Origin Asing dengan Credentials Aktif',
          detail: `${parsed.toString()} membalas Access-Control-Allow-Origin: ${acao} bersama Access-Control-Allow-Credentials: true.`,
          cwe: 'CWE-942',
          compliance: ['OWASP-ASVS-V14.5', 'OWASP-API8'],
          remediation: 'Terapkan allowlist domain resmi secara ketat dan jangan kombinasikan origin wildcard/reflected dengan credentials=true.',
        });
        hasCritical = true;
        penalty += 35;
      } else {
        checks.push({
          id: 'live-cors-safe',
          level: 'info',
          title: 'Probe CORS Origin Aman',
          detail: `Server tidak merefleksikan Origin asing bersama Allow-Credentials.`,
        });
      }
    } catch {
      // skip if first request already failed
    }

    // 3. Sensitive File Exposure check (/.env, /.git/config)
    const probes: Array<{ path: string; sig: RegExp; label: string }> = [
      { path: '/.env', sig: /(?:SUPABASE_[A-Z0-9_]*|DATABASE_URL|[A-Z0-9_]*SECRET_KEY|[A-Z0-9_]*API_KEY|[A-Z0-9_]*PRIVATE_KEY)\s*=/i, label: '.env' },
      { path: '/.git/config', sig: /\[core\]|\[remote\s+"origin"\]/i, label: '.git/config' },
    ];
    for (const p of probes) {
      try {
        const probeResp = await fetch(`${origin}${p.path}`, {
          method: 'GET',
          headers: { 'User-Agent': `ScrDev-Verify/${SCRDEV_VERSION}` },
          redirect: 'manual',
          signal: AbortSignal.timeout(timeoutMs),
        });
        const body = probeResp.status === 200 ? (await probeResp.text()).slice(0, 1024) : '';
        if (probeResp.status === 200 && p.sig.test(body)) {
          checks.push({
            id: `live-exposed-${p.label.replace(/[^a-z0-9]+/gi, '-').replace(/^-+|-+$/g, '')}`,
            level: 'critical',
            title: `File Sensitif '${p.path}' Terbuka ke Publik!`,
            detail: `${origin}${p.path} mengembalikan HTTP 200 dengan isi berkas internal.`,
            cwe: 'CWE-200',
            compliance: ['OWASP-ASVS-V14.3', 'BSSN-AppSec'],
            remediation: `Blokir akses ke ${p.path} di server/CDN dan segera rotasi seluruh kredensial yang terekspos.`,
          });
          hasCritical = true;
          penalty += 50;
        }
      } catch {
        // ignore network error per probe
      }
    }
  }

  // 4. Optional Read-Only Supabase Edge Function Cloud Drift check
  if (options.checkCloud && options.projectPath) {
    const fnDir = path.join(path.resolve(options.projectPath), 'supabase', 'functions');
    if (fs.existsSync(fnDir)) {
      const localFns = new Set(
        fs
          .readdirSync(fnDir, { withFileTypes: true })
          .filter((e) => e.isDirectory() && !e.name.startsWith('_'))
          .map((e) => e.name)
      );
      try {
        const { stdout } = await execFileAsync(
          process.platform === 'win32' ? 'npx.cmd' : 'npx',
          ['supabase', 'functions', 'list', '--output', 'json'],
          { cwd: path.resolve(options.projectPath), timeout: 10000 }
        );
        const parsedList = JSON.parse(stdout || '[]') as Array<{ slug?: string; status?: string }>;
        if (Array.isArray(parsedList)) {
          const orphanFns = parsedList
            .filter((f) => f.status === 'ACTIVE' && f.slug && !localFns.has(f.slug))
            .map((f) => f.slug!);
          if (orphanFns.length > 0) {
            checks.push({
              id: 'cloud-drift-orphan-supabase-functions',
              level: 'warning',
              title: `[Cloud Drift] ${orphanFns.length} Edge Function Aktif di Cloud Tidak Ada di Kode Lokal`,
              detail: `Fungsi masih berstatus ACTIVE di Supabase Cloud walau sudah dihapus lokal: ${orphanFns.join(', ')}.`,
              cwe: 'CWE-1059',
              compliance: ['NIST-SSDF-PW.9', 'ISO-27001-A.8'],
              remediation: `Hapus fungsi yatim dengan \`npx supabase functions delete <slug>\` bila sudah tidak dipakai.`,
            });
            hasWarning = true;
            penalty += 15;
          }
        }
      } catch {
        checks.push({
          id: 'cloud-drift-cli-unavailable',
          level: 'info',
          title: 'Cloud Drift Check Dilewati (Supabase CLI Belum Terhubung / Linked)',
          detail: 'Pastikan proyek sudah `supabase link` terautentikasi untuk memeriksa fungsi yatim di cloud.',
        });
      }
    }
  }

  // Optional Docker-based PostgreSQL RLS Runtime Sandbox (--rls-sandbox)
  if (options.rlsSandbox && options.projectPath) {
    const migDir = path.join(path.resolve(options.projectPath), 'supabase', 'migrations');
    if (!fs.existsSync(migDir)) {
      checks.push({
        id: 'rls-sandbox-no-migrations',
        level: 'info',
        title: 'RLS Sandbox Dilewati (Tidak Ada supabase/migrations)',
        detail: 'Direktori `supabase/migrations` tidak ditemukan untuk dijalankan di Postgres sandbox.',
      });
    } else {
      let dockerReady = false;
      try {
        await execFileAsync('docker', ['info'], { timeout: 3000 });
        dockerReady = true;
      } catch {
        dockerReady = false;
      }

      if (!dockerReady) {
        checks.push({
          id: 'rls-sandbox-docker-unavailable',
          level: 'info',
          title: 'RLS Sandbox Dilewati (Docker Tidak Tersedia / Daemon Nonaktif)',
          detail: 'Docker diperlukan untuk menjalankan `scrdev verify --rls-sandbox` pada Postgres lokal. Jalankan Docker Engine/Desktop lalu coba ulang.',
        });
      } else {
        const containerName = `scrdev-rls-sb-${Date.now()}`;
        try {
          await execFileAsync(
            'docker',
            [
              'run',
              '--rm',
              '-d',
              '--name',
              containerName,
              '-e',
              'POSTGRES_PASSWORD=postgres',
              'postgres:16-alpine',
            ],
            { timeout: 20000 }
          );
          for (let attempt = 0; attempt < 15; attempt++) {
            try {
              await execFileAsync('docker', ['exec', containerName, 'pg_isready', '-U', 'postgres'], { timeout: 2000 });
              break;
            } catch {
              await new Promise((r) => setTimeout(r, 500));
            }
          }
          const bootstrapSql = [
            "DO $$ BEGIN CREATE ROLE anon NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$;",
            "DO $$ BEGIN CREATE ROLE authenticated NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$;",
            'CREATE SCHEMA IF NOT EXISTS auth;',
            'CREATE TABLE IF NOT EXISTS auth.users (id uuid PRIMARY KEY DEFAULT gen_random_uuid());',
            "CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS $$ SELECT NULLIF(current_setting('request.jwt.claim.sub', true), '')::uuid; $$;",
          ].join(' ');
          await execFileAsync(
            'docker',
            ['exec', containerName, 'psql', '-U', 'postgres', '-v', 'ON_ERROR_STOP=1', '-c', bootstrapSql],
            { timeout: 10000 }
          );

          const sqlFiles = fs
            .readdirSync(migDir)
            .filter((f) => f.endsWith('.sql'))
            .sort();
          for (const sf of sqlFiles) {
            const sqlText = fs.readFileSync(path.join(migDir, sf), 'utf-8');
            await execFileAsync(
              'docker',
              ['exec', '-i', containerName, 'psql', '-U', 'postgres', '-c', sqlText],
              { timeout: 10000 }
            ).catch(() => {});
          }

          const { stdout: tblOut } = await execFileAsync(
            'docker',
            [
              'exec',
              containerName,
              'psql',
              '-U',
              'postgres',
              '-Atc',
              "SELECT tablename || ':' || rowsecurity FROM pg_tables WHERE schemaname='public';",
            ],
            { timeout: 5000 }
          );
          const unprotected = tblOut
            .split(/\r?\n/)
            .map((l) => l.trim())
            .filter((l) => l.endsWith(':f'))
            .map((l) => l.split(':')[0]);

          if (unprotected.length > 0) {
            checks.push({
              id: 'rls-sandbox-unprotected-tables',
              level: 'critical',
              title: `[RLS Sandbox] Tabel Publik Tanpa RLS di Runtime Postgres (${unprotected.length})`,
              detail: `Eksekusi migrasi pada Postgres lokal mendeteksi \`rowsecurity = false\` pada tabel: ${unprotected.join(', ')}.`,
              cwe: 'CWE-284',
              remediation: 'Aktifkan `ALTER TABLE ... ENABLE ROW LEVEL SECURITY;` dan policy ketat di migrasi.',
            });
            hasCritical = true;
            penalty += 35;
          } else {
            checks.push({
              id: 'rls-sandbox-passed',
              level: 'info',
              title: '[RLS Sandbox] Eksekusi Migrasi Postgres Lokal Valid',
              detail: `Seluruh tabel public di Postgres sandbox (${tblOut.trim().split(/\r?\n/).filter(Boolean).length} tabel) terverifikasi mengaktifkan RLS.`,
            });
          }
        } catch (err: unknown) {
          checks.push({
            id: 'rls-sandbox-exec-error',
            level: 'info',
            title: 'RLS Sandbox Gagal Dijalankan di Docker',
            detail: err instanceof Error ? err.message : String(err),
          });
        } finally {
          await execFileAsync('docker', ['rm', '-f', containerName], { timeout: 5000 }).catch(() => {});
        }
      }
    }
  }

  const overallScore = Math.max(0, 100 - penalty);
  let overallStatus: SecurityStatus = 'passed';
  if (hasCritical) overallStatus = 'failed';
  else if (hasWarning) overallStatus = 'warning';

  return {
    tool: 'ScrDev',
    version: SCRDEV_VERSION,
    author: SCRDEV_AUTHOR,
    license: SCRDEV_LICENSE,
    repository: SCRDEV_REPO_URL,
    timestamp: new Date().toISOString(),
    targetUrl: options.url,
    projectPath: options.projectPath ? path.resolve(options.projectPath) : undefined,
    overallStatus,
    overallScore,
    checks,
  };
}
