import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import { detectProjectStack, runSecurityAudit } from './scanner.js';
import { SCRDEV_VERSION } from './utils.js';

function renderDashboardHtml(defaultPath: string, authToken: string, scriptNonce: string): string {
  const escapedDefault = defaultPath
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
  const escapedToken = JSON.stringify(authToken);

  return `<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>ScrDev v${SCRDEV_VERSION} — Universal Multi-DB Security Scanner</title>
  <style>
    :root { color-scheme: dark; }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: #080d16;
      color: #e2e8f0;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }
    header {
      padding: 14px 20px;
      border-bottom: 1px solid #1e293b;
      background: #0b101b;
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
      align-items: center;
      justify-content: space-between;
    }
    .brand { display: flex; align-items: center; gap: 10px; }
    .badge {
      font-size: 11px;
      font-family: ui-monospace, monospace;
      padding: 2px 8px;
      border-radius: 6px;
      background: #1e293b;
      color: #38bdf8;
      border: 1px solid #334155;
    }
    .controls { display: flex; gap: 8px; flex: 1; max-width: 700px; }
    input[type="text"] {
      flex: 1;
      background: #0f172a;
      border: 1px solid #334155;
      color: #f8fafc;
      padding: 8px 12px;
      border-radius: 8px;
      font-size: 13px;
      font-family: ui-monospace, monospace;
    }
    button {
      background: #0ea5e9;
      color: #020617;
      font-weight: 700;
      border: none;
      padding: 8px 14px;
      border-radius: 8px;
      cursor: pointer;
      font-size: 12px;
    }
    button.secondary {
      background: #1e293b;
      color: #e2e8f0;
      border: 1px solid #334155;
    }
    button:disabled { opacity: 0.5; cursor: not-allowed; }
    .summary {
      padding: 12px 20px;
      border-bottom: 1px solid #1e293b;
      background: #0f172a;
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 12px;
    }
    .stackbar {
      padding: 8px 20px;
      border-bottom: 1px solid #1e293b;
      background: #0b1220;
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      align-items: center;
      font-size: 12px;
    }
    .chip {
      font-size: 11px;
      font-family: ui-monospace, monospace;
      padding: 2px 8px;
      border-radius: 999px;
      background: #172554;
      color: #93c5fd;
      border: 1px solid #1d4ed8;
    }
    .main {
      flex: 1;
      display: grid;
      grid-template-columns: 1fr 1fr;
      min-height: 0;
    }
    @media (max-width: 900px) { .main { grid-template-columns: 1fr; } }
    .left {
      border-right: 1px solid #1e293b;
      display: flex;
      flex-direction: column;
      overflow-y: auto;
      padding: 12px;
      gap: 8px;
    }
    .tabs { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 6px; }
    .tab {
      background: #0f172a;
      color: #94a3b8;
      border: 1px solid #1e293b;
      font-weight: 600;
    }
    .tab.active { background: #0ea5e9; color: #020617; border-color: #0ea5e9; }
    .card {
      padding: 10px 12px;
      border-radius: 10px;
      border: 1px solid #1e293b;
      background: #0b1220;
      cursor: pointer;
    }
    .card.active { border-color: #0ea5e9; background: #131c31; }
    .pill {
      display: inline-block;
      font-size: 10px;
      font-weight: 700;
      text-transform: uppercase;
      font-family: ui-monospace, monospace;
      padding: 2px 6px;
      border-radius: 4px;
    }
    .pill.critical { background: #450a0a; color: #fca5a5; }
    .pill.warning { background: #451a03; color: #fcd34d; }
    .pill.info { background: #064e3b; color: #6ee7b7; }
    .right { padding: 20px; overflow-y: auto; }
    .box {
      background: #0f172a;
      border: 1px solid #1e293b;
      border-radius: 10px;
      padding: 12px;
      margin-top: 10px;
      font-size: 13px;
      line-height: 1.5;
      white-space: pre-wrap;
    }
    code { color: #38bdf8; font-family: ui-monospace, monospace; font-size: 12px; }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <strong>ScrDev</strong>
      <span class="badge">v${SCRDEV_VERSION} · Universal Multi-DB Scanner</span>
    </div>
    <div class="controls">
      <input id="pathInput" type="text" value="${escapedDefault}" placeholder="Path direktori proyek..." />
      <button id="scanBtn" onclick="runScan()">Scan Ulang</button>
      <button class="secondary" id="copyPromptBtn" onclick="copyAutoFixPrompt()">Copy AI Fix Prompt</button>
    </div>
  </header>
  <div id="summaryBar" class="summary">Siap memindai...</div>
  <div id="stackBar" class="stackbar"></div>
  <div class="main">
    <div class="left">
      <div id="tabs" class="tabs"></div>
      <div id="findingsList"></div>
    </div>
    <div id="inspector" class="right">Pilih temuan untuk melihat detail dan rekomendasi perbaikan.</div>
  </div>
  <script nonce="${scriptNonce}">
    const SCRDEV_AUTH_TOKEN = ${escapedToken};
    let currentReport = null;
    let selectedPillar = 'all';
    let selectedFinding = null;

    function esc(s) {
      return String(s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    }

    async function runScan() {
      const btn = document.getElementById('scanBtn');
      const projectPath = document.getElementById('pathInput').value;
      btn.disabled = true;
      btn.textContent = 'Memindai...';
      document.getElementById('summaryBar').textContent = 'Memindai ' + projectPath + '...';
      try {
        const res = await fetch('/api/security/audit?projectPath=' + encodeURIComponent(projectPath), {
          headers: { Authorization: 'Bearer ' + SCRDEV_AUTH_TOKEN },
        });
        const data = await res.json();
        if (!data.success) throw new Error(data.error || 'Audit gagal');
        currentReport = data.report;
        selectedFinding = null;
        render();
      } catch (err) {
        document.getElementById('summaryBar').innerHTML = '<span style="color:#f87171">' + esc(err.message) + '</span>';
      } finally {
        btn.disabled = false;
        btn.textContent = 'Scan Ulang';
      }
    }

    function render() {
      if (!currentReport) return;
      const r = currentReport;
      const statusColor = r.overallStatus === 'passed' ? '#34d399' : r.overallStatus === 'warning' ? '#fbbf24' : '#f87171';
      document.getElementById('summaryBar').innerHTML =
        '<div><strong style="color:' + statusColor + '">' + esc(r.overallStatus.toUpperCase()) + '</strong> · ' +
        r.summary.passedChecks + ' Info · ' + r.summary.warnings + ' Warning · ' + r.summary.criticals + ' Critical</div>' +
        '<div><strong>' + r.overallScore + '/100</strong></div>';

      const s = r.detectedStack || {};
      const chips = []
        .concat((s.databases || []).map((d) => '<span class="chip">DB: ' + esc(d) + '</span>'))
        .concat((s.orms || []).map((o) => '<span class="chip">ORM: ' + esc(o) + '</span>'))
        .concat((s.clouds || []).map((c) => '<span class="chip">Cloud: ' + esc(c) + '</span>'))
        .concat((s.frameworks || []).map((f) => '<span class="chip">FW: ' + esc(f) + '</span>'));
      document.getElementById('stackBar').innerHTML =
        '<strong style="color:#94a3b8;margin-right:4px">Detected Stack:</strong>' +
        (chips.length > 0 ? chips.join('') : '<span class="chip">Universal</span>');

      const all = r.pillars.flatMap((p) => p.findings);
      const tabsHtml = ['<button class="tab ' + (selectedPillar === 'all' ? 'active' : '') + '" onclick="setPillar(\\'all\\')">Semua (' + all.length + ')</button>']
        .concat(r.pillars.map((p) =>
          '<button class="tab ' + (selectedPillar === p.id ? 'active' : '') + '" onclick="setPillar(\\'' + p.id + '\\')">' + esc(p.id) + ' (' + p.score + ')</button>'
        )).join('');
      document.getElementById('tabs').innerHTML = tabsHtml;

      const list = selectedPillar === 'all' ? all : all.filter((f) => f.category === selectedPillar);
      if (!selectedFinding && list.length > 0) selectedFinding = list[0];

      document.getElementById('findingsList').innerHTML = list.map((f, idx) =>
        '<div class="card ' + (selectedFinding && selectedFinding.id === f.id ? 'active' : '') + '" onclick="selectFinding(' + idx + ')">' +
          '<div style="display:flex;justify-content:space-between;margin-bottom:4px;gap:6px">' +
            '<div><span class="pill ' + esc(f.level) + '">' + esc(f.level) + '</span>' +
            (f.cwe ? ' <span style="font-size:10px;color:#94a3b8">' + esc(f.cwe) + '</span>' : '') + '</div>' +
            '<span style="font-size:11px;color:#64748b">' + esc(f.provider || f.category) + '</span>' +
          '</div>' +
          '<div style="font-weight:600;font-size:13px">' + esc(f.title) + '</div>' +
        '</div>'
      ).join('') || '<div class="box">Tidak ada temuan pada kategori ini.</div>';

      if (selectedFinding) {
        const f = selectedFinding;
        document.getElementById('inspector').innerHTML =
          '<span class="pill ' + esc(f.level) + '">' + esc(f.level) + '</span>' +
          (f.cwe ? ' <span class="badge">' + esc(f.cwe) + '</span>' : '') +
          (f.provider ? ' <span class="badge">' + esc(f.provider) + '</span>' : '') +
          '<h2 style="margin:8px 0 4px 0;font-size:18px">' + esc(f.title) + '</h2>' +
          (f.file ? '<div>Lokasi: <code>' + esc(f.file + (f.line ? ':' + f.line : '')) + '</code></div>' : '') +
          '<div class="box"><strong>Detail:</strong>\\n' + esc(f.detail) + '</div>' +
          (f.remediation ? '<div class="box" style="border-color:#0369a1"><strong>Rekomendasi Perbaikan:</strong>\\n' + esc(f.remediation) + '</div>' : '');
      }
    }

    function setPillar(id) { selectedPillar = id; selectedFinding = null; render(); }
    function selectFinding(idx) {
      const all = currentReport.pillars.flatMap((p) => p.findings);
      const list = selectedPillar === 'all' ? all : all.filter((f) => f.category === selectedPillar);
      selectedFinding = list[idx] || null;
      render();
    }

    async function copyAutoFixPrompt() {
      if (!currentReport) return;
      const actionable = currentReport.pillars.flatMap((p) => p.findings).filter((f) => f.level !== 'info');
      const text = actionable.length === 0
        ? 'Tidak ada temuan critical atau warning.'
        : '[ScrDev AUTO-FIX SEMUA TEMUAN]:\\n' + actionable.map((f, i) =>
            (i + 1) + '. [' + f.level.toUpperCase() + '] ' + f.title + ' (' + (f.file || f.category) + '): ' + f.detail
          ).join('\\n');
      await navigator.clipboard.writeText(text);
      const btn = document.getElementById('copyPromptBtn');
      btn.textContent = 'Copied!';
      setTimeout(() => { btn.textContent = 'Copy AI Fix Prompt'; }, 1500);
    }

    runScan();
  </script>
  <footer style="padding:10px 20px;border-top:1px solid #1e293b;background:#0b101b;font-size:11px;color:#64748b;display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px">
    <span>ScrDev v${SCRDEV_VERSION} — Created by <strong style="color:#94a3b8">chusni12</strong></span>
    <span>License: Apache-2.0 (NOTICE retained) &bull; <a href="https://github.com/chusni12/SecureDev" target="_blank" rel="noreferrer" style="color:#38bdf8;text-decoration:none">github.com/chusni12/SecureDev</a></span>
  </footer>
</body>
</html>`;
}

function isPathWithinAllowedRoots(candidate: string, allowedRoots: string[]): boolean {
  const resolved = path.resolve(candidate);
  return allowedRoots.some((root) => {
    const normRoot = path.resolve(root);
    return resolved === normRoot || resolved.startsWith(normRoot + path.sep);
  });
}

function isValidLocalHostHeader(hostHeader: string | undefined, expectedPort: number): boolean {
  if (!hostHeader) return false;
  const match = /^([^:]+)(?::(\d+))?$/.exec(hostHeader.trim().toLowerCase());
  if (!match) return false;
  const hostname = match[1];
  if (hostname !== '127.0.0.1' && hostname !== 'localhost') return false;
  if (expectedPort > 0 && match[2] !== undefined && Number(match[2]) !== expectedPort) return false;
  return true;
}

function isValidLocalOrigin(originHeader: string | undefined, expectedPort: number): boolean {
  if (!originHeader) return true;
  try {
    const u = new URL(originHeader);
    if (u.protocol !== 'http:') return false;
    if (u.hostname !== '127.0.0.1' && u.hostname !== 'localhost') return false;
    if (expectedPort > 0 && u.port && Number(u.port) !== expectedPort) return false;
    return true;
  } catch {
    return false;
  }
}

export type ScrDevHttpServer = http.Server & { authToken: string };

export function startSecurityServer(options: {
  port: number;
  defaultPath: string;
  allowPaths?: string[];
  quiet?: boolean;
}): ScrDevHttpServer {
  const defaultPath = path.resolve(options.defaultPath || process.cwd());
  const allowedRoots = [
    defaultPath,
    ...(options.allowPaths || []).map((p) => path.resolve(p)),
  ];
  const authToken = crypto.randomBytes(24).toString('hex');
  const authBuf = Buffer.from(authToken);

  const checkToken = (req: http.IncomingMessage): boolean => {
    const authHeader = typeof req.headers.authorization === 'string' ? req.headers.authorization : '';
    const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const altHeader = typeof req.headers['x-scrdev-token'] === 'string' ? req.headers['x-scrdev-token'].trim() : '';
    const provided = bearer || altHeader;
    if (!provided) return false;
    const provBuf = Buffer.from(provided);
    return provBuf.length === authBuf.length && crypto.timingSafeEqual(provBuf, authBuf);
  };

  const server = http.createServer(async (req, res) => {
    const boundAddress = server.address();
    const activePort =
      typeof boundAddress === 'object' && boundAddress ? boundAddress.port : options.port;

    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');

    if (
      !isValidLocalHostHeader(req.headers.host, activePort) ||
      !isValidLocalOrigin(typeof req.headers.origin === 'string' ? req.headers.origin : undefined, activePort)
    ) {
      res.statusCode = 403;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ success: false, error: 'Host atau Origin tidak diizinkan (anti DNS-rebinding).' }));
      return;
    }

    const reqUrl = new URL(req.url || '/', `http://127.0.0.1:${activePort || options.port}`);

    if (reqUrl.pathname.startsWith('/api/')) {
      if (!checkToken(req)) {
        res.statusCode = 401;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(JSON.stringify({ success: false, error: 'Autentikasi token lokal diperlukan.' }));
        return;
      }
    }

    if (reqUrl.pathname === '/api/security/audit' && req.method === 'GET') {
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0');
      res.setHeader('Pragma', 'no-cache');
      res.setHeader('Content-Type', 'application/json; charset=utf-8');

      try {
        const rawProjectPath = reqUrl.searchParams.get('projectPath') || defaultPath;
        if (!isPathWithinAllowedRoots(rawProjectPath, allowedRoots)) {
          res.statusCode = 403;
          res.end(JSON.stringify({ success: false, error: 'Akses path proyek di luar batas yang diizinkan (--allow-path).' }));
          return;
        }
        const skipDeps = reqUrl.searchParams.get('skipDeps') === 'true';
        const skipGitFetch = reqUrl.searchParams.get('skipGitFetch') === 'true';
        const report = await runSecurityAudit(rawProjectPath, { skipDeps, skipGitFetch });
        res.statusCode = 200;
        res.end(JSON.stringify({ success: true, report }));
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : 'Gagal menjalankan audit keamanan';
        res.statusCode = message.includes('tidak ditemukan') ? 404 : 500;
        res.end(JSON.stringify({ success: false, error: message }));
      }
      return;
    }

    if (reqUrl.pathname === '/api/security/stack' && req.method === 'GET') {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      try {
        const rawProjectPath = reqUrl.searchParams.get('projectPath') || defaultPath;
        if (!isPathWithinAllowedRoots(rawProjectPath, allowedRoots)) {
          res.statusCode = 403;
          res.end(JSON.stringify({ success: false, error: 'Akses path proyek di luar batas yang diizinkan.' }));
          return;
        }
        const stack = detectProjectStack(path.resolve(rawProjectPath));
        res.statusCode = 200;
        res.end(JSON.stringify({ success: true, stack }));
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : 'Gagal mendeteksi stack';
        res.statusCode = 500;
        res.end(JSON.stringify({ success: false, error: message }));
      }
      return;
    }

    if (reqUrl.pathname === '/' && req.method === 'GET') {
      const nonce = crypto.randomBytes(16).toString('hex');
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader(
        'Content-Security-Policy',
        `default-src 'self'; script-src 'nonce-${nonce}'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'`
      );
      res.statusCode = 200;
      res.end(renderDashboardHtml(defaultPath, authToken, nonce));
      return;
    }

    res.statusCode = 404;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(JSON.stringify({ success: false, error: 'Endpoint tidak ditemukan' }));
  }) as ScrDevHttpServer;

  server.authToken = authToken;

  server.listen(options.port, '127.0.0.1', () => {
    if (!options.quiet) {
      const addr = server.address();
      const listenPort = typeof addr === 'object' && addr ? addr.port : options.port;
      console.log(`ScrDev v${SCRDEV_VERSION} Web Dashboard & API aktif di http://127.0.0.1:${listenPort}`);
      console.log(`Token Sesi API : ${authToken}`);
    }
  });

  return server;
}
