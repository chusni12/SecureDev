# ArtaSec

**ArtaSec** adalah alat audit keamanan statis dan pre-flight mandiri yang diekstrak dari ArtaStudio (`security.ts`). Berjalan tanpa dependensi runtime eksternal (hanya Node.js built-ins) dan mendukung:

- **Global CLI (`artasec`)**
- **Web Dashboard & REST API (`artasec serve`)**
- **MCP Stdio Server (`artasec mcp`)**
- **Programmatic Node SDK (`runSecurityAudit`)**

## Instalasi & Link Global

```bash
npm install
npm run build
npm link
```

## Penggunaan CLI

```bash
# Pindai proyek saat ini atau path tertentu
artasec scan "D:\titip\artaloka asset\artaloka-main\artaloka-main"

# Output JSON / AI Auto-Fix Prompt / File Markdown
artasec scan . --json
artasec scan . --prompt
artasec scan . --md ./security-report.md --out ./security-report.json

# Filter pilar atau strict exit code untuk CI
artasec scan . --pillar database-rls,api-secrets --fail-on-critical
```

## Web Dashboard & Endpoint Kompatibel ArtaStudio

```bash
artasec serve --port 4050 --path "D:\titip\artaloka asset\artaloka-main\artaloka-main"
```

- UI Dashboard: `http://127.0.0.1:4050/`
- JSON API: `GET http://127.0.0.1:4050/api/security/audit?projectPath=...`

## Konfigurasi MCP Server

Tambahkan ke konfigurasi MCP Antigravity / Cursor / Claude Desktop:

```json
{
  "mcpServers": {
    "artasec": {
      "command": "node",
      "args": ["C:/Users/VERSA BIKININ/artasec/bin/artasec.js", "mcp"]
    }
  }
}
```

Tools yang tersedia: `artasec_scan` dan `artasec_autofix_prompt`.

## Penggunaan Node SDK

```ts
import { runSecurityAudit, formatAutoFixPrompt } from 'artasec';

const report = await runSecurityAudit('/path/to/project');
console.log(report.overallScore, report.overallStatus);
```
