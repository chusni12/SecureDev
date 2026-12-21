# ScrDev

**ScrDev** ([github.com/chusni12/SecureDev](https://github.com/chusni12/SecureDev)) adalah alat audit keamanan statis dan *pre-flight* universal lintas database, cloud, dan web stack — berjalan mandiri dengan **zero runtime dependencies** (hanya Node.js built-ins).

ScrDev dilengkapi **Auto-Stack Detection** sehingga secara otomatis mendeteksi database, ORM, cloud platform, dan framework yang digunakan proyek Anda dan hanya menjalankan pemeriksaan yang relevan tanpa *false positive*.

## Cakupan Keamanan Multi-Database & Stack

| Lapisan / Ekosistem | Pemeriksaan Otomatis |
| :--- | :--- |
| **Supabase & PostgreSQL** | RLS aktif/nonaktif, policy `USING (true)` / `WITH CHECK (true)` berbahaya (termasuk **`system_settings`/`webhook_secrets`/`pending_users` public read**), **deteksi `storage.buckets` privat berstatus `public = true` (`CWE-200`)**, **policy `storage.objects` dengan `OR owner_id = auth.uid()` yang melumpuhkan isolasi folder & policy anon terbalik (`CWE-284`)**, **eskalasi role moderator→admin tanpa `WITH CHECK` (`CWE-269`)**, **hardcoded `Bearer <jwt>` di fungsi/trigger SQL (`CWE-798`)**, `SECURITY DEFINER` tanpa `SET search_path`, unrevoked privileged RPC, **`raw_user_meta_data` auth/role bypass**, **race condition saldo tanpa `FOR UPDATE`**, **cetak saldo lewat harga/nominal negatif (`CWE-20`)**, **BOLA/IDOR `p_user_id` tanpa `auth.uid()` (`CWE-639`)**, **deteksi function overload ganda aktif**, trigger trap, regresi kolom terhapus (`42703`), Edge Function webhook & **`INTERNAL_API_KEY` `verify_jwt` mismatch**, validasi JWT Anon/Service Role |
| **MongoDB & Mongoose** | NoSQL Injection (`$where`, `$function`, `$accumulator`), input `req.body`/`req.query`/`req.params` langsung ke query, `$regex` ReDoS, TLS dimatikan (`tls=false`), `strictQuery: false` / `strict: false`, kebocoran URI `mongodb+srv://` |
| **Cloudflare (Workers, D1, KV, R2)** | Secret plaintext di `[vars]` pada `wrangler.toml`/`wrangler.jsonc`, `.dev.vars` terlacak Git, **D1 SQL Injection** (`.prepare(\`...\${x}\`)` tanpa `.bind()`), R2 key path traversal, **Worker proxy R2 publik tanpa blocklist prefix privat (`CWE-284`)**, **CDN proxy tanpa `nosniff` + CSP `sandbox` (`CWE-79`)** |
| **Firebase (Firestore, RTDB, Storage)** | `firestore.rules` & `storage.rules` (`allow ...: if true`, rule test-mode kedaluwarsa/terbuka, potensi IDOR tanpa cek `request.auth.uid`), `database.rules.json` (`.read`/`.write: true`), kebocoran file Admin Service Account JSON |
| **SQL & ORM (Prisma, Drizzle, TypeORM, Sequelize, Knex, MySQL, SQLite, Turso, Neon, PlanetScale)** | `$queryRawUnsafe` / `$executeRawUnsafe`, `sql.raw()` interpolasi, template literal SQLi di `.query()`/`.execute()`, `prisma/schema.prisma` hardcoded URL, TypeORM `synchronize: true`, `sslmode=disable` / `rejectUnauthorized: false` |
| **Redis & Upstash** | Koneksi remote plaintext `redis://` (tanpa TLS `rediss://`), URI tanpa password, perintah destruktif (`flushall`/`flushdb`), Lua script injection di `redis.eval()` |
| **AWS (S3, DynamoDB, IAM) & Docker / Terraform** | S3 ACL publik (`public-read-write`), IAM wildcard (`Allow * on *`), DynamoDB expression injection, port DB terbuka `0.0.0.0` di `docker-compose.yml`, password default / `POSTGRES_HOST_AUTH_METHOD=trust`, secret di `Dockerfile`, container berjalan sebagai `root` |
| **Universal Secrets, Auth & Web SAST** | 17+ pola kredensial (DB URI, AWS `AKIA`, GitHub PAT, OpenAI/Anthropic/Groq, Stripe/Midtrans/Xendit, SendGrid, Slack, Private Key), `.env*` terlacak Git, bocoran via prefix publik (`VITE_`, `NEXT_PUBLIC_`, `NUXT_PUBLIC_`, `PUBLIC_`, `EXPO_PUBLIC_`, `REACT_APP_`), `NODE_TLS_REJECT_UNAUTHORIZED=0`, hardcoded JWT secret, `jwt.decode()` tanpa `verify()`, **kode/password admin backdoor & default fallback (`CWE-798`)**, **bypass auth anon pada `auth.getClaims()` tanpa cek `claims.sub` (`CWE-287`)**, **auth fail-open saat env secret kosong / `if (url && key)` tanpa `else`**, **override `service_role` dengan JWT user**, **query tabel multi-role `.single()` tanpa filter role (`PGRST116`)**, **handler approval moderator→admin tanpa allowlist role (`CWE-269`)**, **SSRF server-side `fetch(dbUrl)` & redirect 3xx bypass (`CWE-918`)**, **URL parameter pollution/replay di `fetch()` pembayaran**, **open redirect `/\evil.com`**, CORS `*` + `credentials: true`, `eval()`, XSS tanpa DOMPurify, **JSON-LD `<script>` XSS breakout**, **`Math.random()` untuk password/token rahasia**, inspeksi bundle produksi |
| **Dependencies, Stack Freshness & Build / Git** | Audit CVE multi package manager (`npm`, `pnpm`, `yarn`, `bun`), **Stack Freshness Audit (deteksi SDK deprecated seperti `@google/generative-ai`/`aws-sdk` v2, runtime/framework EOL, Docker base image EOL, pin Deno `std@0.1xx`/`supabase-js@2.3x` lawas, paket `-beta` pra-rilis, dan ketertinggalan versi major live)**, `.gitignore` hygiene (`.env`, `.dev.vars`), framework-aware build check, dan sinkronisasi Git remote real-time |

## Mode Penggunaan

- **Global CLI (`scrdev`)**
- **Web Dashboard & REST API (`scrdev serve`)**
- **MCP Stdio Server (`scrdev mcp`)**
- **Programmatic Node SDK (`runSecurityAudit`, `detectProjectStack`)**

## Instalasi & Link Global

```bash
git clone https://github.com/chusni12/SecureDev.git
cd SecureDev
npm install
npm run build
npm link
```

## Penggunaan CLI

### Mode Interaktif (Paling Mudah!)
Cukup ketik `scrdev` di terminal:

```bash
scrdev
```

ScrDev akan menampilkan menu pilihan:
1. **Scan Standar** — Audit lengkap semua DB, Secrets, CVE & Git
2. **Scan Strict** — Mode ketat sebelum deploy / CI
3. **AI Auto-Fix & Deep Audit** — Prompt Hybrid Static + AI Deep-Audit:
   - Memilih ukuran batch ruang kode (`/5`, `/10`, `/15`, `/20`, `/30`, maks `/50` file per batch) & budget konteks token (`100k` / `200k` / `500k`) untuk meminimalkan halusinasi AI pada repo besar.
   - Menyuntikkan **Protokol Pengambilan Keputusan Auditor Senior 6 Langkah** (Cross-Layer Trace, Mental Fuzzing Client Input, Policy OR-Trap & Imutabilitas Kolom, Concurrency `FOR UPDATE`, Keselarasan Path Upload vs Download, Zero-Regression — lihat juga [`AUDIT_PLAYBOOK.md`](./AUDIT_PLAYBOOK.md)) agar AI model ringan/lama sekalipun tidak asal bilang *"aman"*.
   - Otomatis mengelompokkan hotspot file per domain (Auth, Payment/Wallet, API/Workers/Edge, DB/Storage, Admin) + pengingat batasan CLI read-only + **Playbook Pengujian 2 Sisi (AI = Pembeli/Tester vs User = Penjual/Observer)**.
   - Jika terpecah multi-part, seluruh file (`INDEX.md`, `part-1.md`, `part-2.md`, ...) **otomatis disimpan ke `<project>/scrdev-prompts/`** dan **Part 1 otomatis di-copy ke clipboard**!
4. **Deteksi Stack** — Cek cepat DB, ORM, Cloud & Framework proyek
5. **Simpan Laporan** — Export laporan ke file Markdown & JSON
6. **Web Dashboard** — Buka UI visual interaktif di browser

Setelah memilih angka, cukup **copy-paste atau drag-and-drop folder proyek Anda** (tanda kutip PowerShell dibersihkan otomatis, dan folder pembungkus ZIP bersarang otomatis dibuka ke root proyek aslinya).

Setelah hasil tampil, cukup tekan:
- **`c`** — otomatis copy hasil / AI Auto-Fix Prompt ke clipboard (langsung `Ctrl+V`!)
- **`p`** — otomatis copy AI Auto-Fix Prompt dari hasil scan standar/strict
- **`Enter`** — kembali ke menu utama, atau **`0`** untuk keluar

### Mode Perintah Langsung (Untuk Power User / CI)

```bash
# Pindai proyek saat ini atau path tertentu
scrdev scan "/path/ke/proyek"

# Langsung buat & copy AI Auto-Fix + Deep-Audit Prompt (batch /15 file, budget 200k token)
scrdev scan "/path/ke/proyek" --prompt --batch-size 15 --token-budget 200k --copy

# Deteksi stack proyek secara cepat
scrdev detect "/path/ke/proyek"

# Mode CI strict (exit code 1 jika ada critical atau warning)
scrdev scan . --strict

# Output JSON / SARIF 2.1.0 / AI Auto-Fix Prompt / File Markdown
scrdev scan . --json
scrdev scan . --sarif ./scrdev.sarif
scrdev scan . --prompt
scrdev scan . --md ./scrdev-report.md --out ./scrdev-report.json

# Ekspor CycloneDX v1.5 SBOM & Verifikasi Live Target (DAST Read-Only + Cloud Drift)
scrdev sbom . --out ./sbom.cdx.json
scrdev verify --url https://example.com --path . --cloud

# Filter pilar tertentu
scrdev scan . --pillar database-security,api-secrets --fail-on-critical
```

## Web Dashboard & REST API

```bash
scrdev serve --port 4050 --path "/path/ke/proyek"
```

- UI Dashboard: `http://127.0.0.1:4050/`
- JSON Audit API: `GET http://127.0.0.1:4050/api/security/audit?projectPath=...`
- JSON Stack API: `GET http://127.0.0.1:4050/api/security/stack?projectPath=...`

## Konfigurasi MCP Server

Tambahkan ke konfigurasi MCP (Antigravity / Cursor / Claude Desktop):

```json
{
  "mcpServers": {
    "scrdev": {
      "command": "node",
      "args": ["C:/Users/VERSA BIKININ/SecureDev/bin/scrdev.js", "mcp"]
    }
  }
}
```

MCP Tools yang tersedia:
- `scrdev_scan`
- `scrdev_autofix_prompt`
- `scrdev_detect_stack`

## Penggunaan Node SDK

```ts
import { runSecurityAudit, detectProjectStack, formatAutoFixPrompt } from 'scrdev';

const stack = detectProjectStack('/path/to/project');
const report = await runSecurityAudit('/path/to/project');
console.log(stack.databases, report.overallScore, report.overallStatus);
```

## Menjalankan Pengujian

```bash
npm test
```

## Standar Keamanan & Pemetaan Kepatuhan (v3.0.0)

Selain audit statis lintas stack, ScrDev v3.0.0 menambahkan:
- **AST Dataflow Taint Engine** (`typescript` Compiler API) untuk mendeteksi aliran input request ke sink berbahaya (`exec`, `eval`, `fetch` SSRF, filesystem traversal).
- **Endpoint Security Matrix & Audit Trail (`CWE-778`)** untuk memastikan endpoint mutasi memiliki validasi skema dan jejak audit forensik.
- **Git History Secret Scanner, CI/CD GitHub Actions Audit & CycloneDX v1.5 SBOM** (`scrdev sbom`).
- **Live Read-Only DAST & Cloud Drift Verifier** (`scrdev verify --url <domain> --cloud`).
- **Compliance Mapping & Output `--sarif`** terpetakan ke **OWASP ASVS**, **OWASP API Top 10**, **NIST SSDF**, **ISO 27001**, dan **BSSN**.

## Lisensi & Kredit (Attribution)

Proyek ini dilisensikan di bawah **[Apache License 2.0](./LICENSE)** (`Copyright 2026 chusni12`).

- **Creator & Maintainer:** `chusni12` — [github.com/chusni12/SecureDev](https://github.com/chusni12/SecureDev)
- **Atribusi Wajib (`NOTICE`):** Sesuai Pasal 4(d) Apache License 2.0, setiap salinan, distribusi ulang, atau *derivative work* dari ScrDev dapat digunakan secara bebas (komersial maupun non-komersial), namun **wajib mempertahankan berkas [`NOTICE`](./NOTICE), [`LICENSE`](./LICENSE), serta atribusi pembuat asli**.
