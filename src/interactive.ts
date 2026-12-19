import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { stdin as input, stdout as output } from 'node:process';
import { detectProjectStack, runSecurityAudit } from './scanner.js';
import {
  formatAutoFixPrompt,
  formatMarkdownReport,
  formatStackSummary,
  formatTerminalReport,
} from './formatters.js';
import { startSecurityServer } from './server.js';
import {
  SCRDEV_VERSION,
  copyToClipboard,
  resolveEffectiveProjectRoot,
  stripAnsi,
} from './utils.js';

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  cyan: '\x1b[36m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  red: '\x1b[31m',
};

/**
 * Cleans paths pasted or dragged-and-dropped into Windows PowerShell / CMD / macOS / Linux terminals.
 * Handles leading `& `, surrounding quotes `"..."` / `'...'`, and whitespace.
 */
export function sanitizeInputPath(raw: string, fallbackDir: string = process.cwd()): string {
  let cleaned = raw.trim();
  if (!cleaned) return path.resolve(fallbackDir);

  if (/^&\s+/.test(cleaned)) {
    cleaned = cleaned.replace(/^&\s+/, '').trim();
  }

  if (
    (cleaned.startsWith('"') && cleaned.endsWith('"') && cleaned.length >= 2) ||
    (cleaned.startsWith("'") && cleaned.endsWith("'") && cleaned.length >= 2)
  ) {
    cleaned = cleaned.slice(1, -1).trim();
  }

  if (!cleaned) return path.resolve(fallbackDir);
  return path.resolve(cleaned);
}

function printMenuHeader(): void {
  console.log('');
  console.log(`${ANSI.cyan}${ANSI.bold}╔══════════════════════════════════════════════════════════╗${ANSI.reset}`);
  console.log(
    `${ANSI.cyan}${ANSI.bold}║${ANSI.reset}   ${ANSI.bold}ScrDev v${SCRDEV_VERSION}${ANSI.reset} — Universal Multi-DB Security Scanner    ${ANSI.cyan}${ANSI.bold}║${ANSI.reset}`
  );
  console.log(`${ANSI.cyan}${ANSI.bold}╚══════════════════════════════════════════════════════════╝${ANSI.reset}`);
  console.log('');
  console.log(`${ANSI.bold}Pilih mode audit yang ingin dijalankan:${ANSI.reset}`);
  console.log(`  ${ANSI.cyan}[1]${ANSI.reset} Scan Standar         ${ANSI.dim}(Audit lengkap DB, Secrets, CVE & Git)${ANSI.reset}`);
  console.log(`  ${ANSI.cyan}[2]${ANSI.reset} Scan Strict          ${ANSI.dim}(Mode ketat pre-deploy / blokir warning & critical)${ANSI.reset}`);
  console.log(`  ${ANSI.cyan}[3]${ANSI.reset} AI Auto-Fix Prompt   ${ANSI.dim}(Buat prompt perbaikan siap tempel ke AI)${ANSI.reset}`);
  console.log(`  ${ANSI.cyan}[4]${ANSI.reset} Deteksi Stack        ${ANSI.dim}(Cek cepat DB, ORM, Cloud & Framework proyek)${ANSI.reset}`);
  console.log(`  ${ANSI.cyan}[5]${ANSI.reset} Simpan Laporan       ${ANSI.dim}(Export laporan ke file Markdown & JSON)${ANSI.reset}`);
  console.log(`  ${ANSI.cyan}[6]${ANSI.reset} Web Dashboard        ${ANSI.dim}(Buka UI interaktif di browser lokal)${ANSI.reset}`);
  console.log(`  ${ANSI.dim}[0] Keluar${ANSI.reset}`);
  console.log('');
}

interface PromptSession {
  question(promptText: string): Promise<string | null>;
  close(): void;
}

function createPromptSession(): PromptSession {
  const rl = readline.createInterface({ input, output, terminal: Boolean(input.isTTY && output.isTTY) });
  const lineQueue: string[] = [];
  const waiters: Array<(line: string | null) => void> = [];
  let closed = false;

  rl.on('line', (line) => {
    const waiter = waiters.shift();
    if (waiter) waiter(line);
    else lineQueue.push(line);
  });

  rl.on('close', () => {
    closed = true;
    while (waiters.length > 0) {
      const waiter = waiters.shift();
      if (waiter) waiter(null);
    }
  });

  return {
    question(promptText: string): Promise<string | null> {
      output.write(promptText);
      if (lineQueue.length > 0) {
        return Promise.resolve(lineQueue.shift() as string);
      }
      if (closed) {
        return Promise.resolve(null);
      }
      return new Promise<string | null>((resolve) => {
        waiters.push(resolve);
      });
    },
    close() {
      rl.close();
    },
  };
}

async function promptForProjectPath(session: PromptSession): Promise<string | null> {
  const cwd = process.cwd();
  while (true) {
    console.log('');
    console.log(`${ANSI.bold}Di mana letak folder project Anda?${ANSI.reset}`);
    console.log(
      `${ANSI.dim}(Copy-paste atau drag-and-drop path folder ke sini, Enter = folder saat ini, ketik 'batal' untuk kembali)${ANSI.reset}`
    );
    console.log(`${ANSI.dim}Default: ${cwd}${ANSI.reset}`);

    const answer = await session.question(`${ANSI.cyan}> ${ANSI.reset}`);
    if (answer === null) return null;

    const trimmed = answer.trim().toLowerCase();
    if (trimmed === 'batal' || trimmed === 'cancel' || trimmed === '0') {
      return null;
    }

    const resolved = sanitizeInputPath(answer, cwd);
    if (!fs.existsSync(resolved)) {
      console.log(`${ANSI.red}Folder tidak ditemukan:${ANSI.reset} ${resolved}`);
      console.log(`${ANSI.yellow}Pastikan path folder benar lalu coba paste ulang.${ANSI.reset}`);
      continue;
    }

    try {
      const stat = fs.statSync(resolved);
      if (!stat.isDirectory()) {
        console.log(`${ANSI.yellow}Path yang dimasukkan adalah file, menggunakan folder induknya.${ANSI.reset}`);
        return path.dirname(resolved);
      }
    } catch {
      console.log(`${ANSI.red}Tidak dapat mengakses path:${ANSI.reset} ${resolved}`);
      continue;
    }

    const { resolvedPath, unwrappedFrom } = resolveEffectiveProjectRoot(resolved);
    if (unwrappedFrom) {
      console.log(`${ANSI.dim}↳ Folder proyek otomatis diarahkan ke root asli: ${resolvedPath}${ANSI.reset}`);
    }
    return resolvedPath;
  }
}

export async function startInteractiveMenu(): Promise<void> {
  const session = createPromptSession();

  try {
    while (true) {
      printMenuHeader();

      const rawChoice = await session.question(`${ANSI.bold}Pilih nomor [1-6 / 0]: ${ANSI.reset}`);
      if (rawChoice === null) break;
      const choice = rawChoice.trim();

      if (choice === '0' || choice.toLowerCase() === 'q' || choice.toLowerCase() === 'exit') {
        console.log(`${ANSI.dim}Terima kasih telah menggunakan ScrDev.${ANSI.reset}`);
        break;
      }

      if (!['1', '2', '3', '4', '5', '6'].includes(choice)) {
        console.log(`${ANSI.yellow}Pilihan tidak valid. Masukkan angka 1 sampai 6 (atau 0 untuk keluar).${ANSI.reset}`);
        continue;
      }

      const targetPath = await promptForProjectPath(session);
      if (!targetPath) continue;

      if (choice === '6') {
        const portAnswer = await session.question(
          `${ANSI.bold}Port Web Dashboard ${ANSI.dim}(Enter = 4050)${ANSI.reset}${ANSI.bold}: ${ANSI.reset}`
        );
        if (portAnswer === null) break;
        const parsedPort = parseInt(portAnswer.trim(), 10);
        const port = Number.isFinite(parsedPort) && parsedPort > 0 ? parsedPort : 4050;
        session.close();
        console.log('');
        startSecurityServer({ port, defaultPath: targetPath });
        console.log(`${ANSI.dim}Tekan Ctrl+C untuk menghentikan Web Dashboard.${ANSI.reset}`);
        return;
      }

      let copyableMain = '';
      let copyablePrompt: string | null = null;

      if (choice === '4') {
        console.log('');
        const stack = detectProjectStack(targetPath);
        const lines = [
          `=== ScrDev v${SCRDEV_VERSION} — Stack Detection ===`,
          `Project : ${targetPath}`,
          `Stack   : ${formatStackSummary(stack)}`,
          ...(stack.languages.length > 0 ? [`Langs   : ${stack.languages.join(', ')}`] : []),
          ...(stack.productionTarget ? [`Prod    : ${stack.productionTarget}`] : []),
        ];
        console.log(lines.join('\n'));
        copyableMain = lines.join('\n');
      } else {
        console.log('');
        console.log(`${ANSI.cyan}Memindai ${targetPath}...${ANSI.reset}`);
        const report = await runSecurityAudit(targetPath);
        const autoFixText = formatAutoFixPrompt(report);

        if (choice === '1') {
          const termText = formatTerminalReport(report);
          console.log('');
          console.log(termText);
          copyableMain = stripAnsi(termText);
          copyablePrompt = autoFixText;
        } else if (choice === '2') {
          const termText = formatTerminalReport(report);
          console.log('');
          console.log(termText);
          console.log('');
          if (report.overallStatus === 'passed') {
            console.log(`${ANSI.green}${ANSI.bold}[STRICT PASSED] Lolos semua pemeriksaan ketat. Aman untuk deploy!${ANSI.reset}`);
          } else {
            console.log(
              `${ANSI.red}${ANSI.bold}[STRICT BLOCKED] Deploy ditahan: ditemukan ${report.summary.criticals} critical dan ${report.summary.warnings} warning.${ANSI.reset}`
            );
          }
          copyableMain = stripAnsi(termText);
          copyablePrompt = autoFixText;
        } else if (choice === '3') {
          console.log('');
          console.log(`${ANSI.bold}--- Prompt AI Auto-Fix (Tekan 'c' di bawah untuk langsung copy!) ---${ANSI.reset}`);
          console.log('');
          console.log(autoFixText);
          console.log('');
          console.log(`${ANSI.bold}--------------------------------------------------------------------${ANSI.reset}`);
          copyableMain = autoFixText;
        } else if (choice === '5') {
          const defaultOutDir = path.join(targetPath, 'scrdev-reports');
          const outDirAnswer = await session.question(
            `\n${ANSI.bold}Folder tujuan simpan laporan ${ANSI.dim}(Enter = ${defaultOutDir})${ANSI.reset}${ANSI.bold}: ${ANSI.reset}`
          );
          if (outDirAnswer === null) break;
          const outDir = sanitizeInputPath(outDirAnswer, defaultOutDir);
          fs.mkdirSync(outDir, { recursive: true });
          const mdPath = path.join(outDir, 'scrdev-report.md');
          const jsonPath = path.join(outDir, 'scrdev-report.json');
          const mdText = formatMarkdownReport(report);
          fs.writeFileSync(mdPath, mdText, 'utf-8');
          fs.writeFileSync(jsonPath, JSON.stringify(report, null, 2), 'utf-8');

          const termText = formatTerminalReport(report);
          console.log('');
          console.log(termText);
          console.log('');
          console.log(`${ANSI.green}Laporan berhasil disimpan:${ANSI.reset}`);
          console.log(`  Markdown : ${ANSI.cyan}${mdPath}${ANSI.reset}`);
          console.log(`  JSON     : ${ANSI.cyan}${jsonPath}${ANSI.reset}`);
          copyableMain = mdText;
          copyablePrompt = autoFixText;
        }
      }

      // Post-result action loop: press 'c' to copy, 'p' to copy AI Fix Prompt, Enter for menu, 0 to exit
      console.log('');
      let shouldExit = false;
      while (true) {
        const promptHint = copyablePrompt
          ? `${ANSI.cyan}[c]${ANSI.reset} Copy Hasil  |  ${ANSI.cyan}[p]${ANSI.reset} Copy AI Fix Prompt  |  ${ANSI.dim}[Enter] Menu Utama  |  [0] Keluar${ANSI.reset}: `
          : `${ANSI.cyan}[c]${ANSI.reset} Copy ke Clipboard  |  ${ANSI.dim}[Enter] Menu Utama  |  [0] Keluar${ANSI.reset}: `;

        const actionRaw = await session.question(promptHint);
        if (actionRaw === null) {
          shouldExit = true;
          break;
        }
        const action = actionRaw.trim().toLowerCase();

        if (action === 'c' || action === 'copy') {
          const res = copyToClipboard(copyableMain);
          if (res.ok) {
            console.log(`${ANSI.green}✓ Berhasil disalin ke clipboard! Langsung Ctrl+V untuk menempel.${ANSI.reset}`);
          } else {
            console.log(`${ANSI.red}Gagal menyalin ke clipboard:${ANSI.reset} ${res.error || 'unknown error'}`);
          }
          continue;
        }

        if ((action === 'p' || action === 'prompt') && copyablePrompt) {
          const res = copyToClipboard(copyablePrompt);
          if (res.ok) {
            console.log(`${ANSI.green}✓ AI Auto-Fix Prompt berhasil disalin ke clipboard! Langsung Ctrl+V ke AI.${ANSI.reset}`);
          } else {
            console.log(`${ANSI.red}Gagal menyalin ke clipboard:${ANSI.reset} ${res.error || 'unknown error'}`);
          }
          continue;
        }

        if (action === '0' || action === 'q' || action === 'exit') {
          console.log(`${ANSI.dim}Terima kasih telah menggunakan ScrDev.${ANSI.reset}`);
          shouldExit = true;
          break;
        }

        // Enter or anything else -> return to main menu
        break;
      }

      if (shouldExit) break;
    }
  } finally {
    session.close();
  }
}
