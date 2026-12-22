import path from 'node:path';
import { detectProjectStack, runSecurityAudit } from './scanner.js';
import {
  buildDeepAuditPromptPlan,
  clampBatchSize,
  normalizeAiProfile,
  parseTokenBudget,
  writeDeepAuditPromptFiles,
} from './deep-audit.js';
import type { SecurityPillarId } from './types.js';
import { SCRDEV_VERSION, normalizePillarId } from './utils.js';

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

type TransportMode = 'ndjson' | 'content-length';

function sendJsonRpc(message: Record<string, unknown>, mode: TransportMode): void {
  const json = JSON.stringify(message);
  if (mode === 'content-length') {
    const byteLen = Buffer.byteLength(json, 'utf-8');
    process.stdout.write(`Content-Length: ${byteLen}\r\n\r\n${json}`);
  } else {
    process.stdout.write(`${json}\n`);
  }
}

async function handleRequest(req: JsonRpcRequest, mode: TransportMode): Promise<void> {
  const method = req.method;
  const id = req.id;

  if (id === undefined || id === null) return;

  if (method === 'initialize') {
    sendJsonRpc(
      {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: '2024-11-05',
          capabilities: {
            tools: {},
          },
          serverInfo: {
            name: 'scrdev',
            version: SCRDEV_VERSION,
          },
        },
      },
      mode
    );
    return;
  }

  if (method === 'ping') {
    sendJsonRpc({ jsonrpc: '2.0', id, result: {} }, mode);
    return;
  }

  if (method === 'tools/list') {
    sendJsonRpc(
      {
        jsonrpc: '2.0',
        id,
        result: {
          tools: [
            {
              name: 'scrdev_scan',
              description:
                'Memindai keamanan proyek secara menyeluruh & auto-detect stack: Supabase/PostgreSQL RLS, MongoDB NoSQLi, Cloudflare (Wrangler/D1/KV/R2), Firebase Rules, Prisma/Drizzle/SQL, Redis/Upstash, AWS/Docker, Universal Secrets & Web/Auth SAST, CVE dependencies, dan Git/Build integrity.',
              inputSchema: {
                type: 'object',
                properties: {
                  projectPath: {
                    type: 'string',
                    description: 'Path absolut direktori proyek target yang akan dipindai.',
                  },
                  pillar: {
                    type: 'string',
                    description:
                      'Opsional: filter pilar tertentu (database-security, api-secrets, vulnerable-dependencies, build-integrity). Alias database-rls tetap didukung.',
                  },
                  skipDeps: {
                    type: 'boolean',
                    description: 'Opsional: lewati audit CVE dependensi.',
                  },
                  skipGitFetch: {
                    type: 'boolean',
                    description: 'Opsional: lewati git fetch origin saat mengecek status sync.',
                  },
                },
                required: ['projectPath'],
              },
            },
            {
              name: 'scrdev_autofix_prompt',
              description:
                'Memindai proyek target dengan ScrDev lalu menghasilkan prompt Auto-Fix & Deep-Audit AI (termasuk batasan CLI read-only, batching hotspot per ruang kode /5../50, budget token 100k/200k, dan Playbook Pengujian 2 Sisi).',
              inputSchema: {
                type: 'object',
                properties: {
                  projectPath: {
                    type: 'string',
                    description: 'Path absolut direktori proyek target.',
                  },
                  aiProfile: {
                    type: 'string',
                    description: 'Opsional: profil kemampuan model AI ("full" | "limited" | "minimal").',
                  },
                  batchSize: {
                    type: 'number',
                    description: 'Opsional: maks jumlah file hotspot per batch (5-50, default 10).',
                  },
                  tokenBudget: {
                    type: 'string',
                    description: 'Opsional: target budget konteks token AI per part (misal "100k" atau "200k", default "100k").',
                  },
                  savePrompts: {
                    type: 'boolean',
                    description: 'Opsional: simpan semua part multi-batch ke <project>/scrdev-prompts/*.md.',
                  },
                },
                required: ['projectPath'],
              },
            },
            {
              name: 'scrdev_detect_stack',
              description:
                'Mendeteksi secara cepat database, ORM, cloud platform, framework, dan package manager yang dipakai proyek target.',
              inputSchema: {
                type: 'object',
                properties: {
                  projectPath: {
                    type: 'string',
                    description: 'Path absolut direktori proyek target.',
                  },
                },
                required: ['projectPath'],
              },
            },
          ],
        },
      },
      mode
    );
    return;
  }

  if (method === 'tools/call') {
    const params = req.params || {};
    const toolName = String(params.name || '');
    const toolArgs = (params.arguments as Record<string, unknown> | undefined) || {};
    const projectPath = String(toolArgs.projectPath || process.cwd());

    try {
      if (toolName === 'scrdev_scan') {
        const rawPillar = typeof toolArgs.pillar === 'string' ? toolArgs.pillar : '';
        const pillars = rawPillar
          .split(',')
          .map((s) => normalizePillarId(s))
          .filter((s): s is SecurityPillarId => s !== null);

        const report = await runSecurityAudit(projectPath, {
          pillars: pillars.length > 0 ? pillars : undefined,
          skipDeps: Boolean(toolArgs.skipDeps),
          skipGitFetch: Boolean(toolArgs.skipGitFetch),
        });

        sendJsonRpc(
          {
            jsonrpc: '2.0',
            id,
            result: {
              content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
            },
          },
          mode
        );
        return;
      }

      if (toolName === 'scrdev_autofix_prompt') {
        const report = await runSecurityAudit(projectPath);
        const aiProfile = typeof toolArgs.aiProfile === 'string' ? normalizeAiProfile(toolArgs.aiProfile) : undefined;
        const batchSize =
          typeof toolArgs.batchSize === 'number' ? clampBatchSize(toolArgs.batchSize) : undefined;
        const tokenBudget =
          typeof toolArgs.tokenBudget === 'string' || typeof toolArgs.tokenBudget === 'number'
            ? parseTokenBudget(toolArgs.tokenBudget)
            : undefined;
        const plan = buildDeepAuditPromptPlan(report, {
          aiProfile,
          batchSize,
          tokenBudget,
          promptsDirRel: 'scrdev-prompts',
        });

        let note = '';
        if (plan.parts.length > 1 || Boolean(toolArgs.savePrompts)) {
          const outDir = path.join(report.projectPath, 'scrdev-prompts');
          writeDeepAuditPromptFiles(plan, outDir);
          note = `\n\n[ScrDev Info] Seluruh ${plan.parts.length} file part telah ditulis ke ${outDir} (INDEX.md, part-1.md s/d part-${plan.parts.length}.md).`;
        }

        sendJsonRpc(
          {
            jsonrpc: '2.0',
            id,
            result: {
              content: [{ type: 'text', text: plan.parts[0].promptText + note }],
            },
          },
          mode
        );
        return;
      }

      if (toolName === 'scrdev_detect_stack') {
        const stack = detectProjectStack(path.resolve(projectPath));
        sendJsonRpc(
          {
            jsonrpc: '2.0',
            id,
            result: {
              content: [{ type: 'text', text: JSON.stringify(stack, null, 2) }],
            },
          },
          mode
        );
        return;
      }

      sendJsonRpc(
        {
          jsonrpc: '2.0',
          id,
          error: {
            code: -32601,
            message: `Tool tidak dikenal: ${toolName}`,
          },
        },
        mode
      );
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      sendJsonRpc(
        {
          jsonrpc: '2.0',
          id,
          result: {
            isError: true,
            content: [{ type: 'text', text: message }],
          },
        },
        mode
      );
    }
    return;
  }

  sendJsonRpc(
    {
      jsonrpc: '2.0',
      id,
      error: {
        code: -32601,
        message: `Method tidak didukung: ${String(method)}`,
      },
    },
    mode
  );
}

export function startMcpStdioServer(): void {
  let buffer = Buffer.alloc(0);

  const processBuffer = async () => {
    while (buffer.length > 0) {
      const asAscii = buffer.toString('utf-8', 0, Math.min(buffer.length, 64));
      if (/^Content-Length:\s*\d+/i.test(asAscii)) {
        const headerEnd = buffer.indexOf('\r\n\r\n');
        const altEnd = buffer.indexOf('\n\n');
        const sepIdx = headerEnd !== -1 ? headerEnd : altEnd;
        const sepLen = headerEnd !== -1 ? 4 : 2;
        if (sepIdx === -1) return;

        const headerText = buffer.slice(0, sepIdx).toString('utf-8');
        const lenMatch = headerText.match(/Content-Length:\s*(\d+)/i);
        if (!lenMatch) {
          buffer = buffer.slice(sepIdx + sepLen);
          continue;
        }
        const contentLen = parseInt(lenMatch[1], 10);
        const totalNeed = sepIdx + sepLen + contentLen;
        if (buffer.length < totalNeed) return;

        const body = buffer.slice(sepIdx + sepLen, totalNeed).toString('utf-8');
        buffer = buffer.slice(totalNeed);

        try {
          const parsed = JSON.parse(body) as JsonRpcRequest;
          await handleRequest(parsed, 'content-length');
        } catch (err: unknown) {
          sendJsonRpc(
            {
              jsonrpc: '2.0',
              id: null,
              error: { code: -32700, message: `Parse error: ${String(err)}` },
            },
            'content-length'
          );
        }
      } else {
        const newlineIdx = buffer.indexOf('\n');
        if (newlineIdx === -1) return;

        const line = buffer.slice(0, newlineIdx).toString('utf-8').trim();
        buffer = buffer.slice(newlineIdx + 1);
        if (!line) continue;

        try {
          const parsed = JSON.parse(line) as JsonRpcRequest;
          await handleRequest(parsed, 'ndjson');
        } catch (err: unknown) {
          sendJsonRpc(
            {
              jsonrpc: '2.0',
              id: null,
              error: { code: -32700, message: `Parse error: ${String(err)}` },
            },
            'ndjson'
          );
        }
      }
    }
  };

  let chain = Promise.resolve();
  process.stdin.on('data', (chunk: Buffer) => {
    buffer = Buffer.concat([buffer, chunk]);
    chain = chain.then(() => processBuffer());
  });
}
