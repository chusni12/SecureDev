import { runSecurityAudit } from './scanner.js';
import { formatAutoFixPrompt } from './formatters.js';
import type { SecurityPillarId } from './types.js';

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

const VALID_PILLARS = new Set<SecurityPillarId>([
  'database-rls',
  'api-secrets',
  'vulnerable-dependencies',
  'build-integrity',
]);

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

  // Notifications have no id
  if (id === undefined || id === null) {
    return;
  }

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
            name: 'artasec',
            version: '1.0.0',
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
              name: 'artasec_scan',
              description:
                'Memindai keamanan proyek secara lokal: Supabase RLS/SQL migrasi, secrets & JWT, dependensi CVE, integritas build & sinkronisasi Git.',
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
                      'Opsional: filter pilar tertentu (database-rls, api-secrets, vulnerable-dependencies, build-integrity).',
                  },
                  skipDeps: {
                    type: 'boolean',
                    description: 'Opsional: lewati pemeriksaan npm audit.',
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
              name: 'artasec_autofix_prompt',
              description:
                'Memindai proyek target lalu menghasilkan ringkasan prompt siap-pakai berisi seluruh temuan critical dan warning beserta rekomendasinya.',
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
      if (toolName === 'artasec_scan') {
        const rawPillar = typeof toolArgs.pillar === 'string' ? toolArgs.pillar : '';
        const pillars = rawPillar
          .split(',')
          .map((s) => s.trim() as SecurityPillarId)
          .filter((s) => VALID_PILLARS.has(s));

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
              content: [
                {
                  type: 'text',
                  text: JSON.stringify(report, null, 2),
                },
              ],
            },
          },
          mode
        );
        return;
      }

      if (toolName === 'artasec_autofix_prompt') {
        const report = await runSecurityAudit(projectPath);
        const promptText = formatAutoFixPrompt(report);
        sendJsonRpc(
          {
            jsonrpc: '2.0',
            id,
            result: {
              content: [
                {
                  type: 'text',
                  text: promptText,
                },
              ],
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
