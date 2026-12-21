import { z } from 'npm:zod@3';
const Schema = z.object({ userId: z.string().uuid() });
Deno.serve(async (req) => {
  const parsed = Schema.safeParse(await req.json());
  if (!parsed.success) return new Response(JSON.stringify({ error: 'bad' }), { status: 400 });
  await db.from('user_roles').insert({ user_id: parsed.data.userId, role: 'artist' });
  await db.from('audit_logs').insert({ action: 'approve_artist', target_id: parsed.data.userId });
  return new Response(JSON.stringify({ ok: true }), { status: 200 });
});