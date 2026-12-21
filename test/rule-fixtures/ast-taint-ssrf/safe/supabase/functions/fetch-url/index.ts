const ALLOWED_HOSTS = new Set(['cdn.example.com']);
Deno.serve(async (req) => {
  const { target } = await req.json();
  const u = new URL(target);
  if (!ALLOWED_HOSTS.has(u.hostname)) return new Response('403', { status: 403 });
  return fetch(u.toString(), { redirect: 'manual' });
});