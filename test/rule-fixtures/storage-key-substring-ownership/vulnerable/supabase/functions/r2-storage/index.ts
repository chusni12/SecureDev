Deno.serve(async (req) => {
  const key = 'a/u1';
  const user = { id: 'u1' };
  if (key.includes(user.id)) return new Response('ok');
  return new Response('no', { status: 403 });
});