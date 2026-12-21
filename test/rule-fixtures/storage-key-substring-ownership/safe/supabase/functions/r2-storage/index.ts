Deno.serve(async (req) => {
  const key = 'u1/file.png';
  const user = { id: 'u1' };
  if (key.startsWith(`${user.id}/`)) return new Response('ok');
  return new Response('no', { status: 403 });
});