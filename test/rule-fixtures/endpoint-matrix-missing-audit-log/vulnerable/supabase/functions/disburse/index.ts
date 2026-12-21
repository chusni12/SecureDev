Deno.serve(async (req) => {
  const { id } = await req.json();
  if (typeof id !== 'string') return new Response('400', { status: 400 });
  await db.from('withdrawals').update({ status: 'done' }).eq('id', id);
  return new Response('ok');
});