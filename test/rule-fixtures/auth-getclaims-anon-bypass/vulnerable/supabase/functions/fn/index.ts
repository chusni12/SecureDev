export async function check(sb: any, tok: string) {
  const { data } = await sb.auth.getClaims(tok);
  if (!data?.claims) throw new Error('401');
  return data.claims;
}