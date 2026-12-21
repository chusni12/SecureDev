export async function check(sb: any, tok: string) {
  const { data } = await sb.auth.getClaims(tok);
  if (!data?.claims?.sub || data.claims.role !== 'authenticated') throw new Error('401');
  return data.claims;
}