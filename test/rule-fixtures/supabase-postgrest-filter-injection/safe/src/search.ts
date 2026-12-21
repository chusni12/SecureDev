export async function searchItems(supabase: any, rawTerm: string) {
  const safeTerm = encodeURIComponent(rawTerm.replace(/[.,():"]/g, ''));
  return supabase
    .from('items')
    .select('id, title')
    .ilike('title', `%${safeTerm}%`)
    .limit(20);
}
