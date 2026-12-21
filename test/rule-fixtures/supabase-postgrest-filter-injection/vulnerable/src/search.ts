export async function searchItems(supabase: any, rawTerm: string) {
  return supabase
    .from('items')
    .select('id, title')
    .or(`title.ilike.%${rawTerm}%,description.ilike.%${rawTerm}%`);
}
