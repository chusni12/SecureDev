export async function run(sb: any) {
  await sb.rpc('create_order_atomic', { p_item_id: '1' });
}