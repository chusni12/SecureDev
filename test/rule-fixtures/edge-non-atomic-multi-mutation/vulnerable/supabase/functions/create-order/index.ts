export async function run(sb: any) {
  await sb.from('user_items').update({ used: true }).eq('id', '1');
  await sb.from('event_coupon_pool').update({ claimed: true }).eq('id', '2');
  await sb.from('orders').insert({ id: 'o1' });
}