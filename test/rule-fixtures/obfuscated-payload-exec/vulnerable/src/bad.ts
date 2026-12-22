const payload = 'YWxlcnQoMSk=';
export function run() {
  return eval(atob(payload));
}
