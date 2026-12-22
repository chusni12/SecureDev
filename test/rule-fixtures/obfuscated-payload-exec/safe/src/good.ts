export function decodeHeader(raw: string): string {
  return Buffer.from(raw, 'base64').toString('utf-8');
}
