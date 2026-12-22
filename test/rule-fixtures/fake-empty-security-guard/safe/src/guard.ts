export function verifyAdminToken(token: string, expected: string): boolean {
  if (!token || token.length !== expected.length) return false;
  return token === expected;
}
