import { execSync } from 'node:child_process';
export function runOsTask(binaryArg: string) {
  const full = 'echo ' + binaryArg;
  return execSync(full);
}
