import { execFile } from 'node:child_process';

export function convert(name: string) {
  return execFile('convert', ['--', name]);
}
