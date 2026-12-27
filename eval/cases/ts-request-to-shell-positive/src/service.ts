import { exec } from 'node:child_process';

export function convert(name: string) {
  const command = ['convert', name].join(' ');
  return exec(command);
}
