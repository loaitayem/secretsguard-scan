#!/usr/bin/env node
'use strict';

const { spawnSync } = require('node:child_process');
const { MAX_BYTES } = require('./core/scanner');
const { audit, findingMessage } = require('./core/auditor');

function git(args, maxBuffer = 4 * MAX_BYTES) {
  const result = spawnSync('git', ['-c', 'core.fsmonitor=false', ...args], {
    env: { ...process.env, GIT_NO_LAZY_FETCH: '1', GIT_ALLOW_PROTOCOL: '', GIT_OPTIONAL_LOCKS: '0',
      GIT_TERMINAL_PROMPT: '0', GIT_TRACE: '0', GIT_TRACE2: '0', GIT_TRACE2_EVENT: '0', GIT_TRACE2_PERF: '0' },
    timeout: 10000, maxBuffer, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
  });
  if (result.status !== 0) throw new Error('Local Git read failed');
  return result.stdout;
}

function run(staged = git, output = console.log) {
  try {
    const list = staged(['diff', '--cached', '--raw', '-z', '--no-abbrev', '--no-renames', '--no-relative',
      '--no-ext-diff', '--no-textconv', '--diff-filter=ACMRT', '--']).toString('utf8');
    if (!list) {
      output('SecretsGuard: no staged files to scan.');
      return 0;
    }
    const records = list.split('\0');
    if (records.pop() !== '' || records.length % 2 !== 0) throw new Error('Invalid staged records');
    let blocked = 0;
    let skipped = 0;
    let files = 0;
    for (let index = 0; index < records.length; index += 2) {
      const metadata = /^:[0-7]{6} ([0-7]{6}) [a-f\d]{40,64} ([a-f\d]{40,64}) [ACMRT]$/.exec(records[index]);
      const filename = records[index + 1];
      if (!metadata || !filename) throw new Error('Invalid staged file');
      const [, mode, blob] = metadata;
      if (mode === '160000') continue;
      files++;
      const size = Number(staged(['cat-file', '-s', blob], 128).toString('ascii').trim());
      if (!Number.isSafeInteger(size) || size < 0) throw new Error('Invalid blob size');
      if (size > MAX_BYTES) {
        skipped++;
        output(`Staged file ${files} · SEC-000 · Input exceeds the 1 MiB scan limit.`);
        if (!/(?:^|[\\/])\.gitignore$/i.test(filename)) {
          for (const item of audit('', { filename }).findings) {
            output(`Staged file ${files} · ${item.line}:${item.column} · ${item.id} · ${findingMessage(item)}`);
            if (item.severity !== 'info') blocked++;
          }
        }
        continue;
      }
      const bytes = staged(['cat-file', 'blob', blob], MAX_BYTES + 4096);
      if (bytes.length !== size) throw new Error('Git blob size changed');
      const { findings } = audit(bytes, { filename });
      for (const item of findings) {
        output(`Staged file ${files} · ${item.line}:${item.column} · ${item.id} · ${findingMessage(item)}`);
        if (item.id === 'SEC-000') skipped++;
        else if (item.severity !== 'info') blocked++;
      }
    }
    output(`SecretsGuard: ${files} staged files, ${blocked} blocking findings, ${skipped} skipped.`);
    return blocked ? 1 : 0;
  } catch {
    output('SecretsGuard could not read the staged snapshot.');
    return 2;
  }
}

if (require.main === module) process.exitCode = run();
module.exports = { run };
