import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import host from '../src/extension.js';
import { personal, generic } from './fixtures.mjs';

const cli = fileURLToPath(new URL('../src/pre-commit.js', import.meta.url));

function withTemporaryDirectory(run) {
  const dir = mkdtempSync(resolve(tmpdir(), '.entry-'));
  try {
    run(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('real staged entry scans index content and redacts credential-bearing filenames', () => withTemporaryDirectory(dir => {
  const env = { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' };
  const git = (...args) => execFileSync('git', ['-c', 'core.hooksPath=/dev/null', ...args], {
    cwd: dir, env, stdio: ['ignore', 'pipe', 'pipe'],
  });
  const run = from => spawnSync(process.execPath, [cli], { cwd: from ?? dir, env, encoding: 'utf8' });
  const set = (file, data) => writeFileSync(resolve(dir, file), data);
  git('init', '-q', '--template=');
  assert.equal(run().status, 0);
  mkdirSync(resolve(dir, 'nested'));
  set('clean.txt', 'staged clean text');
  set(personal + '.txt', 'credential = "' + personal + '"');
  set('binary.dat', Buffer.from([0, 1, 2]));
  git('add', '--', 'clean.txt', personal + '.txt', 'binary.dat');
  set(personal + '.txt', 'unstaged clean text');
  const blocked = run(resolve(dir, 'nested'));
  assert.equal(blocked.status, 1);
  assert.match(blocked.stdout, /SEC-002/);
  assert.match(blocked.stdout, /SEC-000/);
  assert.match(blocked.stdout, /3 staged files, 1 blocking findings, 1 skipped/);
  assert.equal(blocked.stdout.includes(personal), false);
  assert.equal(blocked.stderr, '');
  git('add', '--', personal + '.txt');
  set('clean.txt', 'unstaged ' + personal);
  assert.equal(run().status, 0);
}));

test('real CLI outside a repository reports a fixed error', () => withTemporaryDirectory(dir => {
  const result = spawnSync(process.execPath, [cli], { cwd: dir, encoding: 'utf8',
    env: { ...process.env, GIT_CEILING_DIRECTORIES: dir } });
  assert.equal(result.status, 2);
  assert.equal(result.stdout, 'SecretsGuard could not read the staged snapshot.\n');
  assert.equal(result.stderr, '');
}));

const dispose = () => ({ dispose() {} });

function mockHost(context, license) {
  const commands = new Map();
  const messages = [];
  const state = { calls: 0, writes: [], diagnostics: [], file: undefined };
  const secrets = new Map();
  const doc = {
    uri: { scheme: 'file' }, fileName: personal + '.js', languageId: 'javascript', version: 1,
    content: 'const password = "' + generic + '";\n' + personal,
    getText() { return this.content; },
    lineAt(index) { return { text: this.content.split('\n')[index] }; },
  };
  const window = {
    activeTextEditor: { document: doc }, createStatusBarItem: () => ({ show() {}, hide() {}, ...dispose() }),
    showInformationMessage: text => messages.push(text),
    showErrorMessage: text => messages.push(text),
    showQuickPick: async () => 'SARIF',
    showSaveDialog: async () => ({ scheme: 'file', path: 'chosen.sarif' }),
    showInputBox: async options => {
      assert.equal(options.password, true);
      return 'fixture-license';
    },
    showTextDocument: file => { state.file = file; },
    onDidChangeActiveTextEditor: dispose,
  };
  const workspace = {
    asRelativePath: (filename, includeWorkspaceFolder) => {
      assert.equal(includeWorkspaceFolder, false);
      return filename.replace(/^\/workspace\//, '');
    },
    fs: { writeFile: (_uri, data) => state.writes.push(data.toString()) },
    registerTextDocumentContentProvider(_scheme, provider) {
      state.provider = provider;
      return dispose();
    },
    openTextDocument: async uri => ({ uri, content: state.provider.provideTextDocumentContent() }),
    onDidChangeTextDocument: dispose,
    onDidCloseTextDocument: dispose,
  };
  const vscode = {
    window, workspace,
    languages: {
      createDiagnosticCollection: () => ({ set: (_uri, entries) => { state.diagnostics = entries; }, delete() {}, ...dispose() }),
      setTextDocumentLanguage: async (file, languageId) => ({ ...file, languageId }),
    },
    Uri: { parse: value => value, file: value => value },
    env: { openExternal: () => assert.fail('unexpected external call') },
    commands: { registerCommand: (key, fn) => { commands.set(key, fn); return dispose(); } },
    EventEmitter: class { fire() {} dispose() {} },
    Range: class { constructor(...args) { this.args = args; } },
    Diagnostic: class { constructor(range, message, severity) { Object.assign(this, { range, message, severity }); } },
    DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2 },
    StatusBarAlignment: { Left: 0 },
  };
  const extensionContext = { subscriptions: [], secrets: {
    get: async key => secrets.get(key), store: async (key, value) => secrets.set(key, value),
    delete: async key => secrets.delete(key),
  } };
  host.activate(extensionContext, vscode, license);
  context.after(() => extensionContext.subscriptions.forEach(item => item.dispose()));
  return { doc, window, messages, secrets, state, commands, call: id => commands.get('secretsguard.' + id)() };
}

test('extension activation registers every manifest command and free diagnostics need no license', async context => {
  const noNetwork = { configured: () => false, validate: () => assert.fail('unexpected validation') };
  const app = mockHost(context, noNetwork);
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url)));
  assert.deepEqual([...app.commands.keys()].sort(), pkg.contributes.commands.map(c => c.command).sort());
  await app.call('scanActive');
  assert.deepEqual(app.state.diagnostics.map(item => item.code), ['SEC-009', 'SEC-002']);
  assert.deepEqual(app.state.diagnostics[1].range.args, [1, 0, 1, personal.length]);
  for (const literal of [personal, generic]) assert.equal(JSON.stringify(app.state.diagnostics).includes(literal), false);
});

test('extension diagnoses only the workspace-root gitignore', async context => {
  const app = mockHost(context, { configured: () => false });
  app.doc.content = 'dist/';
  app.doc.languageId = 'ignore';
  app.doc.fileName = '/workspace/packages/web/.gitignore';
  await app.call('scanActive');
  assert.deepEqual(app.state.diagnostics, []);
  app.doc.fileName = '/workspace/.gitignore';
  await app.call('scanActive');
  assert.deepEqual(app.state.diagnostics.map(item => item.code), ['SEC-014']);
});

test('unconfigured host denies export, activation and checkout', async context => {
  const app = mockHost(context, { configured: () => false, validate: () => assert.fail('unexpected validation') });
  for (const name of ['exportReport','previewFixDiff','enterLicense','getPro']) await app.call(name);
  assert.equal(app.state.writes.length, 0);
  assert.equal(app.state.file, undefined);
  assert.equal(app.secrets.size, 0);
  assert.equal(app.messages.length, 4);
});

test('Pro commands validate only the stored license and export redacted content', async context => {
  let requests = 0;
  const app = mockHost(context, { configured: () => true, validate: async key => {
    assert.equal(key, 'fixture-license');
    requests++;
    return { valid: true, tier: 'pro', reason: 'granted', expiresAt: null };
  } });
  await app.call('enterLicense');
  await app.call('previewFixDiff');
  await app.call('exportReport');
  assert.equal(requests, 3);
  assert.equal(app.state.file.languageId, 'diff');
  assert.match(app.state.file.content, /\[REDACTED\]/);
  assert.equal(JSON.parse(app.state.writes[0]).version, '2.1.0');
  assert.ok([app.state.file.content, app.state.writes[0]].every(text => !text.includes(personal) && !text.includes(generic)));
  await app.call('clearLicense');
  await app.call('exportReport');
  assert.equal(app.secrets.size, 0);
  assert.equal(app.state.writes.length, 1);
});

test('clearing a license during validation prevents a stale key write', async context => {
  let unlock;
  let firstAction;
  const started = new Promise(resolve => { firstAction = resolve; });
  const app = mockHost(context, { configured: () => true, validate: () => {
    firstAction();
    return new Promise(resolve => { unlock = resolve; });
  } });
  const save = app.call('enterLicense');
  await started;
  await app.call('clearLicense');
  unlock({ valid: true, tier: 'pro', reason: 'granted', expiresAt: null });
  await save;
  assert.equal(app.secrets.size, 0);
});
