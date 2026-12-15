'use strict';

const { audit, findingMessage } = require('./core/auditor');
const { planFixes, toSarif, toCsv, toMarkdown } = require('./core/pro-features');
const { PolarLicenseClient, checkFeatureAccess } = require('./core/license');

const PREFIX = 'secretsguard.';
const LICENSE_KEY = 'secretsguard.polarLicense';
const PREVIEW_SCHEME = 'secretsguard-preview';
const FORMATS = Object.freeze({
  SARIF: { write: toSarif, ext: 'sarif' },
  CSV: { write: toCsv, ext: 'csv' },
  Markdown: { write: toMarkdown, ext: 'md' },
});

function activate(context, vscode = require('vscode'), license = new PolarLicenseClient()) {
  const diagnostics = vscode.languages.createDiagnosticCollection('SecretsGuard');
  const status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 20);
  const changePreview = new vscode.EventEmitter();
  const previewUri = vscode.Uri.parse(PREVIEW_SCHEME + ':/SecretsGuard-redacted.diff');
  let preview = '';
  let timer;
  let credentialOps = Promise.resolve();
  let licenseEpoch = 0;

  const active = () => {
    const doc = vscode.window.activeTextEditor?.document;
    return doc && doc.uri.scheme !== PREVIEW_SCHEME && !doc.isClosed ? doc : undefined;
  };
  const scanDoc = doc => audit(doc.getText(), {
    filename: vscode.workspace.asRelativePath?.(doc.fileName, false) ?? doc.fileName,
    languageId: doc.languageId,
  });
  const show = message => vscode.window.showInformationMessage(message);
  const listen = disposable => context.subscriptions.push(disposable);
  const command = (id, handler) => listen(vscode.commands.registerCommand(PREFIX + id, async () => {
    try {
      await handler();
    } catch {
      vscode.window.showErrorMessage('SecretsGuard could not finish the action.');
    }
  }));

  function inspect(doc) {
    const report = scanDoc(doc);
    const severity = {
      critical: vscode.DiagnosticSeverity.Error, high: vscode.DiagnosticSeverity.Warning,
      medium: vscode.DiagnosticSeverity.Information, info: vscode.DiagnosticSeverity.Information,
    };
    diagnostics.set(doc.uri, report.findings.map(item => {
      const index = item.line - 1;
      const lineLength = doc.lineAt(index).text.length;
      const range = new vscode.Range(index, Math.min(item.column - 1, lineLength), index,
        Math.min(item.endColumn - 1, lineLength));
      const diagnostic = new vscode.Diagnostic(range, findingMessage(item), severity[item.severity]);
      diagnostic.source = 'SecretsGuard';
      diagnostic.code = item.id;
      return diagnostic;
    }));
    status.text = report.score === null ? '$(shield) Scan skipped' : `$(shield) ${report.score}/100 (${report.grade})`;
    status.tooltip = `SecretsGuard · ${report.findings.length} findings in the active editor`;
    status.show();
    return report;
  }

  function schedule() {
    clearTimeout(timer);
    const doc = active();
    if (!doc) return status.hide();
    const version = doc.version;
    timer = setTimeout(() => {
      if (active() !== doc || doc.version !== version) return;
      try {
        inspect(doc);
      } catch {
        diagnostics.delete(doc.uri);
        status.text = '$(shield) Scan unavailable';
        status.show();
      }
    }, 150);
  }

  function updateCredential(update) {
    const operation = credentialOps.then(update);
    credentialOps = operation.catch(() => {});
    return operation;
  }

  async function requirePro(feature) {
    if (!license.configured()) {
      show('SecretsGuard Pro is unavailable in this build. Offline scanning is available.');
      return false;
    }
    const epoch = licenseEpoch;
    await credentialOps;
    const key = await context.secrets.get(LICENSE_KEY);
    const grant = key ? await license.validate(key) : undefined;
    if (epoch !== licenseEpoch || !checkFeatureAccess(feature, grant).allowed) {
      show('SecretsGuard Pro needs a license with an active Polar entitlement.');
      return false;
    }
    return true;
  }

  status.command = PREFIX + 'scanActive';
  listen(diagnostics);
  listen(status);
  listen(changePreview);
  listen({ dispose: () => clearTimeout(timer) });
  listen(vscode.workspace.registerTextDocumentContentProvider(PREVIEW_SCHEME, {
    onDidChange: changePreview.event,
    provideTextDocumentContent: () => preview,
  }));
  listen(vscode.window.onDidChangeActiveTextEditor(schedule));
  listen(vscode.workspace.onDidChangeTextDocument(event => {
    if (!event.contentChanges.length) return;
    diagnostics.delete(event.document.uri);
    if (event.document === active()) {
      status.text = '$(shield) Scanning';
      schedule();
    }
  }));
  listen(vscode.workspace.onDidCloseTextDocument(doc => diagnostics.delete(doc.uri)));

  command('scanActive', () => {
    const doc = active();
    if (!doc) return show('Open a source file to scan.');
    clearTimeout(timer);
    const report = inspect(doc);
    return show(report.score === null ? findingMessage(report.findings[0]) :
      `SecretsGuard ${report.score}/100 (${report.grade}) · ${report.findings.length} findings`);
  });
  command('enterLicense', async () => {
    if (!license.configured()) return show('SecretsGuard Pro is unavailable in this build.');
    const key = await vscode.window.showInputBox({ prompt: 'Enter a SecretsGuard Pro license key',
      password: true, ignoreFocusOut: true });
    if (!key?.trim()) return;
    const epoch = ++licenseEpoch;
    const grant = await license.validate(key);
    if (epoch !== licenseEpoch) return;
    if (!grant.valid) return show('Polar could not confirm an active SecretsGuard Pro license.');
    await updateCredential(async () => {
      if (epoch === licenseEpoch) await context.secrets.store(LICENSE_KEY, key.trim());
    });
    if (epoch === licenseEpoch) show('SecretsGuard Pro license saved.');
  });
  command('clearLicense', async () => {
    licenseEpoch++;
    await updateCredential(() => context.secrets.delete(LICENSE_KEY));
    show('Saved SecretsGuard license cleared.');
  });
  command('getPro', () => {
    if (!license.configured() || !license.checkoutUrl) return show('SecretsGuard Pro checkout is unavailable in this build.');
    return vscode.env.openExternal(vscode.Uri.parse(license.checkoutUrl));
  });
  command('previewFixDiff', async () => {
    const doc = active();
    if (!doc) return show('Open a source file to preview fixes.');
    if (!await requirePro('previewFixDiff') || active() !== doc) return;
    const { diff } = planFixes(scanDoc(doc).findings);
    if (!diff) return show('No credential replacements to preview.');
    preview = diff;
    changePreview.fire(previewUri);
    const document = await vscode.workspace.openTextDocument(previewUri);
    const diffDocument = await vscode.languages.setTextDocumentLanguage(document, 'diff');
    await vscode.window.showTextDocument(diffDocument, { preview: true });
  });
  command('exportReport', async () => {
    const doc = active();
    if (!doc) return show('Open a source file to export findings.');
    if (!await requirePro('exportReport') || active() !== doc) return;
    const format = await vscode.window.showQuickPick(Object.keys(FORMATS), { placeHolder: 'Report format' });
    if (!Object.hasOwn(FORMATS, format) || active() !== doc) return;
    const { write, ext } = FORMATS[format];
    const report = write(scanDoc(doc).findings);
    const destination = await vscode.window.showSaveDialog({
      defaultUri: vscode.Uri.file(`secretsguard-report.${ext}`), filters: { 'SecretsGuard reports': [ext] },
    });
    if (destination) await vscode.workspace.fs.writeFile(destination, Buffer.from(report));
  });
  schedule();
}

module.exports = { activate };
