import { audit, findingMessage, MAX_BYTES, planFixes, RULES, toCsv, toMarkdown, toSarif } from './secretsguard-engine.js';
import { presets } from './presets.js';

const $ = id => document.getElementById(id);
const source = $('source');
const preset = $('preset');
const presetFile = $('preset-file');
const localFile = $('local-file');
const list = $('findings');
const formats = [
  ['sarif', 'sarif', 'application/sarif+json', toSarif],
  ['csv', 'csv', 'text/csv', toCsv],
  ['markdown', 'md', 'text/markdown', toMarkdown],
];
const rowLimit = 250;
const previewLimit = 60;
let filename = '';
let findings = [];
let revision = 0;
let timer;

function option(value, text) {
  const item = document.createElement('option');
  item.value = value;
  item.textContent = text;
  return item;
}

function renderRows() {
  const severity = $('severity').value;
  const rule = $('rule').value;
  const query = $('search').value.trim().toLowerCase();
  const fragment = document.createDocumentFragment();
  let count = 0;
  for (const item of findings) {
    if (severity && item.severity !== severity || rule && item.id !== rule) continue;
    const text = findingMessage(item);
    const cells = [item.id, item.severity, item.line + ':' + item.column, text];
    if (query && !cells.join(' ').toLowerCase().includes(query)) continue;
    count++;
    if (count > rowLimit) continue;
    const row = document.createElement('tr');
    row.dataset.rule = item.id;
    for (const [i, value] of cells.entries()) {
      const cell = document.createElement('td');
      if (i === 1) cell.dataset.severity = item.severity;
      cell.textContent = value;
      row.append(cell);
    }
    fragment.append(row);
  }
  list.replaceChildren(fragment);
  $('filter-status').textContent = count > rowLimit ? 'Showing first ' + rowLimit + ' of ' + count + ' matches. Exports include all findings.'
    : count ? 'Showing ' + count + ' of ' + findings.length + ' findings.'
      : findings.length ? 'No findings match these filters.' : '';
}

function render(result, status) {
  findings = result?.findings ?? [];
  const grade = $('grade');
  const meter = $('meter');
  const score = result?.score ?? null;
  grade.textContent = result?.grade ?? '—';
  grade.dataset.grade = result?.grade ?? '';
  meter.hidden = score === null;
  meter.value = score ?? 0;
  $('score').textContent = score ?? '—';
  $('count').textContent = findings.length;
  $('scan-status').textContent = status ??
    (score === null ? findingMessage(findings[0]) : findings.length ? 'Local scan complete.' : 'No findings for this input.');
  const fixable = findings.filter(({ id }) => id !== 'SEC-000' && id !== 'SEC-014');
  const { diff } = planFixes(fixable.slice(0, previewLimit));
  $('diff').textContent = diff ? diff + (fixable.length > previewLimit ? '\nPreview limited to the first ' + previewLimit + ' suggestions.' : '')
    : 'No credential replacements to preview.';
  for (const [id] of formats) $(id).disabled = !result;
  renderRows();
}

function resetFilters() {
  for (const id of ['severity', 'rule', 'search']) $(id).value = '';
}

function scan() {
  const text = source.value;
  const result = audit(text, { filename });
  if (text.trim() || result.findings.length) render(result);
  else render(null, 'Enter text or open a local file to scan.');
}

function nextRevision() {
  clearTimeout(timer);
  return ++revision;
}

function loadSample() {
  const sample = presets.find(item => item.id === preset.value);
  if (!sample) {
    $('preset-file-row').hidden = true;
    return;
  }
  const files = sample.files.map((file, i) => option(i, file.name));
  presetFile.replaceChildren(...files);
  $('preset-file-row').hidden = files.length < 2;
  loadSampleFile();
}

function loadSampleFile() {
  nextRevision();
  const sample = presets.find(item => item.id === preset.value);
  const file = sample.files[Number(presetFile.value)];
  filename = file.name;
  $('file-status').textContent = file.name + ' · synthetic';
  source.value = file.text;
  resetFilters();
  scan();
}

function openFiles(files) {
  if (files.length !== 1 || files[0].size > MAX_BYTES) {
    $('file-status').textContent = 'Choose one file up to 1 MiB.';
    return;
  }
  const file = files[0];
  const loading = nextRevision();
  render(null, 'Reading file locally…');
  const reader = new FileReader();
  reader.addEventListener('load', () => {
    if (loading !== revision) return;
    preset.value = '';
    $('preset-file-row').hidden = true;
    filename = file.name;
    resetFilters();
    $('file-status').textContent = 'Opened locally';
    const bytes = new Uint8Array(reader.result);
    try {
      if (bytes.includes(0)) throw new TypeError('Binary input');
      source.value = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    } catch {
      source.value = '';
      render(audit(bytes, { filename }));
      return;
    }
    // Empty .env and .gitignore files can still have a filename finding.
    render(audit(source.value, { filename }));
  });
  reader.addEventListener('error', () => {
    if (loading !== revision) return;
    $('file-status').textContent = 'This file could not be read.';
    scan();
  });
  reader.readAsArrayBuffer(file);
}

for (const sample of presets) preset.append(option(sample.id, sample.label));
preset.append(option('', 'Custom input'));
for (const rule of Object.values(RULES)) $('rule').append(option(rule.id, rule.id + ' · ' + rule.message));
preset.addEventListener('change', loadSample);
presetFile.addEventListener('change', loadSampleFile);
for (const id of ['severity', 'rule']) $(id).addEventListener('change', renderRows);
$('search').addEventListener('input', renderRows);
source.addEventListener('input', () => {
  nextRevision();
  preset.value = '';
  $('preset-file-row').hidden = true;
  $('file-status').textContent = 'Edited locally';
  render(null, 'Scanning…');
  timer = setTimeout(scan, 120);
});
$('open-file').addEventListener('click', () => localFile.click());
localFile.addEventListener('change', () => {
  if (localFile.files.length) openFiles(localFile.files);
  localFile.value = '';
});
source.addEventListener('dragover', event => {
  if (!event.dataTransfer.types.includes('Files')) return;
  event.preventDefault();
  source.classList.add('dragging');
});
source.addEventListener('dragleave', () => source.classList.remove('dragging'));
source.addEventListener('drop', event => {
  if (!event.dataTransfer.files.length) return;
  event.preventDefault();
  source.classList.remove('dragging');
  openFiles(event.dataTransfer.files);
});

for (const [id, ext, mime, exportReport] of formats) $(id).addEventListener('click', () => {
  const url = URL.createObjectURL(new Blob([exportReport(findings)], { type: mime }));
  const link = document.createElement('a');
  link.href = url;
  link.download = 'secretsguard-report.' + ext;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

$('verify-egress').addEventListener('click', async () => {
  const button = $('verify-egress');
  const status = $('egress-status');
  const endpoint = new URL('./egress-probe', location.href).href;
  const controller = new AbortController();
  button.disabled = true;
  status.textContent = 'Testing browser policy…';
  let blocked = false;
  const violation = new Promise(resolve => {
    document.addEventListener('securitypolicyviolation', event => {
      if (event.disposition === 'enforce' && event.effectiveDirective === 'connect-src' && event.blockedURI === endpoint) {
        blocked = true;
        resolve();
      }
    }, { signal: controller.signal });
  });
  const timeout = setTimeout(() => controller.abort(), 900);
  try {
    await fetch('./egress-probe', { credentials: 'omit', cache: 'no-store', redirect: 'error', signal: controller.signal });
    status.textContent = 'Probe reached the server. Browser policy failed.';
  } catch {
    await Promise.race([violation, new Promise(resolve => {
      if (controller.signal.aborted) resolve();
      else controller.signal.addEventListener('abort', resolve, { once: true });
    })]);
    status.textContent = blocked ? "Blocked by the browser’s connect-src policy." : 'Could not confirm a browser policy block.';
  } finally {
    clearTimeout(timeout);
    controller.abort();
    button.disabled = false;
  }
});

preset.value = presets[0].id;
loadSample();
