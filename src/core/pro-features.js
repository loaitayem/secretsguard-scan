'use strict';

const { createHash } = require('node:crypto');
const { RULES } = require('./scanner');
const { findingMessage } = require('./auditor');

const ARTIFACT = 'secretsguard-scan:///document';
const LEVEL = Object.freeze({ critical: 'error', high: 'error', medium: 'warning', info: 'note' });
const positiveInt = value => Number.isSafeInteger(value) && value > 0;
const natural = value => Number.isSafeInteger(value) && value >= 0;

function metadata(findings) {
  if (!Array.isArray(findings)) return [];
  return findings.flatMap(item => {
    if (!item || typeof item.id !== 'string' || !Object.hasOwn(RULES, item.id) ||
        !positiveInt(item.line) || !positiveInt(item.column) || !positiveInt(item.endColumn) ||
        item.endColumn < item.column || !natural(item.length)) return [];
    const { id, severity, label } = RULES[item.id];
    const { line, column, endColumn, length } = item;
    const fingerprint = createHash('sha256').update(`${id}:${line}:${column}`).digest('hex');
    return [{ id, severity, label, line, column, endColumn, length, fingerprint, message: findingMessage(item) }];
  });
}

function planFixes(findings) {
  const suggestions = metadata(findings)
    .filter(item => item.id !== 'SEC-000' && item.id !== 'SEC-014')
    .map(({ id, line, column, label }) => ({
      id, line, column, env: `SG_${label}_${line}_${column}`,
    }));
  const jsPositions = new Set(Array.isArray(findings) ? findings.filter(item => item?.fix &&
    positiveInt(item.fix.column) && item.fix.endColumn > item.fix.column)
    .map(item => `${item.id}:${item.line}:${item.column}`) : []);
  for (const item of suggestions) {
    item.replacement = jsPositions.has(`${item.id}:${item.line}:${item.column}`)
      ? `process.env.${item.env}` : '${' + item.env + '}';
  }
  if (!suggestions.length) return { suggestions, diff: '' };
  const label = item => `${item.id} line ${item.line} column ${item.column}`;
  const diff = [
    '--- a/secretsguard-redacted',
    '+++ b/secretsguard-redacted',
    `@@ -1,${suggestions.length} +1,${suggestions.length} @@`,
    ...suggestions.map(item => `-${label(item)} [REDACTED]`),
    ...suggestions.map(item => `+${label(item)} ${item.replacement}`),
    '',
  ].join('\n');
  return { suggestions, diff };
}

function toSarif(findings) {
  const items = metadata(findings);
  const rules = [...new Set(items.map(item => item.id))].map(id => ({
    id, shortDescription: { text: RULES[id].message },
  }));
  return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'SecretsGuard', version: '1.0.0', rules } },
      results: items.map(item => ({
        ruleId: item.id,
        level: LEVEL[item.severity],
        message: { text: item.message },
        locations: [{ physicalLocation: {
          artifactLocation: { uri: ARTIFACT },
          region: {
            startLine: item.line, startColumn: item.column,
            ...(item.endColumn > item.column && { endColumn: item.endColumn }),
          },
        } }],
        partialFingerprints: { 'secretsguard/location/v1': item.fingerprint },
        properties: { label: item.label, redactedLength: item.length },
      })),
    }],
  }, null, 2) + '\n';
}

function csvCell(value) {
  const text = String(value);
  const safe = /^(?:[\t\r\n]|\s*[=+@-])/.test(text) ? "'" + text : text;
  return '"' + safe.replace(/"/g, '""') + '"';
}

function toCsv(findings) {
  const rows = [['Rule', 'Severity', 'Line', 'Column', 'Label', 'Redacted length', 'Fingerprint', 'Message']];
  for (const item of metadata(findings)) rows.push([
    item.id, item.severity, item.line, item.column, item.label, item.length, item.fingerprint, item.message,
  ]);
  return rows.map(row => row.map(csvCell).join(',')).join('\r\n') + '\r\n';
}

function markdownCell(value) {
  return String(value).replace(/[\r\n]+/g, ' ').replace(/[\\`*_{}\[\]<>()#+.!|~&]/g, '\\$&');
}

function toMarkdown(findings) {
  const rows = [
    '# SecretsGuard report',
    '',
    '| Rule | Severity | Line | Column | Label | Redacted length | Fingerprint | Message |',
    '| --- | --- | ---: | ---: | --- | ---: | --- | --- |',
  ];
  for (const item of metadata(findings)) rows.push('| ' + [
    item.id, item.severity, item.line, item.column, item.label, item.length, item.fingerprint, item.message,
  ].map(markdownCell).join(' | ') + ' |');
  return rows.join('\n') + '\n';
}

module.exports = { planFixes, toSarif, toCsv, toMarkdown, csvCell, markdownCell };
