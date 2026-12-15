import assert from 'node:assert/strict';
import test from 'node:test';
import scanner from '../src/core/scanner.js';
import features from '../src/core/pro-features.js';
import { generic, personal, providerCases, PEM } from './fixtures.mjs';

const { scan } = scanner;
const { planFixes, toSarif, toCsv, toMarkdown, csvCell, markdownCell } = features;
const source = 'const label = "' + personal + '";\nconst password = "' + generic + '";';
const findings = scan(source, { filename: personal + '.js', languageId: 'javascript' });
const texts = fs => [JSON.stringify(fs), JSON.stringify(planFixes(fs)), toSarif(fs), toCsv(fs), toMarkdown(fs)];

for (const [title, id, credential] of providerCases) {
  test('redacts ' + title + ' from all outputs even when present in filename', () => {
    const results = scan('const key = "' + credential + '";', { filename: credential + '.js', languageId: 'javascript' });
    assert.deepEqual(results.map(f => f.id), [id]);
    for (const text of texts(results)) assert.equal(text.includes(credential), false);
  });
}

test('redaction covers complete source lines, siblings and private key body', () => {
  const prefix = 'DO_NOT_COPY_SOURCE_CONTEXT';
  const body = 'UNIQUE_PRIVATE_KEY_BODY';
  const input = prefix + ' ' + personal + '\n' + PEM('BEGIN') + '\n' + body + '\n' + PEM('END');
  for (const output of texts(scan(input))) for (const forbidden of [prefix, personal, body, PEM('BEGIN')]) {
    assert.equal(output.includes(forbidden), false);
  }
});

test('spoofed arbitrary findings fields never pass projection', () => {
  const mutated = { ...findings[0], message: personal, severity: personal, label: personal,
    fingerprint: personal, filename: personal, snippet: personal, reason: personal, fix: { replacement: personal } };
  for (const output of texts([mutated]).slice(1)) assert.equal(output.includes(personal), false);
});

test('malformed findings cannot inject into numeric or identifier fields', () => {
  assert.doesNotThrow(() => toCsv([null, {}, false, { id: '__proto__' }]));
  for (const field of ['line','column','endColumn','length','id']) {
    const malformed = { ...findings[0], [field]: '+HYPERLINK("http://example.invalid")' };
    const results = JSON.parse(toSarif([malformed])).runs[0].results;
    assert.deepEqual(results, []);
  }
});

test('SARIF fingerprints distinguish same rule on same line', () => {
  const report = JSON.parse(toSarif(scan(personal + ' ' + personal)));
  const [first, second] = report.runs[0].results;
  assert.equal(report.version, '2.1.0');
  assert.equal(report.runs[0].tool.driver.rules.length, 1);
  assert.equal(first.locations[0].physicalLocation.region.startColumn, 1);
  assert.equal(second.locations[0].physicalLocation.region.startColumn, personal.length + 2);
  assert.notDeepEqual(first.partialFingerprints, second.partialFingerprints);
});
test('SARIF fingerprints include rule and line', () => {
  const mock = [findings[0], { ...findings[0], line: 2 }, { ...findings[0], id: 'SEC-003' }];
  assert.equal(new Set(JSON.parse(toSarif(mock)).runs[0].results.map(r => Object.values(r.partialFingerprints)[0])).size, 3);
});
test('SARIF output is stable and uses a virtual artifact URI', () => {
  assert.equal(toSarif(findings), toSarif(findings));
  assert.equal(JSON.parse(toSarif(findings)).runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri,
    'secretsguard-scan:///document');
});
test('SARIF omits an empty guard end column', () => {
  const result = JSON.parse(toSarif(scan('\0'))).runs[0].results[0];
  assert.equal(result.level, 'note');
  assert.deepEqual(result.locations[0].physicalLocation.region, { startLine: 1, startColumn: 1 });
});
test('zero-finding SARIF is a valid envelope', () => assert.deepEqual(JSON.parse(toSarif([])).runs[0].results, []));
test('CSV uses RFC 4180 record terminators and doubled quotes', () => {
  assert.equal(csvCell('a,"b"\r\nc'), '"a,""b""\r\nc"');
  const csv = toCsv(findings);
  assert.equal(csv.split('\r\n').length, 4);
  assert.match(csv, /^"Rule","Severity","Line","Column"/);
});
for (const prefix of ['=', '+', '-', '@', '\t', '\r', '\n', '  =', '\u2003@']) {
  test('CSV neutralizes formula prefix ' + JSON.stringify(prefix), () => {
    assert.equal(csvCell(prefix + 'formula').startsWith('"\''),
      true);
  });
}
test('Markdown escapes table delimiters, HTML and emphasis', () => {
  assert.equal(markdownCell('|<b>*x*</b>|\n'), '\\|\\<b\\>\\*x\\*\\</b\\>\\| ');
  assert.match(toMarkdown(findings), /\\_TOKEN/);
});
test('JS declarations get environment lookups without removed source', () => {
  const { diff, suggestions } = planFixes(findings);
  assert.equal(suggestions.length, 2);
  assert.ok(suggestions.every(s => s.replacement === 'process.env.' + s.env));
  assert.match(diff, /^--- a\/secretsguard-redacted\n\+\+\+ b\/secretsguard-redacted\n@@ -1,2 \+1,2 @@/);
  assert.equal(diff.split('\n').filter(row => /^-SEC-\d+ line \d+ column \d+ \[REDACTED\]$/.test(row)).length, 2);
  assert.equal(diff.includes(source), false);
});
test('env and JSON replacements are explicit placeholders', () => {
  for (const [input, filename] of [['password=' + generic, '.env'], [JSON.stringify({client_secret: generic}), 'a.json']]) {
    const plan = planFixes(scan(input, { filename }));
    assert.equal(plan.suggestions.length, 1);
    assert.equal(plan.suggestions[0].replacement, '\${' + plan.suggestions[0].env + '}');
  }
});
test('JS object and composite expression receive manual suggestions', () => {
  for (const input of ['const options = { password: "' + generic + '" };',
    'const password = "' + generic + '" + suffix;',
    'const password = "' + generic + '"; sideEffect();']) {
    const found = scan(input, { filename: 'a.ts' });
    assert.equal(found.length, 1);
    assert.match(planFixes(found).suggestions[0].replacement, /^\$\{/);
  }
});
test('fix aliases differ for two matches of a rule', () => {
  const { suggestions } = planFixes(scan(personal + ' ' + personal));
  assert.equal(suggestions.length, 2);
  assert.notEqual(suggestions[0].env, suggestions[1].env);
});
test('guard and file warnings have no credential fix', () => {
  for (const input of [scan('\0'), scan('', { filename: '.env' })]) {
    assert.deepEqual(planFixes(input), { suggestions: [], diff: '' });
  }
});
