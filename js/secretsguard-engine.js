// Generated from the MIT-licensed SecretsGuard core by scripts/bundle-engine.mjs.

import { sha256Hex } from './sha256.js';

const utf8 = new TextDecoder('utf-8', { ignoreBOM: true });
const utf8Encoder = new TextEncoder();

function decodeBase64(value, url = false) {
  // Core recognizers validate the alphabet. Keep their canonical round-trip
  // checks and match Node's handling of an incomplete final sextet.
  let text = value.replace(/=+$/, '');
  if (url) text = text.replaceAll('-', '+').replaceAll('_', '/');
  if (text.length % 4 === 1) text = text.slice(0, -1);
  return Uint8Array.from(atob(text), char => char.charCodeAt(0));
}

function encodeBase64(bytes, url = false) {
  const text = btoa(Array.from(bytes, byte => String.fromCharCode(byte)).join('')).replace(/=+$/, '');
  return url ? text.replaceAll('+', '-').replaceAll('/', '_') : text;
}

const MAX_BYTES = 1024 * 1024;
const RULES = Object.freeze(Object.fromEntries([
  ['info', 'Input skipped', 'SOURCE'],
  ['critical', 'AWS access credential', 'AWS_ACCESS_KEY'],
  ['critical', 'GitHub token', 'GITHUB_TOKEN'],
  ['critical', 'Stripe secret', 'STRIPE_SECRET'],
  ['critical', 'AI provider API key', 'AI_API_KEY'],
  ['critical', 'Private key block', 'PRIVATE_KEY'],
  ['high', 'Chat service credential', 'CHAT_TOKEN'],
  ['critical', 'Connection URI with a password', 'DATABASE_URL'],
  ['high', 'Hardcoded JSON Web Token', 'JWT_TOKEN'],
  ['high', 'Hardcoded credential assignment', 'CREDENTIAL'],
  ['medium', 'High-entropy credential assignment', 'CREDENTIAL'],
  ['high', 'Hardcoded HTTP authorization', 'AUTHORIZATION'],
  ['critical', 'Cloud service account secret', 'CLOUD_CREDENTIAL'],
  ['high', 'Messaging or package registry credential', 'SERVICE_TOKEN'],
  ['medium', 'Committable secret file or missing ignore pattern', 'GIT_IGNORE'],
  ['high', 'Hardcoded signing, encryption or salt value', 'SIGNING_SECRET'],
].map(([severity, message, label], index) => {
  const id = 'SEC-' + String(index).padStart(3, '0');
  return [id, Object.freeze({ id, severity, message, label })];
})));

const MAX_ASSIGNMENT_VALUE = 4096;
const ASSIGNMENT = /(?<![\w./-])(?<!\$\{)(?:"(?<dk>[A-Za-z_][\w.-]{0,95})"|'(?<sk>[A-Za-z_][\w.-]{0,95})'|(?<uk>[A-Za-z_][\w.-]{0,95}))\]?(?:[ \t]{0,32}:[ \t]{0,32}[A-Za-z_][\w.<>\[\], |?]{0,60}?(?=[ \t]{0,32}=(?!=|>)))?[ \t]{0,32}(?<operator>:=|=(?!=|>)|:(?!\/))[ \t]{0,32}/g;
const QUOTED_VALUE = /"(?:\\.|[^"\\]){1,4096}"|'(?:\\.|[^'\\]){1,4096}'|`[^\x60]{1,4096}`/y;
const UNQUOTED_END = /[\s,;#{}()\[\]]/g;
const GENERIC = /(?:^|_)(?:password|passwd|secret|api_key|apikey|auth_token|access_token|client_secret|private_key)$/;
const SUSPICIOUS = /(?:^|_)(?:credential|credential_value|secret_value|token|[a-z]+_key|key|password|passwd|secret|apikey)$/;
const SIGNING = /(?:^|_)(?:jwt_secret|session_secret|encryption_key|signing_key|hmac_secret|hmac_key|encryption_salt|password_salt|signing_secret|salt)$/;
const UUID = /^[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}$/i;
const QUOTED_LANGUAGES = /^(?:javascript|typescript)(?:react)?$|^(?:jsonc?|python|ruby|java|go|csharp|rust|kotlin|swift|php|dart|scala|c|cpp|lua|perl|groovy)$/;
const NON_LITERAL = /^(?:process\.env\b|import\.meta\.env\b|os\.(?:environ|getenv)\b|env\s*\(|getenv\b|System\.getenv\b|\$[{(]|\$[A-Z_][\w]*$|\{\{|data:|[a-z][a-z\d+.-]*:\/\/|-----BEGIN\b)/i;
const PLACEHOLDER = /^(?:changeme|change[-_ ]me|replace[-_ ]me|replace[-_ ]this|replace[-_ ]with[-_ ].*|your[-_ ].*|insert[-_ ].*[-_ ]here|example(?:[-_ ].*)?|dummy(?:[-_ ].*)?|placeholder(?:[-_ ].*)?|(?:test|fake|fixture)(?:[-_ ](?:api[-_ ])?(?:key|token|password|secret|value|credential|only|fixture|placeholder))?|sample(?:[-_ ].*)?|todo|xxxxx*|redacted|masked|undefined|null|true|false|none|n\/a|\*+|\[redacted\]|<[^<>]{1,80}>)$/i;
const KNOWN_SAMPLE = /^(?:IOSFODNN7EXAMPLE|wJalrXUtnFEMI\/K7MDENG\/bPxRfiCYEXAMPLEKEY)$/;
const PEM = /-----(BEGIN|END) ((?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY|PGP PRIVATE KEY(?: BLOCK)?)-----/g;

function placeholder(value) {
  return PLACEHOLDER.test(value) || KNOWN_SAMPLE.test(value) || /^(.)\1{3,}$/us.test(value);
}

function tokenPayload(value) {
  return !placeholder(value) && new Set(value).size >= 5;
}

function normalizedKey(value) {
  return value.replace(/([A-Z])([A-Z][a-z])/g, '$1_$2').replace(/([a-z\d])([A-Z])/g, '$1_$2')
    .replace(/[.-]/g, '_').toLowerCase();
}

function shannonEntropy(value) {
  if (typeof value !== 'string' || !value.length) return 0;
  const counts = new Map();
  let length = 0;
  for (const char of value) {
    counts.set(char, (counts.get(char) ?? 0) + 1);
    length++;
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const probability = count / length;
    entropy -= probability * Math.log2(probability);
  }
  return entropy;
}

function highEntropy(value) {
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z\d]/].filter(pattern => pattern.test(value)).length;
  return value.length >= 24 && classes >= 3 && !/\s/.test(value) &&
    !UUID.test(value) && shannonEntropy(value) >= 4.2;
}

function jwtObject(segment) {
  if (segment.length % 4 === 1) return null;
  const bytes = decodeBase64(segment, true);
  if (encodeBase64(bytes, true) !== segment) return null;
  try {
    const parsed = JSON.parse(utf8.decode(bytes));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function jwt(header, payload, signature) {
  const decodedHeader = jwtObject(header);
  const decodedPayload = jwtObject(payload);
  return typeof decodedHeader?.alg === 'string' && /^[\w-]{2,20}$/.test(decodedHeader.alg) &&
    !/^none$/i.test(decodedHeader.alg) && decodedPayload && Object.keys(decodedPayload).length > 0 &&
    signature.length % 4 !== 1 && tokenPayload(signature);
}

function embeddedPassword(password) {
  try {
    const decoded = decodeURIComponent(password);
    return decoded.length > 0 && !placeholder(decoded) && !NON_LITERAL.test(decoded);
  } catch {
    return false;
  }
}

function basicCredentials(encoded) {
  const unpadded = encoded.replace(/=+$/, '');
  const bytes = decodeBase64(encoded);
  if (encodeBase64(bytes) !== unpadded) return false;
  const text = utf8.decode(bytes);
  const colon = text.indexOf(':');
  return colon >= 0 && /^[^\u0000-\u001f\u007f\ufffd]+$/.test(text) && embeddedPassword(text.slice(colon + 1));
}

const PROVIDERS = [
  ['SEC-001', /(?<![\w])(?:AKIA|ASIA)([A-Z0-9]{16})(?![\w])/g, match => tokenPayload(match[1])],
  ['SEC-002', /(?<![\w])(?:gh[pousr]_([A-Za-z0-9]{36,255})|github_pat_([A-Za-z0-9_]{50,255}))(?![\w])/g, match => tokenPayload(match[1] ?? match[2])],
  ['SEC-003', /(?<![\w])(?:[sr]k_live_|whsec_)([A-Za-z0-9]{16,255})(?![\w])/g, match => tokenPayload(match[1])],
  ['SEC-004', /(?<![\w-])(?:sk-(?:proj-|ant-(?:api\d{2}-)?|(?!proj-|ant-))([A-Za-z0-9_-]{20,255})|AIza([A-Za-z0-9_-]{35})|hf_([A-Za-z0-9]{30,80}))(?![\w-])/g, match => tokenPayload(match[1] ?? match[2] ?? match[3])],
  ['SEC-006', /(?<![\w-])xox[bpa]-([A-Za-z0-9-]{10,255})(?![\w-])/g, match => tokenPayload(match[1])],
  ['SEC-006', /https:\/\/hooks\.slack\.com\/services\/[A-Z\d]{8,20}\/[A-Z\d]{8,20}\/([A-Za-z\d]{16,80})(?![\w/-])/gi, match => tokenPayload(match[1])],
  ['SEC-006', /https:\/\/(?:canary\.|ptb\.)?discord(?:app)?\.com\/api\/webhooks\/\d{17,20}\/([\w-]{50,100})(?![\w/-])/gi, match => tokenPayload(match[1])],
  ['SEC-006', /(?<![\w.:])\d{8,12}:([A-Za-z\d_-]{35})(?![\w-])/g, match => tokenPayload(match[1])],
  ['SEC-006', /(?<![\w.\/-])([A-Za-z\d_-]{23,28})\.([\w-]{6})\.([\w-]{27,100})(?![\w.\/-])/g, match => /^\d{17,21}$/.test(utf8.decode(decodeBase64(match[1], true))) && tokenPayload(match[3])],
  ['SEC-007', /(?<![\w+.-])(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|mssql|amqps?|mariadb):\/\/[^\s:@/'"`<>]{0,128}:([^\s@/'"`<>]{1,256})@(?:\[[A-Fa-f\d:]+\]|[\w.-]+)(?::\d{1,5})?(?:[/?#][^\s'"`<>\])},;]{0,512})?/gi, match => embeddedPassword(match[1])],
  ['SEC-008', /(?<![\w.-])(eyJ[A-Za-z0-9_-]{4,2048})\.(eyJ[A-Za-z0-9_-]{4,4096})\.([A-Za-z0-9_-]{20,512})(?![\w.-])/g, match => jwt(match[1], match[2], match[3])],
  ['SEC-011', /(?<![\w-])["']?authorization["']?[ \t]*[:=][ \t]*["']?(bearer|basic)[ \t]+([\w./+~-]{8,4096}={0,2})(?![\w./+~=-])/gi, match => /^basic$/i.test(match[1]) ? basicCredentials(match[2]) : tokenPayload(match[2])],
  ['SEC-013', /(?<![\w.-])SG\.([A-Za-z0-9_-]{18,32})\.([A-Za-z0-9_-]{32,80})(?![\w.-])/g, match => tokenPayload(match[1]) && tokenPayload(match[2])],
  ['SEC-013', /(?<![\w])SK([a-f0-9]{32})(?![\w])/gi, match => tokenPayload(match[1])],
  ['SEC-013', /(?<![\w-])(?:npm_|key-)([A-Za-z0-9_-]{30,255})(?![\w-])/g, match => tokenPayload(match[1])],
  ['SEC-013', /(?<![\w-])pypi-([A-Za-z0-9_-]{30,1024})(?![\w-])/g, match => tokenPayload(match[1])],
];

function assignmentRule(key, value, jsonKey, quoted) {
  if (placeholder(value)) return null;
  if (jsonKey && key === 'private_key' && /^-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----/.test(value)) return 'SEC-012';
  if (NON_LITERAL.test(value) || (!quoted && /^(?:-?\d+(?:\.\d+)?|[\w]+\.[\w.]+|\*[\w-]+|yes|no|on|off)$/i.test(value))) return null;
  if (/(?:^|_)aws_secret_access_key$/.test(key) && /^[A-Za-z\d/+=]{40}$/.test(value) && tokenPayload(value)) return 'SEC-001';
  if (!value) return null;
  if (jsonKey && key === 'client_secret') return 'SEC-012';
  if (SIGNING.test(key)) return 'SEC-015';
  if ((SUSPICIOUS.test(key) || GENERIC.test(key)) && highEntropy(value)) return 'SEC-010';
  return GENERIC.test(key) && !UUID.test(value) ? 'SEC-009' : null;
}

function finding(id, line, column, endColumn, length, reason, fix) {
  return { ...RULES[id], line, column, endColumn, length, ...(reason && { reason }), ...(fix && { fix }) };
}

function inputGuard(input) {
  if (typeof input === 'string') {
    if (input.length > MAX_BYTES || utf8Encoder.encode(input).length > MAX_BYTES) return 'oversized';
    return input.includes('\0') ? 'binary' : null;
  }
  if (!ArrayBuffer.isView(input) || !(input instanceof Uint8Array)) return 'unsupported';
  if (input.byteLength > MAX_BYTES) return 'oversized';
  return input.includes(0) ? 'binary' : null;
}

function fileFindings(name, lines) {
  const basename = typeof name === 'string' ? name.split(/[\\/]/).at(-1).toLowerCase() : '';
  if (basename !== '.gitignore') {
    const envFile = /^\.env(?:$|\.)/.test(basename) &&
      !/\.(?:example|sample|template|dist|defaults?)$/.test(basename);
    if (envFile || /\.(?:pem|key|p12|pfx)$/.test(basename) || /^(?:id_rsa|id_ed25519|id_ecdsa)$/.test(basename)) {
      return [finding('SEC-014', 1, 1, 1, 0, 'secret_filename')];
    }
    return [];
  }
  if (!lines || (/[\\/]/.test(name) && !/^(?:[\\/]|[A-Za-z]:[\\/])/.test(name))) return [];
  const ignored = { env: false, pem: false, key: false };
  for (const [index, source] of lines.entries()) {
    const pattern = (index === 0 ? source.replace(/^\uFEFF/, '') : source).trimEnd();
    if (pattern.startsWith('!') && !pattern.endsWith('/')) {
      const name = pattern.slice(1).split('/').at(-1);
      const wildcard = /[*?\[\\]/.test(name);
      if (name === '.env' || wildcard) ignored.env = false;
      if (name.endsWith('.pem') || wildcard) ignored.pem = false;
      if (name.endsWith('.key') || wildcard) ignored.key = false;
    } else {
      if (/^(?:\/|\*\*\/)?\.env$/.test(pattern) || /^(?:\/|\*\*\/)?\.env\*$/.test(pattern)) ignored.env = true;
      if (/^(?:\/|\*\*\/)?\*\.pem$/.test(pattern)) ignored.pem = true;
      if (/^(?:\/|\*\*\/)?\*\.key$/.test(pattern)) ignored.key = true;
    }
  }
  const missing = Object.keys(ignored).filter(key => !ignored[key]).join('_');
  return missing ? [finding('SEC-014', 1, 1, 1, 0, 'gitignore_' + missing)] : [];
}

function ignoredRules(lines) {
  const file = new Set();
  const next = new Map();
  for (const [index, line] of lines.entries()) {
    if (line.length > 200) continue;
    const directive = /^\s*(?:#|\/\/|\/\*)\s*secretsguard-ignore-(file|next-line)[ \t]+((?:SEC-\d{3}[ ,\t]*)+?)(?:\*\/)?\s*$/.exec(line);
    if (!directive || (line.trimStart().startsWith('/*') && !line.trimEnd().endsWith('*/'))) continue;
    const rules = directive[2].match(/SEC-\d{3}/g).filter(id => id !== 'SEC-000' && RULES[id]);
    if (directive[1] === 'file') rules.forEach(id => file.add(id));
    else next.set(index + 2, new Set(rules));
  }
  return { file, next };
}

function jsFix(languageId, line, start, end, literal) {
  if (start > 256 || !/^(?:javascript|typescript)(?:react)?$/.test(languageId) || !/^["']/.test(literal)) return undefined;
  if (!/^\s*(?:export\s+)?(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=\s*$/.test(line.slice(0, start)) ||
      !/^\s*(?:;\s*)?(?:\/\/.*)?$/.test(line.slice(end))) return undefined;
  return { column: start + 1, endColumn: end + 1 };
}

function scanLine(line, number, languageId, emit) {
  const matches = [];
  for (const [id, expression, accept] of PROVIDERS) {
    for (const match of line.matchAll(expression)) {
      if (accept(match)) matches.push({ id, start: match.index, end: match.index + match[0].length });
    }
  }

  // Keep the enclosing classification for nested provider formats.
  matches.sort((a, b) => a.start - b.start || b.end - a.end);
  const primary = [];
  for (const match of matches) {
    if (match.start >= (primary.at(-1)?.end ?? 0)) primary.push(match);
  }

  let knownIndex = 0;
  let unquotedEnd = -1;
  const fixes = new Map();
  ASSIGNMENT.lastIndex = 0;
  for (let match; (match = ASSIGNMENT.exec(line));) {
    const { dk, sk, uk, operator } = match.groups;
    const start = ASSIGNMENT.lastIndex;
    const quoted = line[start] === '"' || line[start] === "'" || line[start] === '`';
    let end;
    if (quoted) {
      QUOTED_VALUE.lastIndex = start;
      end = QUOTED_VALUE.test(line) ? QUOTED_VALUE.lastIndex : start;
    } else {
      // Reuse the end of this run for every candidate inside it.
      if (start > unquotedEnd) {
        UNQUOTED_END.lastIndex = start;
        unquotedEnd = UNQUOTED_END.exec(line)?.index ?? line.length;
      }
      end = unquotedEnd;
    }
    if (end === start || (!quoted && end - start > MAX_ASSIGNMENT_VALUE)) continue;
    ASSIGNMENT.lastIndex = end;
    const offset = Number(quoted);
    const value = line.slice(start + offset, end - offset);
    if (!quoted && QUOTED_LANGUAGES.test(languageId)) continue;
    if (!quoted && ((value === '$' && (line[end] === '{' || line[end] === '(')) ||
        (line[end] === '(' && /^[A-Za-z_$][\w.$]*$/.test(value)) ||
        (operator === ':' && /^!(?:secret|vault|Ref)$/.test(value)))) continue;
    if (!value.trim() || (line[start] === '`' && /\$\{/.test(value))) continue;
    const key = normalizedKey(dk ?? sk ?? uk);
    const literal = line.slice(start, end);
    const fix = jsFix(languageId, line, start, end, literal);
    const jsonKey = Boolean(dk) && /^(?:jsonc?|)$/.test(languageId);
    const assignment = assignmentRule(key, value.trim(), jsonKey, quoted);
    while (knownIndex < primary.length && primary[knownIndex].end <= start) knownIndex++;
    const provider = primary[knownIndex];
    if (provider && provider.start < end) {
      if (fix && provider.start === start + offset && provider.end === end - offset) fixes.set(provider, fix);
      continue;
    }
    if (assignment) {
      emit(finding(assignment, number, start + offset + 1, end - offset + 1, value.length, undefined, fix));
    }
  }

  for (const match of primary) {
    emit(finding(match.id, number, match.start + 1, match.end + 1, match.end - match.start, undefined, fixes.get(match)));
  }
}

function privateBlocks(lines, emit) {
  const blocks = [];
  let pending;
  for (const [lineIndex, line] of lines.entries()) {
    for (const marker of line.matchAll(PEM)) {
      if (marker[1] === 'BEGIN') {
        if (pending) blocks.push(pending);
        const column = marker.index + 1;
        const jsonField = /"private_key"\s*:\s*"$/.test(line.slice(Math.max(0, marker.index - 128), marker.index));
        emit(finding(jsonField ? 'SEC-012' : 'SEC-005', lineIndex + 1, column,
          column + marker[0].length, marker[0].length));
        pending = { type: marker[2], lineIndex, start: marker.index,
          lastLine: lineIndex, end: marker.index + marker[0].length };
      } else if (marker[2] === pending?.type) {
        pending.lastLine = lineIndex;
        pending.end = marker.index + marker[0].length;
        blocks.push(pending);
        pending = undefined;
      }
    }
  }
  if (pending) blocks.push(pending);
  return blocks;
}

function maskPrivateBlocks(line, lineIndex, blocks, index) {
  const segments = [];
  let cursor = 0;
  while (blocks[index]?.lineIndex <= lineIndex) {
    const block = blocks[index];
    const start = block.lineIndex === lineIndex ? block.start : 0;
    const end = block.lastLine === lineIndex ? block.end : line.length;
    segments.push(line.slice(cursor, start), ' '.repeat(end - start));
    cursor = end;
    if (block.lastLine > lineIndex) break;
    index++;
  }
  return { line: segments.length ? segments.join('') + line.slice(cursor) : line, index };
}

// Public results carry no source text, path, arbitrary labels or source-derived hashes.
function languageFor(filename) {
  const extension = typeof filename === 'string' ? /\.([a-z]{1,6})$/i.exec(filename)?.[1].toLowerCase() : '';
  return ({ js: 'javascript', cjs: 'javascript', mjs: 'javascript', jsx: 'javascriptreact',
    ts: 'typescript', tsx: 'typescriptreact', json: 'json', jsonc: 'jsonc', py: 'python',
    rb: 'ruby', go: 'go', java: 'java', cs: 'csharp', rs: 'rust', kt: 'kotlin', kts: 'kotlin', swift: 'swift',
    php: 'php', dart: 'dart', scala: 'scala', c: 'c', cpp: 'cpp', lua: 'lua', pl: 'perl', groovy: 'groovy' })[extension] ?? '';
}

function scan(input, options) {
  const { filename = '', languageId = languageFor(filename) } = options ?? {};
  const guard = inputGuard(input);
  if (guard) return [finding('SEC-000', 1, 1, 1, 0, guard), ...fileFindings(filename)];
  let source;
  try {
    source = typeof input === 'string' ? input : new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(input);
  } catch {
    return [finding('SEC-000', 1, 1, 1, 0, 'binary'), ...fileFindings(filename)];
  }
  const lines = source.split(/\r\n|\r|\n/);
  const { file, next } = ignoredRules(lines);
  const findings = [];
  const emit = item => {
    if (!file.has(item.id) && !next.get(item.line)?.has(item.id)) findings.push(item);
  };
  fileFindings(filename, lines).forEach(emit);
  const blocks = privateBlocks(lines, emit);
  let blockIndex = 0;
  for (const [lineIndex, line] of lines.entries()) {
    if (!line.trim()) continue;
    const masked = maskPrivateBlocks(line, lineIndex, blocks, blockIndex);
    blockIndex = masked.index;
    scanLine(masked.line, lineIndex + 1, languageId, emit);
  }
  return findings.sort((a, b) => a.line - b.line || a.column - b.column || a.id.localeCompare(b.id));
}

export { MAX_BYTES, RULES, scan, shannonEntropy };

const WEIGHT = Object.freeze({ critical: 25, high: 15, medium: 8, info: 0 });
const DIRECTIONS = Object.freeze({
  oversized: 'Input exceeds the 1 MiB scan limit.',
  binary: 'Input is binary or has invalid UTF-8.',
  unsupported: 'Input type is unsupported.',
  secret_filename: 'This filename commonly holds credentials.',
  gitignore_env: 'Add a pattern covering .env.',
  gitignore_pem: 'Add a pattern covering *.pem.',
  gitignore_key: 'Add a pattern covering *.key.',
  gitignore_env_pem: 'Add patterns covering .env and *.pem.',
  gitignore_env_key: 'Add patterns covering .env and *.key.',
  gitignore_pem_key: 'Add patterns covering *.pem and *.key.',
  gitignore_env_pem_key: 'Add patterns covering .env, *.pem and *.key.',
});

function findingMessage(item) {
  if (item.id === 'SEC-000' && item.reason === 'oversized') return DIRECTIONS.oversized;
  const details = Object.hasOwn(DIRECTIONS, item.reason) ? DIRECTIONS[item.reason] : '';
  return [RULES[item.id].message + '.', details].filter(Boolean).join(' ');
}

function postureScore(findings) {
  if (findings.some(item => item.id === 'SEC-000')) return { score: null, grade: 'N/A' };
  const score = Math.max(0, 100 - findings.reduce((points, item) => points + WEIGHT[item.severity], 0));
  const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : 'F';
  return { score, grade };
}

function audit(input, options) {
  const findings = scan(input, options);
  return { findings, ...postureScore(findings) };
}

export { audit, findingMessage, postureScore };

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
    const fingerprint = sha256Hex(`${id}:${line}:${column}`);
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

export { planFixes, toSarif, toCsv, toMarkdown, csvCell, markdownCell };
