// Fictional teaching fixtures assembled in memory. Never valid credentials.
export const sampleValues = Object.freeze({
  aws: ['AK', 'IA', 'DEMO', '4B2', 'Z8L1N6Q3R'].join(''),
  github: ['gh', 'p_', 'DEMOONLY0', 'aB7cD8eF9', 'gH1jK2mN3', 'pQ4rS5tU6'].join(''),
  stripe: ['sk', '_live_', 'DEMOONLY', '4p8Q2m7K9'].join(''),
  ai: ['sk', '-proj-', 'DEMONOTVALID', 'a2B3c4D5e6'].join(''),
  password: ['demo', '-database-', 'only98'].join(''),
  jwt: [
    btoa(JSON.stringify({ alg: 'HS256', typ: 'JWT' })),
    btoa(JSON.stringify({ sub: 'fictional-demo' })),
    ['FictionalSig', 'nature9b83a7'].join(''),
  ].map(part => part.replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')).join('.'),
  pemHeader: ['-----BEGIN ', 'PRIVATE KEY', '-----'].join(''),
  pemBody: ['FICTIONAL', ' INVALID ', 'DEMO BODY'].join(''),
  pemEnd: ['-----END ', 'PRIVATE KEY', '-----'].join(''),
  generic: ['training', 'only', '13'].join('-'),
  entropy: ['6gD9mV0Q', 'q1R2aS3j', 'B5xT7pE4'].join(''),
});
const s = sampleValues;
const document = (name, lines) => ({ name, text: [...lines, ''].join('\n') });

export const presets = [
  {
    id: 'cloud', label: 'Cloud & AI Keys Leak',
    files: [document('cloud.env.example', [
      '# Synthetic example · these credentials are fabricated.',
      'AWS_ACCESS_KEY_ID=' + s.aws,
      'GITHUB_TOKEN=' + s.github,
      'STRIPE_SECRET_KEY=' + s.stripe,
      'AI_API_KEY=' + s.ai,
    ])],
  },
  {
    id: 'database', label: 'Database URI + JWT + Private Key Header',
    files: [document('service.env.example', [
      '# Fictional URI, unsigned demo data, and invalid key body.',
      'DATABASE_URL=' + ['postgres', '://demo:', s.password, '@db.invalid:5432/demo'].join(''),
      'SESSION_TOKEN=' + s.jwt,
      '',
      s.pemHeader, s.pemBody, s.pemEnd,
    ])],
  },
  {
    id: 'traps', label: '.gitignore & Generic Credential Traps',
    files: [
      document('.gitignore', ['# Missing coverage for .env and *.key', 'node_modules/', '*.pem']),
      document('service.js', [
        '// Literal credentials and a high-entropy assignment',
        'const password = "' + s.generic + '";',
        'const credential = "' + s.entropy + '";',
        '',
        '// Safe patterns: runtime references and a file path.',
        'const apiKey = process.env.DEMO_API_KEY;',
        'const passwordFile = "/run/secrets/demo_password";',
        'const DB_PASSWORD_FILE = "/run/secrets/db_password";',
      ]),
    ],
  },
  {
    id: 'clean', label: 'Clean Hardened Config',
    files: [document('production.env.example', [
      '# Read secrets at runtime.',
      'DB_PASSWORD_FILE=/run/secrets/db_password',
      'API_KEY="${APP_API_KEY}"',
      'SESSION_SECRET="${APP_SESSION_SECRET}"',
      'LOG_LEVEL=warn',
      'TLS_REQUIRED=true',
    ])],
  },
];
