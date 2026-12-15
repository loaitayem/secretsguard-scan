'use strict';

const { RULES, scan } = require('./scanner');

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

module.exports = { audit, findingMessage, postureScore };
