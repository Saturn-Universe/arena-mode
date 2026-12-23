#!/usr/bin/env node
/**
 * Offline Contract v1 verifier for Arena Mode disposable platform adapters.
 *
 * Usage:
 *   node scripts/test-adapter.mjs .saturn/adapters/my-race.mjs
 *   node scripts/test-adapter.mjs .saturn/platform.json --generic
 */
import assert from 'node:assert/strict';
import path from 'node:path';
import { loadPlatformAdapter } from '../plugin/src/platform/index.mjs';

const args = process.argv.slice(2);
const target = args.find((a) => !a.startsWith('--'));
if (!target) {
  console.error('Usage: node scripts/test-adapter.mjs <adapter.mjs|platform.json> [--generic]');
  process.exit(1);
}
const isGeneric = args.includes('--generic') || target.toLowerCase().endsWith('.json');
const abs = path.resolve(target);
const secrets = new Set();
const registerSecret = (val) => {
  if (typeof val === 'string' && val.length >= 6) secrets.add(val);
};

// Simple built-in mock fetcher covering connect / list / submit 4-state contract.
const fakeCookie = 'sess_mock_secret_value_12345';
const mockResponder = async (url, init = {}) => {
  const u = new URL(String(url));
  const method = String(init.method ?? 'GET').toUpperCase();
  const body = typeof init.body === 'string' ? init.body : '';
  if (u.pathname.includes('event')) {
    return new Response(JSON.stringify({ data: { title: 'Mock Event' } }), { status: 200 });
  }
  if (method === 'POST' && u.pathname.includes('submit')) {
    if (body.includes('CORRECT_FLAG')) {
      return new Response(JSON.stringify({ correct: true, msg: 'ok' }), { status: 200 });
    }
    if (body.includes('ALREADY_FLAG')) {
      return new Response(JSON.stringify({ status: 'already_solved', msg: 'already solved' }), { status: 200 });
    }
    if (body.includes('RATE_FLAG')) {
      return new Response(JSON.stringify({ code: 'RATE_LIMITED', msg: 'slow down' }), { status: 429 });
    }
    return new Response(JSON.stringify({ correct: false, msg: 'wrong' }), { status: 200 });
  }
  return new Response(
    JSON.stringify({
      data: {
        items: [
          {
            id: 101,
            title: 'Sample Task',
            category: 'Web',
            score: 100,
            description: 'Mock task body',
            files: [],
          },
        ],
      },
    }),
    { status: 200 },
  );
};

const { adapter, capabilities, adapterSha256 } = await loadPlatformAdapter(
  {
    platform: isGeneric ? 'generic' : 'custom',
    baseUrl: 'https://race.example/',
    ...(isGeneric ? { configPath: abs } : { adapterPath: abs }),
    auth: { cookie: `session=${fakeCookie}` },
  },
  registerSecret,
  mockResponder,
  { workspaceRoot: path.dirname(path.dirname(path.dirname(abs))) },
);

assert.equal(typeof adapter.connect, 'function', 'connect() required');
assert.equal(typeof adapter.list, 'function', 'list() required');
assert.equal(typeof adapter.submit, 'function', 'submit() required');
assert.equal(typeof capabilities.hasContainer, 'boolean', 'capabilities.hasContainer must be boolean');
assert.equal(typeof capabilities.liveState, 'boolean', 'capabilities.liveState must be boolean');
assert.equal(typeof capabilities.writeup, 'boolean', 'capabilities.writeup must be boolean');

const sig = AbortSignal.timeout(5000);
await adapter.connect(sig);
const items = await adapter.list(sig);
assert.ok(Array.isArray(items) && items.length >= 1, 'list() must return non-empty array');
assert.ok(items[0].id && items[0].title, 'list() items require id and title');

const checks = [
  ['CORRECT_FLAG', 'correct', true],
  ['ALREADY_FLAG', 'already_solved', true],
  ['WRONG_FLAG', 'incorrect', false],
  ['RATE_FLAG', 'rate_limited', false],
];
for (const [ans, expectedStatus, expectedCorrect] of checks) {
  const res = await adapter.submit(items[0].remoteId ?? items[0].id, ans, sig);
  const serialized = JSON.stringify(res);
  for (const s of secrets) {
    assert.ok(!serialized.includes(s), `Secret leaked in submit() response for ${ans}`);
  }
  assert.equal(res.status, expectedStatus, `submit(${ans}) status expected ${expectedStatus}, got ${res.status}`);
  assert.equal(Boolean(res.correct), expectedCorrect, `submit(${ans}) correct mismatch`);
}

console.log(
  JSON.stringify(
    { ok: true, adapterId: adapter.id, sha256: adapterSha256, capabilities, items: items.length },
    null,
    2,
  ),
);
