import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { scanWorkspace } from '../plugin/src/board.mjs';
import {
  BUILTIN_PLATFORM_CAPABILITIES,
  loadPlatformAdapter,
  resolveRemoteChallengeId,
} from '../plugin/src/platform/index.mjs';
import { createTransport } from '../plugin/src/platform/http.mjs';

const execFileAsync = promisify(execFile);
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('built-in platforms expose normalized capabilities', () => {
  assert.equal(BUILTIN_PLATFORM_CAPABILITIES.ctfd.hasContainer, false);
  assert.equal(BUILTIN_PLATFORM_CAPABILITIES.gzctf.hasContainer, true);
  assert.equal(BUILTIN_PLATFORM_CAPABILITIES.ctfplus.hasContainer, true);
  assert.equal(BUILTIN_PLATFORM_CAPABILITIES.ctfd.writeup, false);
});

test('createTransport skips registering tiny cookie values (<6 chars) as secrets', () => {
  const registered = [];
  createTransport(
    'https://race.example/',
    { cookie: 'flag=1; session=abcdef_real_secret_token' },
    (secret) => registered.push(secret),
    fetch,
  );
  assert.ok(!registered.includes('1'));
  assert.ok(registered.includes('abcdef_real_secret_token'));
});

test('generic declarative JSON adapter loads, classifies 4 states, enforces download prefix and SHA-256 lock', async () => {
  const ws = await mkdtemp(path.join(os.tmpdir(), 'arena-generic-'));
  try {
    const saturnDir = path.join(ws, '.saturn');
    await mkdir(saturnDir, { recursive: true });
    const cfgPath = path.join(saturnDir, 'platform.json');
    const cfg = {
      idPrefix: 'demo',
      baseUrl: 'https://demo.example/',
      capabilities: { hasContainer: false, liveState: true, writeup: false },
      list: {
        method: 'GET',
        path: '/api/tasks',
        itemsPath: 'data.items',
        map: {
          remoteId: 'id',
          title: 'title',
          category: 'cat',
          points: 'pts',
          description: 'desc',
          resources: 'files',
        },
      },
      download: { allowedPathPrefix: '/static/' },
      state: { sections: { score: '/api/score' } },
      submit: {
        method: 'POST',
        path: '/api/submit',
        body: { id: '{{remoteId}}', answer: '{{answer}}' },
        messagePath: 'msg',
        classify: {
          rateLimit: [{ status: 429 }],
          already: [{ path: 'status', equals: 'already' }],
          correct: [{ path: 'ok', equals: true }],
          wrong: [{ path: 'ok', equals: false }],
        },
      },
    };
    await writeFile(cfgPath, JSON.stringify(cfg), 'utf8');

    const mockFetch = async (url, init = {}) => {
      const u = new URL(String(url));
      if (u.pathname === '/api/score') {
        return new Response(JSON.stringify({ rank: 3 }), { status: 200 });
      }
      if (u.pathname === '/api/tasks') {
        return new Response(
          JSON.stringify({
            data: {
              items: [
                {
                  id: 't1',
                  title: 'Task One',
                  cat: 'Misc',
                  pts: 100,
                  desc: 'Hello',
                  files: [{ url: '/static/a.txt', name: 'a.txt' }],
                },
              ],
            },
          }),
          { status: 200 },
        );
      }
      if (u.pathname === '/api/submit') {
        const b = JSON.parse(String(init.body));
        if (b.answer === 'ok') return new Response(JSON.stringify({ ok: true, msg: 'nice' }), { status: 200 });
        if (b.answer === 'dup') return new Response(JSON.stringify({ status: 'already', msg: 'dup' }), { status: 200 });
        if (b.answer === 'slow') return new Response(JSON.stringify({ msg: 'wait' }), { status: 429 });
        return new Response(JSON.stringify({ ok: false, msg: 'nope' }), { status: 200 });
      }
      return new Response('bytes', { status: 200 });
    };

    const { adapter, capabilities, adapterSha256 } = await loadPlatformAdapter(
      { platform: 'generic', baseUrl: 'https://demo.example/', configPath: '.saturn/platform.json', auth: { cookie: 'sess=secret_value_123456' } },
      () => {},
      mockFetch,
      { workspaceRoot: ws },
    );
    assert.equal(capabilities.liveState, true);
    assert.equal(capabilities.hasContainer, false);
    const items = await adapter.list(AbortSignal.timeout(5000));
    assert.equal(items.length, 1);
    assert.equal(items[0].id, 'demo-t1');
    assert.equal(resolveRemoteChallengeId({ ...items[0], platform: 'generic' }, { platform: 'generic' }), 't1');
    assert.equal((await adapter.state('score', AbortSignal.timeout(5000))).data.rank, 3);
    assert.equal((await adapter.submit('t1', 'ok', AbortSignal.timeout(5000))).status, 'correct');
    assert.equal((await adapter.submit('t1', 'dup', AbortSignal.timeout(5000))).status, 'already_solved');
    assert.equal((await adapter.submit('t1', 'bad', AbortSignal.timeout(5000))).status, 'incorrect');
    assert.equal((await adapter.submit('t1', 'slow', AbortSignal.timeout(5000))).status, 'rate_limited');
    await assert.rejects(
      () => adapter.download({ name: 'x', url: new URL('https://demo.example/evil/x') }, AbortSignal.timeout(5000)),
      (err) => err.code === 'INVALID_PATH',
    );
    // SHA-256 tamper protection
    await writeFile(cfgPath, JSON.stringify({ ...cfg, idPrefix: 'tampered' }), 'utf8');
    await assert.rejects(
      () =>
        loadPlatformAdapter(
          {
            platform: 'generic',
            baseUrl: 'https://demo.example/',
            configPath: '.saturn/platform.json',
            expectedSha256: adapterSha256,
            auth: { token: 'abcdef123456' },
          },
          () => {},
          mockFetch,
          { workspaceRoot: ws },
        ),
      (err) => err.code === 'PLATFORM_ADAPTER_CHANGED',
    );
  } finally {
    await rm(ws, { recursive: true, force: true });
  }
});

test('custom adapter loader enforces allowlisted path and loads Contract v1 module', async () => {
  const ws = await mkdtemp(path.join(os.tmpdir(), 'arena-custom-'));
  const outside = await mkdtemp(path.join(os.tmpdir(), 'arena-outside-'));
  try {
    const adapterDir = path.join(ws, '.saturn', 'adapters');
    await mkdir(adapterDir, { recursive: true });
    const goodPath = path.join(adapterDir, 'sample.mjs');
    const badPath = path.join(outside, 'evil.mjs');
    const code = `export default function createAdapter() {
      return {
        id: 'sample',
        capabilities: { auth: ['token'], hasContainer: false, liveState: false, writeup: false },
        async connect() {},
        async list() { return [{ id: 'sample-1', remoteId: '1', title: 'S1', description: 'D', resources: [], hints: [] }]; },
        async submit(id, ans) { return { submitted: true, correct: ans === 'YES', status: ans === 'YES' ? 'correct' : 'incorrect' }; },
      };
    }`;
    await writeFile(goodPath, code, 'utf8');
    await writeFile(badPath, code, 'utf8');

    await assert.rejects(
      () =>
        loadPlatformAdapter(
          { platform: 'custom', baseUrl: 'https://x.example/', adapterPath: badPath, auth: { token: 'tok_123456' } },
          () => {},
          fetch,
          { workspaceRoot: ws, saturnHome: path.join(ws, '.no-home') },
        ),
      (err) => err.code === 'PLATFORM_INVALID_CONFIG',
    );

    const loaded = await loadPlatformAdapter(
      { platform: 'custom', baseUrl: 'https://x.example/', adapterPath: '.saturn/adapters/sample.mjs', auth: { token: 'tok_123456' } },
      () => {},
      fetch,
      { workspaceRoot: ws, saturnHome: path.join(ws, '.no-home') },
    );
    assert.equal(loaded.adapter.id, 'sample');
    assert.equal((await loaded.adapter.submit('1', 'YES', AbortSignal.timeout(5000))).status, 'correct');
    assert.equal(loaded.adapterSha256.length, 64);
  } finally {
    await rm(ws, { recursive: true, force: true });
    await rm(outside, { recursive: true, force: true });
  }
});

test('scanWorkspace supports skipEmpty option', async () => {
  const ws = await mkdtemp(path.join(os.tmpdir(), 'arena-scan-'));
  try {
    await mkdir(path.join(ws, 'empty-dir'), { recursive: true });
    await mkdir(path.join(ws, 'real-dir'), { recursive: true });
    await writeFile(path.join(ws, 'real-dir', 'README.md'), '# hello', 'utf8');
    const all = await scanWorkspace(ws, ws);
    assert.equal(all.length, 2);
    const nonEmpty = await scanWorkspace(ws, ws, { skipEmpty: true });
    assert.equal(nonEmpty.length, 1);
    assert.equal(nonEmpty[0].id, 'real-dir');
  } finally {
    await rm(ws, { recursive: true, force: true });
  }
});

test('scripts/test-adapter.mjs validates generic example template', async () => {
  const ws = await mkdtemp(path.join(os.tmpdir(), 'arena-cli-'));
  try {
    const adapterDir = path.join(ws, '.saturn', 'adapters');
    await mkdir(adapterDir, { recursive: true });
    const dst = path.join(adapterDir, 'example.json');
    const src = path.join(repoRoot, 'templates', 'platform-generic.example.json');
    const { readFile } = await import('node:fs/promises');
    await writeFile(dst, await readFile(src, 'utf8'), 'utf8');
    const { stdout } = await execFileAsync(process.execPath, [
      path.join(repoRoot, 'scripts', 'test-adapter.mjs'),
      dst,
      '--generic',
    ]);
    const parsed = JSON.parse(stdout);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.adapterId, 'myrace');
  } finally {
    await rm(ws, { recursive: true, force: true });
  }
});
