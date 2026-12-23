import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { access, readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import plugin, { settingsFor } from '../plugin/index.mjs';

const execFileAsync = promisify(execFile);
const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, '..');
const MAX_PROMPT_BYTES = 16 * 1024;

function parseSections(text) {
  const sections = new Map();
  let current = '';
  let pending;
  const commit = (stripComment = false) => {
    if (!pending) return;
    if (!sections.has(current)) sections.set(current, new Map());
    const value = pending.lines.join('\n').trim();
    sections.get(current).set(pending.key, stripComment ? value.replace(/\s+#[^\n]*$/, '') : value);
    pending = undefined;
  };
  for (const line of text.split(/\r?\n/)) {
    if (pending?.mode === 'string') {
      pending.lines.push(line);
      if (line.includes('"""')) {
        pending.mode = undefined;
        commit();
      }
      continue;
    }
    if (pending?.mode === 'array') {
      pending.lines.push(line);
      if (line.includes(']')) {
        pending.mode = undefined;
        commit();
      }
      continue;
    }
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const header = /^\[\[(.+)\]\]$/.exec(trimmed) ?? /^\[(.+)\]$/.exec(trimmed);
    if (header) {
      commit();
      current = header[1];
      continue;
    }
    const kv = /^([A-Za-z0-9_]+)\s*=\s*(.*)$/.exec(line);
    if (!kv) continue;
    const [, key, rest] = kv;
    const value = rest.trim();
    if (value.startsWith('"""') && !value.slice(3).includes('"""')) {
      pending = { key, lines: [value], mode: 'string' };
      continue;
    }
    if (value.startsWith('[') && !value.includes(']')) {
      pending = { key, lines: [value], mode: 'array' };
      continue;
    }
    pending = { key, lines: [value], mode: undefined };
    commit(true);
  }
  commit();
  return sections;
}

const read = (sections, section, key) => {
  const table = sections.get(section);
  assert.ok(table, `Missing section [${section}]`);
  assert.ok(table.has(key), `Missing key ${key} in [${section}]`);
  return table.get(key);
};
const strip = (value) => value.replace(/^["']|["']$/g, '');
const num = (value) => Number(value.replaceAll('_', ''));
const flag = (value) => value === 'true';
const strings = (value) => [...value.matchAll(/"([^"]+)"/g)].map((m) => m[1]);

const modeText = await readFile(path.join(repo, 'mode.toml'), 'utf8');
const sections = parseSections(modeText);
const MODE = 'modes."arena@1"';

it('declares Mode Bundle v1 metadata for arena-mode (arena@1 only, no ctf@1)', () => {
  assert.equal(num(read(sections, 'bundle', 'schema_version')), 1);
  assert.equal(strip(read(sections, 'bundle', 'name')), 'arena-mode');
  assert.equal(strip(read(sections, 'bundle', 'version')), '0.1.0');
  assert.equal(strip(read(sections, 'bundle', 'min_saturn_version')), '0.1.5-dev.5');
  assert.equal(strip(read(sections, 'bundle', 'license')), 'AGPL-3.0-only');
  assert.equal(flag(read(sections, MODE, 'remote_write')), false);
  assert.equal(sections.has('modes."ctf@1"'), false, 'ctf@1 must not remain as a separate mode');
  assert.equal(sections.has('modes."pentest@1"'), false, 'pentest@1 must not remain as a separate mode');
  assert.equal(flag(read(sections, `${MODE}.plugins.arena.config`, 'share_wiki_artifacts')), false);
  assert.match(modeText, /\[\[commands\]\][\s\S]*name\s*=\s*"arena-status"/);
  assert.match(modeText, /\[\[commands\]\][\s\S]*name\s*=\s*"arena-archive"/);
  assert.equal(typeof plugin.setupCommands, 'function');
});

it('externalizes prompts into <=16 KiB UTF-8 LF Markdown covering CTF + Pentest + Reverse + Kernel + GDB-MCP', async () => {
  assert.equal(strip(read(sections, `${MODE}.prompts`, 'instructions_file')), './prompts/instructions.md');
  assert.equal(strip(read(sections, `${MODE}.prompts.roles.main`, 'text_file')), './prompts/main.md');
  assert.equal(strip(read(sections, `${MODE}.prompts.roles.worker`, 'text_file')), './prompts/worker.md');

  const promptContents = {};
  for (const name of ['instructions.md', 'main.md', 'worker.md']) {
    const filePath = path.join(repo, 'prompts', name);
    const bytes = await readFile(filePath);
    assert.ok(bytes.byteLength > 0 && bytes.byteLength <= MAX_PROMPT_BYTES, `${name} exceeds 16 KiB`);
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    assert.ok(!text.includes('\0'), `${name} contains NUL byte`);
    assert.ok(!text.includes('\r\n'), `${name} must use LF line endings`);
    promptContents[name] = text;
  }

  assert.match(promptContents['instructions.md'], /<scope_and_authority>/);
  assert.match(promptContents['instructions.md'], /<untrusted_data_policy>/);
  assert.match(promptContents['instructions.md'], /<evidence_integrity>/);
  assert.match(promptContents['instructions.md'], /arena_add_credential/);

  assert.match(promptContents['main.md'], /arena_scan_workspace/);
  assert.match(promptContents['main.md'], /arena_board_init/);
  assert.match(promptContents['main.md'], /arena_kernel_bootstrap/);
  assert.match(promptContents['main.md'], /Wave 0/);
  assert.match(promptContents['main.md'], /Wave 5/);
  assert.match(promptContents['main.md'], /layer_loop/);
  assert.match(promptContents['main.md'], /arena_bind_c2/);
  assert.match(promptContents['main.md'], /arena_report_export/);
  assert.match(promptContents['main.md'], /arena_export_writeup/);

  assert.match(promptContents['worker.md'], /gdb_snapshot/);
  assert.match(promptContents['worker.md'], /gdb-mcp-debugging/);
  assert.match(promptContents['worker.md'], /kenv\.py/);
  assert.match(promptContents['worker.md'], /polaris\/saturn-sandbox-re/);
  assert.match(promptContents['worker.md'], /re-triage/);
  assert.match(promptContents['worker.md'], /ghidra-decomp/);
  assert.match(promptContents['worker.md'], /arena_add_asset/);
  assert.match(promptContents['worker.md'], /arena_add_credential/);
});

it('configures sandbox with polaris/saturn-sandbox-re:latest, KVM, SYS_PTRACE, and unified plugin tools', () => {
  const sandbox = `${MODE}.sandbox`;
  assert.equal(strip(read(sections, sandbox, 'backend')), 'docker');
  assert.equal(strip(read(sections, sandbox, 'scope')), 'per_run_and_worker');
  assert.equal(strip(read(sections, sandbox, 'image')), 'polaris/saturn-sandbox-re:latest');
  assert.equal(flag(read(sections, sandbox, 'kvm')), true);
  assert.deepEqual(strings(read(sections, sandbox, 'cap_add')), ['SYS_PTRACE']);
  assert.deepEqual(strings(read(sections, sandbox, 'snapshot_exclude')), [
    '.saturn-gdb-cache',
    '.saturn-re',
    'debs',
    'glibc223',
    'libcdir',
    'env',
    'run',
    '__pycache__',
  ]);
  assert.equal(strip(read(sections, sandbox, 'fallback_policy')), 'fail_closed');
  assert.equal(flag(read(sections, `${MODE}.team`, 'async_workers')), true);
  assert.equal(read(sections, sandbox, 'readonly_mounts'), '[]');

  const pluginSection = `${MODE}.plugins.arena`;
  assert.equal(flag(read(sections, pluginSection, 'enabled')), true);
  assert.equal(strip(read(sections, pluginSection, 'entry')), './plugin/index.mjs');
  const allowed = new Set(strings(read(sections, pluginSection, 'allowed_tools')));
  for (const requiredTool of [
    'arena_board_status',
    'arena_query_ledger',
    'arena_scan_workspace',
    'arena_board_init',
    'arena_board_register',
    'arena_board_update',
    'arena_record_fact',
    'arena_record_hypothesis',
    'arena_record_finding',
    'arena_add_access',
    'arena_add_asset',
    'arena_add_edge',
    'arena_add_credential',
    'arena_bind_c2',
    'arena_set_objective',
    'arena_report_export',
    'arena_export_writeup',
    'arena_kernel_bootstrap',
    'arena_platform_connect',
    'arena_platform_sync',
    'arena_platform_state',
    'arena_platform_writeup',
    'arena_platform_instance',
    'arena_platform_submit',
    'gdb_snapshot',
    'gdb_open',
    'gdb_break',
    'gdb_exec',
    'gdb_inspect',
    'gdb_eval',
    'gdb_close',
  ]) {
    assert.ok(allowed.has(requiredTool), `Missing tool ${requiredTool} in allowed_tools`);
  }

  const workerDenied = new Set(strings(read(sections, `${MODE}.tools.roles.worker`, 'denied_tools')));
  assert.ok(workerDenied.has('arena_board_update'), 'workers must not self-update board status');
  assert.ok(workerDenied.has('arena_report_export'), 'workers must not export reports');

  const cfg = `${MODE}.plugins.arena.config`;
  assert.equal(strip(read(sections, cfg, 'wiki_raw_dir')), '.saturn-wiki/raw/arena');
  assert.equal(flag(read(sections, cfg, 'envelope_tool_results')), true);
  assert.equal(flag(read(sections, cfg, 'guard_dispatch')), true);
  assert.equal(plugin.id, 'arena');
  assert.equal(settingsFor({}).envelopeToolResults, true);
  assert.equal(settingsFor({}).guardDispatch, true);
});

it('keeps skills.manifest.json bundled_skills in exact sync with shipped skills/', async () => {
  const manifest = JSON.parse(await readFile(path.join(repo, 'skills.manifest.json'), 'utf8'));
  assert.equal(manifest.bundles, 'arena-mode');
  const entries = await readdir(path.join(repo, 'skills'), { withFileTypes: true });
  const diskSkills = entries
    .filter((e) => e.isDirectory())
    .map((e) => e.name)
    .sort();
  const manifestSkills = [...manifest.bundled_skills].sort();
  assert.deepEqual(manifestSkills, diskSkills);
  assert.ok(diskSkills.includes('gdb-mcp-debugging'));
  assert.ok(diskSkills.includes('platform-adapt'));
  assert.deepEqual(diskSkills, ['gdb-mcp-debugging', 'platform-adapt']);
  for (const name of diskSkills) {
    const skillText = await readFile(path.join(repo, 'skills', name, 'SKILL.md'), 'utf8');
    assert.ok(
      !/\b(?:pt|ctf)_(?:board|record|add|bind|set|report|export|query|scan|kernel|platform)_[a-z_]+\b/.test(skillText),
      `Skill ${name}/SKILL.md still references stale pt_*/ctf_* tool name`,
    );
  }
});

it('ships reverse and ICS Docker assets and kernel helper', async () => {
  for (const rel of [
    'docker/reverse/Dockerfile',
    'docker/ics/Dockerfile',
    'docker/reverse/bin/re-triage',
    'docker/reverse/bin/ghidra-decomp',
    'templates/adapter-template.mjs',
    'templates/platform-generic.example.json',
    'scripts/test-adapter.mjs',
    'assets/kernel/kenv.py',
    'assets/pentest-wiki-schema.md',
    'assets/ctf-wiki-schema.md',
    'assets/vuln-wiki-schema.md',
  ]) {
    await access(path.join(repo, rel));
  }
});

it('passes saturn mode check when saturn CLI is installed', async () => {
  try {
    const { stdout } = await execFileAsync(process.platform === 'win32' ? 'saturn.cmd' : 'saturn', ['mode', 'check', '.'], {
      cwd: repo,
      shell: process.platform === 'win32',
    });
    assert.match(stdout, /arena@1/);
  } catch (error) {
    if (error?.code === 'ENOENT') return;
    throw error;
  }
});
