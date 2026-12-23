#!/usr/bin/env node
/**
 * Install the tactical skills listed in skills.manifest.json into the user
 * skill directory ($SATURN_HOME/skills). They are deliberately not vendored:
 * third-party playbooks stay in the team's own skill library.
 *
 * Usage:
 *   node scripts/install-skills.mjs [--from <dir>] [--to <dir>] [--force] [--dry-run]
 *
 * Defaults:
 *   --from  $PENTEST_SKILL_SOURCE  (required: path to an existing skill library)
 *   --to    $SATURN_HOME/skills    ||  ~/.saturn/skills
 */
import { cp, mkdir, readdir, readFile, stat } from 'node:fs/promises';
import { homedir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const manifestPath = path.join(here, '..', 'skills.manifest.json');

function parseArgs(argv) {
  const out = { force: false, dryRun: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--force') out.force = true;
    else if (arg === '--dry-run') out.dryRun = true;
    else if (arg === '--from') out.from = argv[++i];
    else if (arg === '--to') out.to = argv[++i];
    else throw new Error(`unknown argument: ${arg}`);
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));
const source = args.from ?? process.env.PENTEST_SKILL_SOURCE;
if (!source) {
  throw new Error('pass --from <dir> or set PENTEST_SKILL_SOURCE to a directory that holds the skills listed in skills.manifest.json');
}
const from = path.resolve(source);
const to = path.resolve(args.to ?? path.join(process.env.SATURN_HOME ?? path.join(homedir(), '.saturn'), 'skills'));

const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
if (!Array.isArray(manifest.skills) || manifest.skills.length === 0) {
  throw new Error('skills.manifest.json has no skills');
}

await stat(from).catch(() => {
  throw new Error(`skill source not found: ${from}`);
});

const available = new Set(
  (await readdir(from, { withFileTypes: true })).filter((e) => e.isDirectory()).map((e) => e.name),
);

const installed = [];
const skipped = [];
const missing = [];

if (!args.dryRun) await mkdir(to, { recursive: true });

for (const entry of manifest.skills) {
  const name = entry.name;
  if (!available.has(name)) {
    missing.push(name);
    continue;
  }
  const target = path.join(to, name);
  const exists = await stat(target).then(
    () => true,
    () => false,
  );
  if (exists && !args.force) {
    skipped.push(name);
    continue;
  }
  if (!args.dryRun) {
    await cp(path.join(from, name), target, {
      recursive: true,
      force: true,
      filter: (src) => !/(^|[\\/])(__pycache__|node_modules|\.git)([\\/]|$)/.test(src),
    });
  }
  installed.push(name);
}

console.log(
  JSON.stringify(
    {
      from,
      to,
      dryRun: args.dryRun,
      installed: installed.length,
      skipped: skipped.length,
      missing: missing.length,
      missingNames: missing,
    },
    null,
    2,
  ),
);
if (missing.length) process.exitCode = 2;
