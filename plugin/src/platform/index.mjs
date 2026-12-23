import { createHash } from 'node:crypto';
import { readFile, realpath } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { atomicWrite, checkedDirectory, fail, safeSegment } from '../board.mjs';
import { ctfd } from './ctfd.mjs';
import { ctfplus } from './ctfplus.mjs';
import { generic, validateGenericConfig } from './generic.mjs';
import { gzctf } from './gzctf.mjs';
import { createTransport, numericId } from './http.mjs';
export { isContainerAlreadyGoneError } from './http.mjs';
export { createInstanceLeaseManager } from './lease.mjs';
export { generic, validateGenericConfig } from './generic.mjs';

export const BUILTIN_PLATFORM_CAPABILITIES = {
  ctfd: { auth: ['token', 'cookie', 'basic'], hasContainer: false, liveState: false, writeup: false, websocket: false },
  gzctf: { auth: ['token', 'cookie', 'basic'], hasContainer: true, liveState: false, writeup: false, websocket: false },
  ctfplus: { auth: ['token', 'cookie', 'basic'], hasContainer: true, liveState: false, writeup: false, websocket: false },
};

/**
 * @typedef {object} PlatformCapabilities
 * @property {string[]} [auth]
 * @property {boolean} [hasContainer]
 * @property {boolean} [liveState]
 * @property {boolean} [writeup]
 * @property {boolean} [websocket]
 */

/**
 * @typedef {object} PlatformAdapter
 * @property {string} [id]
 * @property {PlatformCapabilities} [capabilities]
 * @property {(signal: AbortSignal) => Promise<void>} connect
 * @property {(signal: AbortSignal, options?: object) => Promise<object[]>} list
 * @property {(signal: AbortSignal) => Promise<object | undefined>} [metadata]
 * @property {(section: string, signal: AbortSignal) => Promise<object>} [state]
 * @property {(remoteId: string, action: 'start' | 'stop' | 'renew', signal: AbortSignal) => Promise<object>} [instance]
 * @property {(remoteId: string, answer: string, signal: AbortSignal) => Promise<object>} submit
 * @property {(fileName: string, bytes: Buffer | Uint8Array, signal: AbortSignal) => Promise<object>} [writeupUpload]
 * @property {(resource: {name: string, url: URL}, signal: AbortSignal) => Promise<Buffer>} [download]
 */

function normalizeCapabilities(raw, adapter) {
  return {
    auth: Array.isArray(raw?.auth) && raw.auth.length > 0 ? raw.auth.map(String) : ['token', 'cookie', 'basic'],
    hasContainer: Boolean(raw?.hasContainer ?? false),
    liveState: Boolean(raw?.liveState ?? typeof adapter?.state === 'function'),
    writeup: Boolean(raw?.writeup ?? typeof adapter?.writeupUpload === 'function'),
    websocket: Boolean(raw?.websocket ?? false),
  };
}

function attachDefaults(adapter, platform, rawCaps) {
  if (!adapter || typeof adapter !== 'object') {
    throw fail('PLATFORM_INVALID_ADAPTER', 'Adapter factory must return an object.');
  }
  for (const required of ['connect', 'list', 'submit']) {
    if (typeof adapter[required] !== 'function') {
      throw fail('PLATFORM_INVALID_ADAPTER', `Platform adapter is missing required method "${required}()".`);
    }
  }
  const capabilities = normalizeCapabilities(rawCaps ?? adapter.capabilities, adapter);
  return {
    ...adapter,
    id: typeof adapter.id === 'string' && adapter.id.trim() ? adapter.id.trim() : platform,
    capabilities,
    instance:
      typeof adapter.instance === 'function'
        ? adapter.instance.bind(adapter)
        : async () => ({
            supported: false,
            code: 'PLATFORM_UNSUPPORTED',
            message: `Platform "${platform}" does not support dynamic challenge instances.`,
          }),
    download:
      typeof adapter.download === 'function'
        ? adapter.download.bind(adapter)
        : async () => {
            throw fail('PLATFORM_UNSUPPORTED', `Platform "${platform}" does not support attachment downloads.`);
          },
  };
}

function isInsideDir(parent, target) {
  const rel = path.relative(parent, target);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

export async function resolveAllowedExternalPath(rawPath, { workspaceRoot, saturnHome, allowedExts, allowPlatformJson = false }) {
  if (typeof rawPath !== 'string' || !rawPath.trim()) {
    throw fail('PLATFORM_INVALID_CONFIG', 'Expected a non-empty adapter/config path.');
  }
  const candidate = path.isAbsolute(rawPath)
    ? path.resolve(rawPath)
    : path.resolve(workspaceRoot ?? process.cwd(), rawPath);
  const ext = path.extname(candidate).toLowerCase();
  if (!allowedExts.includes(ext)) {
    throw fail('PLATFORM_INVALID_CONFIG', `Expected file extension ${allowedExts.join(' or ')}, got "${ext || '(none)'}".`);
  }
  let resolved;
  try {
    resolved = await realpath(candidate);
  } catch {
    throw fail('PLATFORM_INVALID_CONFIG', `Adapter/config file not found: ${rawPath}`);
  }
  const resolvedExt = path.extname(resolved).toLowerCase();
  if (!allowedExts.includes(resolvedExt)) {
    throw fail('PLATFORM_INVALID_CONFIG', 'Resolved adapter/config file has a disallowed extension.');
  }
  const allowedRoots = [];
  if (workspaceRoot) {
    try {
      allowedRoots.push(await realpath(path.join(workspaceRoot, '.saturn', 'adapters')));
    } catch {
      // Directory may not exist yet.
    }
    if (allowPlatformJson) {
      try {
        const directJson = await realpath(path.join(workspaceRoot, '.saturn', 'platform.json'));
        if (resolved === directJson) return resolved;
      } catch {
        // Optional file.
      }
    }
  }
  const homeDir = saturnHome ?? process.env.SATURN_HOME ?? path.join(os.homedir(), '.saturn');
  try {
    allowedRoots.push(await realpath(path.join(homeDir, 'adapters')));
  } catch {
    // Directory may not exist yet.
  }
  if (!allowedRoots.some((root) => isInsideDir(root, resolved))) {
    throw fail(
      'PLATFORM_INVALID_CONFIG',
      'External adapter/config paths must reside inside <workspace>/.saturn/adapters/ (or .saturn/platform.json for generic JSON) or ~/.saturn/adapters/.',
    );
  }
  return resolved;
}

export function resolveRemoteChallengeId(challenge, connection) {
  if (!challenge.platform || challenge.platform !== connection.platform) {
    throw fail(
      'PLATFORM_MISMATCH',
      `Challenge "${challenge.id}" is not bound to platform "${connection.platform}".`,
    );
  }
  if (connection.platform === 'ctfd') {
    const match = /^ctfd-(\d+)$/u.exec(challenge.id);
    return numericId(challenge.remoteId ?? match?.[1]);
  }
  if (connection.platform === 'gzctf') {
    const match = /^gzctf-(\d+)-(\d+)$/u.exec(challenge.id);
    if (match && connection.gameId !== undefined && match[1] !== String(connection.gameId)) {
      throw fail('PLATFORM_MISMATCH', `Challenge "${challenge.id}" belongs to a different GZCTF game.`);
    }
    return numericId(challenge.remoteId ?? match?.[2]);
  }
  if (connection.platform === 'ctfplus') {
    const match = /^ctfplus-(\d+)$/u.exec(challenge.id);
    return numericId(challenge.remoteId ?? match?.[1]);
  }
  if (connection.platform === 'generic' || connection.platform === 'custom') {
    const resolved =
      typeof challenge.remoteId === 'string' || typeof challenge.remoteId === 'number'
        ? String(challenge.remoteId).trim()
        : typeof challenge.id === 'string'
          ? challenge.id.trim()
          : '';
    if (!resolved) {
      throw fail('PLATFORM_INVALID_RESPONSE', `Challenge "${challenge.id}" is missing remoteId.`);
    }
    return resolved;
  }
  throw fail('PLATFORM_INVALID_TYPE', 'Unsupported competition platform.');
}

function validateAuth(auth) {
  const credentials = [auth?.token, auth?.cookie, auth?.username && auth?.password].filter(Boolean);
  if (credentials.length !== 1 || Boolean(auth?.username) !== Boolean(auth?.password)) {
    throw fail('PLATFORM_INVALID_AUTH', 'Supply a token, cookie, or username and password.');
  }
}

/**
 * Synchronous factory for built-in standard platforms (ctfd, gzctf, ctfplus).
 * @returns {PlatformAdapter}
 */
export function platformAdapter(
  { platform, baseUrl, auth, gameId, portalBaseUrl, insecureTls },
  registerSecret,
  fetcher,
) {
  validateAuth(auth);
  const transport = createTransport(baseUrl, auth, registerSecret, fetcher, { insecureTls });
  if (platform === 'ctfd') {
    return attachDefaults(ctfd(transport, auth), 'ctfd', BUILTIN_PLATFORM_CAPABILITIES.ctfd);
  }
  if (platform === 'gzctf') {
    if (!gameId) throw fail('PLATFORM_GAME_REQUIRED', 'GZCTF requires a game ID.');
    return attachDefaults(gzctf(transport, auth, gameId), 'gzctf', BUILTIN_PLATFORM_CAPABILITIES.gzctf);
  }
  if (platform === 'ctfplus') {
    return attachDefaults(
      ctfplus(transport, auth, { baseUrl, gameId, portalBaseUrl, registerSecret, fetcher }),
      'ctfplus',
      BUILTIN_PLATFORM_CAPABILITIES.ctfplus,
    );
  }
  throw fail(
    'PLATFORM_INVALID_TYPE',
    'Unsupported built-in platform. Use "ctfd", "gzctf", "ctfplus", or load a workspace adapter with "generic" / "custom".',
  );
}

/**
 * Async loader supporting built-in platforms, declarative JSON ("generic"),
 * and workspace-scoped hot-pluggable adapters ("custom").
 */
export async function loadPlatformAdapter(input, registerSecret, fetcher, options = {}) {
  const { platform, baseUrl, auth, gameId, insecureTls, configPath, adapterPath, expectedSha256 } = input;
  if (platform === 'ctfd' || platform === 'gzctf' || platform === 'ctfplus') {
    const adapter = platformAdapter(input, registerSecret, fetcher);
    return { adapter, capabilities: adapter.capabilities };
  }
  if (platform === 'generic') {
    validateAuth(auth);
    const resolvedConfig = await resolveAllowedExternalPath(configPath ?? '.saturn/platform.json', {
      workspaceRoot: options.workspaceRoot,
      saturnHome: options.saturnHome,
      allowedExts: ['.json'],
      allowPlatformJson: true,
    });
    const rawText = await readFile(resolvedConfig, 'utf8');
    let parsed;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      throw fail('PLATFORM_INVALID_CONFIG', `Invalid JSON in generic platform config: ${configPath}`);
    }
    validateGenericConfig(parsed);
    const effectiveBaseUrl = baseUrl ?? parsed.baseUrl;
    const effectiveInsecure = insecureTls ?? Boolean(parsed.insecureTls);
    const transport = createTransport(effectiveBaseUrl, auth, registerSecret, fetcher, {
      insecureTls: effectiveInsecure,
    });
    const sha256 = createHash('sha256').update(rawText).digest('hex');
    if (expectedSha256 && expectedSha256 !== sha256) {
      throw fail('PLATFORM_ADAPTER_CHANGED', 'Generic platform config changed since last connect. Reconnect explicitly.');
    }
    const adapter = attachDefaults(generic(transport, auth, parsed, gameId), 'generic');
    return { adapter, capabilities: adapter.capabilities, configPath: resolvedConfig, adapterSha256: sha256 };
  }
  if (platform === 'custom') {
    validateAuth(auth);
    if (!adapterPath) {
      throw fail('PLATFORM_INVALID_CONFIG', 'Platform "custom" requires "adapterPath" inside .saturn/adapters/ or ~/.saturn/adapters/.');
    }
    const resolvedAdapter = await resolveAllowedExternalPath(adapterPath, {
      workspaceRoot: options.workspaceRoot,
      saturnHome: options.saturnHome,
      allowedExts: ['.mjs', '.js'],
      allowPlatformJson: false,
    });
    const sourceBytes = await readFile(resolvedAdapter);
    const sha256 = createHash('sha256').update(sourceBytes).digest('hex');
    if (expectedSha256 && expectedSha256 !== sha256) {
      throw fail('PLATFORM_ADAPTER_CHANGED', 'Custom adapter file changed since last connect. Reconnect explicitly.');
    }
    const mod = await import(pathToFileURL(resolvedAdapter).href);
    const factory = typeof mod.default === 'function' ? mod.default : mod.createAdapter;
    if (typeof factory !== 'function') {
      throw fail('PLATFORM_INVALID_ADAPTER', 'Custom adapter must export a default factory function (or named "createAdapter").');
    }
    const transport = createTransport(baseUrl, auth, registerSecret, fetcher, { insecureTls });
    const rawAdapter = await factory({
      transport,
      baseUrl,
      auth,
      gameId,
      insecureTls: Boolean(insecureTls),
      registerSecret,
      fetcher,
    });
    const adapter = attachDefaults(rawAdapter, 'custom');
    return { adapter, capabilities: adapter.capabilities, adapterPath: resolvedAdapter, adapterSha256: sha256 };
  }
  throw fail('PLATFORM_INVALID_TYPE', 'Unsupported competition platform.');
}

const SYNC_CONCURRENCY = 4;

export async function syncPlatform(adapter, platform, board, redact, signal, options = {}) {
  const meta = await adapter.metadata?.(signal).catch(() => undefined);
  const listOptions = options.challengeIds ? { challengeIds: options.challengeIds } : undefined;
  const allItems = await adapter.list(signal, listOptions);
  const categorySet =
    Array.isArray(options.categories) && options.categories.length
      ? new Set(options.categories.map((cat) => String(cat).trim().toLowerCase()).filter(Boolean))
      : undefined;
  const idSet =
    Array.isArray(options.challengeIds) && options.challengeIds.length
      ? new Set(options.challengeIds.map((id) => String(id).trim()).filter(Boolean))
      : undefined;
  const items = allItems.filter((item) => {
    const catOk =
      !categorySet ||
      [item.category, ...(Array.isArray(item.tags) ? item.tags : [])].some(
        (value) => typeof value === 'string' && value.trim() && categorySet.has(value.trim().toLowerCase()),
      );
    const idOk =
      !idSet || idSet.has(item.id) || (item.remoteId !== undefined && idSet.has(String(item.remoteId)));
    return catOk && idOk;
  });
  const downloadAttachments = options.downloadAttachments !== false;
  const merged = new Array(items.length);
  const failedAttachments = [];
  let downloadedAttachments = 0;
  let cursor = 0;

  const targetRoot = (await board.ensureAssetsRoot?.()) ?? board.assetsRoot ?? board.root;

  function renderPlatformDescription(item) {
    let text = item.description;
    if (typeof item.connectionInfo === 'string' && item.connectionInfo.trim()) {
      text += `\n\n## Connection\n\n\`${item.connectionInfo.trim()}\`\n`;
    }
    if (Array.isArray(item.hints) && item.hints.length > 0) {
      const lines = item.hints.map((hint, idx) => {
        const label = hint.title ? `${hint.title} (cost ${hint.cost ?? 0})` : `Hint ${idx + 1} (cost ${hint.cost ?? 0})`;
        return hint.content
          ? `- **${label}**: ${hint.content}`
          : `- **${label}**: [locked${hint.id !== undefined ? `, id=${hint.id}` : ''}]`;
      });
      text += `\n\n## Hints\n\n${lines.join('\n')}\n`;
    }
    return text;
  }

  async function processItem() {
    while (cursor < items.length) {
      const index = cursor++;
      signal.throwIfAborted();
      const { resources = [], hints, ...item } = items[index];
      if (typeof item.title !== 'string' || typeof item.description !== 'string')
        throw fail('PLATFORM_INVALID_RESPONSE', 'Invalid challenge title or description.');
      const names = new Set();
      for (const resource of resources) {
        const name = safeSegment(resource.name).normalize('NFC').toLowerCase();
        if (names.has(name)) throw fail('INVALID_PATH', 'Duplicate attachment names in a challenge.');
        names.add(name);
      }
      const directory = await checkedDirectory(targetRoot, [item.id], true);
      const descriptionFile = 'platform-description.md';
      await atomicWrite(path.join(directory, descriptionFile), redact(renderPlatformDescription(items[index])));
      let attachments;
      let attachmentHashes;
      if (downloadAttachments) {
        attachments = [];
        attachmentHashes = {};
        if (resources.length) {
          const attachmentDirectory = await checkedDirectory(directory, ['attachments'], true);
          for (const resource of resources) {
            try {
              const bytes = await adapter.download(resource, signal);
              await atomicWrite(path.join(attachmentDirectory, resource.name), bytes);
              const relPath = 'attachments/' + resource.name;
              attachments.push(relPath);
              if (bytes.length >= 64) {
                attachmentHashes[relPath] = createHash('sha256').update(bytes).digest('hex');
              }
              downloadedAttachments += 1;
            } catch (error) {
              if (signal.aborted || error?.code === 'INVALID_PATH') throw error;
              failedAttachments.push({
                challengeId: item.id,
                name: resource.name,
                code: typeof error?.code === 'string' ? error.code : 'DOWNLOAD_FAILED',
                message: redact(error instanceof Error && error.message ? error.message : 'Attachment download failed.'),
              });
            }
          }
        }
      }
      const lockedHints = Array.isArray(hints)
        ? hints
            .filter((hint) => hint && hint.locked === true)
            .map((hint) => ({
              ...(hint.id !== undefined && hint.id !== null ? { id: hint.id } : {}),
              ...(hint.title ? { title: hint.title } : {}),
              cost: typeof hint.cost === 'number' && Number.isFinite(hint.cost) ? hint.cost : 0,
            }))
        : [];
      merged[index] = {
        ...item,
        descriptionFile,
        ...(attachments !== undefined ? { attachments } : {}),
        ...(attachmentHashes && Object.keys(attachmentHashes).length > 0 ? { attachmentHashes } : {}),
        ...(lockedHints.length > 0 ? { lockedHints } : {}),
        platform,
        workSubpath: item.id,
      };
    }
  }

  const workerCount = Math.min(SYNC_CONCURRENCY, items.length);
  if (workerCount > 0) {
    await Promise.all(Array.from({ length: workerCount }, () => processItem()));
  }

  if (meta && Object.keys(meta).length) {
    await board.change((current) => {
      Object.assign(current.metadata, meta);
    });
  }
  const snapshot = await board.merge(merged);
  return {
    snapshot,
    syncedSubpaths: merged.map((entry) => entry.workSubpath),
    downloadedAttachments,
    failedAttachments,
  };
}
