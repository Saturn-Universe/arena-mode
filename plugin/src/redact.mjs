/**
 * Sanitization + path containment for writeup export.
 *
 * Adapted from the proven ctf-mode pipeline: same token/credential/endpoint
 * patterns; no scoring fields are carried into a pentest result.
 */
import { lstat, mkdir, realpath } from 'node:fs/promises';
import path from 'node:path';

export const DEFAULT_WIKI_RAW_DIR = '.saturn-wiki/raw/arena';

export function fail(code, message) {
  return Object.assign(new Error(message), { code });
}

const PEM_KEY_BLOCK_PATTERN =
  /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----/gu;
const PEM_KEY_HEADER_PATTERN = /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/gu;

const TOKEN_PATTERNS = [
  /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/gu,
  /\bAIza[A-Za-z0-9_-]{35}\b/gu,
  /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b/gu,
  /\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{12,})\b/gu,
  /\b(?:Bearer|Token)[ \t]+[A-Za-z0-9._~+/=-]{8,}/giu,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/gu,
  /\b[a-f0-9]{32}\b/gu,
  /\b[A-Za-z0-9+/]{400,}={0,2}\b/gu,
];

const INLINE_CREDENTIAL_PATTERN =
  /\b(api[_-]?key|api[_-]?token|access[_-]?token|auth[_-]?token|secret[_-]?key|aws_secret_access_key|AZURE_CLIENT_SECRET|GOOGLE_API_KEY|password|passwd|pwd|Cookie|Authorization|Set-Cookie)([ \t]*[:=][ \t]*)(["']?)[A-Za-z0-9._~+/;=%-]{8,}\3/giu;

const NTLM_HASH_PATTERN = /\b[a-f0-9]{32}:[a-f0-9]{32}\b/giu;

const IPV4_PORT_PATTERN = /\b((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})\b/gu;
const NC_IPV4_PORT_PATTERN = /\b(nc|ncat)[ \t]+((?:\d{1,3}\.){3}\d{1,3})[ \t]+(\d{1,5})\b/giu;
const IPV6_PORT_PATTERN = /\[([0-9a-fA-F:]+)\]:(\d{1,5})\b/gu;

function isValidIpv4(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    const n = Number(part);
    return Number.isInteger(n) && n >= 0 && n <= 255;
  });
}

function isValidPort(portText) {
  const port = Number(portText);
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

export function safeSegment(raw) {
  const text = String(raw ?? '').trim();
  if (
    !text ||
    text.length > 180 ||
    text === '.' ||
    text === '..' ||
    text === '.git' ||
    text === '.saturn' ||
    /^\.env(?:\.|$)/iu.test(text) ||
    /[<>:"/\\|?*\u0000-\u001f]/u.test(text) ||
    /[. ]$/u.test(text) ||
    /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/iu.test(text)
  ) {
    throw fail('INVALID_PATH', 'Path segment must be a single portable directory name.');
  }
  return text;
}

export function normalizeWikiRawDir(rawDir = DEFAULT_WIKI_RAW_DIR) {
  if (typeof rawDir !== 'string' || /[\0\r\n]/u.test(rawDir)) {
    throw fail('INVALID_PATH', 'Invalid wiki_raw_dir configuration.');
  }
  const trimmed = rawDir.trim().replaceAll('\\', '/').replace(/\/+$/u, '');
  if (!trimmed || trimmed.startsWith('/') || /^[a-zA-Z]:/u.test(trimmed)) {
    throw fail('INVALID_PATH', 'wiki_raw_dir must be a workspace-relative path.');
  }
  const segments = trimmed.split('/');
  for (const segment of segments) safeSegment(segment);
  return { normalized: segments.join('/'), segments };
}

export function sanitizeWriteupText(rawText, hostRedact) {
  const input = typeof rawText === 'string' ? rawText : String(rawText ?? '');
  const before = (input.match(/\[REDACTED/gu) ?? []).length;
  let text = typeof hostRedact === 'function' ? String(hostRedact(input) ?? input) : input;
  let tokens = Math.max(0, (text.match(/\[REDACTED/gu) ?? []).length - before);
  let endpoints = 0;

  text = text.replace(PEM_KEY_BLOCK_PATTERN, () => {
    tokens += 1;
    return '[REDACTED_TOKEN]';
  });
  text = text.replace(PEM_KEY_HEADER_PATTERN, () => {
    tokens += 1;
    return '[REDACTED_TOKEN]';
  });
  for (const pattern of TOKEN_PATTERNS) {
    text = text.replace(pattern, () => {
      tokens += 1;
      return '[REDACTED_TOKEN]';
    });
  }
  text = text.replace(INLINE_CREDENTIAL_PATTERN, (_m, key, sep) => {
    tokens += 1;
    return key + sep + '[REDACTED_TOKEN]';
  });
  text = text.replace(NTLM_HASH_PATTERN, () => {
    tokens += 1;
    return '[REDACTED_TOKEN]';
  });
  text = text.replace(NC_IPV4_PORT_PATTERN, (full, cmd, ip, port) => {
    if (!isValidIpv4(ip) || !isValidPort(port)) return full;
    endpoints += 1;
    return cmd + ' [REDACTED_ENDPOINT]';
  });
  text = text.replace(IPV4_PORT_PATTERN, (full, ip, port) => {
    if (!isValidIpv4(ip) || !isValidPort(port)) return full;
    endpoints += 1;
    return '[REDACTED_ENDPOINT]';
  });
  text = text.replace(IPV6_PORT_PATTERN, (full, host, port) => {
    if (!host.includes(':') || !isValidPort(port)) return full;
    endpoints += 1;
    return '[REDACTED_ENDPOINT]';
  });

  return {
    text,
    redactionCount: tokens + endpoints,
    redactionsByKind: { tokens, endpoints },
  };
}

async function ensureRealDir(root, target) {
  const info = await lstat(target).catch((error) => {
    if (error?.code !== 'ENOENT') throw error;
    return undefined;
  });
  if (!info) await mkdir(target);
  else if (info.isSymbolicLink() || !info.isDirectory()) {
    throw fail('INVALID_PATH', 'Writeup directory must be a real directory inside the workspace.');
  }
  const resolved = await realpath(target);
  const rel = path.relative(root, resolved);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw fail('INVALID_PATH', 'Writeup directory escapes the workspace.');
  }
}

export async function resolveContainedOutputPath(workspaceRoot, wikiRawDir, eventSegment, fileSegment) {
  const realRoot = await realpath(workspaceRoot);
  const { segments } = normalizeWikiRawDir(wikiRawDir);
  const safeEvent = safeSegment(eventSegment);
  const safeFile = safeSegment(fileSegment);

  let current = realRoot;
  for (const segment of [...segments, safeEvent]) {
    current = path.join(current, segment);
    await ensureRealDir(realRoot, current);
  }

  const absolutePath = path.join(current, safeFile + '.md');
  const info = await lstat(absolutePath).catch((error) => {
    if (error?.code !== 'ENOENT') throw error;
    return undefined;
  });
  if (info && (info.isSymbolicLink() || !info.isFile())) {
    throw fail('INVALID_PATH', 'Writeup target must be a regular file.');
  }
  return {
    absolutePath,
    relativePath: [...segments, safeEvent, safeFile + '.md'].join('/'),
  };
}
