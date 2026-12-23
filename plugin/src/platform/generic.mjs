import { fail, safeSegment } from '../board.mjs';
import { jsonResponse, normalizeContainerInfo, optionalJsonResponse } from './http.mjs';

function getPath(root, dotted) {
  if (typeof dotted !== 'string' || !dotted.trim()) return undefined;
  let cursor = root;
  for (const part of dotted.split('.')) {
    if (cursor === null || cursor === undefined || typeof cursor !== 'object') return undefined;
    if (part === '__proto__' || part === 'constructor' || part === 'prototype') return undefined;
    cursor = cursor[part];
  }
  return cursor;
}

function interpolate(value, vars) {
  if (typeof value === 'string') {
    return value.replace(/\{\{(remoteId|answer|gameId)\}\}/gu, (_, key) =>
      vars[key] !== undefined && vars[key] !== null ? String(vars[key]) : '',
    );
  }
  if (Array.isArray(value)) return value.map((item) => interpolate(item, vars));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      out[k] = interpolate(v, vars);
    }
    return out;
  }
  return value;
}

function matchClause(clause, payload, status, text) {
  if (!clause || typeof clause !== 'object') return false;
  if (clause.status !== undefined && status === clause.status) return true;
  if (Array.isArray(clause.statuses) && clause.statuses.includes(status)) return true;
  if (typeof clause.path === 'string') {
    const actual = getPath(payload, clause.path);
    if (clause.equals !== undefined && actual === clause.equals) return true;
    if (clause.in !== undefined && Array.isArray(clause.in) && clause.in.includes(actual)) return true;
    if (typeof clause.contains === 'string' && typeof actual === 'string') {
      if (actual.toLowerCase().includes(clause.contains.toLowerCase())) return true;
    }
  }
  if (typeof clause.textContains === 'string' && typeof text === 'string') {
    if (text.toLowerCase().includes(clause.textContains.toLowerCase())) return true;
  }
  return false;
}

function matchesAnyRule(rule, payload, status, text) {
  if (rule === undefined || rule === null) return false;
  if (Array.isArray(rule)) return rule.some((entry) => matchClause(entry, payload, status, text));
  return matchClause(rule, payload, status, text);
}

function assertRelativeApiPath(rawPath, field) {
  if (typeof rawPath !== 'string' || !rawPath.trim()) {
    throw fail('PLATFORM_INVALID_CONFIG', `Generic adapter requires a non-empty "${field}" path.`);
  }
  const trimmed = rawPath.trim();
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/u.test(trimmed) || trimmed.startsWith('//')) {
    throw fail('PLATFORM_INVALID_CONFIG', `Generic adapter "${field}" must be a relative path on baseUrl.`);
  }
  return trimmed.startsWith('/') ? trimmed.slice(1) : trimmed;
}

export function validateGenericConfig(config) {
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    throw fail('PLATFORM_INVALID_CONFIG', 'Generic platform config must be a JSON object.');
  }
  if (!config.list || typeof config.list !== 'object') {
    throw fail('PLATFORM_INVALID_CONFIG', 'Generic platform config requires a "list" object.');
  }
  assertRelativeApiPath(config.list.path, 'list.path');
  if (!config.submit || typeof config.submit !== 'object') {
    throw fail('PLATFORM_INVALID_CONFIG', 'Generic platform config requires a "submit" object.');
  }
  assertRelativeApiPath(config.submit.path, 'submit.path');
  if (config.metadata?.path !== undefined) assertRelativeApiPath(config.metadata.path, 'metadata.path');
  if (config.connect?.path !== undefined) assertRelativeApiPath(config.connect.path, 'connect.path');
  if (config.state?.sections && typeof config.state.sections === 'object') {
    for (const [section, spec] of Object.entries(config.state.sections)) {
      const p = typeof spec === 'string' ? spec : spec?.path;
      assertRelativeApiPath(p, `state.sections.${section}`);
    }
  }
  if (config.instance && typeof config.instance === 'object') {
    for (const action of ['start', 'stop', 'renew']) {
      if (config.instance[action]?.path !== undefined) {
        assertRelativeApiPath(config.instance[action].path, `instance.${action}.path`);
      }
    }
  }
  return config;
}

function buildAuthHeaders(config, auth) {
  const headers = { ...(config.headers && typeof config.headers === 'object' ? config.headers : {}) };
  if (auth.token) {
    const authCfg = config.auth ?? {};
    const headerName = typeof authCfg.header === 'string' && authCfg.header.trim()
      ? authCfg.header.trim()
      : 'Authorization';
    const prefix = typeof authCfg.prefix === 'string' ? authCfg.prefix : 'Bearer ';
    headers[headerName] = `${prefix}${auth.token}`;
  } else if (auth.username && auth.password) {
    const encoded = Buffer.from(`${auth.username}:${auth.password}`, 'utf8').toString('base64');
    headers.Authorization = `Basic ${encoded}`;
  }
  return headers;
}

export function generic(transport, auth, config, gameId) {
  validateGenericConfig(config);
  const authHeaders = buildAuthHeaders(config, auth);
  const idPrefix = typeof config.idPrefix === 'string' && config.idPrefix.trim()
    ? safeSegment(config.idPrefix.trim())
    : 'generic';
  const allowedDownloadPrefix =
    typeof config.download?.allowedPathPrefix === 'string' && config.download.allowedPathPrefix.trim()
      ? config.download.allowedPathPrefix.trim()
      : undefined;
  const hasContainer = Boolean(config.capabilities?.hasContainer ?? config.instance?.start);
  const liveState = Boolean(config.capabilities?.liveState ?? config.state?.sections);
  const capabilities = {
    auth: Array.isArray(config.capabilities?.auth) && config.capabilities.auth.length > 0
      ? config.capabilities.auth
      : ['token', 'cookie', 'basic'],
    hasContainer,
    liveState,
    writeup: false,
    websocket: false,
  };

  async function callEndpoint(spec, vars = {}, signal) {
    const rawPath = interpolate(assertRelativeApiPath(spec.path, 'path'), vars);
    const method = String(spec.method ?? 'GET').toUpperCase();
    const headers = { ...authHeaders, ...(spec.headers && typeof spec.headers === 'object' ? spec.headers : {}) };
    let body;
    if (spec.body !== undefined && method !== 'GET' && method !== 'HEAD') {
      const rendered = interpolate(spec.body, vars);
      if (spec.bodyType === 'form') {
        const params = new URLSearchParams();
        for (const [k, v] of Object.entries(rendered ?? {})) {
          if (v !== undefined && v !== null) params.set(k, String(v));
        }
        body = params;
        headers['content-type'] = 'application/x-www-form-urlencoded';
      } else {
        body = JSON.stringify(rendered);
        headers['content-type'] = 'application/json';
      }
    }
    return transport.request(rawPath, { method, headers, body, signal });
  }

  return {
    id: idPrefix,
    capabilities,

    async connect(signal) {
      if (config.connect?.path) {
        const res = await callEndpoint(config.connect, { gameId }, signal);
        await res.body?.cancel();
        return;
      }
      const res = await callEndpoint(config.metadata ?? config.list, { gameId }, signal);
      await res.body?.cancel();
    },

    async metadata(signal) {
      if (!config.metadata?.path) return undefined;
      const res = await callEndpoint(config.metadata, { gameId }, signal);
      const data = await jsonResponse(res);
      const map = config.metadata.map ?? {};
      const out = {};
      if (map.title && getPath(data, map.title) !== undefined) out.title = String(getPath(data, map.title));
      if (map.subtitle && getPath(data, map.subtitle) !== undefined) out.subtitle = String(getPath(data, map.subtitle));
      if (map.startTime && getPath(data, map.startTime) !== undefined) out.startTime = String(getPath(data, map.startTime));
      if (map.endTime && getPath(data, map.endTime) !== undefined) out.endTime = String(getPath(data, map.endTime));
      return Object.keys(out).length ? out : undefined;
    },

    async list(signal) {
      const res = await callEndpoint(config.list, { gameId }, signal);
      const payload = await jsonResponse(res);
      const rawItems = config.list.itemsPath ? getPath(payload, config.list.itemsPath) : payload;
      if (!Array.isArray(rawItems)) {
        throw fail('PLATFORM_INVALID_RESPONSE', 'Generic list itemsPath did not resolve to an array.');
      }
      const map = config.list.map ?? {};
      return rawItems.map((entry) => {
        const remoteIdRaw = getPath(entry, map.remoteId ?? 'id');
        if (remoteIdRaw === undefined || remoteIdRaw === null || String(remoteIdRaw).trim() === '') {
          throw fail('PLATFORM_INVALID_RESPONSE', 'Generic list item is missing remoteId.');
        }
        const remoteId = String(remoteIdRaw).trim();
        const idRaw = map.id ? getPath(entry, map.id) : `${idPrefix}-${remoteId}`;
        const id = safeSegment(String(idRaw ?? `${idPrefix}-${remoteId}`).trim());
        const title = String(getPath(entry, map.title ?? 'title') ?? id);
        const description = String(getPath(entry, map.description ?? 'description') ?? '');
        const categoryRaw = getPath(entry, map.category ?? 'category');
        const pointsRaw = getPath(entry, map.points ?? 'points');
        const connRaw = map.connectionInfo ? getPath(entry, map.connectionInfo) : undefined;
        const resourcesRaw = map.resources ? getPath(entry, map.resources) : undefined;
        const resources = [];
        if (Array.isArray(resourcesRaw)) {
          const urlField = map.resourceUrl ?? 'url';
          const nameField = map.resourceName ?? 'name';
          for (const r of resourcesRaw) {
            const loc = typeof r === 'string' ? r : getPath(r, urlField);
            const name = typeof r === 'string' ? undefined : getPath(r, nameField);
            if (typeof loc === 'string' && loc.trim()) {
              resources.push(transport.attachment(loc.trim(), typeof name === 'string' ? name : undefined));
            }
          }
        }
        return {
          id,
          remoteId,
          title,
          description,
          ...(categoryRaw ? { category: String(categoryRaw) } : {}),
          ...(typeof pointsRaw === 'number' && Number.isFinite(pointsRaw) ? { points: pointsRaw } : {}),
          ...(typeof connRaw === 'string' && connRaw.trim() ? { connectionInfo: connRaw.trim() } : {}),
          hasContainer,
          resources,
          hints: [],
        };
      });
    },

    async download(resource, signal) {
      if (allowedDownloadPrefix && !resource.url.pathname.startsWith(allowedDownloadPrefix)) {
        throw fail('INVALID_PATH', `Attachment path must start with "${allowedDownloadPrefix}".`);
      }
      return transport.download(resource, authHeaders, signal);
    },

    async state(section, signal) {
      if (!liveState || !config.state?.sections) {
        throw fail('PLATFORM_UNSUPPORTED', 'Generic platform config does not define state sections.');
      }
      const spec = config.state.sections[section];
      if (!spec) {
        throw fail(
          'INVALID_INPUT',
          `Unknown state section "${section}". Available: ${Object.keys(config.state.sections).join(', ')}.`,
        );
      }
      const endpoint = typeof spec === 'string' ? { method: 'GET', path: spec } : spec;
      const res = await callEndpoint(endpoint, { gameId }, signal);
      return { platform: idPrefix, section, data: await jsonResponse(res) };
    },

    async instance(remoteId, action, signal) {
      const spec = config.instance?.[action];
      if (!spec) {
        return {
          supported: false,
          code: 'PLATFORM_UNSUPPORTED',
          message: `Generic platform config does not define instance.${action}.`,
        };
      }
      const res = await callEndpoint(spec, { remoteId, gameId }, signal);
      const payload = await optionalJsonResponse(res);
      return normalizeContainerInfo(payload, action);
    },

    async submit(remoteId, answer, signal) {
      let response;
      let status = 200;
      let text = '';
      let payload;
      try {
        response = await callEndpoint(config.submit, { remoteId, answer, gameId }, signal);
        status = response.status;
        text = await response.text();
        try {
          payload = JSON.parse(text);
        } catch {
          payload = undefined;
        }
      } catch (error) {
        if (error?.status === 429) {
          return {
            submitted: false,
            correct: false,
            status: 'rate_limited',
            message: error.message,
          };
        }
        throw error;
      }
      const classify = config.submit.classify ?? {};
      const messagePath = typeof config.submit.messagePath === 'string' ? config.submit.messagePath : undefined;
      const msgVal = messagePath ? getPath(payload, messagePath) : undefined;
      const message = msgVal !== undefined ? String(msgVal) : undefined;

      if (matchesAnyRule(classify.rateLimit, payload, status, text)) {
        return { submitted: false, correct: false, status: 'rate_limited', ...(message ? { message } : {}) };
      }
      if (matchesAnyRule(classify.already, payload, status, text)) {
        return { submitted: true, correct: true, status: 'already_solved', ...(message ? { message } : {}) };
      }
      if (matchesAnyRule(classify.correct, payload, status, text)) {
        return { submitted: true, correct: true, status: 'correct', ...(message ? { message } : {}) };
      }
      if (matchesAnyRule(classify.wrong, payload, status, text)) {
        return { submitted: true, correct: false, status: 'incorrect', ...(message ? { message } : {}) };
      }
      return {
        submitted: true,
        correct: false,
        status: 'unknown',
        ...(message ? { message } : {}),
      };
    },
  };
}
