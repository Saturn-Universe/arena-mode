/**
 * Arena Mode — Disposable Platform Adapter Template (Contract v1)
 *
 * Place a copy at:
 *   <competition-workspace>/.saturn/adapters/<race-name>.mjs
 * and connect from `main` via:
 *   arena_platform_connect({
 *     platform: "custom",
 *     baseUrl: "https://platform.example/",
 *     adapterPath: ".saturn/adapters/<race-name>.mjs",
 *     auth: { cookie: "..." }, // or { token: "..." } or { username, password }
 *     insecureTls: false,
 *   })
 *
 * Delete the competition directory when the event ends — the core Arena Mode stays clean.
 */
export default function createAdapter({ transport, auth, gameId, registerSecret }) {
  const headers = auth.token ? { Authorization: `Bearer ${auth.token}` } : {};

  return {
    id: 'my-event',
    capabilities: {
      auth: ['token', 'cookie'],
      hasContainer: false,
      liveState: false,
      writeup: false,
      websocket: false,
    },

    // Required: verify connectivity & auth (throw PLATFORM_AUTH_FAILED on 401/expired session).
    async connect(signal) {
      const res = await transport.request('api/challenges', { headers, signal });
      await res.body?.cancel();
    },

    // Optional: event metadata merged into board.json metadata.
    async metadata(signal) {
      const res = await transport.request('api/event', { headers, signal });
      const data = await res.json();
      return {
        title: data?.title ?? 'My Event',
      };
    },

    // Required: return normalized challenge array.
    async list(signal) {
      const res = await transport.request('api/challenges', { headers, signal });
      const payload = await res.json();
      const rows = Array.isArray(payload?.data) ? payload.data : [];
      return rows.map((row) => ({
        id: `myevent-${row.id}`,
        remoteId: String(row.id),
        title: String(row.title ?? row.name ?? row.id),
        category: String(row.category ?? 'Misc'),
        points: typeof row.points === 'number' ? row.points : undefined,
        description: String(row.description ?? ''),
        hasContainer: false,
        resources: Array.isArray(row.files)
          ? row.files.map((file) => transport.attachment(file.url ?? file, file.name))
          : [],
        hints: [],
      }));
    },

    // Optional: download same-origin attachment bytes.
    async download(resource, signal) {
      return transport.download(resource, headers, signal);
    },

    // Required: return { submitted, correct, status: 'correct'|'incorrect'|'already_solved'|'rate_limited'|'unknown', message? }.
    async submit(remoteId, answer, signal) {
      void registerSecret;
      const res = await transport.request('api/submit', {
        method: 'POST',
        headers: { ...headers, 'content-type': 'application/json' },
        body: JSON.stringify({ challengeId: remoteId, gameId, flag: answer }),
        signal,
      });
      const data = await res.json().catch(() => ({}));
      const msg = String(data?.message ?? data?.msg ?? '');
      if (/already|重复|已解决/i.test(msg)) {
        return { submitted: true, correct: true, status: 'already_solved', message: msg };
      }
      if (data?.correct === true || data?.ok === true) {
        return { submitted: true, correct: true, status: 'correct', message: msg };
      }
      if (res.status === 429 || /rate|频繁|cooldown/i.test(msg)) {
        return { submitted: false, correct: false, status: 'rate_limited', message: msg };
      }
      return { submitted: true, correct: false, status: 'incorrect', message: msg };
    },

    // Optional: live state for `arena_platform_state` (requires capabilities.liveState = true).
    // async state(section, signal) { ... },

    // Optional: dynamic instance lifecycle (requires capabilities.hasContainer = true).
    // async instance(remoteId, action, signal) { ... },

    // Optional: report/writeup upload (requires capabilities.writeup = true).
    // async writeupUpload(fileName, bytes, signal) { ... },
  };
}
