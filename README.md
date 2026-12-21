# @andrewpopov/express-security-kit

A dependency-light security library for Express apps: the kit owns the
**machinery**; your service injects all **policy** (secrets, persistence,
predicates). It ships five modules: a hardened
**helmet preset**, a **rate limiter**, **API-key auth** (`createApiKeyAuth` /
`verifyApiKey`), **HMAC request signing + replay protection**, and **buffered
audit logging** — plus a shared `SecurityContext` type.

The core has **zero runtime dependencies**. `express` and `helmet` are peer
dependencies you already have; `ioredis` is an *optional* peer needed only if
you use the Redis store subpath.

## Install

This package is distributed via GitHub tags (not npm):

```bash
npm install github:andrewpopov/express-security-kit#v2.0.0
```

Peers (you almost certainly already have these):

```bash
npm install express helmet
# only if you use the Redis store:
npm install ioredis
```

## Middleware ordering

The full stack, with audit wired into each pillar's hook via ONE shared
`AuditBuffer`:

```
helmet
  → rate-limit (Tier 1: per-IP flood)      (+ onLimit    → auditRateLimitHook)
  → api-key auth                            (+ onFailure  → auditFailureHook)
  → signing verifier                        (+ onFailure  → auditFailureHook)
  → rate-limit (Tier 2: per-principal)      (+ onLimit    → auditRateLimitHook)
  → requireScope                            (+ onDenied   → auditDeniedHook)
  → routes
```

Security headers first, then a coarse flood guard *before* you spend CPU on auth,
then the API-key verifier (which populates `req.securityContext`, including a
per-key `hmacSecret`), then the signing verifier (which reads that secret), then
identity-aware fair-share limiting and scope guards, then your routes. Each
pillar's audit hook records to the shared buffer; the buffer batches to your
sink off the request path.

> **Fail direction differs by layer.** The rate limiter **fails open** (a store
> outage must not take the service down); the API-key verifier and the **signing
> verifier fail closed** (any error — including an unavailable nonce store — →
> generic 401, request denied). Audit is **fire-and-forget**: `record()` never
> throws or blocks, and a broken sink can never break the request. All
> intentional — see `SECURITY.md` for the full fail-open/fail-closed matrix.

## Module 1 — Helmet preset

`createHelmetMiddleware(config?)` returns a configured `helmet()` handler. It
starts from a **strict CSP base** and only widens where you pass extra sources:

| Directive | Base value |
|---|---|
| `default-src` | `'self'` |
| `script-src` | `'self'` |
| `style-src` | `'self'` (`+ 'unsafe-inline'` if `allowUnsafeInlineStyles`) |
| `connect-src` | `'self'` |
| `font-src` | `'self'` |
| `img-src` | `'self' data: https:` |
| `object-src` | `'none'` |
| `frame-src` | `'none'` (unless you extend it) |
| `base-uri` | `'self'` |
| `form-action` | `'self'` |
| HSTS | 1 year, `includeSubDomains`, `preload` |

Extra `csp.*` arrays are **merged into** (never replace) the base. Use
`overrides` (raw `HelmetOptions`, deep-merged last) when you must replace a whole
directive.

### Recipe: no external hosts (strict default)

```ts
import { createHelmetMiddleware } from '@andrewpopov/express-security-kit';

app.use(createHelmetMiddleware()); // the strict base needs no widening
```

### Recipe: hosted API docs (Redoc)

```ts
app.use(
  createHelmetMiddleware({
    csp: {
      scriptSrc: ['https://cdn.redoc.ly'],
      styleSrc: ['https://cdn.redoc.ly'],
    },
    overrides: { crossOriginEmbedderPolicy: false }, // Redoc needs COEP off
  }),
);
```

### Recipe: Google OAuth + Google Fonts

```ts
app.use(
  createHelmetMiddleware({
    allowUnsafeInlineStyles: true, // Google button injects inline styles
    csp: {
      scriptSrc: ['https://accounts.google.com'],
      styleSrc: ['https://accounts.google.com', 'https://fonts.googleapis.com'],
      connectSrc: ['https://accounts.google.com', 'https://oauth2.googleapis.com'],
      frameSrc: ['https://accounts.google.com'],
      fontSrc: ['https://fonts.gstatic.com'],
      imgSrc: ['blob:'],
    },
  }),
);
```

## Module 2 — Rate limiter

`createRateLimiter(config | config[])` returns an Express handler. Pass a single
config, or an **array of tiers** applied in sequence (the first tier to exceed
its limit wins with a 429).

Config highlights:

- `windowMs`, `max` (a number, or `(req) => number` for role-aware limits)
- `algorithm`: `'fixed'` (default) or `'sliding'` (weighted current+previous)
- `keyGenerator`: default `verifiedIdentityKey` (see strategies below)
- `store`: default a shared in-process `MemoryRateLimitStore`
- `overrideResolver`: default reads `req.securityContext?.rateLimitOverride`
- `skip(req)`, `onLimit(req, key)`, `headers` (default `true`), `logger`, `now`

On a 429 it emits `RateLimit-Limit`/`RateLimit-Remaining`/`RateLimit-Reset` and
`Retry-After`, with body `{ error: { code: 'RATE_LIMITED', ... } }`. If the
store throws, the limiter **fails open** (logs a warning, allows the request) —
a rate-limit backend outage must never take down the service.

### Key-generation strategy toolkit

Keying is a composable toolkit, not a single hardcoded default:

- **`ipKey(req)`** → `ip:<req.ip>`. Coarse per-IP; use for the early flood tier.
- **`verifiedIdentityKey(req)`** (default) → `user:<principalId>` from the
  VERIFIED `req.securityContext`, else falls back to `ipKey`. Correct fair-share
  — but only meaningful when mounted **after** auth has populated the context.
- **`decodedJwtKey(opts?)`** → factory. **Decodes (does NOT verify)** the Bearer
  JWT and keys on a claim (default `sub`), falling back to `ipKey` on any
  missing/garbage token. It never throws.
- **`hmacBodyFieldKey({ field, secret, canonicalize?, prefix?, fallback? })`** →
  factory. Keys on an **HMAC-SHA256 of a request-body field** (a canonical
  account identifier, e.g. `email`), so many IPs credential-stuffing the *same*
  account share one bucket. The value is `canonicalize`d (default identity —
  match your auth lookup's normalization) then HMAC'd, so the store never holds
  a plaintext identifier. Falls back to `ipKey` when the field is
  missing/non-string; throws at construction on an empty `secret`/`field`, but
  never per request. Pair with **`skipSuccessful`** (below) for a per-account
  **failed-login** limiter: a successful login refunds *its own* hit so it never
  spends budget, but note `skipSuccessful` does **not** reset earlier failures —
  they age out with the window. If you want a correct password to CLEAR the
  account's accrued failures immediately, call `store.reset(key)` on login
  success. The body must already be parsed (mount after `express.json()`).

  *Why decode-without-verify is OK here:* rate limiting runs *before* auth, so we
  can't yet trust the token — but keying on the claimed subject gives per-caller
  fairness for honest clients, and forged tokens are rejected downstream with 401
  before reaching the backend. **Tradeoff:** a forged token can key on a
  *victim's* id and consume their bucket, so `decodedJwtKey()` must sit **behind
  a coarse per-IP flood tier** and never be the sole limiter guarding sensitive
  fair-share. Prefer `verifiedIdentityKey` whenever you can key after auth.

> ⚠️ **IP-collapse warning.** Behind a cloudflared tunnel (or any proxy that
> terminates the connection) every request can arrive from ONE source IP. Any
> IP-based keying then collapses **all** callers into a **single** bucket.
> Configure Express `trust proxy` so `req.ip` is the real forwarded client, and
> prefer keying on a verified `principalId` for anything that matters.

### Recommended layered pattern (the mature default)

Two tiers — a sensible default for most services:

```ts
import { createRateLimiter, ipKey, verifiedIdentityKey } from '@andrewpopov/express-security-kit';

// Tier 1: coarse per-IP flood/DoS guard, mounted EARLY (pre-auth).
app.use(
  createRateLimiter({
    windowMs: 60_000,
    max: 600,
    keyGenerator: ipKey,
  }),
);

// ... auth middleware populates req.securityContext here ...

// Tier 2: per-principal fair-share, mounted AFTER auth.
app.use(
  '/api',
  createRateLimiter({
    windowMs: 60_000,
    max: 100,
    keyGenerator: verifiedIdentityKey,
  }),
);
```

If a service must key *before* auth runs, swap Tier 2's `keyGenerator` for
`decodedJwtKey()` — still behind Tier 1.

### Recipe: dual-tier per-key + per-IP for integration/bot routes

To limit integration routes per API key AND per IP simultaneously, express
this as a single dual-tier limiter (first to exceed wins):

```ts
import { createRateLimiter } from '@andrewpopov/express-security-kit';

const integrationLimiter = createRateLimiter([
  // per-key tier (principalId is the bot key id, set by api-key auth)
  {
    windowMs: 60_000,
    max: (req) => req.securityContext?.rateLimitOverride?.max ?? 240,
    keyGenerator: (req) => `key:${req.securityContext?.keyId ?? 'anon'}`,
    store: perKeyStore,
  },
  // per-IP tier (10x the per-key ceiling, guards against key sprawl)
  {
    windowMs: 60_000,
    max: 2400,
    keyGenerator: (req) => `ip:${req.ip}`,
    store: perIpStore,
  },
]);

app.use('/api/integrations', integrationLimiter);
```

Give each tier its **own store** so their counters don't collide.

### Recipe: role-aware limits, Redis-backed

```ts
import Redis from 'ioredis';
import { createRateLimiter } from '@andrewpopov/express-security-kit';
import { RedisRateLimitStore } from '@andrewpopov/express-security-kit/redis-store';

const store = new RedisRateLimitStore(new Redis(process.env.REDIS_URL));

app.use(
  createRateLimiter({
    windowMs: 60_000,
    // admins get 500/min, everyone else 100/min
    max: (req) => (req.securityContext?.principalType === 'user' &&
      isAdmin(req) ? 500 : 100),
    keyGenerator: verifiedIdentityKey,
    store,
  }),
);
```

### Recipe: separate per-IP auth + API limiters

```ts
const authLimiter = createRateLimiter({
  windowMs: 15 * 60_000,
  max: process.env.NODE_ENV === 'production' ? 20 : 200,
  keyGenerator: ipKey,
});
const apiLimiter = createRateLimiter({
  windowMs: 60_000,
  max: process.env.NODE_ENV === 'production' ? 600 : 1200,
  keyGenerator: ipKey,
});

app.use(['/api/auth/login', '/api/auth/register', '/api/auth/reset-password'], authLimiter);
app.use('/api', apiLimiter);
```

### Recipe: matching your own error envelope (`message` / `buildResponseBody`)

The default 429 body is `{ error: { code: 'RATE_LIMITED', message, retryAfter } }`.
To match a different app-wide envelope (e.g. a flat `{ error: '<string>' }`),
pass `buildResponseBody`; to just reword the default, pass `message`:

```ts
// whole-body override to match a flat { error: string } shape
createRateLimiter({
  windowMs: 60_000,
  max: 100,
  buildResponseBody: ({ retryAfterSeconds }) =>
    ({ error: `Too many requests, retry in ${retryAfterSeconds}s` }),
});

// just change the message, keep the default envelope + code
createRateLimiter({ windowMs: 60_000, max: 100, message: 'Slow down, please.' });
```

Status stays 429 and the `RateLimit-*` / `Retry-After` headers are still emitted.
A throwing `buildResponseBody` falls back to the default body (logged) — it can
never crash the middleware. Precedence: `buildResponseBody` > `message` >
default. Omit both and the body is byte-identical to prior versions.

### Recipe: only count failed attempts (`skipSuccessful`)

For an auth limiter that should only count FAILED logins (so a burst of valid
requests isn't throttled), set `skipSuccessful: true`. A request that ends with
a status `< 400` is refunded — mirroring express-rate-limit's
`skipSuccessfulRequests`:

```ts
const authLimiter = createRateLimiter({
  windowMs: 15 * 60_000,
  max: 10,                 // only 10 FAILED attempts / 15m
  keyGenerator: ipKey,
  skipSuccessful: true,    // 2xx/3xx responses are refunded, don't count
});

app.post('/api/auth/login', authLimiter, loginHandler);
```

The refund fires once when the response `finish`es with a `< 400` status. A
`close` without `finish` is an aborted request (its status isn't final — often
still the default 200) and is NOT refunded. The guard is per-limiter, so tiered
limiters each refund their own hit; a rejected (429) request is never refunded.
It uses the store's `decrement` (both built-in stores implement it) and never
throws.

## Module 3 — API-key auth

`createApiKeyAuth(config)` verifies a presented key and populates
`req.securityContext`. The kit owns the verification machinery; your service owns
persistence (`rawAuthenticator` or `lookup`), policy (`onAuthenticated`,
`requireScope`), and audit (`onFailure`).

Config takes one of two credential paths. Supplying NEITHER throws
synchronously at construction (a clear config-error message, not a 401 on
every request) — that shape cannot authenticate under any path:

- **`rawAuthenticator`, canonical (recommended).** Your callback owns lookup
  and hash comparison entirely; the kit never touches the raw key. Use
  `createCanonicalRawAuthenticator` (below) for the kit's own generic
  implementation, or supply your own (e.g. backed by
  `@andrewpopov/api-access-kit`). `lookup` is OPTIONAL when `rawAuthenticator`
  is supplied — you no longer need a dead callback just to satisfy the type.
- **`lookup` + `hasher`, legacy.** The kit hashes the WHOLE presented
  credential and looks up a record by that hash. Kept for existing consumers
  with hashes already stored this way — new integrations should use
  `rawAuthenticator` instead (a hash of the whole credential can't support an
  indexed lookup by public id; see `createCanonicalRawAuthenticator` below).

Supplying BOTH is allowed but deprecated: `rawAuthenticator` wins, `lookup` is
silently ignored (unchanged behavior), and a one-time warning is logged via
`config.logger` telling you to remove the now-unnecessary `lookup`. This will
become a construction-time error in a future major version — if your config
predates `lookup` becoming optional, drop it now rather than waiting.

Pipeline: extract key (Bearer or custom header) → prefix check → constant-time
static bootstrap keys → `rawAuthenticator` OR hash + `lookup` → (legacy only)
re-verify stored hash (defense in depth) → expiry → IP allowlist → build
context. It **fails closed**: every failure returns a **generic** response and
never proceeds. Two distinct failure modes:

- **Authentication failure** (missing/malformed/bad-prefix/not-found/
  hash-mismatch/expired/ip-denied key) → generic `401`/`403`
  (`{ error: { code: 'UNAUTHORIZED' | 'FORBIDDEN', message } }`).
- **Infrastructure failure** (`reason: 'error'` — a throwing `lookup` or
  `hasher`, e.g. a DB outage: the check could NOT be performed) → **`503`**
  by default (`{ error: { code: 'SERVICE_UNAVAILABLE', message: 'Service
  Unavailable' } }`), never `401`. Reporting an infrastructure failure as
  `401` makes monitoring blind to the outage and causes clients to treat
  valid keys as revoked and re-provision. Override the status with
  `errorStatus: number`, or the full response (status + body) with
  `onError: (req) => { status, body } | void` — a throwing/rejecting
  `onError` falls back to `errorStatus`. Neither knob can turn an
  infrastructure failure into an allow; `verifyApiKey` still fails closed.

The specific reason (`missing`, `malformed`, `bad_prefix`, `not_found`,
`hash_mismatch`, `expired`, `ip_denied`, `error`) goes ONLY to your
`onFailure` hook — never to the client.

**Sharp edges worth knowing:**

- **IP allowlist is exact-match (post-normalization), proxy-dependent.**
  `allowedIps` is compared against `req.ip` after both sides are run through
  `normalizeIp` (strips an IPv4-mapped IPv6 `::ffff:` prefix
  case-insensitively, lowercases, trims) — so an allowlisted `203.0.113.7`
  still matches when a proxy reports `req.ip` as `::ffff:203.0.113.7`. Still
  **no CIDR or range support**. It is only as trustworthy as your Express
  `trust proxy` setting: a too-broad `trust proxy` lets a client spoof
  `X-Forwarded-For` and defeat the allowlist. `'*'` disables the check; an
  undefined/malformed `req.ip` is denied unless `''` is explicitly listed.
- **`optional` mode is narrow.** Only a genuinely ABSENT credential (no/empty
  header) passes through as anonymous. A PRESENT-but-malformed credential
  (`Authorization: Basic x`, a bare `Bearer`) is a failed auth attempt and still
  returns 401.
- **Invalid expiry = expired.** A corrupt `expiresAt` (an Invalid Date) is
  treated as expired, never as "no expiry".
- **Audit hooks must not respond.** `onFailure` (and `requireScope`'s
  `onDenied`) may be async; a returned promise's rejection is caught and logged.
  They must NOT send a response — the middleware owns the 401/403.
- **`requireScope` predicates must be synchronous.** Only a literal `true`
  proceeds; a returned Promise is treated as misuse and denies (403).

### Recipe: sha256-hashed keys + bot-user context

```ts
import { createApiKeyAuth, sha256Hasher } from '@andrewpopov/express-security-kit';

app.use(
  '/api/bot',
  createApiKeyAuth({
    prefix: 'app_',
    hasher: sha256Hasher(), // default; shown for clarity
    lookup: (hash) => db.apiKey.findByHash(hash), // returns ApiKeyRecord | null
    // Mint a first-class bot USER context instead of a bare apiKey principal.
    onAuthenticated: async (_req, key) => {
      const bot = await db.botUser.forKey(key.id);
      return {
        principalType: 'user',
        principalId: bot.id,
        keyId: key.id,
        scopes: { org: bot.orgId, projects: bot.projectIds },
      };
    },
    onFailure: (req, reason) => auditLog.warn('apikey_denied', { ip: req.ip, reason }),
  }),
);
```

### Recipe: scoped-HMAC hasher + static bootstrap key

```ts
import { createApiKeyAuth, scopedHmacHasher } from '@andrewpopov/express-security-kit';

app.use(
  '/api',
  createApiKeyAuth({
    prefix: 'svc_',
    // Reproduce an existing HMAC-scoped stored-key format:
    hasher: scopedHmacHasher(process.env.KEY_SECRET!, 'integrations'),
    lookup: (hash) => keyStore.find(hash),
    // A CI/bootstrap key kept in an env var, authenticated as a service:
    staticKeys: [
      { name: 'bootstrap', value: process.env.BOOTSTRAP_API_KEY!, principalId: 'svc:bootstrap' },
    ],
  }),
);
```

### Recipe: scopes gate with `requireScope`

```ts
import { createApiKeyAuth, requireScope } from '@andrewpopov/express-security-kit';

app.use('/api/integrations', createApiKeyAuth({
  prefix: 'ak_',
  lookup: (hash) => keys.byHash(hash), // record.scopes = { allowedActions: [...] }
}));

// requireScope ships only the MECHANISM; the predicate is your policy.
const canWrite = requireScope((ctx) => {
  const actions = (ctx?.scopes as { allowedActions?: string[] } | undefined)?.allowedActions;
  return Array.isArray(actions) && actions.includes('write');
});

app.post('/api/integrations/sync', canWrite, syncHandler);
```

`record.rateLimitOverride` flows straight into the rate limiter's default
override resolver, so a per-key limit set at issue time is honored automatically
by a downstream `createRateLimiter`.

### Recipe: issuing keys (`generateApiKey`, `rotateApiKey`, `maskApiKey`)

The kit above only VERIFIES keys; `generateApiKey` and friends mint them. Pure
functions plus an optional `ApiKeyStore` port — the kit imports no ORM, so you
keep your own (Prisma, raw SQL, ...):

```ts
import {
  generateApiKey,
  maskApiKey,
  rotateApiKey,
  createThrottledTouchLastUsed,
  createApiKeyAuth,
  createCanonicalRawAuthenticator,
  type ApiKeyStore,
} from '@andrewpopov/express-security-kit';

// Mint. `raw` is shown to the caller ONCE — the kit never stores it.
const material = generateApiKey({ prefix: 'app_' });
// material: { raw: 'app_<keyId>.<secret>', hash, keyId, prefix, last4 }
// `hash` is the hash of the SECRET SEGMENT ONLY — store it alongside the
// PUBLIC keyId, indexed on keyId (never on hash: you look up by keyId, then
// verify the hash, not the other way around).
await db.apiKey.create({ keyId: material.keyId, hash: material.hash });
return { key: material.raw }; // show once

// Verify: wire `createCanonicalRawAuthenticator` in as `rawAuthenticator`. It
// parses the presented `<prefix><keyId>.<secret>` credential, looks the
// record up by the PUBLIC keyId (indexed, never a table scan), and
// constant-time compares the stored hash against hasher(secret) — exactly
// what generateApiKey above stored. No `lookup` needed; `lookup` receives
// only a computed hash, never the raw key, so it has nothing to parse a
// keyId out of — this IS the adapter that recipe actually requires.
app.use(
  '/api',
  createApiKeyAuth({
    prefix: 'app_',
    rawAuthenticator: createCanonicalRawAuthenticator({
      prefix: 'app_',
      findByKeyId: (keyId) => db.apiKey.findByKeyId(keyId),
    }),
  }),
);

// Display/log: never the secret.
maskApiKey(material); // 'app_<keyId>...<last4>'

// Rotate. Provide `store.transaction` for a genuinely atomic swap (old key
// invalid, new key valid, no window either way); without it, rotateApiKey
// inserts the new key before revoking the old one, so there's never a
// window where NEITHER works.
const store: ApiKeyStore = {
  findByKeyId: (keyId) => db.apiKey.findByKeyId(keyId),
  insert: (record) => db.apiKey.create({ data: record }),
  revoke: (keyId) => db.apiKey.update({ where: { keyId }, data: { revoked: true } }),
  touchLastUsed: (keyId, at) => db.apiKey.update({ where: { keyId }, data: { lastUsedAt: at } }),
  transaction: (fn) => db.$transaction((tx) => fn(scopedToTx(tx))),
};
const rotated = await rotateApiKey(store, oldKeyId, { prefix: 'app_' });

// Throttle lastUsedAt writes on the hot verification path instead of
// writing on every request (never silently swallows a write failure —
// route it to onError instead of a bare `.catch(() => {})`).
const touch = createThrottledTouchLastUsed(store, {
  minIntervalMs: 60_000,
  onError: (keyId, err) => logger.warn('lastUsedAt write failed', { keyId, err }),
});
// ...inside onAuthenticated / after a successful verify:
touch(record.keyId);
```

### Unified / multi-method auth (`verifyApiKey`)

If a service authenticates requests by trying an API key FIRST and falling back
to JWT, use the verify-only primitive `verifyApiKey` — it
returns a decision instead of sending a response, keeping the kit out of your
response handling and your JWT path:

```ts
import { verifyApiKey } from '@andrewpopov/express-security-kit';

const apiKeyConfig = { prefix: 'app_', headerName: 'x-api-key', lookup };

app.use(async (req, res, next) => {
  const outcome = await verifyApiKey(apiKeyConfig, req);

  if (outcome.ok) {
    req.securityContext = outcome.context;   // e.g. outcome.context.meta.orgId
    return next();
  }

  // `present` is false ONLY when NO api-key credential was supplied — fall
  // through to the service's own JWT auth. A present-but-invalid key is a real
  // failed attempt, so reject it rather than silently trying JWT.
  if (!outcome.present) {
    return authenticateJwt(req, res, next);
  }

  return res.status(outcome.status).json({ error: { code: 'UNAUTHORIZED' } });
});
```

`verifyApiKey` never throws (unexpected errors fail closed to
`{ ok: false, reason: 'error', present: true, status: 401 }`), never touches
`res` or `req.securityContext`, and — for a matched key — returns the `record`
so you can read fields your `lookup` stashed (including `record.meta`).
`createApiKeyAuth` is itself just a thin middleware over `verifyApiKey`.

### Canonical credential adapters

`rawAuthenticator` receives the presented raw credential and returns an
authenticated record; this kit then applies HTTP concerns (header parsing,
expiry/IP policy, and `SecurityContext`) without hashing the full credential or
assuming a persistence layout. `lookup` and `hasher` remain for legacy stores
(see the config table above — a config carrying both a `rawAuthenticator` and
a leftover `lookup` still works, `rawAuthenticator` wins, but it's deprecated
and logs a one-time warning; delete the unused `lookup`).

**`createCanonicalRawAuthenticator` — the kit's own generic canonical
adapter.** Give it a `prefix` and a `findByKeyId` lookup and it does the rest:
parse `<prefix><keyId>.<secret>`, look up by the PUBLIC keyId (indexed, never
a table scan), and constant-time compare the stored hash against
`hasher(secret)` — the hash of the SECRET SEGMENT alone, exactly what
`generateApiKey` stores. This is a plain host adapter with **no runtime
dependency on any other package** — wire it to whatever store you like,
including one backed by `@andrewpopov/api-access-kit` if you already use that
package for issuance/pepper rotation:

```ts
import { createApiKeyAuth, createCanonicalRawAuthenticator } from '@andrewpopov/express-security-kit';

app.use(
  '/api',
  createApiKeyAuth({
    prefix: 'app_',
    rawAuthenticator: createCanonicalRawAuthenticator({
      prefix: 'app_',
      findByKeyId: (keyId) => db.apiKey.findByKeyId(keyId), // -> { id, hash, ... } | null
      // hasher?: KeyHasher — defaults to sha256Hasher(), matching generateApiKey's default.
      // Pass the SAME hasher (and options, e.g. an HMAC scope) generateApiKey used.
    }),
  }),
);
```

`findByKeyId` throwing is treated as `reason: 'unavailable'` (a store/infra
failure), never as `not_found` or a 401 — see below.

**Writing your own adapter** (e.g. one owned entirely by
`@andrewpopov/api-access-kit`, or any other host-owned credential scheme) is
just a function of the same shape — `RawApiKeyAuthenticator`:

**Reporting infrastructure unavailability.** If the authenticator's own
backing infrastructure — a key store, a pepper ring, unloaded config — can't be
consulted, return `{ ok: false, reason: 'unavailable' }` instead of throwing or
returning `not_found`. It's treated exactly like the kit's own internal
`'error'` path: reported at `config.errorStatus` (default **503**,
`onError`-overridable), never 401/403, and it can never authenticate — still
fail-closed. This is for a smarthome-style pepper ring that hasn't finished
loading at request time:

```ts
const rawAuthenticator: RawApiKeyAuthenticator = async (rawKey) => {
  if (!pepperRing.isLoaded()) {
    // Infra can't be consulted — a 503, not a 401: don't make monitoring
    // blind to the outage or cause clients to treat valid keys as revoked.
    return { ok: false, reason: 'unavailable' };
  }
  const record = await pepperRing.verify(rawKey);
  return record ? { ok: true, record } : { ok: false, reason: 'not_found' };
};
```

A throwing `rawAuthenticator` is caught by `verifyApiKey` and already maps to
`reason: 'error'` with the same 503 treatment — `'unavailable'` exists for when
the authenticator wants to report this inline, without throwing.

## Module 4 — HMAC request signing + replay protection

**Opt-in.** For high-value machine-to-machine routes you can require that each
request be HMAC-signed and single-use. `createRequestSigningVerifier(config)`
verifies the signature and consumes the nonce; `signRequest(...)` is the
client-side helper that produces compatible headers. The canonical scheme is
documented below, so existing hand-rolled signed clients can be matched
byte-for-byte.

The verification DECISION itself is framework-agnostic: `createRequestSignatureVerifierCore(config)`,
exported from `@andrewpopov/express-security-kit/core`, takes plain data (method,
url, the three header values, the body string, the resolved secret, the nonce
scope, and whether a raw body was present) and returns `{ type: 'ok' }` or
`{ type: 'fail', reason }` — no Express (or Fastify) types involved. It runs
the exact same ordered checks (secret → timestamp → skew → nonce → signature
→ `requireRawBody` → HMAC compare → nonce consumption) and the same
fail-closed semantics as `createRequestSigningVerifier` below, which is a thin
adapter over it: Express-specific extraction (headers, body source, secret
resolution, nonce scope) in, an `onFailure` call or `next()` out. Any other
adapter (a Fastify signing verifier, say) can reuse the same core instead of
reimplementing signature/replay verification.

### The scheme

Canonical string = five LF-joined lines:

```
METHOD (uppercase)
originalUrl (path + query, exactly as received)
timestampMs
nonce
sha256hex(body)          # GET/HEAD → sha256hex('')
```

Signature = `HMAC-SHA256(secret, canonical)` as lowercase hex, sent as
`X-Signature` with `X-Timestamp` (ms epoch) and `X-Nonce`.

### Client side

```ts
import { signRequest } from '@andrewpopov/express-security-kit';

const { headers } = signRequest({
  secret,
  method: 'POST',
  url: '/api/lists/abc123/items?sort=name', // must equal server's req.originalUrl
  timestampMs: Date.now(),
  nonce: crypto.randomUUID(),               // matches /^[A-Za-z0-9:_-]{8,128}$/
  body: rawJsonStringYouActuallySend,       // the EXACT bytes on the wire
});
// send headers['X-Timestamp' | 'X-Nonce' | 'X-Signature'] with the request
```

### Server side — per-key secret (recommended)

```ts
import {
  createRequestSigningVerifier,
  MemoryNonceStore,
} from '@andrewpopov/express-security-kit';

const nonceStore = new MemoryNonceStore(); // per-process — see caveat below

app.use('/api/signed', createRequestSigningVerifier({
  // The api-key verifier ran first and set securityContext.hmacSecret.
  secret: (_req, ctx) => ctx?.hmacSecret ?? undefined, // undefined → fail closed
  nonceStore,
  maxSkewSeconds: 300, // clamped to [30, 900]
  onFailure: (req, reason) => auditLog.warn('signing_denied', { reason, ip: req.ip }),
}));
```

### Server side — global secret

```ts
app.use('/api/webhook', createRequestSigningVerifier({
  secret: process.env.WEBHOOK_SIGNING_SECRET!, // static shared secret
  nonceStore,
}));
```

### ⚠️ rawBody capture is REQUIRED for signed bodies

The verifier hashes the request body. By default it uses `req.rawBody` — the
**exact bytes received** — and only falls back to `JSON.stringify(req.body)` if
that is absent. **`JSON.stringify` of a parsed object is NOT guaranteed to equal
the client's original bytes** (key ordering, whitespace, unicode escaping,
number formatting all differ), so without rawBody, signature checks on JSON
bodies can spuriously fail. Capture rawBody with express.json's `verify` hook:

```ts
app.use(express.json({
  verify: (req, _res, buf) => { (req as any).rawBody = buf; },
}));
```

GET/HEAD requests have no body (hashed as `''`), so they don't need this.

Set `requireRawBody: true` to FAIL CLOSED (reason `no_raw_body`) on a
body-bearing request (never GET/HEAD) that arrives without `req.rawBody`,
instead of silently falling back to `JSON.stringify(req.body)`. Default
`false` (unchanged behavior). Only governs the default extractor — a custom
`bodySource` participates as provided.

### Replay protection & the nonce store

After the signature is proven valid (and before `next()`), the nonce is consumed
via `nonceStore.consume(scope, nonce, ttlMs)` where `ttlMs` = the skew window.
A second use of the same nonce within that window → 401. The `scope` defaults to
`ctx.keyId ?? ctx.principalId ?? 'global'`, so one key's nonces never collide
with another's.

> **`MemoryNonceStore` is PER-PROCESS.** In a clustered / multi-instance
> deployment it provides NO cross-instance replay protection — a replay routed
> to a different instance won't be detected. Inject a **persistent shared store**
> (Prisma, Redis, …) implementing the `NonceStore` interface
> (`consume(scope, nonce, ttlMs): Promise<'ok' | 'replay'>`) for those
> deployments. A thrown/rejected `consume` makes the verifier **fail closed**.

## Module 5 — Buffered audit

`AuditBuffer` batches audit events off the request path to an injected
`AuditSink`. The kit owns buffering/batching/flush/backpressure + event
normalization; the SERVICE injects the sink (persistence) and decides what is
auditable. `record()` is non-blocking and NEVER throws — a broken sink can never
break a request.

### (a) Inject a durable sink

```ts
import { AuditBuffer, type AuditSink } from '@andrewpopov/express-security-kit';

const prismaSink: AuditSink = {
  async write(events) {
    await prisma.auditLog.createMany({ data: events }); // one batched insert
  },
};

const audit = new AuditBuffer({
  sink: prismaSink,
  maxBufferSize: 100,     // flush when this many events are buffered (> 0)
  flushIntervalMs: 5000,  // ...or every 5s, whichever first
  maxQueueSize: 10000,    // hard cap; excess drops OLDEST (counted) (> 0)
  closeMaxRetries: 3,     // bounded flush retries during close() on sink failure
  onDropped: (n) => metrics.increment('audit.dropped', n),
  onFlushError: (err) => log.error('audit sink failed; will retry', err),
});
```

| Option | Default | Notes |
|---|---|---|
| `maxBufferSize` | 100 | Flush once this many events are buffered. Must be > 0. |
| `flushIntervalMs` | 5000 | Periodic flush interval (`.unref()`'d timer). ≤ 0 disables the timer. |
| `maxQueueSize` | 10000 | Hard cap; excess drops OLDEST (counted via `onDropped`). Must be > 0. |
| `closeMaxRetries` | 3 | Extra flush attempts during `close()` when the sink is failing, with a short delay between. Beyond this, undrained events stay queued (surfaced via `onFlushError`) rather than hanging shutdown. |

> **At-least-once delivery.** On a transient sink error the WHOLE failed batch is
> re-queued and retried, so a custom sink may see the same event more than once.
> Make `sink.write` **atomic or idempotent** (e.g. upsert on a unique event id).
> `ConsoleAuditSink` guards each event independently so one un-serializable event
> can't fail — and thus re-emit — the rest of a batch.

`ConsoleAuditSink` (JSON lines) is a dev default — **production should inject a
durable sink** (Prisma / append-only file / log-shipping HTTP).

### (b) Wire audit into every pillar with one shared buffer

```ts
import {
  auditFailureHook, auditRateLimitHook, auditDeniedHook,
} from '@andrewpopov/express-security-kit';

app.use(createRateLimiter({
  windowMs: 60_000, max: 600, keyGenerator: ipKey,
  onLimit: auditRateLimitHook(audit, 'ratelimit.ip'),
}));

app.use(createApiKeyAuth({
  prefix: 'ak_',
  lookup,
  onFailure: auditFailureHook(audit, 'apiKey.auth'),        // (req, reason) => void
}));

app.use('/api/signed', createRequestSigningVerifier({
  secret: (_req, ctx) => ctx?.hmacSecret ?? undefined,
  nonceStore,
  onFailure: auditFailureHook(audit, 'signing.verify'),     // records the reason
}));

app.post('/api/admin/x',
  requireScope(canAdmin, { onDenied: auditDeniedHook(audit, 'scope.admin') }),
  adminHandler,
);
```

Each hook records a normalized `AuditEvent` (principal/ip/method/path pulled from
`req.securityContext` + the request). You can also record success events by hand
with `buildAuditEvent(req, { action, outcome: 'allow' })`.

### (c) Flush on shutdown

```ts
process.on('SIGTERM', async () => {
  server.close();
  await audit.close(); // stops the timer and drains remaining events
  process.exit(0);
});
```

> **Backpressure & durability.** The queue is hard-capped — a sustained sink
> outage drops the OLDEST events (counted via `onDropped`) rather than growing
> unbounded. On a transient sink error the failed batch is re-queued at the
> front and retried on the next flush. Events buffered in memory are lost on a
> hard crash; a durable sink minimizes the window, and `close()` drains on
> graceful shutdown.

## Module 6 — Log redaction

Two pure, framework-agnostic helpers for keeping credentials out of your log
sinks. The kit owns the **machinery**; you inject the **policy** (which query
params, path segments, and field names are sensitive).

**`redactUrl(url, options?)`** — strip secrets from a URL/path before it reaches
an access log, telemetry line, or audit row. Credentials routinely ride in URLs
(reset/confirm `?token=`, invite path segments), and those URLs fan out to
morgan, APM, and DB audit trails.

```ts
import { redactUrl } from '@andrewpopov/express-security-kit';

const opts = {
  sensitiveParams: ['token', 'invite'],
  sensitiveSegments: { afterSegments: ['invites', 'invite'] },
};

redactUrl('/reset-password?token=abc123&next=/home', opts);
// → '/reset-password?token=REDACTED&next=/home'
redactUrl('/api/invites/abc123/accept', opts);
// → '/api/invites/REDACTED/accept'
```

- Query redaction matches param names **case-insensitively**, replaces only the
  value, and preserves every other param and its order.
- `sensitiveSegments.afterSegments` redacts the segment **immediately following**
  each marker segment (case-insensitive), for path-embedded tokens.
- The `#fragment` and leading slash are preserved. **Never throws** — malformed
  input returns the placeholder, preferring over-redaction to a leak.

**`redactFields(value, { fields, recurse?, placeholder? })`** — deep-copy an
object with sensitive keys replaced, at any depth (`recurse` default `true`).
Exact-case key matching; arrays are traversed; cycles are broken.

```ts
import { redactFields } from '@andrewpopov/express-security-kit';

redactFields({ email: 'a@b.co', nested: { password: 'p' } },
  { fields: ['password', 'token'] });
// → { email: 'a@b.co', nested: { password: '[REDACTED]' } }
```

- Never mutates the input. **Fails closed:** on any internal error (e.g. a
  hostile throwing getter) it returns the placeholder rather than risk emitting
  the unredacted original.

## Stores

- **`MemoryRateLimitStore`** (default) — single-process, Map-based, bounded by
  `maxTrackedKeys` with drop-oldest eviction and an `unref`'d cleanup timer.
  Call `.stop()` / `.dispose()` in tests to clear the timer.
- **`RedisRateLimitStore`** — for multi-instance deployments. Imported ONLY from
  the `@andrewpopov/express-security-kit/redis-store` subpath; the main entry
  never references ioredis, so the core stays dependency-free. Bucket keys are
  `<keyPrefix>:<key>:<windowMs>:<windowIndex>` (namespaced by window length,
  same as `MemoryRateLimitStore`). When the client implements `eval` (real
  ioredis always does), `hit()` runs ONE atomic Lua round trip — INCR, then
  (re)arm the TTL only if none is set (`PTTL < 0`), then GET the previous
  bucket — so a crash between INCR and PEXPIRE can no longer leave a
  never-expiring key, and the script self-heals any key already leaked by an
  older version. Pass `reset(key, windowMs)` for an EXACT reset of that
  window's buckets.

  > ⚠️ **`reset(key)` without `windowMs`.** Omitting `windowMs` falls back to a
  > fixed set of common window sizes (1s, 1m, 15m, 1h, 1d) rather than a
  > heavier SCAN. If your limiter uses a **custom** `windowMs` not in that
  > list, pass it explicitly (`reset(key, windowMs)`) for a precise reset —
  > otherwise those buckets are **not** cleared and the key stays limited
  > until the window naturally expires. `MemoryRateLimitStore.reset()` has no
  > such limit either way.

```ts
import { RedisRateLimitStore } from '@andrewpopov/express-security-kit/redis-store';
const store = new RedisRateLimitStore(redisClient);
```

## The `SecurityContext` type

Auth middleware (the kit's API-key verifier, or your own) attaches this to the
request; the downstream modules (rate limiter, signing verifier, scope guard)
only **read** it:

```ts
interface SecurityContext {
  principalType: 'apiKey' | 'user' | 'service' | 'anonymous';
  principalId?: string;
  keyId?: string;
  scopes?: unknown;
  rateLimitOverride?: { windowMs: number; max: number };
}
```

Importing this package augments Express's `Request` with an optional
`securityContext?: SecurityContext`.

## API

Every runtime export of every `package.json` `exports` entry, from source. Module sections above hold the recipes; this section is the lookup table. "Never throws" means the function catches internally and fails open or closed as stated. Unless marked, a config field is optional.

| Entry | Source | Notes |
|---|---|---|
| `.` | `src/index.ts` | Express-pinned: `Request` is Express's. Loads the `Request` augmentation |
| `./core` | `src/core/index.ts` | Framework-agnostic, generic `Req extends SecurityRequest`. No `express`, `fastify`, `cors` or `ioredis` import (guard: `npm run check:core-agnostic`) |
| `./redis-store` | `src/core/rate-limit/redis-store.ts` | Optional peer `ioredis`; never reachable from `.` or `./core` |
| `./nonce-redis` | `src/core/signing/nonce-redis.ts` | Same, for replay nonces |
| `./cors` | `src/core/cors/policy.ts` | Origin policy, no `cors` dependency |
| `./express/cors` | `src/express/cors/corsOptions.ts` | Needs optional peer `cors`; `corsOptions` is deliberately not on `.` |
| `./webhook` | `src/core/webhook/verify.ts` | Framework-agnostic webhook signature check |
| `./express/webhook` | `src/express/webhook/createWebhookVerifier.ts` | Express middleware around `./webhook` |
| `./fastify` | `src/fastify/index.ts` | Fastify adapters; optional peer `fastify` |

### `.` (root)

**Helmet.**
- `createHelmetMiddleware(config: HelmetPresetConfig = {}): RequestHandler`: strict CSP base (`default-src 'self'`, object/frame `'none'`, base-uri/form-action `'self'`) plus helmet defaults. `csp` adds sources, `allowUnsafeInlineStyles` (default `false`) adds `'unsafe-inline'` to `style-src` only, `hstsMaxAge` defaults to 31 536 000 s, `overrides` (raw helmet options) are deep-merged last and win; arrays and primitives replace.
- Types: `HelmetPresetConfig` (`csp`, `allowUnsafeInlineStyles`, `hstsMaxAge`, `overrides`), `HelmetCspConfig` (extra CSP sources per directive).

**Rate limiting.**
- `createRateLimiter(config: RateLimiterConfig | RateLimiterConfig[]): RequestHandler`: an array is a tier list, each tier checked in order. `algorithm` defaults to `'fixed'`, `headers` to `true`, `store` to a shared `MemoryRateLimitStore`, default message `Too many requests. Please retry later.`, default key generator `defaultKeyGenerator`. A store error fails open (the request proceeds).
- `MemoryRateLimitStore` (`new MemoryRateLimitStore(options: MemoryRateLimitStoreOptions = {})`): in-process `RateLimitStore`; `size` getter. `cleanupIntervalMs` defaults to 60 000, `maxTrackedKeys` to 100 000 (drops oldest), `now` to `Date.now`. Methods `hit(key, windowMs, now)`, `reset(key, windowMs?)`, `decrement(key, windowMs?, now?)`, `stop()`, `dispose()` (same as `stop()`).
- `ipKey(req)`: `ip:<req.ip>`, or `ip:unknown`.
- `verifiedIdentityKey(req)`: `user:<securityContext.principalId>` when set, else `ipKey(req)`. `defaultKeyGenerator` is the same function.
- `ipKeyResolved(options?: ClientIpResolutionOptions)` and `verifiedIdentityKeyResolved(options?)`: the same keys, using `resolveClientIp` instead of `req.ip`; `unknown` when it resolves to `''`.
- `decodedJwtKey(opts?: DecodedJwtKeyOptions)`: decodes (does not verify) the bearer JWT and keys on a claim. Defaults: `claim` `'sub'`, `header` `'authorization'`, `prefix` `'user'`, `fallback` `ipKey`. Never throws; any bad token uses the fallback. Use only behind a per-IP tier.
- `hmacBodyFieldKey(opts: HmacBodyFieldKeyOptions)`: key `<prefix>:<hex HMAC-SHA256(secret, canonicalize(body[field]))>`; a missing, empty or non-string field uses `fallback`. `prefix` defaults to `'acct'`, `canonicalize` to identity, `fallback` to `ipKey`. Throws at construction `hmacBodyFieldKey: a non-empty \`secret\` is required` or `hmacBodyFieldKey: a non-empty \`field\` is required`. Never throws per request.
- Types: `RateLimiterConfig`, `RateLimitAlgorithm` (`'fixed'` or `'sliding'`), `RateLimitOverride` (`windowMs`, `max`; from `securityContext.rateLimitOverride`), `RateLimitRejection`, `RateLimiterLogger`, `KeyGenerator`, `RateLimitStore` (`hit`, `reset`, `decrement`), `HitResult` (`current`, `previous`, `resetAt`), `MemoryRateLimitStoreOptions`, `ClientIpResolutionOptions`, `DecodedJwtKeyOptions`, `HmacBodyFieldKeyOptions`.

**Client IP.**
- `resolveClientIp(req, options: ClientIpResolutionOptions = {}): string`: trust order is the peer gate (`trustedPeers`), then `Cf-Connecting-Ip` (`trustCloudflare`), then the last `X-Forwarded-For` hop (`trustXff`), then a User-Agent fingerprint (`uaFallback`), then the socket peer (only with `trustedPeers`), then `req.ip`. All four options default to off. Never throws; returns `''` when nothing resolves.
- `normalizeIp(ip: string | undefined | null): string`: trims, lowercases, strips `::ffff:`, maps `::1` to `127.0.0.1`; `''` for a non-string.

**API-key auth.**
- `createApiKeyAuth(config: ApiKeyAuthConfig): RequestHandler`: sets `req.securityContext` on success. `headerName` defaults to `authorization` (parsed as `Bearer <key>`), `hasher` to `sha256Hasher()`, failure status to 401 (403 for `ip_denied`), infrastructure failures to `errorStatus` (503). Throws at construction `createApiKeyAuth: <reason>` when neither `rawAuthenticator` nor `lookup` is set; supplying both warns once and does not throw.
- `verifyApiKey(config, req): Promise<ApiKeyVerifyOutcome>`: the check without the response. Never throws; an invalid config returns `reason: 'error'`.
- `requireScope(predicate: ScopePredicate, opts: RequireScopeOptions = {}): RequestHandler`: runs a synchronous predicate on `req.securityContext`; only the literal `true` proceeds. `false`, any non-`true` value, a thrown predicate and a returned thenable all send 403 (the thenable is also logged as misuse and never awaited).
- `sha256Hasher(): KeyHasher`: hex SHA-256 of the raw key.
- `scopedHmacHasher(secret: string, scope: string): KeyHasher`: hex HMAC-SHA256 with key `${secret}:${scope}`.
- `timingSafeEqualHex(a: string, b: string): boolean`: constant-time compare; length mismatch returns `false`; never throws.
- `createCanonicalRawAuthenticator(options: CreateCanonicalRawAuthenticatorOptions): RawApiKeyAuthenticator<Request>`: parses `<prefix><keyId>.<secret>`, looks up by `findByKeyId`, compares `hasher(secret)` in constant time. An unknown keyId does the same hash and compare work against a dummy hash. Reasons: `not_found`, `malformed`, `hash_mismatch`, `unavailable` (lookup or hasher threw). Throws `createCanonicalRawAuthenticator requires a non-empty prefix`. `hasher` defaults to `sha256Hasher()`.
- `generateApiKey(options: GenerateApiKeyOptions): ApiKeyMaterial`: synchronous mint of `${prefix}${keyId}.${secret}`. `keyIdBytes` defaults to 8 (hex), `secretBytes` to 32 (base64url), `hasher` to `sha256Hasher()`. Store `hash` and `keyId`; show `raw` once. Throws `generateApiKey requires a non-empty prefix`.
- `parseApiKey(raw: string, prefix: string): ParsedApiKey | null`: `{ keyId, secret }` or `null`; never throws.
- `maskApiKey(material): string`: `${prefix}${keyId}...${last4}`. Throws `TypeError` `maskApiKey expects ApiKeyMaterial ({ prefix, keyId, last4 }), not a raw key string` when given a string.
- `rotateApiKey(store: ApiKeyStore, oldKeyId: string, options: GenerateApiKeyOptions): Promise<ApiKeyMaterial>`: mints, inserts, then revokes `oldKeyId`; atomic through `store.transaction` when the store has it, else insert-then-revoke (both keys briefly valid, never neither).
- `createThrottledTouchLastUsed(store, options: ThrottledTouchLastUsedOptions = {}): (keyId: string) => void`: fire-and-forget `store.touchLastUsed`, at most one write per `keyId` per `minIntervalMs` (default 60 000, extra calls dropped); a rejection goes to `onError(keyId, err)`. `now` defaults to `Date.now`. Never throws.
- Types: `ApiKeyAuthConfig`, `ApiKeyVerifyOutcome`, `ApiKeyRecord`, `KeyHasher`, `RawApiKeyAuthenticator`, `RawApiKeyAuthentication`, `ApiKeyStaticKey`, `ApiKeyFailureReason`, `ApiKeyAuthLogger`, `ApiKeyErrorResponse`, `ScopePredicate`, `RequireScopeOptions`, `RequireScopeLogger`, `CanonicalApiKeyRecord`, `CreateCanonicalRawAuthenticatorOptions`, `ApiKeyMaterial`, `GenerateApiKeyOptions`, `ParsedApiKey`, `ApiKeyStore`, `ApiKeyStoreRecord`, `ApiKeyInsertInput`, `ThrottledTouchLastUsedOptions`.

**Request signing and replay protection.**
- `createRequestSigningVerifier(config: RequestSigningVerifierConfig): RequestHandler`: fails closed with a generic 401; the reason goes only to `onFailure`. `maxSkewSeconds` defaults to 300, clamped to [30, 900]. `headerNames` default `x-timestamp`, `x-nonce`, `x-signature`. `nonceFormat` defaults to `/^[A-Za-z0-9:_-]{8,128}$/`. `nonceScope` defaults to `ctx.keyId ?? ctx.principalId ?? 'global'`. `requireRawBody` defaults to `false`; `true` fails closed `no_raw_body` for a body-bearing method without `req.rawBody`. `nonceStore` is required and read fresh on every request. The nonce is consumed only after the signature is proven.
- `signRequest(input: SignRequestInput): SignedRequest`: client helper; returns `signature` (64-char lowercase hex HMAC-SHA256 of the canonical string) and the headers `X-Timestamp`, `X-Nonce`, `X-Signature`.
- `buildCanonicalString(input: CanonicalStringInput): string`: the signed string; GET and HEAD hash an empty body. Throws `Invalid canonical field: <field> must not contain CR/LF` for `method`, `url` or `nonce`.
- `sha256Hex(input: string): string`.
- `MemoryNonceStore` (`new MemoryNonceStore(options: MemoryNonceStoreOptions = {})`): `consume(scope, nonce, ttlMs): Promise<'ok' | 'replay'>`, `stop()`, `dispose()`, `size` getter. `cleanupIntervalMs` defaults to 60 000, `maxTrackedNonces` to 100 000, `now` to `Date.now`. Throws `MemoryNonceStore: maxTrackedNonces must be a positive integer` at construction and `MemoryNonceStore capacity exceeded (all tracked nonces live)` from `consume` when full of live nonces (the verifier turns this into a 401).
- Types: `RequestSigningVerifierConfig`, `SigningFailureReason`, `SigningLogger`, `SigningHeaderNames`, `SecretResolver` (`(req, ctx)`), `CanonicalStringInput`, `SignRequestInput`, `SignedRequest`, `NonceStore`, `MemoryNonceStoreOptions`.

**Audit.**
- `AuditBuffer` (`new AuditBuffer(config: AuditBufferConfig)`): `record(event)` never throws or blocks; `flush(): Promise<void>` coalesces and never throws; `close(): Promise<void>` stops the timer, drains, retries up to `closeMaxRetries`, never rejects; `stop()` (stops the timer, no flush), `dispose()` (same), `size` getter (queued events). Defaults: `maxBufferSize` 100, `flushIntervalMs` 5000 (`<= 0` disables the timer), `maxQueueSize` 10 000 (drops oldest, counted via `onDropped`), `closeMaxRetries` 3. Throws `AuditBuffer: maxBufferSize must be a positive number` (same for `maxQueueSize`). After `close()`, `record` drops silently.
- `ConsoleAuditSink` (`new ConsoleAuditSink(logger: ConsoleAuditSinkLogger = { log: (line) => console.log(line) })`): `write(events)` logs one JSON line per event; an unserializable event (circular `meta`) gets a minimal fallback line, and one bad event never fails the batch.
- `buildAuditEvent(req: Request, input: BuildAuditEventInput, options?: BuildAuditEventOptions): AuditEvent`: returns `{ timestamp (ISO from now()), id, action, outcome }` plus `principalType`, `principalId`, `keyId` from `req.securityContext`, `ip`, `method`, `path` (`originalUrl`, else `path`) from the request, and `reason`, `correlationId`, `meta` from `input` when set. `now` defaults to `Date.now` and `id` to `randomUUID`; a throwing id generator omits the id. Never throws, even on a hostile request.
- `auditFailureHook(buffer, action, outcome = 'deny', options?)`: returns `(req, reason) => void`; for `onFailure`.
- `auditRateLimitHook(buffer, action, options?)`: returns `(req, key) => void`; for the limiter's rejection hook.
- `auditDeniedHook(buffer, action, options?)`: returns `(req) => void`; for scope or ACL denials. All three hooks never throw.
- Types: `AuditEvent`, `AuditSink` (`write(events)`), `AuditBufferConfig`, `AuditLogger`, `BuildAuditEventInput`, `BuildAuditEventOptions`, `AuditHookOptions`, `ConsoleAuditSinkLogger`.

**Webhooks.**
- `verifyWebhookSignature(input: WebhookVerifyInput): Promise<WebhookVerifyOutcome>`: `{ ok: true }` or `{ ok: false, reason }`. Schemes `hmac-sha256` (default header `x-hub-signature-256`, prefix `sha256=`) and `ed25519` (default header `x-signature-ed25519`). `rawBody` of `undefined` is `missing_body`, distinct from an empty body. Reasons: `missing_secret`, `missing_public_key`, `missing_signature`, `bad_signature`, `missing_body`, `missing_timestamp`, `invalid_timestamp`, `stale_timestamp`, `missing_replay_id`, `replay`, `store_unavailable`, `invalid_config`.
- `createWebhookVerifier(config: WebhookVerifierConfig): RequestHandler`: fails closed. 503 for `missing_secret`, `missing_public_key`, `store_unavailable`, `invalid_config`; 401 for every other reason. The client body is generic (`UNAUTHORIZED` or `SERVICE_UNAVAILABLE`); the reason goes only to `onFailure`. `rawBody` defaults to `req.rawBody`; without raw-body capture every request fails `missing_body`.
- Types: `WebhookHeaders`, `HeaderReader`, `ReplayIdFromVerifiedBody`, `ReplayConfig`, `HmacSha256Config`, `Ed25519TimestampConfig`, `Ed25519Config`, `WebhookVerifyConfig`, `WebhookVerifyInput`, `WebhookVerifyReason`, `WebhookVerifyOutcome`, `PublicKeyResolver`, `WebhookSecretResolver` (the webhook `SecretResolver`, renamed on the root because `SecretResolver` is the signing one), `WebhookVerifierLogger`, `WebhookVerifierExpressConfig`, `WebhookVerifierConfig`.

**CORS policy.**
- `resolveCorsPolicy(config: CorsPolicyConfig): CorsPolicy`: merges `origins`, `originsCsv` and (outside production) `devDefaults` into a frozen allowlist; `allowNoOrigin` defaults to `true`. Throws in production when the allowlist is empty (`resolveCorsPolicy: no CORS origins configured for production ...`) or an origin is not `https://` (`resolveCorsPolicy: CORS origin "<origin>" is not https:// ...`).
- `normalizeOrigin(value: string): string | null`: `new URL(value).origin`; `''` gives `null`; `'null'` stays `'null'`. Throws `Invalid CORS origin "<value>": opaque-origin scheme ...` for `data:`, `file:`, `javascript:` and the like.
- Types: `CorsPolicyConfig`, `CorsPolicy`, `CorsRejectHook`.

**Redaction.**
- `redactUrl(url: string, options: RedactUrlOptions = {}): string`: replaces the values of query parameters named in `sensitiveParams` and the path segment right after any marker in `sensitiveSegments.afterSegments` (both matched case-insensitively, default `[]`) with `placeholder` (default `REDACTED`). Never throws; a non-string returns the placeholder.
- `redactFields<T>(value: T, options: RedactFieldsOptions): T`: replaces the values of the exact-case key names in `fields` with `placeholder` (default `[REDACTED]`); `recurse` (default `true`) descends into nested objects and arrays. Fails closed on a hostile input.
- Types: `RedactUrlOptions`, `RedactFieldsOptions`.

**Other types.** `SecurityContext` (see "The `SecurityContext` type").

### `./core`

The same names as `.`, with generic request types, for non-Express hosts. It does not export `createHelmetMiddleware`, `createRateLimiter`, `createApiKeyAuth`, `requireScope`, `createRequestSigningVerifier`, `createWebhookVerifier`, `verifyWebhookSignature`, `resolveCorsPolicy`, `normalizeOrigin`, `resolveClientIp`, `ipKeyResolved` or `verifiedIdentityKeyResolved`. It adds:

- `extractRawKey(req, headerName): { kind: 'absent' } | { kind: 'malformed' } | { kind: 'key', key }`: `authorization` is parsed as `Bearer <key>`; any other header is the trimmed value.
- `buildDefaultContext(record: ApiKeyRecord): SecurityContext`: the context `createApiKeyAuth` sets (`principalType: 'apiKey'`, `principalId` and `keyId` from `record.id`, `scopes`, `rateLimitOverride`).
- `describeApiKeyConfigError(config): string | null`: the construction-time config check; `null` when valid.
- `createRateLimitCore(config: RateLimiterConfigCore<Req>): RateLimitCore<Req>`: the framework-free limiter. `evaluate(req): Promise<RateLimitOutcome<Req>>` never throws and fails open as a `skip` outcome; `store` is the store in use. A `buildResponseBody` that returns a thenable or a non-JSON value is logged and replaced by the default body.
- `scheduleRefundOnFinish(res, onSettled, refundFlag, onHookError): void`: hooks the response so `onSettled(statusCode)` runs once it finishes; the adapters use it for `skipSuccessful`.
- `createRequestSignatureVerifierCore(config: RequestSignatureVerifierConfigCore): RequestSignatureVerifierCore`: `verify(input)` never throws and fails closed.
- Types: `SecurityRequest`, `SecurityContext`, `ApiKeyAuthConfigCore`, `KeyGeneratorCore`, `DecodedJwtKeyOptionsCore`, `HmacBodyFieldKeyOptionsCore`, `RateLimitCore`, `RateLimitOutcome`, `RateLimitDecision`, `RateLimitHeader`, `RateLimiterConfigCore`, `RateLimitRejectionCore`, `RefundableResponse`, `RequestSignatureVerifierCore`, `RequestSignatureVerifierConfigCore`, `RequestSignatureVerifyInput`, `RequestSignatureVerifyOutcome`, plus the shared types listed under `.`.

### `./redis-store`

- `RedisRateLimitStore` (`new RedisRateLimitStore(client: RedisLikeClient, options: RedisRateLimitStoreOptions = {})`): a `RateLimitStore` on Redis. The client needs `incr`, `decr`, `pexpire`, `get`, `del`; an optional `eval` makes `hit()` one atomic Lua call, without it `hit()` takes the non-atomic multi-call path. `keyPrefix` defaults to `esk:rl`; keys are `<keyPrefix>:<key>:<windowMs>:<windowIndex>`. Throws `RedisRateLimitStore: malformed eval result (...)` on an unexpected reply; the limiter treats that as a store error and fails open.
- Types: `RedisLikeClient`, `RedisRateLimitStoreOptions`.

### `./nonce-redis`

- `RedisNonceStore` (`new RedisNonceStore(client: RedisLikeNonceClient)`): `consume(scope, nonce, ttlMs)` is a `SET NX PX`; `'ok'` on `OK`, `'replay'` on `null`. Throws `RedisNonceStore: ttlMs must be a finite positive integer (got <ttlMs>)` and `RedisNonceStore: unexpected SET reply (store unavailable/ambiguous): <reply>`; a rejected `client.set` propagates (the verifier fails closed, never `replay`).
- Types: `RedisLikeNonceClient`.

### `./cors`

`resolveCorsPolicy`, `normalizeOrigin` and the types `CorsPolicy`, `CorsPolicyConfig`, `CorsRejectHook`, as under `.`.

### `./express/cors`

- `corsOptions(config: CorsOptionsConfig): CorsOptions`: builds `cors` package options from `resolveCorsPolicy`, so it throws what `resolveCorsPolicy` throws at construction. Defaults: `credentials` `true`, `methods` `GET POST PUT DELETE PATCH OPTIONS`, `optionsSuccessStatus` 200, `maxAge` 86400; `allowedHeaders` and `exposedHeaders` have default lists in `src/express/cors/corsOptions.ts`.
- Types: `CorsOptionsConfig`.

### `./webhook`

`verifyWebhookSignature` and the webhook types (`WebhookHeaders`, `HeaderReader`, `ReplayIdFromVerifiedBody`, `ReplayConfig`, `HmacSha256Config`, `Ed25519TimestampConfig`, `Ed25519Config`, `WebhookVerifyConfig`, `WebhookVerifyInput`, `WebhookVerifyReason`, `WebhookVerifyOutcome`, `PublicKeyResolver`, `SecretResolver`) as under `.`. Here the webhook resolver keeps its own name, `SecretResolver`.

### `./express/webhook`

`createWebhookVerifier` and the types `WebhookVerifierConfig`, `WebhookVerifierExpressConfig`, `WebhookVerifierLogger`, as under `.`.

### `./fastify`

Importing it merges `securityContext` and `rawBody` onto `FastifyRequest`.

- `createApiKeyAuth(config: FastifyApiKeyAuthConfig): (request, reply) => Promise<void>`: the Fastify form of the root function; throws `createApiKeyAuth: <reason>` for the same missing-credential-path config.
- `createRateLimiter(config: FastifyRateLimiterConfig | FastifyRateLimiterConfig[]): (request, reply) => Promise<void>`: a `preHandler` over `createRateLimitCore`; a throwing store fails open, a decided rejection does not.
- `corsOptions(config: CorsOptionsConfig): FastifyCorsOptions`: same defaults and throws as `./express/cors`.
- Types: `FastifyApiKeyAuthConfig`, `FastifyRateLimiterConfig`, `FastifyKeyGenerator`, `FastifyRateLimitRejection`, `FastifyCorsOptions`, `CorsOptionsConfig`.

## Verify locally

```bash
npm ci
npm run verify
```

`verify` runs type isolation checks, all unit tests, packed-artifact checks,
and high/critical runtime and development dependency audits locally.

## License

MIT © Andrew Popov

## Project policies

See [Contributing](./CONTRIBUTING.md), [Support](./SUPPORT.md), and the
[Security Policy](./SECURITY.md).
