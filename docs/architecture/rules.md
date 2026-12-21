---
kind: architecture
summary: "The numbered rules an implementer must not break in express-security-kit: core isolation, failure modes, trust opt-ins, each with its guard"
---
# Kit rules

A guard is a test file and the exact title of the test that fails when the rule breaks. Module behaviour and recipes are in the root `README.md`.

1. **`src/core/` imports no framework or client.** It never imports `express`, `fastify`, `cors` or `ioredis`, nor a relative path that leaves `src/core/`. Adapters in `src/express/` and `src/fastify/` hold only request and response translation; the decision lives in core.
   No guard in a named test. `npm run check:core-agnostic` (`scripts/check-core-agnostic.mjs`) fails the typecheck.

2. **Optional peers load only from their own subpath.** `RedisRateLimitStore` is reachable only from `./redis-store`, `RedisNonceStore` from `./nonce-redis`, and the `cors`-typed `corsOptions` from `./express/cors`, so a root consumer never needs `ioredis` or `@types/cors`.
   No guard in a named test. `npm run verify:pack` (`scripts/verify-pack.mjs`) packs the build and fails when the root or `./core` leaks them.

3. **Credential verification fails closed.** An infrastructure failure (lookup or hasher throws) is a 503 at `errorStatus`, never a 401 and never a pass.
   Guard: `src/express/api-key/__tests__/createApiKeyAuth.test.ts` "fails CLOSED (503 by default, not 401) when lookup throws, calling onFailure(error)"

4. **An unknown key id costs the same as a known one.** The canonical authenticator hashes and compares against a dummy hash, so neither timing nor the failure reason reveals whether a key id exists.
   Guard: `src/core/api-key/__tests__/canonicalAuthenticator.test.ts` "a throwing hasher produces the SAME outcome for a known keyId and an unknown keyId — this is what actually pins the oracle shut (reason parity, not a timing measurement)"

5. **A signed body needs its raw bytes.** With `requireRawBody`, a body-bearing request without `req.rawBody` is refused, never re-serialised from `req.body`.
   Guard: `src/express/signing/__tests__/createRequestSigningVerifier.test.ts` "fails closed (no_raw_body) for a body-bearing method with no req.rawBody"

6. **The nonce store never turns an outage into a replay verdict, and never grows without bound.** A Redis error propagates and the verifier fails closed; the in-memory store throws at capacity.
   Guard: `src/core/signing/__tests__/nonce-redis.test.ts` "propagates a client.set rejection (fails closed, never returns replay)"
   Guard: `src/core/signing/__tests__/nonceStore.test.ts` "THROWS at capacity and does NOT let the store grow past maxTrackedNonces"

7. **The rate limiter fails open.** A store error lets the request through; it never takes the service down.
   Guard: `src/express/rate-limit/__tests__/createRateLimiter.test.ts` "allows the request when the store throws"

8. **Client-IP headers are trusted only by opt-in.** `Cf-Connecting-Ip` and `X-Forwarded-For` count only when the caller enables them, and with `trustedPeers` only from a trusted peer.
   Guard: `src/core/ip/__tests__/resolveClientIp.test.ts` "ADVERSARIAL / CANARY TARGET: blocks a spoofed Cf-Connecting-Ip from a NON-trusted peer"

9. **Production CORS never defaults.** An empty allowlist in production throws at construction, and dev defaults are ignored there; a non-`https://` origin throws.
   Guard: `src/core/cors/__tests__/policy.test.ts` "throws when production resolves an empty allowlist even with devDefaults set (dev overlays are ignored in prod)"

10. **Audit never throws into the request path.** `record`, `flush`, `close` and the audit hooks swallow sink and logger failures.
    Guard: `src/core/audit/__tests__/AuditBuffer.test.ts` "never throws even if the sink throws synchronously on write"

11. **The kit owns mechanism; the host owns policy.** Secrets, storage, scope predicates and authorization stay in the consuming service, injected through config.
    No guard

## How we got here

- 2026-12-20: rules written down from the code, `scripts/` and the tests (BRAIN-5105).
