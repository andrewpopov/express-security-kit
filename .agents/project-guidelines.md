# express-security-kit project guidelines

Dependency-light Express (and Fastify) security library: the kit owns the machinery (helmet preset, rate limiter, API-key auth, request signing, webhook verification, audit, redaction, CORS policy); consuming services inject all policy. Fleet architecture and the catalog entry live in `packages-meta`; personal workflow rules load from `~/proj/CLAUDE.md`.

## Commands and gates

Run tests, typechecks and builds through `lane run --repo express-security-kit --lane <lane> -- <cmd>` (`~/proj/CLAUDE.md`, *Tests and lanes*).

| Command | What it does |
|---|---|
| `npm test` | `vitest run` (unit and property tests under `src/**/__tests__`) |
| `npm run typecheck` | `tsc --noEmit -p tsconfig.typecheck.json`, then `check:core-agnostic` |
| `npm run check:core-agnostic` | fails when `src/core/` imports `express`, `fastify`, `cors`, `ioredis`, or a relative path outside `src/core/` |
| `npm run compile` | `rm -rf dist && tsc` |
| `npm run verify:dist-fresh` | fails when committed `dist/` differs from a fresh build |
| `npm run verify:pack` | checks the packed entries, the subpath files and that root and `./core` do not leak `RedisRateLimitStore` or `cors` types |
| `npm run audit:runtime`, `npm run audit:development` | `npm audit` at `--audit-level=high` |
| `npm run verify` | typecheck, test, compile, verify:dist-fresh, verify:pack, both audits |
| `npm run hooks` | once per clone: sets `core.hooksPath` to `.githooks` |

`.githooks/pre-push` is the only gate (GitHub Actions is off): `npm install`, fail if the lockfile moves, `deploy-kit verify-pins`, then `npm run verify`. `dist/` is committed: run `npm run compile` after any `src/` change.

Release: `npm run release:note` writes a patch-note fragment in `.changes/unreleased/`; `release:bump`, `release:cut`, `release:check` and `release:hygiene` follow `RELEASING.md`.

## Architecture rules

The numbered rules and the test that guards each are in [`docs/architecture/rules.md`](../docs/architecture/rules.md). In short:

- `src/core/` is framework-agnostic; `src/express/` and `src/fastify/` are thin adapters that translate a core outcome into a response. Decision logic lives once, in core.
- The root entry pins request types to Express `Request`; `./core` keeps the generic forms. A change to a root signature is a compatibility break.
- Every export is a commitment: add it to `src/index.ts` (or the right entry), to `package.json` `exports` if it is a new subpath, and to the README `## API` section in the same change.
- Optional peers (`cors`, `fastify`, `ioredis`) are reachable only from their own subpath.

## Conventions

- Shorthand named re-exports, no `export *` and no renames except the documented `WebhookSecretResolver`, so cjs-module-lexer sees every name.
- Verifiers fail closed (generic 401 or 503, reason only to the `onFailure` hook); the rate limiter fails open on store errors; audit and redaction never throw.
- Tests live in `__tests__` next to the code. A new guard needs a test you have watched fail.
- TypeScript only; no `any`.

## Pointers

- Usage and recipes: `README.md`. API lookup: `README.md` `## API`.
- Docs map: [`docs/README.md`](../docs/README.md); migration and practice guides: `docs/guides/`.
- Security reports: `SECURITY.md`. Contribution: `CONTRIBUTING.md`. Release: `RELEASING.md`. Release notes: `CHANGELOG.md`.
- Fleet package standards: `agent_brain/knowledge/shared-package-standards.md`.
