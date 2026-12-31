# Contributing to SecureGen

SecureGen is a security-focused Node.js and TypeScript project. Contributions should make the proxy boundary easier to inspect, test, and operate. Changes that affect a security decision need a focused regression test and an explanation of the threat model.

## Before you start

Read the [README](README.md), [security policy](SECURITY.md), and [code of conduct](CODE_OF_CONDUCT.md). Do not include API keys, database credentials, private emails, customer data, or copied production audit records in an issue or pull request.

For a suspected vulnerability, stop and use the private reporting path in [`SECURITY.md`](SECURITY.md). Do not open a public issue with exploit details.

## Development setup

Use Node.js 20 or newer and pnpm 10.4.1.

```bash
git clone https://github.com/Geethakanna/guardianai.git
cd guardianai
corepack enable
corepack prepare pnpm@10.4.1 --activate
cp .env.example .env
pnpm install
pnpm dev
```

A MySQL database is optional for unit-level development. Set `DATABASE_URL` to an isolated local database if you need to exercise persistence or migrations. Never use a shared production database for local tests.

## Project map

- `server/guardian.ts` contains the provider-neutral action types, provenance construction, threat signals, Taint Proximity Score, policy decisions, sandbox execution, and approval continuation.
- `server/routers.ts` exposes the tRPC procedures and REST proposal integration.
- `server/_core/index.ts` starts Express, registers `/api/health`, `/api/status`, and `/api/agent/propose`, then mounts tRPC and Vite.
- `server/db.ts` persists sessions, provenance, decisions, approvals, and audit events.
- `drizzle/schema.ts` defines the MySQL tables.
- `client/src/pages/Home.tsx` renders the terminal-style SOC interface.
- `server/**/*.test.ts` contains Vitest coverage for the kernel and authentication helper.

Keep the deterministic policy path independent from optional LLM calls. An LLM may provide advisory analysis, but it must not be able to authorize a tool call, raise trust, remove provenance, or suppress an audit record.

## Tests and checks

Run the full local check set before opening a pull request:

```bash
pnpm test
pnpm check
pnpm build
```

For a live API check:

```bash
pnpm dev
curl -fsS http://localhost:3000/api/health
curl -fsS http://localhost:3000/api/status
```

When database behavior changes, run the migration against an isolated database and include the migration files in the pull request. Verify restart persistence and session isolation. The managed project database may be shared by development and production, so do not use it for destructive test data.

## Making a change

1. Create a focused branch from the current default branch.
2. Explain the security property or user behavior the change addresses.
3. Reuse existing action envelopes, provenance nodes, policy outcomes, and audit stages rather than adding a parallel decision path.
4. Add or update tests for new outcomes, bounds, state transitions, and error paths.
5. Update the README or governance documentation when a public command, environment variable, endpoint, or security assumption changes.
6. Run `pnpm test`, `pnpm check`, and `pnpm build`.
7. Review the diff for secrets, generated files, unrelated formatting, and changes to fail-closed behavior.

## Pull requests

A pull request should include:

- a short problem statement;
- the threat model or user scenario;
- the files and decision paths changed;
- tests run and their results;
- database or environment changes, if any; and
- screenshots for meaningful dashboard changes.

Keep pull requests small enough to review. Do not mix a policy change with an unrelated visual rewrite. A maintainer may ask for a security review when a change touches tool registration, provenance, approvals, external destinations, authentication, persistence, or provider transport.

## Reporting bugs

Use the [bug report template](.github/ISSUE_TEMPLATE/bug_report.md). Include the commit or version, operating system, Node and pnpm versions, reproduction steps, expected behavior, actual behavior, and redacted logs. Include the smallest safe request payload that reproduces the issue. Never include live tokens or sensitive document contents.

## Requesting features

Use the [feature request template](.github/ISSUE_TEMPLATE/feature_request.md). Explain the user or security problem, the affected boundary, the proposed behavior, alternatives, and how the feature should be tested.

## Review expectations

Reviewers prioritize security invariants over convenience:

- unknown tools remain denied;
- tainted provenance is not silently discarded;
- approvals apply to the exact action and session;
- policy outcomes are deterministic and explainable;
- audit events are recorded for allow, pause, quarantine, and deny paths; and
- external or irreversible actions do not gain authority from untrusted content.

## License

By contributing, you agree that your contribution is provided under the [MIT License](LICENSE).
