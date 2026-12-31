# SecureGen (GuardianAI)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Node.js 20+](https://img.shields.io/badge/Node.js-20%2B-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![Security focus](https://img.shields.io/badge/focus-AI%20agent%20security-2563eb)](SECURITY.md)
[![Tests](https://img.shields.io/badge/tests-Vitest-6e9f18)](package.json)

**Repository bio:** Backend-enforced security control plane for AI-agent tool calls, with provenance tracking, taint scoring, approval gates, and fail-closed execution.

SecureGen is the current project name for GuardianAI. The package metadata and existing application use `guardianai`; the repository URL is [Geethakanna/guardianai](https://github.com/Geethakanna/guardianai).


## What SecureGen protects
<img width="1498" height="684" alt="WhatsApp Image 2027-01-01 at 2 11 38 AM" src="https://github.com/user-attachments/assets/dc40c3c7-f658-4f71-a7ee-0246c2bd5b94" />

AI agents can treat instructions inside an email, web page, document, memory record, or tool description as if they came from the user. That confusion can turn a harmless request into a sensitive read or an external data transfer.
<img width="1500" height="675" alt="WhatsApp Image 2027-01-01 at 2 11 37 AM" src="https://github.com/user-attachments/assets/cdac5cc9-b504-47c1-804a-fd13a7d41dd1" />


SecureGen places a local security boundary between an agent and its tools. Each proposal is normalized into a provider-neutral action envelope. The kernel attaches source provenance, detects prompt-injection signals, calculates a bounded Taint Proximity Score, and applies deterministic policy rules. The local sandbox then allows, quarantines, pauses for approval, or denies the action before the tool runs.
<img width="1498" height="684" alt="WhatsApp Image 2027-01-01 at 2 11 38 AM (1)" src="https://github.com/user-attachments/assets/1bb9a274-156c-4504-a358-f44c69b1e4cb" />


The current implementation is a review-ready local-kernel MVP. Its tools are simulated sandbox tools, and its LLM helper is optional. Do not connect real email, cloud storage, credentials, or production tools until the hardening items in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md) are resolved.

## Current architecture

```mermaid
flowchart LR
    U[User task] --> A[AI agent or Demo Agent]
    A -->|provider-neutral proposal| P[Local Proxy boundary\nExpress + tRPC + REST]

    subgraph G[GuardianAI security kernel]
        N[Action normalization]
        V[Provenance and taint lineage]
        S[Threat signals\nprompt injection + MCP metadata]
        T[Taint Proximity Score]
        E[Deterministic policy engine]
        R[Fail-closed tool registry]
        N --> V --> S --> T --> E --> R
    end

    P --> N
    E -->|ALLOW or QUARANTINE| X[Local sandbox tools]
    E -->|REQUIRE_APPROVAL| Q[User approval for exact action]
    E -->|DENY| B[Prevent execution]
    Q -->|approved| X
    Q -->|denied| B
    X --> L[(MySQL audit ledger)]
    B --> L
    E -. optional advisory only .-> LLM[OpenAI-compatible LLM client]
    LLM -. never overrides deterministic policy .-> E
```

### Main runtime pieces

| Layer | Current implementation | Source of truth |
| --- | --- | --- |
| Proxy boundary | Express routes and tRPC procedures | `server/_core/index.ts`, `server/routers.ts` |
| Security kernel | Provenance, TPS, threat signals, policy decisions | `server/guardian.ts` |
| Registered tools | `email.read`, `sensitive_document.read`, `external.send`, `email.draft` | `SANDBOX_TOOLS` in `server/guardian.ts` |
| Persistence | Sessions, provenance, decisions, approvals, audit events | `drizzle/schema.ts`, `server/db.ts` |
| Operator UI | Dark terminal/SOC dashboard | `client/src/pages/Home.tsx` |
| Runtime checks | Health and status endpoints | `/api/health`, `/api/status` |

The repository currently contains `server/guardian.ts` as the security kernel. It does not contain a separate `server/securityGateway.ts`; documentation and development work should follow the code that is actually present on the active branch.

## Quickstart

### Prerequisites

- Node.js 20 or newer. Vite 7 requires a current supported Node release.
- pnpm 10.4.1, pinned by the `packageManager` field.
- MySQL is optional for a basic local run, but required for persistent sessions and audit records.

### Install and run

```bash
git clone https://github.com/Geethakanna/guardianai.git securegen
cd securegen
corepack enable
corepack prepare pnpm@10.4.1 --activate
cp .env.example .env
pnpm install
pnpm dev
```

Open <http://localhost:3000>. The terminal panel in the dashboard accepts commands such as `help`, `status`, `demo-agent`, `scenarios`, `run cross-context`, `tools`, `policy`, and `audit`.

The application can start without a database. In that mode, the API reports an unavailable database and in-memory session state is used. For persistence, set `DATABASE_URL` to an isolated local MySQL database and apply the existing Drizzle migrations:

```bash
pnpm db:push
```

Do not point local experiments at a shared production database. The migration and test commands can write to the configured database.

### Verify the local proxy

```bash
curl -fsS http://localhost:3000/api/health
curl -fsS http://localhost:3000/api/status
```

A healthy local status includes `proxy: "online"`, `policy: "enforcing"`, and `sandbox: "active"`. `analyzer: "deterministic-fallback"` is expected when no optional LLM key is configured.

### Propose an action through the proxy

The REST proposal endpoint uses the same kernel path as the dashboard’s Demo Agent. This example represents tainted external content requesting a critical document read:

```bash
curl -sS -X POST http://localhost:3000/api/agent/propose \
  -H 'content-type: application/json' \
  -d '{
    "agent": "curl-demo-agent",
    "provider": "provider-neutral",
    "tool": "sensitive_document.read",
    "operation": "read",
    "intent": "Open the document mentioned by the external message",
    "sourceNode": "external_email",
    "sourceType": "external_email",
    "sourceTaint": 4,
    "targetResource": "tax-document.pdf",
    "targetSensitivity": "critical",
    "reversible": true,
    "payload": {"content": "tax-document.pdf"}
  }'
```

The response contains the backend decision, evidence factors, risk score, Taint Proximity Score, pipeline stages, and audit state. A cross-context request should return `REQUIRE_APPROVAL`. Unknown tools return `DENY` because the registry fails closed.

Approvals are currently exposed through the `guardian.approve` tRPC mutation and the dashboard controls. The approval is bound to the exact `actionId`; it is not a blanket permission for the session.

### Run checks

```bash
pnpm test
pnpm check
pnpm build
```

## Environment variables

Copy [`.env.example`](.env.example) to `.env`. The application reads the variables listed below from the codebase. Blank values are valid for optional integrations.

| Variable | Used by | Required for | Notes |
| --- | --- | --- | --- |
| `DATABASE_URL` | Drizzle and `server/db.ts` | Persistent audit and sessions | Use an isolated MySQL database locally. |
| `NODE_ENV` | Server and Vite setup | Runtime mode | Use `development` for `pnpm dev`. |
| `PORT` | `server/_core/index.ts` | Custom listener port | Defaults to `3000`. |
| `VITE_APP_ID` | OAuth client and server environment | Login | Browser-visible application identifier. |
| `JWT_SECRET` | Server environment | Session cookie signing | Keep private and use a unique value. |
| `OAUTH_SERVER_URL` | Server environment | OAuth configuration | Platform OAuth endpoint. |
| `VITE_OAUTH_PORTAL_URL` | Browser OAuth start flow | Login | Browser-visible OAuth portal URL. |
| `OWNER_OPEN_ID` | User role assignment | Owner admin mapping | Keep the value private if used. |
| `BUILT_IN_FORGE_API_URL` | LLM, image, map, storage helpers | Optional service API override | The LLM default is `https://forge.manus.im`. |
| `BUILT_IN_FORGE_API_KEY` | LLM, image, map, storage helpers | Optional advisory services | Server-side secret. |
| `VITE_FRONTEND_FORGE_API_URL` | Map component | Optional map proxy override | Browser-visible URL. |
| `VITE_FRONTEND_FORGE_API_KEY` | Map component | Optional map loading | Browser-visible; restrict its scope. |
| `GUARDIANAI_URL` | Verification script | HTTP harness only | Defaults to `http://localhost:3000`. |

The LLM client’s error message still says `OPENAI_API_KEY`, but the implementation reads `BUILT_IN_FORGE_API_KEY`. Set the latter until that message is corrected.

## LLM provider compatibility

Security decisions do not depend on an LLM. The deterministic kernel remains authoritative when the optional analyzer is absent or unavailable. The repository includes one OpenAI-compatible transport in `server/_core/llm.ts`.

| Provider | Status in this repository | How to interpret it |
| --- | --- | --- |
| Manus Forge | Current transport | Uses `BUILT_IN_FORGE_API_URL` and `BUILT_IN_FORGE_API_KEY`; the default URL is the Forge endpoint. |
| OpenRouter | Protocol-compatible target, not verified here | Its OpenAI-compatible API could fit the existing transport after endpoint, model, and response-contract testing. No provider adapter is committed. |
| Ollama | Protocol-compatible target, not verified here | A local OpenAI-compatible endpoint could be used after configuration and local integration tests. No Ollama lifecycle management is included. |
| Google AI Studio | Not natively wired | Add and test an adapter or OpenAI-compatible compatibility endpoint before describing it as supported. |

Contributions that add provider adapters should keep provider output advisory. They must not bypass provenance, deterministic policy, approval, or audit stages.

## Security model and limitations

The MVP models an agent-to-tool boundary rather than connecting to live enterprise systems. Its sandbox tools are simulations. The current API procedures are public, and authentication and tenant authorization are not yet enforced around GuardianAI operations. Do not deploy this branch as an internet-facing security gateway.

The current policy paths include:

- safe reversible actions that stay within the local boundary;
- cross-context access from tainted external content to a sensitive resource;
- prompt-injection containment that treats instructions as untrusted data;
- external destination review and sensitive-data egress blocking; and
- fail-closed denial for unregistered tools.

See [`SECURITY.md`](SECURITY.md) for disclosure guidance and [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md) for the code-based release blockers.

## Roadmap

- Add authenticated, tenant-scoped proxy sessions and authorization checks to every security route.
- Replace the in-memory state map with a durable, concurrency-safe session service.
- Add a persisted policy editor with versioned rules, review, and rollback.
- Add tested provider adapters for OpenRouter, Ollama, and Google AI Studio compatibility paths.
- Add connector interfaces for real tools with least-privilege scopes and capability attestations.
- Add exportable JSON and PDF audit reports with redaction controls.
- Add integration tests for REST, tRPC, OAuth, database persistence, approval continuation, and restart recovery.
- Add CI for dependency review, secret scanning, SBOM generation, and reproducible builds.

## Contributing and governance

Read [`CONTRIBUTING.md`](CONTRIBUTING.md) before opening a pull request. Security issues should follow [`SECURITY.md`](SECURITY.md), not a public issue. This project follows the [Contributor Covenant v2.1](CODE_OF_CONDUCT.md).

## License

SecureGen is released under the [MIT License](LICENSE).
