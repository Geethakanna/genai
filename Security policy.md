# Security policy

SecureGen is an AI-agent security control-plane prototype. The repository is designed for local evaluation and simulated tools. It is not yet a production-ready gateway for live email, cloud storage, credentials, or enterprise systems.

## Supported versions

| Version or branch                        | Support                                          |
| ---------------------------------------- | ------------------------------------------------ |
| `1.x` and the current default branch     | Security reports accepted on a best-effort basis |
| Older versions and unmaintained branches | Not supported                                    |

Use the newest commit when reproducing an issue. A fix may be developed on the default branch before a release is tagged.

## Report a vulnerability privately

Please report suspected vulnerabilities through the repository’s [GitHub Security Advisories page](https://github.com/Geethakanna/guardianai/security/advisories/new). Include:

- the affected commit, version, or deployment;
- the vulnerable component or endpoint;
- a clear description of the security impact;
- safe reproduction steps or a minimal proof of concept;
- required configuration and permissions; and
- any suggested mitigation.

Remove credentials, personal data, email contents, document contents, and production URLs from the report. If the advisory form is unavailable, contact the maintainers through GitHub and request a private security channel without posting exploit details publicly.

Do not report vulnerabilities in a public issue, pull request, discussion, or chat message. Please do not test against systems that you do not own or have permission to assess.

## What to report

Reports are welcome for issues such as:

- bypasses of deterministic policy enforcement or the fail-closed tool registry;
- unauthorized approval or execution of another session’s action;
- provenance or taint data being removed, confused, or attached to the wrong action;
- sensitive data appearing in logs, responses, or browser-visible configuration;
- authentication, OAuth state, authorization, or tenant-isolation failures;
- SSRF, command execution, injection, or unsafe deserialization; and
- dependency or build issues that create a concrete security impact.

A false positive in a deliberately simulated scenario, a missing feature, or a general hardening suggestion may be better suited to a public issue after checking that it does not expose an exploitable detail.

## Response targets

The maintainers aim to acknowledge a private report within seven calendar days. Triage timing depends on severity, reproducibility, and maintainer availability. A fix, mitigation, or status update will be shared when it is ready.

The project may coordinate a disclosure date with the reporter. Please allow time for a patch and downstream notification. Reporter credit is given when requested and when it does not create a safety or privacy concern.

## Safe testing boundaries

Run tests against a local checkout and isolated services. Do not connect the prototype to real accounts or send real data through the sandbox. Do not attempt denial-of-service testing against the hosted preview or repository infrastructure.

## Current hardening status

The current branch has deterministic kernel tests and input validation for the main proposal path, but public GuardianAI procedures, incomplete validation on some endpoints, and limited integration coverage remain open hardening items. See [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md) before treating the project as production-ready.
