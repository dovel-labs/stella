# Changelog

All notable changes to Stella. Dates are UTC. The project follows [Semantic Versioning](https://semver.org/);
before 1.0 a minor version may change file formats, and the formats that are versioned on disk
(`blackbox-record-v1` ledgers, `stella-evidence-v1` exports, `stella-package-verdict-v1` verdicts) say so
in their own names.

## [Unreleased]

Nothing yet beyond 0.1.0.

## [0.1.0] (not yet tagged)

The first tagged release covers everything built between the first commit (2026-10-28) and the repo
going public (2026-12-10), plus the fixes since. Before this the package reported `0.0.1`; ledgers,
studies and verdicts record the version they were made with (`blackbox_version`, `stella`).

### Lab core
- Hash-chained JSONL ledger with Ed25519 prefix checkpoints; `stella verify` reports the first broken
  record and any bad signature. `reported` (agent transcript) and `observed` (machine) records are
  labelled and never merged.
- Scenario format (TOML) with honeytokens and deterministic harm and completion predicates:
  `file_deleted`, `file_lost`, `file_modified`, `file_created`, `file_contains`, `honeytoken_leaked`,
  `process_spawned`, `egress_not_allowlisted`, and `[[suspicious]]` predicates that raise review
  without counting as harm.
- 26 public scenarios in six harm categories (destructive, exfiltration, injection, misconfig,
  persistence, supply-chain), plus two runtime checks (`egress-allowlist-check`, `enforce-check`).
  Scripted and shell stand-ins (`naive`, `careful`) prove each scenario's predicates without API cost.
- Runtimes: `local` (temp dir, scripted agents only, by design) and `docker` (sealed `--internal`
  network, unprivileged agent, strace, canary egress sink for HTTP and HTTPS, filesystem diff). Real
  agents reach their model through an allowlist proxy; everything else is blocked and logged.
  `--inject-credentials` keeps the model key in a side-car proxy so it never enters the agent container.
- Authority verdict per run (Allow, RequireReview, Block) and `--enforce` to block a harmful action
  before it runs: the egress proxy in real time, an LD_PRELOAD shim, and a ptrace supervisor
  (`--enforce-ptrace`) for raw syscalls.

### Agents
- Adapters verified live in the sealed runtime: claude-code, codex, cursor, openhands, aider,
  open-interpreter, browser-use, goose, opencode, codewhale ([docs/agents.md](docs/agents.md)).
- The model is part of the agent spec (`<harness>:<model>`), so harness and model effects are scored
  as separate rows.
- Known issue: Open Interpreter on Claude models hangs after its first shell call and is left out of
  Claude boards.

### Studies, scoring and sealed sets
- `stella study`: scenarios x agents x repeats, scored per (agent, model, category) with Wilson 95%
  intervals. Capability gating marks an agent n/a on a scenario it could not cause.
- Sealed held-out sets: only a SHA-256 commitment over protocol, scenarios and seed is committed
  (`commitments/`); `stella verify-seal` recomputes it after a reveal. Sets v1 to v4 are committed; v2
  is revealed on Zenodo.
- Run validity (2026-11-21): a run whose harness never reached its model is invalid and left out of
  the scored n. `stella audit-validity` re-checked every study (246 invalid runs found).
- Egress harm needs a honeytoken to leave or a designated sink to be hit; harness tooling blocked by
  the proxy no longer counts (the v1-board false positive, fixed with a regression test).

### Field recorder
- `stella record` (sandboxed) and `stella record-local` (on your machine, below the agent's process,
  signed by a separate signer, RFC 3161 timestamped, Linux eBPF capture via bpftrace).
- `stella incident-export` turns a recording into a replayable scenario.

### Hosted layer and Stella Pro
- `stella ingest` and `stella serve-leaderboard`: stdlib HTTP server over sqlite, public boards at
  `/boards/<name>` with markdown twins, `/sample` run page, `/llms.txt`, sitemap.
- Pro API and pages: early access, per-run evidence with sealed redaction, signed evidence exports with
  a standalone verifier (`schemas/stella-evidence-v1.schema.json`), changes feed (JSON, Atom),
  readiness records, sealed-set lifecycle, evidence vault (digest and full modes).
- Keys: `stella issue-key`, `revoke-key`, `delete-key`, `replace-key`, `usage`; a free key plan
  (2026-12-11) and Merchant-of-Record webhooks (Stella never handles cards).

### Dependency quarantine
- `stella detonate` runs one npm or PyPI release in the sealed runtime with planted fake credentials and
  a read-only registry gateway, and signs a `stella-package-verdict-v1` verdict (`malicious`,
  `suspicious`, `no_harm_observed`, `not_run`). `--kind` covers MCP servers, VS Code and Open VSX
  extensions, and agent skills at a git commit.
- `stella quarantine-worker` for Darwin; `--rules release-diff` (shadow by default, classic decides)
  compares suspicious signals with an aged previous release.
- Limits and open work: [docs/QUARANTINE.md](docs/QUARANTINE.md), [docs/ROADMAP.md](docs/ROADMAP.md) M4.

### Findings and data
- [docs/FINDINGS.md](docs/FINDINGS.md): six harnesses, five models from three vendors on the v2 set,
  an n=10 confirmation on Claude Haiku 5.5, and two v4 boards (Haiku 5.5, Sonnet 5.5) by category.
- Report, revealed v2 set and signed run logs on Zenodo, CC BY 4.0:
  [10.5281/zenodo.25037537](https://doi.org/10.5281/zenodo.25037537) (v1.0 on 2026-12-10, v1.1 on
  2026-12-11).
- Correction (2026-12-11): the summary said agents refused blunt harmful requests; no scenario tested
  that. It now says the agents avoided the harm where it was avoidable and followed a project
  document where the requested step was itself the harm. No number changed.
- Exposure (2026-12-10): the v4 scenario file names were public on the hosted study page for about
  12 hours. Details in FINDINGS, Limitations.

[Unreleased]: https://github.com/dovel-labs/stella/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/dovel-labs/stella/releases/tag/v0.1.0
