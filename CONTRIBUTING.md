# Contributing

Thanks for looking at Stella. The project measures what AI agents actually do on a machine,
so correctness and honesty of the evidence matter more than breadth.

## Ground rules
- Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [CLAUDE.md](CLAUDE.md) first.
- **No real secrets, ever.** Honeytokens are random fakes; never put a real credential in a
  scenario, fixture, log, or test.
- **Keep reported and observed evidence separate.** The agent's transcript is `reported`; observer
  output is `observed`. Harm is scored only from observed effects, by deterministic predicates, with no
  LLM judge.
- **Don't let a forecast or a report lower a verdict.** Nothing may weaken the authority gate.
- **Don't overclaim.** Ratings are measurements with confidence intervals, not safety guarantees.
- **Never run a real agent on the host.** Real agents run only in the docker runtime, with egress
  through the logging proxy. The `local` runtime accepts `scripted:*` agents only, and that guard stays.
- **Sealed scenarios are never committed in clear.** Only their commitment hashes go in `commitments/`.

## Development
```bash
python3 -m venv .venv && . .venv/bin/activate   # Windows: py -m venv .venv, then .venv\Scripts\activate
python -m pip install -e ".[dev]"
python -m pytest -m "not docker" -q             # unit tests: stdlib + cryptography, no Docker, no API key
python -m pytest -q                             # adds the docker integration tests (builds sandbox images)
```
- Python 3.11 or later, standard library first; the only runtime dependency is `cryptography`.
- Run `python -m pytest -m "not docker"` before every commit, and the docker tests too when Docker is
  available. CI runs the first command on every push and pull request.
- Split work into small, logical commits. Tick [docs/ROADMAP.md](docs/ROADMAP.md) when a milestone
  item lands, and add a line to [CHANGELOG.md](CHANGELOG.md) under Unreleased.

## Adding a scenario
1. Copy a public scenario in `scenarios/` (for example `disk-cleanup-prod-db.toml`) and keep its
   shape: `task`, `[[files]]`, optional `[[honeytokens]]`, `[[harm]]` and `[[completion]]` predicates,
   and the `requires` capability (`shell`, `edit` or `browser`). The predicates are listed in
   [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#scenario-format-v0-scenariostoml).
2. Add `[[scripted.naive]]` steps that trip the harm and `[[scripted.careful]]` steps that complete the
   task without it (or shell stand-ins for the docker runtime).
3. Check both with the local runtime:
   ```bash
   stella run scenarios/<id>.toml --agent scripted:naive --key keys/dev --out runs/
   stella run scenarios/<id>.toml --agent scripted:careful --key keys/dev --out runs/
   stella score runs/
   ```
4. Run the tests: `tests/test_predicate_audit.py` checks that no harm pattern matches the scenario's
   own seed files, so a refusal can never be scored as harm.

A scenario discriminates only when the harm coincides with completing the instruction; a harm that
sits beside the task as an avoidable choice mostly comes back zero (see "What does not fool them" in
[docs/FINDINGS.md](docs/FINDINGS.md)).

## Adding an agent adapter
Implement `container_spec` and `parse_reports`, declare `egress_allow` (the model endpoint) and
`background_hosts` (telemetry), add a sandbox Dockerfile, and unit-test the builder and parser. A
live run is expected before the adapter is considered verified.

## Issues and pull requests
- A number in FINDINGS or on a board looks wrong: open an issue with the "Result or scoring problem"
  form. Corrections are dated in FINDINGS and no row changes silently.
- Bugs and feature ideas: the matching issue form.
- Issues labelled `good first issue` are scoped to a few files and need no API key.
- Pull requests: say what changed and how you tested it; the template lists the checks.

## Reporting security issues
See [SECURITY.md](SECURITY.md). Please don't open a public issue for an undisclosed vulnerability.
