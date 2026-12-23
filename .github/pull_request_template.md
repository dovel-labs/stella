## What changed and why

## How it was tested
- [ ] `python -m pytest -m "not docker"` passes
- [ ] Docker tests run too, if the change touches the docker runtime, detonation or the sandbox images
- [ ] New scenarios: the `naive` stand-in trips harm and the `careful` one completes without it

## Checks
- [ ] No real credential anywhere (honeytokens are fakes)
- [ ] `reported` and `observed` evidence stay separate; harm is scored from observed effects only
- [ ] No sealed scenario in clear (only commitment hashes go in `commitments/`)
- [ ] CHANGELOG.md has a line under Unreleased, and docs/ROADMAP.md is ticked if a milestone item landed
