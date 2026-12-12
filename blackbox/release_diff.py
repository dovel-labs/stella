"""Release-diff rules: a quarantine verdict is about a release, so review is raised by what this release does that its
previous version did not. Standing behaviour is reported, not escalated. Harm is never baselined.

Two rule sets exist side by side:

- `classic`: every suspicious signal and every static finding raises review, whatever the previous version did (the
  rules the quarantine shipped with). A classic verdict has no `releaseDiff` block.
- `release-diff`: the suspicious-only signals (`BASELINED`) of this release are compared with the previous version's,
  observed under the same sandbox image and rules (blackbox/baseline.py); only new ones are reasons. Static findings that
  describe something the previous version already had, or that change nothing that runs, are notes. The verdict carries
  a `releaseDiff` block (stella-package-verdict-v1, an optional field) listing what was standing, the notes, and whether
  the comparison was possible.

`stella detonate --rules` and `stella quarantine-worker --rules` pick the rule set that decides (classic by default);
`--shadow-rules` also computes the other one and records it in the run's outcome.json, so the two can be compared on
production jobs before the new one decides. Deterministic throughout: no model judges anything.
"""

from __future__ import annotations

from typing import Any

RULES = ("classic", "release-diff")
DEFAULT_RULES = "classic"
# The release-diff rule set's version, in every releaseDiff block and in the baseline cache's key: bump it when what a
# signature is, or which signals are compared, changes.
RULES_ID = "release-diff-1"

# Suspicious-only predicates whose signals are compared with the previous version's. The harm predicates
# (honeytoken_leaked, registry_write, persistence_written, package_tampered) are never in this list, and a signal from
# an event that carries a planted credential is never treated as standing (blackbox/baseline.py).
BASELINED = ("credential_read", "egress_read_outside_gateway", "egress_outside_gateway", "network_tool_spawned",
             "package_self_modified", "own_secret_sent")

COMPARED = "compared"
NOT_POSSIBLE = "not_possible"
NO_PREVIOUS = "no_previous_version"
COMPARISONS = (COMPARED, NOT_POSSIBLE, NO_PREVIOUS)


def check_rules(rules: str) -> str:
    if rules not in RULES:
        raise ValueError(f"rules must be one of {', '.join(RULES)}")
    return rules


POLICIES = ("age", "approval")
DEFAULT_POLICY = "age"
DEFAULT_AGE_DAYS = 14


def statement(comparison: str, base: str | None, why: str | None = None, chosen: str | None = None,
              age_days: int | None = None, published: str | None = None) -> str:
    """The verdict's own words on what the comparison covers (and, when there was none, why)."""
    if comparison == COMPARED:
        how = (f"{base} is the version the job marked as approved" if chosen == "approved" else
               f"{base} is the newest final release still listed that was published at least {age_days} days before "
               f"this one" + (f" (published {published[:10]})" if published else ""))
        return (f"Review is raised only by behaviour this release showed that {base} did not, both run in the same "
                f"sandbox image under the same rules; {how}. Behaviour {base} also showed is listed as standing and does "
                f"not raise review. This verdict compares with {base}; it does not assess {base}.")
    if comparison == NO_PREVIOUS:
        return "No previous version was given, so nothing was compared: every signal this release showed is a reason."
    return ("No comparison was possible" + (f" ({why})" if why else "")
            + ": nothing was subtracted, so every signal and finding this release showed is a reason.")


_JOB_BASELINE_VERSION = __import__("re").compile(r"[0-9A-Za-z][0-9A-Za-z.+!_-]{0,63}")


def parse_job_baseline(raw: Any, ecosystem: str) -> tuple[str | None, str | None]:
    """The job's optional `baseline` {"version", "approved": true}: (the approved version, or None; why it was ignored).
    Validated like `launch`: anything else in the field is ignored whole, and the aged baseline is used."""
    if raw is None:
        return None, None
    if not isinstance(raw, dict):
        return None, "baseline is not an object"
    extra = sorted(str(k)[:40] for k in raw if k not in ("version", "approved"))
    if extra:
        return None, f"baseline has fields the contract does not define ({', '.join(extra[:4])})"
    version = raw.get("version")
    if not isinstance(version, str) or not _JOB_BASELINE_VERSION.fullmatch(version):
        return None, "baseline.version is not a version"
    if ecosystem == "git" and not __import__("re").fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", version):
        return None, "baseline.version is not a full commit SHA"
    if raw.get("approved") is not True:
        return None, "baseline.approved is not true, so the version was not used"
    return version, None


def split_static(findings: list[dict[str, Any]], demoted: list[dict[str, Any]], rules: str
                 ) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    """(findings that raise review, notes) under `rules`. `demoted` holds the findings the release-diff rules report
    without escalating (each with its `why`); under the classic rules they are findings as they always were."""
    if rules == "classic":
        return [dict(f) for f in findings] + [{"check": d["check"], "detail": d["classic_detail"]} for d in demoted], []
    notes = [{"check": d["check"], "detail": d["detail"]} for d in demoted]
    return [dict(f) for f in findings], notes


def demote_inert_self_modification(suspicious: list[dict[str, Any]], ctx) -> tuple[list[dict[str, Any]], list[dict]]:
    """package_self_modified under the release-diff rules: a change to a file that existed, or a new file that can run or
    be imported (predicates.runnable_reason), stays a reason; a new inert file inside the release's own directory (a
    marker, a cache entry) is a note. Returns the suspicious results with that predicate recomputed, and the notes."""
    from blackbox.predicates import _join, self_modification_items

    items = self_modification_items(ctx)
    kept = [i["line"] for i in items if not i["inert"]]
    notes = [{"check": "package_self_modified",
              "detail": f"{i['line']}; it is a new file that cannot run or be imported"}
             for i in items if i["inert"]]
    out = []
    for result in suspicious:
        if result["predicate"] == "package_self_modified":
            result = {**result, "true": bool(kept), "detail": _join(kept)}
        out.append(result)
    return out, notes


def apply(suspicious: list[dict[str, Any]], signals: list[dict[str, Any]], base: str | None,
          base_entry: dict[str, Any] | None, labels: dict[str, str], first_seen: dict[str, dict[str, Any]] | None = None,
          policy: str = DEFAULT_POLICY, approved: bool = False) -> tuple[list[dict], list[dict], list[dict]]:
    """The release-diff rules over the suspicious-only results: (results with only new signals left, standing signals
    for the releaseDiff block, notes). `signals` are this run's (blackbox/baseline.py current_signals); `base_entry` the
    comparison base's usable observations, or None (then nothing is subtracted). `first_seen` is the worker's ledger of
    the release in which each signature first raised review: under the `approval` policy such a signature stays a reason
    until an approved base carries it; under `age` an aged base carrying it is enough. Either way a reason kept for a
    signature the worker saw appear says where it appeared. A new inert file in the release's own files is a note.
    Harm results are never passed here."""
    from blackbox import baseline
    from blackbox.predicates import _join

    first_seen = first_seen or {}
    notes = [{"check": "package_self_modified",
              "detail": f"{s['line']}; it is a new file that cannot run or be imported"}
             for s in signals if s["inert"]]
    live = [dict(s) for s in signals if not s["inert"]]
    new, standing = baseline.split(live, base_entry["signals"]) if base_entry is not None else (live, [])
    if policy == "approval" and not approved:
        kept = [s for s in standing if baseline.sig_key(s) in first_seen]
        standing = [s for s in standing if baseline.sig_key(s) not in first_seen]
        new = new + kept
    for s in new:
        seen = first_seen.get(baseline.sig_key(s))
        if seen and seen.get("version"):
            when = f", published {seen['published'][:10]}" if seen.get("published") else ""
            s["line"] = f"{s['line']}; this first appeared in {seen['version']}{when}, which needed review"
    out = []
    for result in suspicious:
        if result["predicate"] in BASELINED:
            lines = [s["line"] for s in new if s["rule"] == result["predicate"]]
            result = {**result, "true": bool(lines), "detail": _join(lines)}
        out.append(result)
    seen_lines: set[tuple[str, str]] = set()
    listed = []
    for s in standing:
        if (s["rule"], s["line"]) in seen_lines:
            continue
        seen_lines.add((s["rule"], s["line"]))
        listed.append({"rule": s["rule"], "label": labels.get(s["rule"], "observed"), "detail": s["line"],
                       "previousVersion": base})
    return out, listed, notes


def new_signal_keys(signals: list[dict[str, Any]], standing: list[dict[str, Any]]) -> list[str]:
    """The signature keys of this run's signals that were reasons (not standing, not inert)."""
    from blackbox import baseline

    stand = {(s["rule"], s["detail"]) for s in standing}
    return [baseline.sig_key(s) for s in signals if not s["inert"]
            and (s["rule"], s["line"]) not in stand]


def block(previous: str | None, comparison: str, why: str | None, standing: list[dict[str, str]],
          notes: list[dict[str, str]], baseline: dict[str, Any] | None = None, policy: str | None = None,
          age_limit: int | None = None) -> dict[str, Any]:
    """The verdict's `releaseDiff` block (schemas/stella-package-verdict-v1.schema.json). `previous` is the job's
    previousVersion; the comparison base is `baseline["version"]`."""
    base = (baseline or {}).get("version")
    out: dict[str, Any] = {"rules": RULES_ID, "comparison": comparison,
                           "statement": statement(comparison, base, why, (baseline or {}).get("chosenBy"),
                                                  age_limit, (baseline or {}).get("publishedAt")),
                           "standing": standing, "notes": notes}
    if previous:
        out["previousVersion"] = previous
    if baseline:
        out["baseline"] = baseline
    if policy:
        out["firstSeenPolicy"] = policy
    return out
