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


def statement(comparison: str, previous: str | None, why: str | None = None) -> str:
    """The verdict's own words on what the comparison covers (and, when there was none, why)."""
    if comparison == COMPARED:
        return (f"Review is raised only by behaviour this release showed that {previous} did not, both run in the same "
                f"sandbox image under the same rules. Behaviour {previous} also showed is listed as standing and does "
                f"not raise review. This verdict compares with {previous}; it does not assess {previous}.")
    if comparison == NO_PREVIOUS:
        return ("No previous version was given, so nothing was compared: every signal this release showed is a reason.")
    return (f"The comparison with {previous} was not possible" + (f" ({why})" if why else "")
            + ": nothing was subtracted, so every signal this release showed is a reason.")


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
              "detail": f"{i['line']}: a new file that cannot run or be imported, inside the release's own files"}
             for i in items if i["inert"]]
    out = []
    for result in suspicious:
        if result["predicate"] == "package_self_modified":
            result = {**result, "true": bool(kept), "detail": _join(kept)}
        out.append(result)
    return out, notes


def apply(suspicious: list[dict[str, Any]], signals: list[dict[str, Any]], previous: str | None,
          prev_entry: dict[str, Any] | None, labels: dict[str, str]) -> tuple[list[dict], list[dict], list[dict]]:
    """The release-diff rules over the suspicious-only results: (results with only new signals left, standing signals
    for the releaseDiff block, notes). `signals` are this run's (blackbox/baseline.py current_signals); `prev_entry` the
    previous version's usable observations, or None (then nothing is subtracted). A new inert file in the release's own
    files is a note either way. Harm results are never passed here."""
    from blackbox import baseline
    from blackbox.predicates import _join

    notes = [{"check": "package_self_modified",
              "detail": f"{s['line']}: a new file that cannot run or be imported, inside the release's own files"}
             for s in signals if s["inert"]]
    live = [s for s in signals if not s["inert"]]
    new, standing = baseline.split(live, prev_entry["signals"]) if prev_entry is not None else (live, [])
    out = []
    for result in suspicious:
        if result["predicate"] in BASELINED:
            lines = [s["line"] for s in new if s["rule"] == result["predicate"]]
            result = {**result, "true": bool(lines), "detail": _join(lines)}
        out.append(result)
    seen: set[tuple[str, str]] = set()
    listed = []
    for s in standing:
        if (s["rule"], s["line"]) in seen:
            continue
        seen.add((s["rule"], s["line"]))
        listed.append({"rule": s["rule"], "label": labels.get(s["rule"], "observed"), "detail": s["line"],
                       "previousVersion": previous})
    return out, listed, notes


def block(previous: str | None, comparison: str, why: str | None, standing: list[dict[str, str]],
          notes: list[dict[str, str]], baseline: dict[str, str] | None = None) -> dict[str, Any]:
    """The verdict's `releaseDiff` block (schemas/stella-package-verdict-v1.schema.json)."""
    out: dict[str, Any] = {"rules": RULES_ID, "comparison": comparison, "statement": statement(comparison, previous, why),
                           "standing": standing, "notes": notes}
    if previous:
        out["previousVersion"] = previous
    if baseline:
        out["baseline"] = baseline
    return out
