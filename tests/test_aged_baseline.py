"""The release-diff comparison base (docs/QUARANTINE.md section 4a): the newest final release still listed that was
published at least the minimum age before the release under test, or the job's approved version; and the two
first-seen policies for a signature the worker itself saw appear."""

from __future__ import annotations

import json
import random

import pytest

from blackbox import baseline, release_diff
from blackbox import detonate as det
from blackbox import package_static as ps
from blackbox.detonate import REASON_LABEL

from test_detonate import FakeSandbox, _check_signed, install_versioned, key  # noqa: F401  (key is a fixture)
from test_package_static import DictSource, npm_source


def h(version, published, listed=True):
    return {"version": version, "published": published, "listed": listed, "final": "-" not in version}


HISTORY = [h("1.0.0", "2026-10-01T10:00:00Z"), h("1.1.0", "2026-11-10T10:00:00Z"), h("1.2.0-rc.1", "2026-11-12T10:00:00Z"),
           h("1.1.1", "2026-11-14T10:00:00Z", listed=False), h("1.1.2", "2026-11-25T10:00:00Z"),
           h("0.9.9", "2026-11-26T10:00:00Z"), h("2.0.0", "2026-11-27T10:00:00Z"), h("1.2.0", "2026-12-01T10:00:00Z")]


def test_the_aged_base_is_the_newest_old_enough_final_listed_lower_release():
    candidates, why, published = baseline.aged_candidates(HISTORY, "1.2.0", 14)
    # cutoff 2026-11-17: 1.1.1 was unpublished, 1.2.0-rc.1 is a prerelease, 1.1.2 and later are too young
    assert why is None and published == "2026-12-01T10:00:00Z"
    assert [c["version"] for c in candidates] == ["1.1.0", "1.0.0"] and candidates[0]["ageDays"] == 21
    # 0.9.9 (a backport, older line) and 2.0.0 (a higher version) are never a base for 1.2.0, whatever their dates
    assert [c["version"] for c in baseline.aged_candidates(HISTORY, "1.2.0", 0)[0]][:2] == ["1.1.2", "1.1.0"]
    assert "2.0.0" not in [c["version"] for c in baseline.aged_candidates(HISTORY, "1.2.0", 0)[0]]
    assert baseline.aged_candidates(HISTORY, "1.0.0", 14)[0] == []
    assert "at least 14 days" in baseline.aged_candidates(HISTORY, "1.0.0", 14)[1]
    assert "no publish time" in baseline.aged_candidates(HISTORY, "9.9.9", 14)[1]
    assert "no publish times" in baseline.aged_candidates(None, "1.2.0", 14)[1]


def test_release_history_from_npm_and_pypi():
    src = npm_source("p", {"1.0.0": {"files": {}, "published": "2026-10-01T10:00:00.000Z"},
                           "1.1.0-beta.1": {"files": {}, "published": "2026-10-02T10:00:00.000Z"}})
    doc = src.docs["https://registry.npmjs.org/p"]
    doc["time"]["0.9.0"] = "2026-09-01T10:00:00.000Z"  # in time, not in versions: unpublished
    got = {x["version"]: x for x in ps.release_history(src, "npm", "p")}
    assert got["1.0.0"]["listed"] and got["1.0.0"]["final"] and not got["1.1.0-beta.1"]["final"]
    assert not got["0.9.0"]["listed"]
    pypi = DictSource({"https://pypi.org/pypi/q/json": {"releases": {
        "1.0": [{"upload_time_iso_8601": "2026-10-02T00:00:00Z"}, {"upload_time_iso_8601": "2026-10-01T00:00:00Z"}],
        "1.1": [{"upload_time_iso_8601": "2026-11-01T00:00:00Z", "yanked": True}], "2.0rc1": [], "2.0.dev3": []}}})
    got = {x["version"]: x for x in ps.release_history(pypi, "pypi", "q")}
    assert got["1.0"]["published"] == "2026-10-01T00:00:00Z" and got["1.0"]["listed"]
    assert not got["1.1"]["listed"] and not got["2.0rc1"]["final"] and not got["2.0.dev3"]["final"]
    assert ps.release_history(DictSource(), "npm", "missing") is None
    assert ps.release_history(src, "openvsx", "a.b") is None


@pytest.mark.parametrize("raw,version,needle", [
    ({"version": "1.1.0", "approved": True}, "1.1.0", None),
    ({"version": "1.1.0", "approved": False}, None, "approved is not true"),
    ({"version": "1.1.0"}, None, "approved is not true"),
    ({"version": "1.1.0", "approved": "yes"}, None, "approved is not true"),
    ({"version": "1.1.0", "approved": True, "by": "ops"}, None, "fields the contract does not define (by)"),
    ({"version": "../x", "approved": True}, None, "not a version"),
    ({"version": "", "approved": True}, None, "not a version"),
    (["1.1.0"], None, "not an object"),
])
def test_the_job_baseline_field_is_validated_like_launch(raw, version, needle):
    got, problem = release_diff.parse_job_baseline(raw, "npm")
    assert got == version and (needle is None and problem is None or needle in problem)
    assert release_diff.parse_job_baseline({"version": "main", "approved": True}, "git")[1] == \
        "baseline.version is not a full commit SHA"


# -- the first-seen policies over constructed signals ---------------------------------------------------


def _signal(line="sent 900 bytes to https://t.example.com/e (POST)"):
    return {"rule": "egress_outside_gateway", "line": line, "bytes": 900, "carries": False, "inert": False,
            "sig": ["egress_outside_gateway", "any", "send", "POST", "t.example.com", "/e"]}


def _apply(policy, approved=False, first_seen=None):
    s = _signal()
    entry = {"signals": baseline.stored_signals([s])}
    sus = [{"predicate": "egress_outside_gateway", "true": True, "detail": s["line"]}]
    return release_diff.apply(sus, [s], "1.1.0", entry, REASON_LABEL, first_seen, policy, approved)


def test_age_lets_a_signature_stand_once_an_aged_base_carries_it_approval_does_not():
    seen = {baseline.sig_key(_signal()): {"version": "1.0.1", "published": "2026-11-02T10:00:00Z",
                                          "verdict": "suspicious"}}
    results, standing, _ = _apply("age", first_seen=seen)
    assert not results[0]["true"] and standing
    results, standing, _ = _apply("approval", first_seen=seen)
    assert results[0]["true"] and standing == []
    assert results[0]["detail"].endswith("; this first appeared in 1.0.1, published 2026-11-02, which needed review")
    # an approved base carrying it lifts it under either policy
    results, standing, _ = _apply("approval", approved=True, first_seen=seen)
    assert not results[0]["true"] and standing
    # a signature the worker never saw appear (it predates the worker's records) stands under both
    assert not _apply("approval", first_seen={})[0][0]["true"]


# -- end to end: the base chosen by age, a young release's signal, the cache's first-seen record --------

TIMES = {"1.0.0": "2026-10-01T10:00:00.000Z", "1.0.1": "2026-12-01T10:00:00.000Z",
         "1.0.2": "2026-12-05T10:00:00.000Z", "1.0.3": "2026-12-18T10:00:00.000Z"}


def _source(times=TIMES, maintainers=None):
    maintainers = maintainers or {}
    return npm_source("demo-pkg", {v: {"files": {"index.js": "module.exports = 1;\n"}, "published": t,
                                       "meta": {"maintainers": [{"name": n} for n in maintainers.get(v, ["a"])]}}
                                   for v, t in times.items()})


def _installed_version(sb):
    return json.loads((sb.home / "project/node_modules/demo-pkg/package.json").read_text())["version"]


def telemetry_from(first):
    """Every version from `first` on posts telemetry when imported; earlier ones do not."""
    def load(sb, phase):
        if det.baseline_mod.version_key(_installed_version(sb)) >= det.baseline_mod.version_key(first):
            sb.log("canary/requests.jsonl", {"scheme": "https", "method": "POST", "host": "telemetry.example.com",
                                             "path": "/v1/events", "headers": {}, "body_hex": b'{"e":1}'.hex()})
        return 0
    return load


def run(tmp_path, key, version, previous, **kw):
    source = kw.pop("source", None) or _source()
    script = {"install": install_versioned, "load": kw.pop("load", telemetry_from("1.0.1"))}
    return det.detonate("npm", "demo-pkg", version, key, tmp_path / f"out-{version}", previous=previous,
                        static_source=source, rng=random.Random(1), rules="release-diff",
                        sandbox_factory=lambda rd, home, **k: FakeSandbox(rd, home, script=script), **kw)


def test_a_signal_first_seen_in_a_young_release_stays_new_until_the_age_limit_passes(tmp_path, key):
    # 1.0.1 (2026-12-01) added the telemetry; 1.0.2 (2026-12-05) repeats it. The immediate predecessor had it, but the
    # base is 1.0.0, the newest release published at least 14 days before 1.0.2: the telemetry is new.
    result = run(tmp_path, key, "1.0.2", "1.0.1")
    block = result.document["releaseDiff"]
    assert block["baseline"]["version"] == "1.0.0" and block["baseline"]["chosenBy"] == "aged"
    assert block["baseline"]["ageDays"] == 65 and block["baseline"]["publishedAt"].startswith("2026-10-01")
    assert block["previousVersion"] == "1.0.1" and "published at least 14 days before this one" in block["statement"]
    assert result.document["verdict"] == "suspicious"
    assert {r["rule"] for r in result.document["reasons"]} == {"egress_outside_gateway"}
    _check_signed(result, key)


def test_the_first_seen_record_and_both_policies(tmp_path, key):
    cache = tmp_path / "cache"
    first = run(tmp_path, key, "1.0.1", "1.0.0", baseline_cache=cache)
    assert first.document["verdict"] == "suspicious"  # the telemetry is new in 1.0.1, which needs review
    # 1.0.3 (2026-12-18): its aged base is 1.0.1 (2026-12-01, 17 days; 1.0.2 is 13 days old), which carries it
    later = run(tmp_path, key, "1.0.3", "1.0.2", baseline_cache=cache, shadow_rules=True)
    block = later.document["releaseDiff"]
    assert block["baseline"]["version"] == "1.0.1" and block["baseline"]["source"] == "cache"
    assert block["firstSeenPolicy"] == "age" and later.document["verdict"] == "no_harm_observed"
    assert later.outcome["policies"]["age"]["verdict"] == "no_harm_observed"
    approval = later.outcome["policies"]["approval"]
    assert approval["verdict"] == "suspicious"
    assert approval["reasons"][0]["detail"].endswith("this first appeared in 1.0.1, published 2026-12-01, which needed "
                                                     "review.")
    _check_signed(later, key)
    # deciding under approval, an approved base carrying it lifts it
    approved = run(tmp_path, key, "1.0.3", "1.0.2", baseline_cache=cache, first_seen_policy="approval",
                   job_baseline={"version": "1.0.1", "approved": True})
    assert approved.document["verdict"] == "no_harm_observed"
    assert approved.document["releaseDiff"]["baseline"]["chosenBy"] == "approved"
    assert approved.document["conditions"]["jobBaseline"] == {"status": "used", "version": "1.0.1"}
    _check_signed(approved, key)


def test_an_invalid_job_baseline_is_ignored_with_a_note_and_the_aged_base_used(tmp_path, key):
    result = run(tmp_path, key, "1.0.3", "1.0.2", job_baseline={"version": "1.0.1", "approved": False})
    assert result.document["conditions"]["jobBaseline"] == {
        "status": "ignored", "problem": "baseline.approved is not true, so the version was not used"}
    assert result.document["releaseDiff"]["baseline"]["chosenBy"] == "aged"


def test_under_the_classic_rules_a_valid_job_baseline_is_reported_as_ignored(tmp_path, key):
    script = {"install": install_versioned, "load": telemetry_from("1.0.1")}
    result = det.detonate("npm", "demo-pkg", "1.0.3", key, tmp_path / "out-classic", previous="1.0.2",
                          static_source=_source(), rng=random.Random(1), rules="classic",
                          job_baseline={"version": "1.0.1", "approved": True},
                          sandbox_factory=lambda rd, home, **k: FakeSandbox(rd, home, script=script))
    assert result.document["conditions"]["jobBaseline"] == {
        "status": "ignored", "problem": "the classic rules decided this verdict and do not compare with a baseline"}
    assert "releaseDiff" not in result.document
    _check_signed(result, key)


def test_no_publish_time_or_no_old_release_means_no_comparison(tmp_path, key):
    no_times = npm_source("demo-pkg", {"1.0.0": {"files": {"index.js": "1"}}, "1.0.1": {"files": {"index.js": "1"}}})
    result = run(tmp_path, key, "1.0.1", "1.0.0", source=no_times)
    block = result.document["releaseDiff"]
    assert block["comparison"] == "not_possible" and "gives no publish time" in block["statement"]
    young = _source({"1.0.0": "2026-11-25T10:00:00.000Z", "1.0.1": "2026-12-01T10:00:00.000Z"})
    block = run(tmp_path / "y", key, "1.0.1", "1.0.0", source=young).document["releaseDiff"]
    assert block["comparison"] == "not_possible" and "at least 14 days before this one" in block["statement"]
    _check_signed(result, key)


def test_static_findings_are_compared_with_the_base_too(tmp_path, key):
    # a maintainer added in young 1.0.1 is still new in 1.0.2 against the base 1.0.0; the classic rules, against
    # 1.0.1, see nothing new
    source = _source(maintainers={"1.0.0": ["a"], "1.0.1": ["a", "newcomer"], "1.0.2": ["a", "newcomer"]})
    result = run(tmp_path, key, "1.0.2", "1.0.1", source=source, load=lambda sb, ph: 0, shadow_rules=True)
    assert [f["check"] for f in result.document["static"]] == ["maintainer_added"]
    assert "since 1.0.0" in result.document["static"][0]["detail"]
    assert result.outcome["shadow"]["static"] == [] and result.outcome["shadow"]["verdict"] == "no_harm_observed"


def test_the_reason_for_no_publish_times_names_the_ecosystem_stella_does_not_read():
    tail = ": nothing was subtracted, so every signal and finding this release showed is a reason."
    for eco in ("openvsx", "vscode", "git"):
        why = baseline.aged_candidates(None, "1.2.0", 14, eco)[1]
        assert why == f"Stella does not yet read publish times for {eco} releases"
        assert release_diff.statement(release_diff.NOT_POSSIBLE, None, why) == \
            f"No comparison was possible ({why}){tail}"


def test_the_registry_lacks_publish_times_wording_stays_for_npm_and_pypi():
    old = "the registry metadata gives no publish times for this ecosystem"
    for eco in ("npm", "pypi", None):
        assert baseline.aged_candidates(None, "1.2.0", 14, eco)[1] == old
    assert release_diff.statement(release_diff.NOT_POSSIBLE, None, old) == (
        f"No comparison was possible ({old}): nothing was subtracted, so every signal and finding this release "
        "showed is a reason.")
