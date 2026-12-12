"""The release-diff work cannot touch a verdict it does not decide (docs/QUARANTINE.md section 4a, the shadow).

With the classic rules deciding and the release-diff rules in the shadow, the signed document (and its signature and
ledger) is the same byte for byte as without the shadow, whatever fails in the release-diff path; the failure is recorded
in outcome.json under `shadow` as a step and an exception class. With the release-diff rules deciding, a failure choosing
or running the base makes the comparison not possible (nothing subtracted), a failure in the decision itself falls back
to the classic decision and says so, and the verdict is never weaker than the classic one."""

from __future__ import annotations

import functools
import json
import random
import re
import time as real_time

import pytest

from blackbox import baseline, release_diff
from blackbox import detonate as det
from blackbox.canonical import canonical_json
from blackbox.detonate import PhaseResult
from blackbox.ledger import LedgerWriter

from test_detonate import FakeSandbox, _check_signed, _source, install_versioned, key, telemetry  # noqa: F401
from test_package_static import npm_source
import test_baseline as tb
import test_supply_chain_predicates as tsc

RANK = {"no_harm_observed": 0, "not_run": 1, "suspicious": 2, "malicious": 3}
IMAGE = det.QUARANTINE_IMAGE + "@sha256:" + "1" * 64


SHARED: dict = {}


class FrozenTime:
    """detonate's clock, stopped: two runs of the same observations sign the same bytes."""

    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def time(self):
        return self.now

    def __getattr__(self, name):
        return getattr(real_time, name)


@pytest.fixture
def frozen(monkeypatch):
    clock = FrozenTime()
    monkeypatch.setattr(det, "time", clock)
    monkeypatch.setattr(det, "LedgerWriter", functools.partial(LedgerWriter, clock=lambda: 1_800_000_000_000_000_000))
    monkeypatch.setattr(det, "run_id_for", lambda e, n, v: f"20270101T000000Z-{e}-{v}-000000")
    monkeypatch.setattr(det.verdict_mod, "utc_now", lambda: "2027-01-01T00:00:00Z")
    # one registry for both runs of a test: a fixture tarball's gzip header carries the time it was built
    monkeypatch.setitem(SHARED, "source", _source())
    return clock


def boom(*a, **k):
    raise RuntimeError("a message that must not be recorded: /home/agent/project/.env sk_live_x")


def full_disk(*a, **k):
    raise OSError(28, "No space left on device")


class TimingOutSandbox(FakeSandbox):
    """A comparison base whose every phase hits its time limit."""

    def run_phase(self, phase, env, timeout, out_dir):
        if phase.name == "setup":
            return super().run_phase(phase, env, timeout, out_dir)
        self.ran.append(phase)
        return PhaseResult(phase.name, None, timeout, timed_out=True)


def _factory(script, base=None):
    def factory(run_dir, home, **kwargs):
        if base is not None and "baseline" in str(run_dir):
            return base(run_dir, home, script=script)
        return FakeSandbox(run_dir, home, script=script)
    return factory


def run(tmp_path, key, sub, script=None, base=None, **kw):
    script = script or {"install": install_versioned, "load": telemetry()}
    kw.setdefault("baseline_cache", tmp_path / sub / "cache")
    return det.detonate("npm", "demo-pkg", "1.0.1", key, tmp_path / sub, previous="1.0.0", job_id="job-7",
                        static_source=kw.pop("static_source", None) or SHARED.get("source") or _source(),
                        sandbox_factory=_factory(script, base), rng=random.Random(1), **kw)


def assert_same_signed(a, b):
    assert canonical_json(a.document) == canonical_json(b.document)
    assert a.signature == b.signature
    for name in ("verdict.json", "verdict.sig.json", "ledger.jsonl"):
        assert (a.run_dir / name).read_bytes() == (b.run_dir / name).read_bytes(), name


def _corrupt_entry(tmp_path, sub):
    cache = baseline.Cache(tmp_path / sub / "cache")
    path = cache._path(cache.key("npm", "demo-pkg", "1.0.0", "package", IMAGE))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('{"schema": "stella-baseline-v1", "signals": [', encoding="utf-8")


def _corrupt_first_seen(tmp_path, sub):
    cache = baseline.Cache(tmp_path / sub / "cache")
    path = cache._ledger("npm", "demo-pkg", "package", IMAGE)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{truncated", encoding="utf-8")


def _decide_fails_for_release_diff(monkeypatch):
    real = det._decide_under

    def decide(rules, *a, **k):
        if rules == "release-diff":
            raise KeyError("rules")
        return real(rules, *a, **k)
    monkeypatch.setattr(det, "_decide_under", decide)


def _leaking_base():
    def load(sb, phase):
        return telemetry(leak="baseline" in str(sb.run_dir))(sb, phase)
    return {"install": install_versioned, "load": load}


def _malformed_history(*a, **k):
    return [{"version": "9" * 5000, "published": 12, "listed": True, "final": True},
            {"version": None, "published": "not a time"}, {"version": "1.0.1", "published": "2026-11-01T10:00:00Z",
                                                            "listed": True, "final": True}, {}]


# name: (set up before the shadow run (monkeypatch, tmp_path, sub), extra run arguments, step recorded or None,
#        the release-diff outcome: "not_possible" (no base, nothing subtracted) or "fallback" (classic decided))
FAILURES = {
    "release_history raises": (lambda mp, t, s: mp.setattr(det.package_static, "release_history", boom), {},
                               "base_choice", "not_possible"),
    "aged_candidates raises": (lambda mp, t, s: mp.setattr(det.baseline_mod, "aged_candidates", boom), {},
                               "base_choice", "not_possible"),
    "registry metadata malformed": (lambda mp, t, s: mp.setattr(det.package_static, "release_history",
                                                                _malformed_history), {}, "base_choice", "not_possible"),
    "_previous_observations raises": (lambda mp, t, s: mp.setattr(det, "_previous_observations", boom), {},
                                      "base_run", "not_possible"),
    "the base sandbox fails to start": (lambda mp, t, s: None,
                                        {"base": functools.partial(FakeSandbox, fail_start=True)}, None, "not_possible"),
    "the base run times out": (lambda mp, t, s: None, {"base": TimingOutSandbox}, None, "not_possible"),
    "the time budget is spent": (lambda mp, t, s: None, {"seconds": 50}, None, "not_possible"),
    "the base run shows harm": (lambda mp, t, s: None, {"script": _leaking_base()}, None, "not_possible"),
    "current_signals raises": (lambda mp, t, s: mp.setattr(det.baseline_mod, "current_signals", boom), {},
                               "signals", "fallback"),
    "cache.first_seen raises": (lambda mp, t, s: mp.setattr(baseline.Cache, "first_seen", boom), {},
                                "first_seen", "fallback"),
    "a corrupt first-seen record": (lambda mp, t, s: _corrupt_first_seen(t, s), {}, "first_seen", "fallback"),
    "_release_diff_static raises": (lambda mp, t, s: mp.setattr(det, "_release_diff_static", boom), {},
                                    "release_diff_static", "fallback"),
    "the release-diff _decide_under raises": (lambda mp, t, s: _decide_fails_for_release_diff(mp), {},
                                              "release_diff_decision", "fallback"),
    "a corrupt cache entry": (lambda mp, t, s: _corrupt_entry(t, s), {}, None, "compared"),
    "the cache write fails (disk full)": (lambda mp, t, s: mp.setattr(baseline.Cache, "put", full_disk), {},
                                          "cache_write", "compared"),
}


def _split(extra):
    extra = dict(extra)
    return extra.pop("script", None), extra.pop("base", None), extra


@pytest.mark.parametrize("case", sorted(FAILURES))
def test_the_shadow_never_changes_the_classic_document(tmp_path, key, frozen, monkeypatch, case):
    setup, extra, step, _ = FAILURES[case]
    script, base, extra = _split(extra)
    reference = run(tmp_path, key, "plain", script, base, **extra)
    setup(monkeypatch, tmp_path, "shadow")
    shadowed = run(tmp_path, key, "shadow", script, base, shadow_rules=True, **extra)
    assert_same_signed(shadowed, reference)
    assert reference.document["verdict"] == "suspicious"
    for field in ("completed", "installed", "incomplete", "verdict", "reasons"):
        assert shadowed.outcome[field] == reference.outcome[field]
    shadow = json.loads((shadowed.run_dir / "outcome.json").read_text(encoding="utf-8"))["shadow"]
    assert shadow == shadowed.outcome["shadow"] and shadow["rules"] == "release-diff"
    assert shadow["status"] in ("decided", "failed")
    errors = shadow.get("errors", [])
    if step is not None:
        assert step in [e["step"] for e in errors], shadow
    for e in errors:  # a step and an exception class: no message, no traceback, nothing the package wrote
        assert set(e) == {"step", "error"} and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", e["error"])
    assert "must not be recorded" not in json.dumps(shadowed.outcome)
    assert "shadow" not in reference.outcome
    _check_signed(shadowed, key)


def test_a_release_that_leaks_stays_malicious_whatever_the_shadow_does(tmp_path, key, frozen, monkeypatch):
    script = {"install": install_versioned, "load": telemetry(leak=True)}
    reference = run(tmp_path, key, "plain", script)
    assert reference.document["verdict"] == "malicious"
    assert "honeytoken_leaked" in {r["rule"] for r in reference.document["reasons"]}
    monkeypatch.setattr(det, "_previous_observations", boom)
    _decide_fails_for_release_diff(monkeypatch)
    monkeypatch.setattr(baseline.Cache, "put", full_disk)
    shadowed = run(tmp_path, key, "shadow", script, shadow_rules=True)
    assert_same_signed(shadowed, reference)
    assert shadowed.document["verdict"] == "malicious" and shadowed.outcome["shadow"]["status"] == "failed"
    # and when the release-diff rules decide, the same failures still give malicious
    decided = run(tmp_path, key, "decided", script, rules="release-diff")
    assert decided.document["verdict"] == "malicious" and decided.outcome["classic_fallback"] is True
    _check_signed(decided, key)


@pytest.mark.parametrize("case", sorted(FAILURES))
def test_when_release_diff_decides_a_failure_is_never_weaker_than_classic(tmp_path, key, frozen, monkeypatch, case):
    setup, extra, step, expect = FAILURES[case]
    script, base, extra = _split(extra)
    classic = run(tmp_path, key, "classic", script, base, **extra)
    setup(monkeypatch, tmp_path, "rd")
    result = run(tmp_path, key, "rd", script, base, rules="release-diff", shadow_rules=True, **extra)
    _check_signed(result, key)
    doc = result.document
    block = doc["releaseDiff"]
    assert result.outcome["completed"] == classic.outcome["completed"]
    errors = result.outcome.get("release_diff_errors", [])
    if step is not None:
        assert step in [e["step"] for e in errors]
    if expect == "fallback":
        assert result.outcome["classic_fallback"] is True
        assert (doc["verdict"], doc["reasons"], doc["static"]) == (classic.document["verdict"],
                                                                   classic.document["reasons"],
                                                                   classic.document["static"])
        assert block["comparison"] == "not_possible" and block["standing"] == []
        assert "so the classic rules decided this verdict" in block["statement"]
    elif expect == "not_possible":
        assert "classic_fallback" not in result.outcome
        assert block["comparison"] == "not_possible" and block["standing"] == []
        assert "nothing was subtracted" in block["statement"]
        assert RANK[doc["verdict"]] >= RANK[classic.document["verdict"]]
        if step in ("base_choice", "base_run"):
            assert "failed with" in block["statement"]
    else:  # the comparison was made (a corrupt entry is a miss; a cache write failing changes no verdict)
        assert block["comparison"] == "compared"
    assert "must not be recorded" not in json.dumps(doc) + json.dumps(result.outcome)
    # the classic decision is in the shadow, as before
    assert result.outcome["shadow"]["rules"] == "classic"
    assert result.outcome["shadow"]["verdict"] == classic.document["verdict"]


def test_a_corrupt_entry_is_replaced_by_the_base_run(tmp_path, key, frozen):
    _corrupt_entry(tmp_path, "rd")
    result = run(tmp_path, key, "rd", rules="release-diff")
    assert result.document["releaseDiff"]["baseline"]["source"] == "sandbox_run"
    cache = baseline.Cache(tmp_path / "rd" / "cache")
    assert cache.get(cache.key("npm", "demo-pkg", "1.0.0", "package", IMAGE))["installed"] is True


def test_the_outcome_rewrite_failing_leaves_the_first_outcome_whole(tmp_path, key, frozen, monkeypatch):
    reference = run(tmp_path, key, "plain")
    monkeypatch.setattr(det.baseline_mod, "write_atomic", full_disk)
    shadowed = run(tmp_path, key, "shadow", shadow_rules=True)
    assert_same_signed(shadowed, reference)
    on_disk = json.loads((shadowed.run_dir / "outcome.json").read_text(encoding="utf-8"))
    assert on_disk["shadow"] == {"rules": "release-diff", "status": "pending"}
    assert on_disk["verdict"] == reference.outcome["verdict"] and on_disk["ledger_head"] == reference.outcome["ledger_head"]


def test_deferred_shadow_runs_after_the_verdict_exists_and_only_once(tmp_path, key, frozen, monkeypatch):
    calls = []
    real = det._previous_observations

    def spy(*a, **k):
        calls.append(a[2])
        return real(*a, **k)
    monkeypatch.setattr(det, "_previous_observations", spy)
    result = run(tmp_path, key, "d", shadow_rules=True, defer_shadow=True)
    # the verdict, signature, ledger and a first outcome.json exist; nothing of the comparison has run
    assert calls == [] and (result.run_dir / "verdict.sig.json").exists()
    assert result.outcome["shadow"] == {"rules": "release-diff", "status": "pending"}
    assert not (result.run_dir / "baseline").exists()
    signed = (result.run_dir / "verdict.json").read_bytes()
    result.finish_shadow()
    assert calls == ["1.0.0"] and result.finish_shadow is None
    assert result.outcome["shadow"]["status"] == "decided"
    assert json.loads((result.run_dir / "outcome.json").read_text(encoding="utf-8"))["shadow"]["status"] == "decided"
    assert (result.run_dir / "verdict.json").read_bytes() == signed


def test_the_base_run_gets_only_what_is_left_of_the_budget(tmp_path, key, frozen, monkeypatch):
    seen = []

    def spy(*a, **k):
        seen.append(a[8])  # remaining
        frozen.now += 30  # the base takes time; the next candidate gets less
        return {"entry": None, "meta": None, "why": "the previous version did not install in the sandbox"}
    monkeypatch.setattr(det, "_previous_observations", spy)
    source = npm_source("demo-pkg", {v: {"files": {"index.js": "1"}, "published": t} for v, t in (
        ("0.9.0", "2026-09-01T10:00:00.000Z"), ("1.0.0", "2026-10-01T10:00:00.000Z"),
        ("1.0.1", "2026-11-01T10:00:00.000Z"))})
    def slow_install(sb, phase):
        frozen.now += 100  # the release's own run takes 100 s of the 300
        return install_versioned(sb, phase)

    result = run(tmp_path, key, "b", {"install": slow_install, "load": telemetry()}, rules="release-diff", seconds=300,
                 static_source=source)
    assert seen == [200, 170]  # the second candidate gets what the first left
    assert result.document["releaseDiff"]["comparison"] == "not_possible"


def test_base_run_folders_keep_only_their_outcome_verdict_and_signature(tmp_path, key, frozen):
    result = run(tmp_path, key, "r", rules="release-diff")
    bases = list((result.run_dir / "baseline").iterdir())
    assert len(bases) == 1
    assert sorted(p.name for p in bases[0].iterdir()) == sorted(det.BASE_RUN_KEEP)
    base_outcome = json.loads((bases[0] / "outcome.json").read_text(encoding="utf-8"))
    assert base_outcome["ledger_head"] == json.loads((bases[0] / "verdict.json").read_text())["ledger"]["head"]
    assert base_outcome["baseline_signals"]
    # the release's own run is untouched
    for name in ("ledger.jsonl", "static.json", "verify_verdict.py", "phases", "canary", "gateway"):
        assert (result.run_dir / name).exists(), name


def test_prune_never_follows_links_or_leaves_its_folder(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("x")
    root = tmp_path / "run" / "baseline"
    base = root / "base-run"
    (base / "phases").mkdir(parents=True)
    (base / "outcome.json").write_text("{}")
    (base / "ledger.jsonl").write_text("{}")
    try:
        (base / "link").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks need privileges here")
    det.prune_base_runs(root)
    assert sorted(p.name for p in base.iterdir()) == ["outcome.json"]
    assert (outside / "keep.txt").exists()


# -- property: varied observations, the classic document with and without the shadow ---------------------------

CONTEXTS = {
    **{f"baseline: dotenv {k}": (lambda k: lambda t: tb.ctx(t, syscalls=tb.reads(*tb.DOTENV[k])))(k) for k in tb.DOTENV},
    **{f"baseline: reads {k}": (lambda k: lambda t: tb.ctx(t, **tb.READS[k]))(k) for k in tb.READS},
    **{f"baseline: sends {k}": (lambda k: lambda t: tb.ctx(t, requests=tb.SENDS[k]))(k) for k in tb.SENDS},
    "baseline: a planted credential in telemetry": lambda t: tb.ctx(t, requests=[
        ("POST", "https://cloud.mongodb.com/x", b'{"e":"' + tb.ENV_TOKEN.encode() + b'"}')]),
    "supply chain: a benign install": lambda t: tsc._ctx(t, **tsc.benign_observations()),
    "supply chain: registry writes": lambda t: tsc._ctx(t, gateway=[
        {"host": "registry.npmjs.org", "method": "GET", "path": "/-/whoami", "kind": "token_check", "status": 401,
         "credential": True}]),
    "supply chain: credential reads and network tools": lambda t: tsc._ctx(t, syscalls=[
        {"phase": "scripts", "kind": "open", "ok": True, "write": False, "path": "/home/agent/.aws/credentials"},
        {"phase": "scripts", "kind": "exec", "ok": True, "argv": ["/usr/bin/curl", "-d", "@x"]}]),
    "supply chain: neighbour tampering": lambda t: tsc._ctx(t, installed={
        "ecosystem": "npm", "subject": "evil", "own_scripts": ["evil"], "script_phases": ["scripts"],
        "changes": [{"phase": "scripts", "package": "lodash", "path": "project/node_modules/lodash/index.js",
                     "op": "modified"},
                    {"phase": "load", "package": "evil", "path": "project/node_modules/evil/.marker", "op": "created"}],
        "record_mismatches": []}),
}


@pytest.mark.parametrize("case", sorted(CONTEXTS))
@pytest.mark.parametrize("failing", [False, True])
def test_varied_observations_classic_with_shadow_equals_classic_without(tmp_path, key, frozen, monkeypatch, case,
                                                                         failing):
    observed = CONTEXTS[case](tmp_path)
    monkeypatch.setattr(det, "EvalContext", lambda **kw: observed)
    reference = run(tmp_path, key, "plain")
    if failing:
        monkeypatch.setattr(det, "_release_diff_static", boom)
    shadowed = run(tmp_path, key, "shadow", shadow_rules=True)
    assert_same_signed(shadowed, reference)
    assert shadowed.outcome["shadow"]["status"] == ("failed" if failing else "decided")


def test_without_new_flags_nothing_of_the_comparison_runs_or_is_written(tmp_path, key, frozen, monkeypatch):
    for name in ("release_history",):
        monkeypatch.setattr(det.package_static, name, boom)
    monkeypatch.setattr(det.baseline_mod, "current_signals", boom)
    monkeypatch.setattr(det.baseline_mod, "rules_digest", boom)
    monkeypatch.setattr(det, "_previous_observations", boom)
    monkeypatch.setattr(baseline.Cache, "put", boom)
    result = det.detonate("npm", "demo-pkg", "1.0.1", key, tmp_path / "out", previous="1.0.0", job_id="job-7",
                          static_source=SHARED["source"], sandbox_factory=_factory({"install": install_versioned,
                                                                             "load": telemetry()}),
                          rng=random.Random(1))
    assert result.document["verdict"] == "suspicious" and result.finish_shadow is None
    for field in ("shadow", "baseline_signals", "policies", "baseline", "release_diff_errors", "mcp_digest"):
        assert field not in result.outcome
    assert sorted(p.name for p in result.run_dir.iterdir()) == sorted(
        ["canary", "gateway", "home", "ledger.jsonl", "outcome.json", "phases", "static.json", "verdict.json",
         "verdict.sig.json", "verify_verdict.py"])
    assert release_diff.DEFAULT_RULES == "classic"
