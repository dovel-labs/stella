"""Retry hints (docs/QUARANTINE.md section 10): with --retry-hints a not_run verdict says whether running the job again
can help, from the cause the worker determined, and every verdict and claim names the worker's rules identifier."""

from __future__ import annotations

import random

import pytest

from blackbox import baseline, verdict
from blackbox import detonate as det
from blackbox import extension_static as es
from blackbox.package_static import StaticError
from blackbox.quarantine_worker import TOKEN_ENV, run_worker

from test_detonate import FakeSandbox, _check_signed, _source, install_demo, key  # noqa: F401  (key is a fixture)
from test_extension import Marketplace, _mk_version
from test_quarantine_worker import JOB, TOKEN, Darwin, darwin, fake_detonate  # noqa: F401  (darwin is a fixture)


def _mcp_silent(tmp_path, key, **kw):
    def factory(run_dir, home, **k):
        return FakeSandbox(run_dir, home, script={"install": install_demo})
    return det.detonate("npm", "demo-pkg", "1.0.1", key, tmp_path / "out", static_source=_source(),
                        sandbox_factory=factory, rng=random.Random(2), kind="mcp_server", **kw)


def test_a_server_that_never_answered_will_not_answer_until_the_worker_changes(tmp_path, key):
    plain = _mcp_silent(tmp_path / "a", key)
    assert plain.document["verdict"] == "not_run"
    assert "retry" not in plain.document["conditions"] and "rulesId" not in plain.document["conditions"]  # v1 shape
    hinted = _mcp_silent(tmp_path / "b", key, retry_hints=True)
    cond = hinted.document["conditions"]
    assert cond["retry"] == "not_until_worker_changes" and cond["rulesId"] == baseline.rules_digest()
    _check_signed(hinted, key)


@pytest.mark.parametrize("blobs,answer", [
    ({"PLACEHOLDER": b"not a zip"}, "not_until_worker_changes"),  # fetched, unreadable
    ({}, "may_help"),  # the fetch failed (404 today, perhaps not tomorrow)
])
def test_an_extension_that_could_not_be_read_or_fetched(tmp_path, key, blobs, answer):
    data = b"not a zip"
    entry, url = _mk_version("1.0.0", data)
    src = Marketplace([entry], {url: data} if blobs else {})
    result = det.detonate("vscode", "pub.ext", "1.0.0", key, tmp_path / "out", static_source=src, kind="ide_extension",
                          sandbox_factory=lambda *a, **k: pytest.fail("nothing runs"), retry_hints=True)
    assert result.document["verdict"] == "not_run" and result.document["conditions"]["retry"] == answer


def test_a_release_that_does_not_exist_and_a_spent_budget(tmp_path, key):
    missing = det.detonate("npm", "demo-pkg", "9.9.9", key, tmp_path / "m", static_source=_source(), retry_hints=True,
                           sandbox_factory=lambda *a, **k: pytest.fail("nothing runs"))
    assert missing.document["conditions"]["retry"] == "not_until_worker_changes"
    spent = det.detonate("npm", "demo-pkg", "1.0.1", key, tmp_path / "s", static_source=_source(), retry_hints=True,
                         seconds=1, rng=random.Random(3),
                         sandbox_factory=lambda rd, home, **k: FakeSandbox(rd, home, script={"install": install_demo}))
    assert spent.document["verdict"] == "not_run" and spent.document["conditions"]["retry"] == "may_help"


def test_only_not_run_carries_a_retry_hint(tmp_path, key):
    ok = det.detonate("npm", "demo-pkg", "1.0.1", key, tmp_path / "o", static_source=_source(), retry_hints=True,
                      rng=random.Random(3),
                      sandbox_factory=lambda rd, home, **k: FakeSandbox(rd, home, script={"install": install_demo}))
    assert ok.document["verdict"] == "no_harm_observed"
    assert "retry" not in ok.document["conditions"] and ok.document["conditions"]["rulesId"] == baseline.rules_digest()
    bad = dict(ok.document, conditions={**ok.document["conditions"], "retry": "may_help"})
    assert any("only a not_run verdict" in e for e in verdict.document_errors(bad))
    bad["conditions"]["rulesId"] = "NOT-HEX"
    assert any("conditions.rulesId" in e for e in verdict.document_errors(bad))


def test_the_worker_names_its_rules_when_it_claims(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    Darwin.jobs = [dict(JOB)]
    calls = []
    run_worker(darwin, key, tmp_path / "out", once=True, detonate_fn=fake_detonate(calls), docker_check=lambda: True,
               log=lambda m: None, retry_hints=True)
    claim = Darwin.posts[0][1]
    assert claim["rulesId"] == baseline.rules_digest() and calls[0]["retry_hints"] is True
    # without retry hints, the claim and the detonation are as before
    Darwin.posts, Darwin.jobs = [], [dict(JOB)]
    run_worker(darwin, key, tmp_path / "out", once=True, detonate_fn=fake_detonate(calls), docker_check=lambda: True,
               log=lambda m: None)
    assert "rulesId" not in Darwin.posts[0][1] and "retry_hints" not in calls[1]
