"""Stopping a --loop worker: the first SIGTERM or SIGINT drains (finishes the job under way, claims nothing more,
exits 0); a second one interrupts; --once keeps the default behaviour."""

from __future__ import annotations

import signal
from pathlib import Path

import pytest

from blackbox import quarantine_worker as qw
from blackbox.quarantine_worker import TOKEN_ENV, run_worker

from test_quarantine_worker import JOB, TOKEN, Darwin, darwin, key  # noqa: F401  (fixtures)


class Result:
    def __init__(self, run_dir, finish=None):
        self.run_dir = run_dir
        self.document = {"verdict": "suspicious", "subject": {"name": "lodash"}}
        self.signature = {"schema": "stella-signature-v1"}
        self.finish_shadow = finish


def detonator(calls, during=None, finish=None):
    def detonate(ecosystem, name, version, key_path, out_dir, **kw):
        calls.append(kw)
        run_dir = Path(out_dir) / f"run-{len(calls)}"
        run_dir.mkdir(parents=True)
        (run_dir / "ledger.jsonl").write_bytes(b'{"index":0}\n')
        if during is not None:
            during(len(calls))
        return Result(run_dir, finish)
    return detonate


def _verdicts():
    return [path for path, _, _ in Darwin.posts if path.endswith("/verdict")]


def _jobs(n):
    return [{**JOB, "id": f"job-{i}"} for i in range(n)]


def _loop(darwin, key, tmp_path, during, **kw):
    lines = []
    calls = []
    done = run_worker(darwin, key, tmp_path / "out", once=False, poll_seconds=0, detonate_fn=detonator(calls, during),
                      docker_check=lambda: True, log=lines.append, sleep=lambda s: None, **kw)
    return done, calls, lines


@pytest.mark.parametrize("signame", ["SIGINT", "SIGTERM"])
def test_a_signal_mid_job_finishes_that_job_and_claims_no_other(darwin, key, tmp_path, monkeypatch, signame):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    Darwin.jobs = _jobs(3)
    before = {s: signal.getsignal(getattr(signal, s)) for s in ("SIGINT", "SIGTERM")}
    done, calls, lines = _loop(darwin, key, tmp_path, lambda n: signal.raise_signal(getattr(signal, signame)))
    assert done == 1 and len(calls) == 1 and len(_verdicts()) == 1
    assert len(Darwin.jobs) == 2  # never claimed
    assert "draining: finishing the current job, then stopping" in lines
    assert lines[-1] == "drained: stopping after 1 job(s)"
    assert {s: signal.getsignal(getattr(signal, s)) for s in ("SIGINT", "SIGTERM")} == before  # handlers restored


def test_a_second_signal_interrupts(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    Darwin.jobs = _jobs(2)

    def twice(n):
        signal.raise_signal(signal.SIGINT)
        signal.raise_signal(signal.SIGINT)
    with pytest.raises(KeyboardInterrupt):
        _loop(darwin, key, tmp_path, twice)
    assert _verdicts() == []
    Darwin.jobs = _jobs(1)

    def term_then_term(n):
        signal.raise_signal(signal.SIGTERM)
        signal.raise_signal(signal.SIGTERM)
    with pytest.raises(SystemExit) as stopped:
        _loop(darwin, key, tmp_path / "t", term_then_term)
    assert stopped.value.code == 128 + int(signal.SIGTERM)


def test_a_signal_while_idle_stops_without_claiming(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    Darwin.jobs = []
    drain = qw.Drain(lambda m: None)
    naps = []

    def sleep(s):
        naps.append(s)
        drain.handle(signal.SIGTERM)  # the stop arrives while it waits for work
    done = run_worker(darwin, key, tmp_path / "out", once=False, poll_seconds=30, detonate_fn=detonator([]),
                      docker_check=lambda: True, log=lambda m: None, sleep=sleep, drain=drain)
    claims = [p for p, _, _ in Darwin.posts if p.endswith("/claim")]
    assert done == 0 and naps == [30] and len(claims) == 1


def test_once_keeps_the_default_signal_behaviour(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    Darwin.jobs = _jobs(1)
    before = signal.getsignal(signal.SIGINT)
    seen = []
    run_worker(darwin, key, tmp_path / "out", once=True, docker_check=lambda: True, log=lambda m: None,
               detonate_fn=detonator([], lambda n: seen.append(signal.getsignal(signal.SIGINT))))
    assert seen == [before]
    with pytest.raises(KeyboardInterrupt):
        Darwin.jobs = _jobs(1)
        run_worker(darwin, key, tmp_path / "out2", once=True, docker_check=lambda: True, log=lambda m: None,
                   detonate_fn=detonator([], lambda n: signal.raise_signal(signal.SIGINT)))


def test_the_nap_ends_early_when_draining(monkeypatch):
    drain = qw.Drain(lambda m: None)
    drain.requested = True
    clock = [0.0]
    monkeypatch.setattr(qw.time, "monotonic", lambda: clock[0])
    slept = []
    monkeypatch.setattr(qw.time, "sleep", lambda s: slept.append(s))
    drain.nap(600, qw.time.sleep)
    assert slept == []
