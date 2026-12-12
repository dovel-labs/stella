"""The worker loop: the shadow comparison runs after the verdict is posted."""

from __future__ import annotations

from pathlib import Path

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


def test_the_shadow_runs_after_the_verdict_is_posted_and_cannot_fail_the_job(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    Darwin.jobs = _jobs(1)
    seen = []

    def finish():
        seen.append(len(_verdicts()))  # how many verdicts Darwin held when the shadow work started
        raise RuntimeError("the shadow broke")

    calls, lines = [], []
    done = run_worker(darwin, key, tmp_path / "out", once=True, detonate_fn=detonator(calls, finish=finish),
                      docker_check=lambda: True, log=lines.append, shadow_rules=True)
    assert done == 1 and seen == [1] and calls[0]["defer_shadow"] is True
    assert any("posted" in line for line in lines)
    assert any("the shadow comparison failed: RuntimeError" in line for line in lines)
    # without the shadow nothing is deferred; with release-diff deciding the shadow is classic and runs inline
    Darwin.jobs = _jobs(1)
    run_worker(darwin, key, tmp_path / "out2", once=True, detonate_fn=detonator(calls), docker_check=lambda: True,
               log=lines.append)
    assert "defer_shadow" not in calls[1]
    Darwin.jobs = _jobs(1)
    run_worker(darwin, key, tmp_path / "out3", once=True, detonate_fn=detonator(calls), docker_check=lambda: True,
               log=lines.append, rules="release-diff", shadow_rules=True)
    assert "defer_shadow" not in calls[2]
