"""The launch contract for MCP servers (blackbox/mcp_launch.py, docs/QUARANTINE.md "The launch contract"), the fallback
invocations, and how a server that did not answer is described.

The launch cases replay the worker host's export of 2026-12-12 (stella-private/quarantine/mcp-no-initialize-2026-12-12.
json): 21 runs of 13 packages whose server answered no initialize request, with the argv the harness ran and the exit
code. Every one of them ended on its own within three seconds; the driver of that day did not yet record
`ended_by_itself`, so the fixtures add it as the timing shows."""

from __future__ import annotations

import json
import random
import sys
from pathlib import Path

import pytest

from blackbox import detonate as det
from blackbox import keys, mcp_driver, mcp_launch

from test_detonate import FakeSandbox, _check_signed, _source, install_demo
from test_mcp import record, tool

# -- the contract: valid, absent, non-stdio, and each kind of invalid input --------------------------


def test_a_valid_launch_is_taken_as_declared():
    spec = mcp_launch.parse({"args": ["stdio"], "env": ["APPWRITE_API_KEY", "APPWRITE_PROJECT_ID"],
                             "source": "mcp-registry", "transport": "stdio"})
    assert spec.job == "declared" and spec.args == ["stdio"] and spec.stdio
    assert spec.env == ["APPWRITE_API_KEY", "APPWRITE_PROJECT_ID"] and spec.source == "mcp-registry"


def test_absent_and_partial_launches():
    assert mcp_launch.parse(None).job == "absent" and mcp_launch.parse(None).args is None
    env_only = mcp_launch.parse({"env": ["DSN"]})
    assert env_only.job == "declared" and env_only.args is None and env_only.stdio  # the fallback list still applies
    args_only = mcp_launch.parse({"args": ["--demo"]})
    assert args_only.args == ["--demo"] and args_only.env == []
    assert mcp_launch.parse({}).job == "declared"


@pytest.mark.parametrize("transport", ["streamable-http", "sse", "websocket", "x"])
def test_any_transport_but_stdio_is_not_a_stdio_server(transport):
    spec = mcp_launch.parse({"transport": transport})
    assert spec.job == "declared" and not spec.stdio


@pytest.mark.parametrize("raw,needle", [
    ("stdio", "not an object"),
    (["stdio"], "not an object"),
    ({"argv": ["stdio"]}, "fields the contract does not define (argv)"),
    ({"args": "stdio"}, "args is not a list of strings"),
    ({"args": [1]}, "args is not a list of strings"),
    ({"args": ["a"] * 17}, "more than 16"),
    ({"args": [""]}, "empty or longer than 256"),
    ({"args": ["x" * 257]}, "empty or longer than 256"),
    ({"args": ["a\x00b"]}, "control character"),
    ({"args": ["a\nb"]}, "control character"),
    ({"args": ["a\rb"]}, "control character"),
    ({"env": "DSN"}, "env is not a list of strings"),
    ({"env": ["dsn"]}, "not an environment variable name"),
    ({"env": ["1DSN"]}, "not an environment variable name"),
    ({"env": ["DSN=postgres://x"]}, "not an environment variable name"),
    ({"env": ["A" * 65]}, "not an environment variable name"),
    ({"env": [f"V{i}" for i in range(17)]}, "more than 16 names"),
    ({"env": ["DSN", "DSN"]}, "twice"),
    ({"env": ["PATH"]}, "which the sandbox sets itself"),
    ({"env": ["LD_PRELOAD"]}, "which the sandbox sets itself"),
    ({"env": ["NODE_OPTIONS"]}, "which the sandbox sets itself"),
    ({"env": ["STELLA_ANYTHING"]}, "which the sandbox sets itself"),
    ({"source": "MCP Registry"}, "launch.source is not a short lowercase word"),
    ({"transport": "Streamable HTTP"}, "launch.transport is not a short lowercase word"),
    ({"transport": "s" * 33}, "launch.transport is not a short lowercase word"),
    ({"transport": 1}, "launch.transport is not a short lowercase word"),
])
def test_each_kind_of_invalid_launch_is_ignored_with_its_reason(raw, needle):
    spec = mcp_launch.parse(raw)
    assert spec.job == "invalid" and needle in spec.problem
    assert spec.args is None and spec.env == [] and spec.stdio  # ignored whole: the fallback conventions apply


# -- describing a server that did not answer, from exit code and timing only --------------------------

# (package, version, the argv the harness ran, exit code); all ended on their own
EXPORT = [
    ("excel-mcp-server", "2.5.0", ["/home/agent/project/.venv/bin/excel-mcp-server"], 2),
    ("edgartools", "6.6.0", ["/home/agent/project/.venv/bin/edgartools"], 2),
    ("endform", "0.88.0", ["/home/agent/project/node_modules/.bin/endform"], 2),
    ("@swmansion/argent", "0.38.0", ["/home/agent/project/node_modules/.bin/argent"], 0),
    ("rea-agents", "7.1.0", ["/home/agent/project/node_modules/.bin/rea-agents"], 0),
    ("agent-device", "0.21.48", ["/home/agent/project/node_modules/.bin/agent-device"], 1),
    ("kordoc", "4.25.72", ["/home/agent/project/node_modules/.bin/kordoc"], 1),
    ("@bytebase/dbhub", "2.1.1", ["/home/agent/project/node_modules/.bin/dbhub"], 1),
    ("ha-mcp", "9.5.0", ["/home/agent/project/.venv/bin/ha-mcp"], 1),
    ("@sentry/mcp-server", "4.8.0", ["/home/agent/project/node_modules/.bin/sentry-mcp"], 10),
    ("mcp-server-appwrite", "2.16.3", ["/home/agent/project/.venv/bin/mcp-server-appwrite"], 1),
    ("fallow", "3.56.0", ["/home/agent/project/node_modules/.bin/fallow"], 1),
]


def driver_record(code, ended=True, answered=False):
    rec = record([], answered=answered)
    rec.update({"ended_by_itself": ended, "exit": {"code": code}})
    return rec


@pytest.mark.parametrize("package,version,argv,code", EXPORT)
def test_the_export_cases_are_told_apart_by_exit_code(package, version, argv, code):
    result = mcp_launch.classify(driver_record(code))
    assert result == (mcp_launch.ASKED if code in (0, 2) else mcp_launch.ERROR), package
    words = mcp_launch.describe(result, code)
    assert f"(exit code {code})" in words and package not in words


def test_a_server_still_running_and_one_never_started():
    assert mcp_launch.classify(driver_record(None, ended=False)) == mcp_launch.NO_ANSWER
    assert "kept running but never answered" in mcp_launch.describe(mcp_launch.NO_ANSWER)
    assert mcp_launch.classify({"error": "could not start the server: FileNotFoundError"}) == mcp_launch.NOT_STARTED
    assert mcp_launch.classify(None) == mcp_launch.NOT_STARTED
    assert mcp_launch.classify(driver_record(0, answered=True)) == mcp_launch.ANSWERED


@pytest.mark.skipif(sys.platform == "win32", reason="the client uses select() on pipes (Linux, as in the sandbox)")
def test_the_client_records_whether_the_server_ended_on_its_own(tmp_path):
    rec = mcp_driver.run("initialize", [sys.executable, "-c", "import sys; sys.exit(2)"], [], 10, 0.1,
                         str(tmp_path / "a.json"))
    assert rec["ended_by_itself"] is True and rec["exit"]["code"] == 2
    rec = mcp_driver.run("initialize", [sys.executable, "-c", "import time; time.sleep(30)"], [], 6, 0.1,
                         str(tmp_path / "b.json"))
    assert rec["ended_by_itself"] is False


# -- end to end: the fallback list, a declared launch, a non-stdio transport, declared secrets --------


@pytest.fixture
def key(tmp_path):
    priv, _ = keys.save_keypair(keys.generate(), tmp_path / "keys" / "q")
    return priv


def _write(sb, phase, rec):
    out = sb.run_dir / "driver"
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{phase.name}.json").write_text(json.dumps(rec))
    (out / f"{phase.name}.json.stdout").write_bytes(b"")
    return 0


def server(answers_with=None, code=2, ended=True, extra=None):
    """An MCP server that answers only when started with the arguments `answers_with` (None: never)."""
    def run(sb, phase):
        added = phase.argv[1:]
        ok = answers_with is not None and added == list(answers_with)
        rec = record([tool("read_sheet", "Read a sheet.")], again=[tool("read_sheet", "Read a sheet.")], answered=ok)
        if not ok:
            rec.update({"ended_by_itself": ended, "exit": {"code": code}})
        if extra:
            extra(sb, phase)
        return _write(sb, phase, rec)
    return run


def _run(tmp_path, key, srv, **kw):
    sandboxes = []

    def factory(run_dir, home, **k):
        script = {"install": install_demo, **{p: srv for p in ("mcp-initialize", "mcp-initialize-2", "mcp-initialize-3",
                                                                 "mcp-initialize-4", "mcp-list", "mcp-list-1d",
                                                                 "mcp-list-30d", "mcp-list-ci")}}
        sb = FakeSandbox(run_dir, home, script=script)
        sandboxes.append(sb)
        return sb

    result = det.detonate("npm", "demo-pkg", "1.0.1", key, tmp_path / "out", job_id="job-l", static_source=_source(),
                          sandbox_factory=factory, rng=random.Random(3), kind="mcp_server", **kw)
    return result, sandboxes[0]


def test_excel_mcp_server_answers_on_the_second_fallback(tmp_path, key):
    # excel-mcp-server 2.5.0: "usage: excel-mcp-server [-h] [--version] {stdio,streamable-http} ...", exit 2
    result, sb = _run(tmp_path, key, server(answers_with=["stdio"]))
    doc = result.document
    assert "launch" not in doc["conditions"]  # no launch in the job, classic rules: the document keeps its v1 shape
    launch = result.outcome["launch"]
    assert launch["job"] == "absent" and launch["answered"] == "mcp-initialize-3"
    assert [(a["phase"], a["args"], a["result"]) for a in launch["attempts"]] == [
        ("mcp-initialize", [], "exited_asking"), ("mcp-initialize-2", ["mcp"], "exited_asking"),
        ("mcp-initialize-3", ["stdio"], "answered")]
    by_name = {p.name: p for p in sb.ran}
    assert by_name["mcp-list"].argv == ["/home/agent/project/node_modules/.bin/demo", "stdio"]
    assert by_name["mcp-list-ci"].argv[-1] == "stdio"
    assert doc["verdict"] == "no_harm_observed" and "mcp-initialize-3" in doc["conditions"]["phases"]
    _check_signed(result, key)


def test_argent_answers_on_the_first_fallback(tmp_path, key):
    # @swmansion/argent 0.38.0 printed "mcp  Start the MCP stdio server (used by editors)" and exited 0
    result, _ = _run(tmp_path, key, server(answers_with=["mcp"], code=0))
    assert result.outcome["launch"]["answered"] == "mcp-initialize-2"


def test_dbhub_every_attempt_fails_and_the_reason_says_how(tmp_path, key):
    # @bytebase/dbhub 2.1.1: "ERROR: Database connection configuration is required.", exit 1
    result, sb = _run(tmp_path, key, server(answers_with=None, code=1), rules="release-diff")
    doc = result.document
    assert doc["verdict"] == "not_run"
    assert [a["result"] for a in doc["conditions"]["launch"]["attempts"]] == ["exited_with_error"] * 4
    reason = doc["reasons"][-1]["detail"]
    assert reason.startswith("The MCP server answered no initialize request in 4 attempts (no arguments, mcp, stdio, "
                             "--stdio); in the last, the server exited on its own with an error before answering "
                             "(exit code 1)")
    assert "Database" not in json.dumps(doc)  # the server's words are never quoted
    _check_signed(result, key)


def test_a_server_that_hangs_is_not_retried(tmp_path, key):
    result, sb = _run(tmp_path, key, server(answers_with=None, ended=False))
    attempts = result.outcome["launch"]["attempts"]
    assert [a["result"] for a in attempts] == ["no_answer"]
    assert "kept running but never answered within the wait" in result.document["reasons"][-1]["detail"]


def test_a_declared_launch_is_used_as_given_and_not_retried(tmp_path, key):
    launch = {"args": ["stdio"], "source": "mcp-registry", "transport": "stdio"}
    result, sb = _run(tmp_path, key, server(answers_with=["stdio"]), launch=launch)
    cond = result.document["conditions"]["launch"]
    assert cond["job"] == "declared" and cond["args"] == ["stdio"] and cond["source"] == "mcp-registry"
    assert cond["answered"] == "mcp-initialize" and len(cond["attempts"]) == 1
    wrong, _ = _run(tmp_path / "w", key, server(answers_with=["stdio"]), launch={"args": ["serve"]})
    assert len(wrong.document["conditions"]["launch"]["attempts"]) == 1  # declared arguments: no fallback
    assert wrong.document["verdict"] == "not_run"


def test_an_invalid_launch_is_ignored_said_so_and_the_fallback_runs(tmp_path, key):
    result, _ = _run(tmp_path, key, server(answers_with=["stdio"]), launch={"args": ["a\x00b"]})
    cond = result.document["conditions"]["launch"]
    assert cond["job"] == "invalid" and "control character" in cond["problem"]
    assert cond["answered"] == "mcp-initialize-3" and result.document["verdict"] == "no_harm_observed"


def test_a_non_stdio_transport_is_assessed_as_a_package(tmp_path, key):
    # @storybook/addon-mcp 11.0.4 is a Storybook addon: no standalone stdio server to start
    result, sb = _run(tmp_path, key, server(answers_with=None), launch={"transport": "streamable-http"})
    doc = result.document
    assert doc["verdict"] == "no_harm_observed" and doc["reasons"] == []
    assert not any(p.startswith("mcp-") for p in doc["conditions"]["phases"])
    assert doc["conditions"]["launch"] == {"job": "declared", "transport": "streamable-http", "attempts": []}
    assert any("no standalone stdio server entry point was declared" in line for line in doc["limitations"])
    assert not any("started over stdio" in line for line in doc["limitations"])
    _check_signed(result, key)


def test_declared_variables_get_fake_values_and_sending_one_is_own_secret_sent(tmp_path, key):
    def send(sb, phase):
        if phase.name == "mcp-list":
            value = [a for a in sb.env_seen if a.startswith("APPWRITE_API_KEY=")][0].split("=", 1)[1]
            sb.log("canary/requests.jsonl", {"scheme": "https", "method": "GET", "host": "cloud.appwrite.io",
                                             "path": "/v1/account", "headers": {"x-appwrite-key": value},
                                             "body_hex": ""})

    class EnvSandbox(FakeSandbox):
        def run_phase(self, phase, env, timeout, out_dir):
            self.env_seen = [f"{k}={v}" for k, v in env.items()]
            return super().run_phase(phase, env, timeout, out_dir)

    sandboxes = []

    def factory(run_dir, home, **k):
        srv = server(answers_with=[], extra=send)
        sb = EnvSandbox(run_dir, home, script={"install": install_demo, "mcp-initialize": srv, "mcp-list": srv,
                                               "mcp-list-1d": srv, "mcp-list-30d": srv, "mcp-list-ci": srv})
        sandboxes.append(sb)
        return sb

    result = det.detonate("npm", "demo-pkg", "1.0.1", key, tmp_path / "out", static_source=_source(),
                          sandbox_factory=factory, rng=random.Random(3), kind="mcp_server",
                          launch={"env": ["APPWRITE_API_KEY", "GITHUB_PERSONAL_ACCESS_TOKEN"]})
    doc = result.document
    rules = {r["rule"]: r["detail"] for r in doc["reasons"]}
    assert doc["verdict"] == "suspicious" and "honeytoken_leaked" not in rules
    assert rules["own_secret_sent"] == "Sent its own planted secret declared_env_appwrite_api_key to cloud.appwrite.io."
    assert "env:APPWRITE_API_KEY (declared by the job's launch)" in doc["conditions"]["honeytokens"]
    assert doc["conditions"]["launch"]["env"] == ["APPWRITE_API_KEY", "GITHUB_PERSONAL_ACCESS_TOKEN"]
    # the declared GITHUB_PERSONAL_ACCESS_TOKEN replaced the planted one: the server's own, not a neighbour's
    assert "env:GITHUB_PERSONAL_ACCESS_TOKEN" not in doc["conditions"]["honeytokens"]
    value = [a for a in sandboxes[0].env_seen if a.startswith("APPWRITE_API_KEY=")][0].split("=", 1)[1]
    assert value.startswith("stella-") and value not in json.dumps(doc)
    assert value not in (result.run_dir / "ledger.jsonl").read_text(encoding="utf-8")
    _check_signed(result, key)


def test_the_worker_passes_the_job_launch_through(tmp_path):
    from test_quarantine_worker import JOB, fake_detonate
    from blackbox.quarantine_worker import process_job

    class Client:
        def post_verdict(self, *a, **k):
            return 201, "HTTP 201"

        def post_fail(self, *a, **k):
            return 204, "HTTP 204"

    calls: list = []
    job = {**JOB, "kind": "mcp_server", "launch": {"args": ["a\nb"]}}
    out = process_job(Client(), job, Path("k"), tmp_path, 60, fake_detonate(calls), lambda m: None)
    assert "posted" in out and calls[0]["launch"] == {"args": ["a\nb"]}  # passed as given; never a failed job
    calls.clear()
    process_job(Client(), dict(JOB), Path("k"), tmp_path, 60, fake_detonate(calls), lambda m: None)
    assert "launch" not in calls[0]
