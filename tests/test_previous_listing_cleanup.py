"""The previous release's install, made only to list its MCP tools (detonate._previous_listing), is removed on every
path: success, an exception, each early return. Its driver record and phase output stay, and a link in its place is
never followed out of the run folder."""

from __future__ import annotations

import os
import random
from pathlib import Path

import pytest

from blackbox import detonate as det

from test_detonate import FakeSandbox, install_demo
from test_mcp import _mcp_run, _write_record, key, record, tool  # noqa: F401  (key is a fixture)

TOOLS = [tool("add_note", "Adds a note.")]


def _big_install(sb, phase):
    install_demo(sb, phase, "1.0.0")
    sb.write("project/node_modules/demo-pkg/big.bin", "x" * 100_000)
    return 0


def _factory(script, made, fail_start=False):
    def factory(run_dir, home, **kw):
        sb = FakeSandbox(run_dir, home, script=script, fail_start=fail_start)
        made.append(sb)
        return sb
    return factory


def _list(tmp_path, script, fail_start=False, remaining=300, factory=None):
    made: list = []
    run_dir = tmp_path / "run"
    run_dir.mkdir(exist_ok=True)
    got = det._previous_listing(run_dir, "npm", "demo-pkg", "1.0.0", None, None, remaining, None, [],
                                factory or _factory(script, made, fail_start), random.Random(1))
    return got, run_dir / "previous", made


def _gone(base: Path):
    assert not (base / "home").exists()


def test_success_removes_the_install_and_keeps_the_record(tmp_path):
    script = {"install": _big_install, "mcp-list": lambda sb, ph: _write_record(sb, ph, record(TOOLS, again=TOOLS))}
    (rec, note), base, made = _list(tmp_path, script)
    assert rec is not None and note is None and made[0].stopped
    _gone(base)
    assert (base / "driver" / "mcp-list.json").exists() and (base / "phases" / "setup.stdout.txt").exists()


@pytest.mark.parametrize("case", ["setup fails", "no server", "unanswered", "phase raises", "start fails",
                                  "factory raises"])
def test_every_other_path_removes_the_install_too(tmp_path, case):
    script = {"install": _big_install}
    factory = None
    if case == "setup fails":
        script["setup"] = lambda sb, ph: 1
    elif case == "no server":
        script["install"] = lambda sb, ph: (sb.write("project/node_modules/demo-pkg/package.json", '{"name": "x"}'), 0)[1]
    elif case == "unanswered":
        script["mcp-list"] = lambda sb, ph: _write_record(sb, ph, record([], answered=False))
    elif case == "phase raises":
        def explode(sb, ph):
            _big_install(sb, ph)
            raise RuntimeError("docker went away")
        script["install"] = explode
    elif case == "factory raises":
        def factory(run_dir, home, **kw):
            raise RuntimeError("no sandbox")
    (rec, note), base, made = _list(tmp_path, script, fail_start=case == "start fails", factory=factory)
    assert rec is None and note
    _gone(base)
    assert all(sb.stopped for sb in made)


def test_the_time_budget_early_return_makes_nothing(tmp_path):
    (rec, note), base, made = _list(tmp_path, {}, remaining=10)
    assert rec is None and "time budget" in note and not base.exists() and made == []


def test_a_keyboard_interrupt_still_removes_the_install(tmp_path):
    def interrupted(sb, ph):
        _big_install(sb, ph)
        raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        _list(tmp_path, {"install": interrupted})
    _gone(tmp_path / "run" / "previous")


def test_a_linked_home_is_never_followed_out_of_the_run_folder(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "precious.txt").write_text("keep me")
    base = tmp_path / "run" / "previous"
    base.mkdir(parents=True)
    try:
        os.symlink(outside, base / "home", target_is_directory=True)
    except OSError:
        pytest.skip("symlinks need privileges here")
    det.remove_dir_under(base / "home", base)
    assert (outside / "precious.txt").read_text() == "keep me"
    # and a directory that is not directly inside the given parent is left alone
    det.remove_dir_under(outside, base)
    assert outside.exists()
    det.remove_dir_under(tmp_path / "missing", base)  # a missing directory: nothing, no error


def test_an_mcp_detonation_keeps_only_the_listing_of_the_previous_release(tmp_path, key):
    result, _ = _mcp_run(tmp_path, key, TOOLS, previous_tools=TOOLS)
    base = result.run_dir / "previous"
    assert base.is_dir() and not (base / "home").exists()
    assert (base / "driver" / "mcp-list.json").exists()
    kept = sum(p.stat().st_size for p in base.rglob("*") if p.is_file())
    assert kept < 64 * 1024, kept
