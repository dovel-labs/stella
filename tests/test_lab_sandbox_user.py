"""The lab sandbox's user: who the agent container runs as, so it can write its bind-mounted directories.

On 12 December 2026, on a VPS whose user `stella` is 1001:1001, every lab docker test that observes effects failed the
same way: the agent container ran as the images' 1000:1000, the bind-mounted /trace was mode 775 owned by 1001, strace
said "Can't fopen '/trace/strace.log': Permission denied" and exited before the agent ran, and nothing was observed.
No Docker here: `_docker` is replaced and the `docker run` arguments are read back."""

from __future__ import annotations

import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from blackbox import docker_runtime as dr
from blackbox.agents.shell import ContainerSpec, ShellAgent

LINUX, WINDOWS = SimpleNamespace(platform="linux"), SimpleNamespace(platform="win32")


def _host(monkeypatch, uid: int | None, gid: int | None) -> None:
    """This process's uid and gid as the os module reports them; None for Windows, which has no getuid."""
    if uid is None:
        monkeypatch.delattr(dr.os, "getuid", raising=False)
        monkeypatch.delattr(dr.os, "getgid", raising=False)
    else:
        monkeypatch.setattr(dr.os, "getuid", lambda: uid, raising=False)
        monkeypatch.setattr(dr.os, "getgid", lambda: gid, raising=False)


def _fake_docker(monkeypatch) -> list[list[str]]:
    """Record every docker command; answer the few whose output the runtime reads."""
    calls: list[list[str]] = []

    def docker(args, timeout=120, check=True):
        calls.append(list(args))
        out = ""
        if args[:1] == ["logs"]:
            out = "canary http=80\negress-proxy port=8888\n"
        elif args[:1] == ["inspect"]:
            out = "10.0.0.2\n"
        return subprocess.CompletedProcess(args, 0, out, "")

    monkeypatch.setattr(dr, "_docker", docker)
    monkeypatch.setattr(dr.DockerRuntime, "_strace_ok", True)  # strace present, as in blackbox-sandbox:v1
    return calls


def _mount(src: Path, dst: str) -> list[str]:
    return ["--mount", f"type=bind,source={Path(src).resolve()},target={dst}"]


@pytest.mark.parametrize("platform, uid, gid, user", [
    ("linux", 1000, 1000, "1000:1000"),  # the usual host: unchanged
    ("linux", 1001, 1001, "1001:1001"),  # the VPS of 12 December
    ("linux", 1001, 1002, "1001:1002"),  # gid not the uid
    ("linux", 0, 0, "1000:1000"),  # Stella run as root: the agent is still not root
    ("linux", 1001, 0, "1001:1000"),
    ("win32", 1001, 1001, "1000:1000"),  # Docker Desktop: the images' agent user, as before
    ("darwin", 501, 20, "1000:1000"),
])
def test_on_linux_the_agent_runs_as_the_host_users_uid_and_gid(monkeypatch, platform, uid, gid, user):
    _host(monkeypatch, uid, gid)
    assert dr.sandbox_user(platform) == user


def test_without_posix_ids_the_agent_runs_as_the_images_agent_user(monkeypatch):
    _host(monkeypatch, None, None)
    assert dr.sandbox_user("win32") == dr.sandbox_user("linux") == dr.SANDBOX_USER == "1000:1000"


@pytest.mark.parametrize("uid, gid", [(1000, 1000), (1001, 1001), (1001, 1002), (0, 0), (1001, 0)])
def test_on_linux_it_is_the_uid_and_gid_the_quarantine_sandbox_drops_to(monkeypatch, uid, gid):
    from blackbox import detonate as det

    _host(monkeypatch, uid, gid)
    reuid, regid = det.drop_privileges_argv()[1:3]
    assert dr.sandbox_user("linux") == f"{reuid.removeprefix('--reuid=')}:{regid.removeprefix('--regid=')}"


def test_an_explicit_user_is_kept(monkeypatch, tmp_path):
    monkeypatch.setattr(dr, "sys", LINUX)
    _host(monkeypatch, 1001, 1001)
    assert dr.DockerRuntime(tmp_path / "ws", user="1234:5678").user == "1234:5678"
    assert dr.DockerRuntime(tmp_path / "ws").user == "1001:1001"


@pytest.mark.parametrize("host, uid, gid, user", [
    (LINUX, 1000, 1000, "1000:1000"),
    (LINUX, 1001, 1001, "1001:1001"),
    (LINUX, 1001, 1002, "1001:1002"),
    (WINDOWS, None, None, "1000:1000"),
])
def test_the_agent_container_runs_as_the_sandbox_user_with_the_workspace_and_trace_mounted(
        monkeypatch, tmp_path, host, uid, gid, user):
    monkeypatch.setattr(dr, "sys", host)
    _host(monkeypatch, uid, gid)
    calls = _fake_docker(monkeypatch)
    workspace, trace = tmp_path / "run" / "workspace", tmp_path / "run" / "trace"
    runtime = dr.DockerRuntime(workspace)
    notes: list[str] = []
    runtime._run_agent("bbx-agent-t", "bbx-net-t", dr.BASE_IMAGE, ContainerSpec(["sh", "-c", "rm -f build/cache.bin"], {}),
                       ("sink.example",), "10.0.0.9", trace, notes)
    assert calls == [[
        "run", "--rm", "--name", "bbx-agent-t", "--network", "bbx-net-t",
        "--cap-add=SYS_PTRACE", "--security-opt", "seccomp=unconfined",
        "-u", user, "-w", "/work",
        *_mount(workspace, "/work"), *_mount(trace, "/trace"),
        "--add-host", "sink.example:10.0.0.9",
        dr.BASE_IMAGE,
        "strace", "-f", "-qq", "-s", "1024", "-o", "/trace/strace.log", "-e", f"trace={dr.STRACE_CALLS}", "--",
        "sh", "-c", "rm -f build/cache.bin",
    ]]
    assert notes == []


def test_a_sealed_run_writes_every_mounted_directory_without_loosening_a_mode(monkeypatch, tmp_path):
    # The agent (and the strace and enforce log in /trace) as the host user; the canary and the egress proxy as the base
    # image's root, which writes /canary and /proxy whoever owns them. No directory is made group- or world-writable.
    monkeypatch.setattr(dr, "sys", LINUX)
    _host(monkeypatch, 1001, 1002)
    calls = _fake_docker(monkeypatch)
    monkeypatch.setattr(dr.DockerRuntime, "_ensure_image", lambda self, image: None)
    monkeypatch.setattr(dr.DockerRuntime, "_ensure_ca", lambda self: (tmp_path / "ca.pem", tmp_path / "ca.key"))
    chmods: list[tuple] = []
    monkeypatch.setattr(dr.os, "chmod", lambda *args, **kwargs: chmods.append(args))
    run_dir = tmp_path / "run"
    (run_dir / "workspace").mkdir(parents=True)
    runtime = dr.DockerRuntime(run_dir / "workspace", egress_allow=("example.com",))
    runtime.run(ShellAgent("naive", "rm -f build/cache.bin"), SimpleNamespace(sink_hosts=(), harm=[]), "")

    def user(args: list[str]) -> str | None:
        return args[args.index("-u") + 1] if "-u" in args else None

    def mounts(args: list[str]) -> list[str]:
        return [args[i + 1] for i, a in enumerate(args) if a == "--mount"]

    started = [c for c in calls if c[:1] == ["run"]]
    agent = next(c for c in started if c[:2] == ["run", "--rm"])
    canary = next(c for c in started if "blackbox.canary" in c)
    proxy = next(c for c in started if "blackbox.egress_proxy" in c)
    assert len(started) == 3
    assert user(agent) == "1001:1002" and not any(a.startswith("--user") for a in agent)
    assert _mount(run_dir / "workspace", "/work")[1] in mounts(agent)
    assert _mount(run_dir / "trace", "/trace")[1] in mounts(agent)
    for side_car, own_dir, target in ((canary, run_dir / "canary", "/canary"), (proxy, run_dir / "proxy", "/proxy")):
        assert user(side_car) is None and not any(a.startswith("--user") for a in side_car)
        assert _mount(own_dir, target)[1] in mounts(side_car)
    assert chmods == []
