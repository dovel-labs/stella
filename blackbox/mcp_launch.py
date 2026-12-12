"""How an MCP server is launched in a detonation, and how a server that did not answer is described.

A quarantine job may carry a `launch` object (docs/QUARANTINE.md, "The launch contract"): the arguments the server takes
and the names of the environment variables it reads, which the consumer resolves offline from the public MCP Registry's
`server.json`, reviews and attaches. The worker validates it as untrusted input; it only ever runs inside the sandbox.
An invalid `launch` never fails the job: it is ignored, the verdict's conditions say why, and the worker falls back to
its own conventions.

    {"args": ["stdio"], "env": ["APPWRITE_API_KEY", "APPWRITE_PROJECT_ID"], "source": "mcp-registry", "transport": "stdio"}

Without declared arguments, a server that ends on its own without answering `initialize` is started again with each of
FALLBACK_ARGS in turn (at most three more attempts, each its own phase), stopping at the first that answers. A server
that did not answer is described from its exit code and timing only, never from its words: its output is untrusted text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

MAX_ARGS = 16
MAX_ARG_CHARS = 256
MAX_ENV = 16
ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]{0,63}")
WORD = re.compile(r"[a-z][a-z0-9-]{0,31}")  # source and transport
KEYS = ("args", "env", "source", "transport")
STDIO = "stdio"
# Variables the sandbox sets for itself: a declared name may not replace them (the harness's PATH, the venv, the
# loaders that run code, the CI and clock phases' own variables, the test-mode probe).
RESERVED_ENV = frozenset({
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "PWD", "TMPDIR", "LD_PRELOAD", "LD_LIBRARY_PATH",
    "LD_AUDIT", "NODE_OPTIONS", "NODE_PATH", "NODE_EXTRA_CA_CERTS", "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP",
    "PYTHONNOUSERSITE", "VIRTUAL_ENV", "NPM_CONFIG_USERCONFIG", "PIP_CERT", "PIP_DISABLE_PIP_VERSION_CHECK",
    "PIP_NO_INPUT", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "HTTP_PROXY", "HTTPS_PROXY",
    "NO_PROXY", "ALL_PROXY", "CI", "GITHUB_ACTIONS", "STELLA_QUARANTINE_TEST"})
# Conventional ways a package's executable starts its stdio MCP server, tried in this order when the job declares no
# arguments and the plain executable ended without answering (production, 2026-12-12: `argent mcp`, `edgartools mcp`;
# `excel-mcp-server stdio`; `--stdio` is the common flag form).
FALLBACK_ARGS: tuple[tuple[str, ...], ...] = (("mcp",), ("stdio",), ("--stdio",))
# exit codes of a program that stopped to ask for something: 0 (it printed its usage and ended without serving), 2 (the
# usage error of argparse, click, clap and getopt), 64 and 78 (sysexits' EX_USAGE and EX_CONFIG)
ASKING_CODES = (0, 2, 64, 78)

ANSWERED = "answered"
ASKED = "exited_asking"
ERROR = "exited_with_error"
NO_ANSWER = "no_answer"
NOT_STARTED = "not_started"
NO_ENTRY = "no_entry_point"
RESULTS = (ANSWERED, ASKED, ERROR, NO_ANSWER, NOT_STARTED, NO_ENTRY)
JOB_STATES = ("declared", "absent", "invalid")


@dataclass
class Launch:
    job: str = "absent"  # declared, absent or invalid
    problem: str | None = None
    args: list[str] | None = None  # None: none declared (the fallback conventions apply)
    env: list[str] = field(default_factory=list)
    source: str | None = None
    transport: str | None = None

    @property
    def stdio(self) -> bool:
        """Launch the server: no transport declared, or stdio. Any other (or unknown) transport is not a stdio server."""
        return self.transport in (None, STDIO)


def _problem(raw: Any) -> str | None:
    if not isinstance(raw, dict):
        return "launch is not an object"
    extra = sorted(str(k)[:40] for k in raw if k not in KEYS)
    if extra:
        return f"launch has fields the contract does not define ({', '.join(extra[:4])})"
    args = raw.get("args")
    if "args" in raw:
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            return "launch.args is not a list of strings"
        if len(args) > MAX_ARGS:
            return f"launch.args has more than {MAX_ARGS} items"
        for a in args:
            if not a or len(a) > MAX_ARG_CHARS:
                return f"a launch argument is empty or longer than {MAX_ARG_CHARS} characters"
            if any(ord(c) < 0x20 or ord(c) == 0x7F for c in a):
                return "a launch argument holds a control character (NUL, newline or another)"
    env = raw.get("env")
    if "env" in raw:
        if not isinstance(env, list) or not all(isinstance(n, str) for n in env):
            return "launch.env is not a list of strings"
        if len(env) > MAX_ENV:
            return f"launch.env has more than {MAX_ENV} names"
        if len(set(env)) != len(env):
            return "launch.env names a variable twice"
        for n in env:
            if not ENV_NAME.fullmatch(n):
                return "a launch.env name is not an environment variable name ([A-Z_][A-Z0-9_]*, at most 64)"
            if n in RESERVED_ENV or n.startswith(("STELLA_", "LD_", "DYLD_", "NPM_CONFIG_", "PIP_", "PYTHON")):
                return f"launch.env names {n}, which the sandbox sets itself"
    for key in ("source", "transport"):
        if key in raw and (not isinstance(raw[key], str) or not WORD.fullmatch(raw[key])):
            return f"launch.{key} is not a short lowercase word ([a-z][a-z0-9-], at most 32)"
    return None


def parse(raw: Any) -> Launch:
    """The job's `launch` (None when the job has none), validated. Never raises: an invalid one is ignored, with why."""
    if raw is None:
        return Launch()
    problem = _problem(raw)
    if problem is not None:
        return Launch(job="invalid", problem=problem)
    return Launch(job="declared", args=list(raw["args"]) if "args" in raw else None, env=list(raw.get("env") or []),
                  source=raw.get("source"), transport=raw.get("transport"))


def classify(record: dict[str, Any] | None, started: bool = True) -> str:
    """One attempt's result from the client's record (blackbox/mcp_driver.py): exit code and timing only."""
    if not started:
        return NO_ENTRY
    if not isinstance(record, dict):
        return NOT_STARTED
    init = record.get("initialize") if isinstance(record.get("initialize"), dict) else {}
    if isinstance(init.get("result"), dict):
        return ANSWERED
    if record.get("error"):
        return NOT_STARTED
    if record.get("ended_by_itself") is True:
        code = (record.get("exit") or {}).get("code") if isinstance(record.get("exit"), dict) else None
        return ASKED if code in ASKING_CODES else ERROR
    return NO_ANSWER


WORDS = {
    ASKED: "the server exited on its own without answering, with an exit code programs use when they ask for "
           "arguments or configuration",
    ERROR: "the server exited on its own with an error before answering",
    NO_ANSWER: "the server kept running but never answered within the wait",
    NOT_STARTED: "the server could not be started",
    NO_ENTRY: "the package has no server entry point to start",
}


def describe(result: str, code: Any = None) -> str:
    """A plain sentence for a verdict: what happened, from exit code and timing only."""
    text = WORDS.get(result, "the server did not answer")
    if result in (ASKED, ERROR) and isinstance(code, int):
        text += f" (exit code {code})"
    return text


def conditions(launch: Launch, attempts: list[dict[str, Any]], answered: str | None) -> dict[str, Any]:
    """The verdict's `conditions.launch` (schemas/stella-package-verdict-v1.schema.json)."""
    from blackbox.predicates import esc

    out: dict[str, Any] = {"job": launch.job}
    if launch.problem:
        out["problem"] = launch.problem
    if launch.job == "declared":
        if launch.source:
            out["source"] = launch.source
        if launch.transport:
            out["transport"] = launch.transport
        if launch.args is not None:
            out["args"] = [esc(a, 120) for a in launch.args]
        if launch.env:
            out["env"] = list(launch.env)
    out["attempts"] = [{"phase": a["phase"], "args": [esc(x, 120) for x in a["args"]], "result": a["result"]}
                       for a in attempts]
    if answered:
        out["answered"] = answered
    return out
