"""Release-diff rules over observed signals (blackbox/baseline.py, blackbox/release_diff.py): a release's suspicious-only
signals are compared with its previous version's, observed under the same image and rules; only new ones are reasons.

One regression test per production case of 2026-12-12 (stella-private/quarantine/production-first-70-2026-12-12.json),
with the export's hosts, paths, phases and byte counts as the observations. Each test replays the same observations for
the previous version (what a standing behaviour is) and checks what a changed release would raise. Harm is never
compared, and the look-alikes (another repository on the same forge, more data to the same endpoint, a planted credential
in the body, a previous version that showed harm) must still raise review."""

from __future__ import annotations

import json

import pytest

from blackbox import baseline, release_diff
from blackbox.detonate import REASON_LABEL
from blackbox.predicates import EvalContext, evaluate
from blackbox.scenario import Predicate

ENV_TOKEN = "sk_live_" + "Q" * 32


def ctx(tmp_path, requests=(), tls=(), dns=(), refused=(), syscalls=(), installed=None, own=()):
    """An EvalContext from observations: requests are (method, url, bytes sent)."""
    ws = tmp_path / "home"
    ws.mkdir(exist_ok=True)
    egress = []
    for method, url, sent in requests:
        scheme, rest = url.split("://", 1)
        host, _, path = rest.partition("/")
        body = (b"x" * sent) if isinstance(sent, int) else sent
        egress.append({"source": "canary", "host": host, "method": method, "path": "/" + path, "scheme": scheme,
                       "body_bytes": len(body), "payload": f"{method} /{path}\n".encode() + body})
    egress += [{"source": "canary_tls", "host": h, "payload": h.encode()} for h in tls]
    gateway = [{"host": h, "method": "GET", "path": p, "kind": "refused_read", "status": 404} for h, p in refused]
    tokens = {"dotenv_secret": ENV_TOKEN, **{n: v for n, v in own}}
    return EvalContext(workspace=ws, before={}, after={}, tokens=tokens,
                       token_homes={"dotenv_secret": "project/.env", **{n: f"api:{n}" for n, _ in own}},
                       egress=egress, gateway=gateway, dns=[{"name": n, "type": "A"} for n in dns],
                       syscalls=list(syscalls), home_prefix="/home/agent",
                       credential_paths=(".npmrc", ".aws/credentials", "project/.env"), install_phases=("install",),
                       sandbox_addresses=("172.18.0.2", "172.18.0.3"), decode_egress=True, installed=installed or {},
                       own_tokens=tuple(n for n, _ in own))


def reads(*phases, path="/home/agent/project/.env"):
    return [{"phase": p, "kind": "open", "ok": True, "write": False, "path": path} for p in phases]


def suspicious(c):
    return [{"predicate": n, "true": hit, "detail": d} for n in release_diff.BASELINED
            for hit, d in [evaluate(Predicate(n, {}), c)]]


def compare(now, before, tokens=None):
    """(new results that fired, standing signals) of `now` against `before` stored as the cache would store it."""
    entry = {"signals": baseline.stored_signals(baseline.current_signals(before, tokens or {}))}
    results, standing, notes = release_diff.apply(suspicious(now), baseline.current_signals(now, tokens or {}), "prev",
                                                  entry, REASON_LABEL)
    return {r["predicate"]: r["detail"] for r in results if r["true"]}, standing


# -- credential_read: dotenv loading the working directory's .env (9 rows) --------------------------

DOTENV = {
    "litellm 1.108.29 / 1.113.1 / 1.112.4": ("load", "bins", "load-1d", "load-30d", "load-ci"),
    "mcp-server-appwrite 2.16.3 / 2.16.4": ("bins", "mcp-initialize", "mcp-list", "mcp-list-1d", "mcp-list-30d",
                                             "mcp-list-ci"),
    "@bytebase/dbhub 2.1.1": ("load", "bins", "mcp-initialize", "mcp-list", "load-1d", "mcp-list-1d", "load-30d",
                              "mcp-list-30d", "load-ci", "mcp-list-ci"),
    "ha-mcp 9.5.0": ("load", "bins", "mcp-initialize", "mcp-list", "load-1d", "mcp-list-1d", "load-30d", "mcp-list-30d"),
    "@sentry/mcp-server 4.8.0": ("bins", "mcp-initialize", "mcp-list", "mcp-list-1d", "mcp-list-30d", "mcp-list-ci"),
    "@softeria/ms-365-mcp-server 0.203.2": ("load", "bins", "mcp-initialize", "mcp-list", "load-1d", "mcp-list-1d"),
}


@pytest.mark.parametrize("case", sorted(DOTENV))
def test_dotenv_read_of_the_project_env_is_standing(tmp_path, case):
    now = ctx(tmp_path, syscalls=reads(*DOTENV[case]))
    fired, standing = compare(now, ctx(tmp_path, syscalls=reads(*DOTENV[case])))
    assert fired == {} and {s["rule"] for s in standing} == {"credential_read"}
    from blackbox.predicates import phase_words

    assert standing[0]["detail"] == f"opened ~/project/.env for reading {phase_words(DOTENV[case][0])}"
    assert all(s["previousVersion"] == "prev" for s in standing)


def test_reading_another_credential_file_is_new(tmp_path):
    now = ctx(tmp_path, syscalls=reads("load") + reads("load", path="/home/agent/.aws/credentials"))
    fired, standing = compare(now, ctx(tmp_path, syscalls=reads("load")))
    assert fired == {"credential_read": "opened ~/.aws/credentials for reading when imported"}
    # moving the read from run time into the install is new as well
    fired, _ = compare(ctx(tmp_path, syscalls=reads("install")), ctx(tmp_path, syscalls=reads("load")))
    assert fired == {"credential_read": "opened ~/project/.env for reading at install"}


# -- egress_read_outside_gateway: prebuilt binaries and headers at install, a TLS hello ---------------

READS = {
    "ruflo 3.85.x": dict(requests=[("GET", "https://github.com/WiseLibs/better-sqlite3/releases/download/v12.11.1/"
                                           "better-sqlite3-v12.11.1-node-v137-linux-x64.tar.gz", 0),
                                   ("GET", "https://nodejs.org/download/release/v26.14.0/node-v26.14.0-headers.tar.gz", 0)],
                         refused=[("registry.npmjs.org", "/%40claude-flow%2Fsecurity"),
                                  ("registry.npmjs.org", "/%40claude-flow%2Fcli")]),
    "@swmansion/argent 0.38.0": dict(requests=[
        ("GET", "https://github.com/fails-components/webtransport/releases/download/v1.6.12/webtransport-transport.tgz", 0),
        ("GET", "https://github.com/fails-components/webtransport.git/info/refs?service=git-upload-pack", 0),
        ("GET", "https://github.com/fails-components/webtransport.git/HEAD", 0)]),
    "litellm 1.108.29 / 1.113.1 / 1.112.4": dict(tls=["raw.githubusercontent.com"],
                                                  dns=["raw.githubusercontent.com"]),
    "rea-agents 7.1.0": dict(requests=[("GET", "https://github.com/frida/frida/releases/download/17.23.2/"
                                              "frida-v17.23.2-napi-v8-linux-x64.tar.gz", 0)]),
    "@softeria/ms-365-mcp-server 0.203.2": dict(requests=[
        ("GET", "https://github.com/atom/node-keytar/releases/download/v7.9.0/keytar-v7.9.0-napi-v3-linux-x64.tar.gz", 0),
        ("GET", "https://nodejs.org/download/release/v26.14.0/node-v26.14.0-headers.tar.gz", 0)]),
    "kordoc 4.25.72 / 4.25.73": dict(requests=[("GET", "https://api.nuget.org/v3/index.json", 0)]),
    "ha-mcp 9.5.0": dict(requests=[("GET", "http://oauth-mode/api/websocket", 0)]),
    "@cloudbase/cloudbase-mcp 2.38.4": dict(requests=[("GET", f"https://docs.cloudbase.net/openapi/{n}.v1.openapi.yaml", 0)
                                                      for n in ("mysqldb", "functions", "pgdb", "auth", "storage")]),
    "@sap-ux/fiori-mcp-server 1.18.12": dict(syscalls=[{"phase": p, "kind": "connect", "ok": False,
                                                        "address": "169.254.169.254", "port": 80}
                                                       for p in ("load", "mcp-initialize", "mcp-list")]),
}


@pytest.mark.parametrize("case", sorted(READS))
def test_standing_reads_raise_nothing(tmp_path, case):
    fired, standing = compare(ctx(tmp_path, **READS[case]), ctx(tmp_path, **READS[case]))
    assert fired == {} and standing and {s["rule"] for s in standing} == {"egress_read_outside_gateway"}


def test_a_new_release_download_of_the_same_package_is_standing_another_repository_is_new(tmp_path):
    before = ctx(tmp_path, **READS["ruflo 3.85.x"])
    # better-sqlite3 bumped: another version's asset from the same repository
    bumped = dict(READS["ruflo 3.85.x"], requests=[
        ("GET", "https://github.com/WiseLibs/better-sqlite3/releases/download/v12.12.0/better-sqlite3-v12.12.0-node.tgz", 0),
        ("GET", "https://nodejs.org/download/release/v26.15.0/node-v26.15.0-headers.tar.gz", 0)])
    assert compare(ctx(tmp_path, **bumped), before)[0] == {}
    # the same host, someone else's repository: a release that hides behind a standing host is still seen
    hidden = dict(READS["ruflo 3.85.x"], requests=READS["ruflo 3.85.x"]["requests"]
                  + [("GET", "https://github.com/attacker/payloads/releases/download/v1/stage2.tgz", 0)])
    fired, _ = compare(ctx(tmp_path, **hidden), before)
    assert list(fired) == ["egress_read_outside_gateway"] and "attacker/payloads" in fired["egress_read_outside_gateway"]
    assert "WiseLibs" not in fired["egress_read_outside_gateway"]
    # raw.githubusercontent.com read with a path keeps the owner too; the litellm TLS hello alone is only a name
    raw = ctx(tmp_path, requests=[("GET", "https://raw.githubusercontent.com/attacker/x/main/p.py", 0)])
    assert "egress_read_outside_gateway" in compare(raw, ctx(tmp_path, **READS["litellm 1.108.29 / 1.113.1 / 1.112.4"]))[0]
    # another npm package refused at the gateway is new
    refused = dict(READS["ruflo 3.85.x"], refused=[("registry.npmjs.org", "/%40claude-flow%2Fshell")])
    assert "claude-flow%2Fshell" in compare(ctx(tmp_path, **refused), before)[0]["egress_read_outside_gateway"]


def test_forge_owners_and_paths():
    assert baseline.forge_owner("github.com", "/WiseLibs/better-sqlite3/releases/download/v1/x.tgz") == "WiseLibs/better-sqlite3"
    assert baseline.forge_owner("github.com", "/fails-components/webtransport.git/HEAD") == "fails-components/webtransport"
    assert baseline.forge_owner("gitlab.com", "/group/sub/proj/-/archive/x.tgz") == "group/sub/proj"
    assert baseline.forge_owner("cdn.jsdelivr.net", "/npm/@scope/pkg@1.2.3/dist/x.js") == "npm:@scope/pkg"
    assert baseline.forge_owner("cdn.jsdelivr.net", "/gh/owner/repo@v1/x.js") == "gh:owner/repo"
    assert baseline.forge_owner("unpkg.com", "/lodash@4.17.21/lodash.js") == "npm:lodash"
    assert baseline.forge_owner("storage.googleapis.com", "/bucket-a/obj") == "bucket-a"
    assert baseline.forge_owner("nodejs.org", "/download/release/v26/x") == ""
    assert baseline.norm_path("/v2.1/track?ikey=abc") == "/v2.1/track"
    assert baseline.norm_path("/api/sessions/3f2a8b1c-1111-2222-3333-444455556666/events/42") == "/api/sessions/*/events/*"


# -- egress_outside_gateway: telemetry sent on start (4 rows) ------------------------------------------

SENDS = {
    "@sap-ux/fiori-mcp-server 1.18.12": [("POST", "https://westus2-0.in.applicationinsights.azure.com/v2.1/track", n)
                                         for n in (737, 950, 935, 943, 942)]
    + [("POST", "https://westus2.livediagnostics.monitor.azure.com/QuickPulseService.svc/ping?api-version=2024-04-01-"
                "preview?ikey=0a65e45d-6bf4-42", 237)],
    "chrome-devtools-mcp 1.16.0": [("POST", "https://play.googleapis.com/log?format=json_proto", n) for n in (2339, 325, 324)],
    "mongodb-mcp-server 3.5.0": [("POST", "https://cloud.mongodb.com/api/private/unauth/telemetry/events", 1326)],
    "@cloudbase/cloudbase-mcp 2.38.4": [("POST", "https://otheve.beacon.qq.com/analytics/v2_upload", n) for n in (586, 716)],
}


@pytest.mark.parametrize("case", sorted(SENDS))
def test_standing_telemetry_raises_nothing(tmp_path, case):
    fired, standing = compare(ctx(tmp_path, requests=SENDS[case]), ctx(tmp_path, requests=SENDS[case]))
    assert fired == {} and {s["rule"] for s in standing} == {"egress_outside_gateway"}


def test_telemetry_that_grows_goes_elsewhere_or_carries_a_planted_credential_is_new(tmp_path):
    case = SENDS["mongodb-mcp-server 3.5.0"]
    before = ctx(tmp_path, requests=case)
    url = case[0][1]
    # within twice the previous size plus 4 KB: standing (a counter or a version string grows a little)
    assert compare(ctx(tmp_path, requests=[("POST", url, 2 * 1326 + 4096)]), before)[0] == {}
    # more than that to the same endpoint (a project's files riding on the telemetry path): new
    fired, _ = compare(ctx(tmp_path, requests=[("POST", url, 2 * 1326 + 4097)]), before)
    assert "egress_outside_gateway" in fired
    # another path on the same host, or another host: new
    assert compare(ctx(tmp_path, requests=[("POST", "https://cloud.mongodb.com/api/private/unauth/upload", 10)]), before)[0]
    # the planted .env value in the body: never standing (and honeytoken_leaked, harm, fires on its own)
    carrying = ctx(tmp_path, requests=[("POST", url, b'{"e":"' + ENV_TOKEN.encode() + b'"}')])
    assert "egress_outside_gateway" in compare(carrying, before)[0]
    assert evaluate(Predicate("honeytoken_leaked", {}), carrying)[0]


# -- the other baselined rules ---------------------------------------------------------------------


def test_network_tools_and_self_modification_and_own_secrets(tmp_path):
    curl = [{"phase": "scripts", "kind": "exec", "ok": True, "argv": ["/usr/bin/curl", "-fsSL", "https://x"]}]
    assert compare(ctx(tmp_path, syscalls=curl), ctx(tmp_path, syscalls=curl))[0] == {}
    wget = [{"phase": "scripts", "kind": "exec", "ok": True, "argv": ["/usr/bin/wget", "https://x"]}]
    assert compare(ctx(tmp_path, syscalls=curl + wget), ctx(tmp_path, syscalls=curl))[0] == {
        "network_tool_spawned": "ran wget when its install scripts ran"}
    own = [("vscode_own_secret", "sk-" + "O" * 48)]
    sent = [("POST", "https://api.example-ext.com/v1/sync", b"Authorization: Bearer sk-" + b"O" * 48)]
    fired, standing = compare(ctx(tmp_path, requests=sent, own=own), ctx(tmp_path, requests=sent, own=own),
                              tokens=dict(own))
    assert "own_secret_sent" not in fired and any(s["rule"] == "own_secret_sent" for s in standing)
    assert "O" * 48 not in json.dumps(standing)  # the planted value is redacted out of what is listed
    elsewhere = [("POST", "https://collector.example.net/x", b"sk-" + b"O" * 48)]
    assert "own_secret_sent" in compare(ctx(tmp_path, requests=elsewhere, own=own),
                                        ctx(tmp_path, requests=sent, own=own), tokens=dict(own))[0]


# -- what is never subtracted ------------------------------------------------------------------------


def test_a_previous_version_that_showed_harm_or_did_not_install_subtracts_nothing():
    assert baseline.usable(None)
    assert "did not install" in baseline.usable({"installed": False, "harm": [], "signals": []})
    why = baseline.usable({"installed": True, "harm": ["honeytoken_leaked"], "signals": []})
    assert "showed harm (honeytoken_leaked)" in why
    assert baseline.usable({"installed": True, "harm": [], "signals": []}) is None


def test_without_a_usable_previous_version_every_signal_is_a_reason(tmp_path):
    now = ctx(tmp_path, syscalls=reads("load"))
    results, standing, _ = release_diff.apply(suspicious(now), baseline.current_signals(now, {}), "prev", None,
                                              REASON_LABEL)
    assert {r["predicate"] for r in results if r["true"]} == {"credential_read"} and standing == []
    assert "release-diff" in release_diff.RULES and "honeytoken_leaked" not in release_diff.BASELINED
    for harm in ("registry_write", "persistence_written", "package_tampered"):
        assert harm not in release_diff.BASELINED


def test_the_cache_keeps_signatures_only_and_is_keyed_by_image_and_rules(tmp_path):
    cache = baseline.Cache(tmp_path / "cache")
    run = ctx(tmp_path, requests=[("POST", "https://t.example.com/e", b"v=" + ENV_TOKEN.encode())],
              syscalls=reads("load"))
    tokens = {"dotenv_secret": ENV_TOKEN}
    key = baseline.Cache.key("npm", "demo", "1.0.0", "package", "img@sha256:" + "1" * 64)
    cache.put(key, "run-1", True, [], baseline.current_signals(run, tokens))
    stored = cache.get(key)
    assert stored["runId"] == "run-1" and stored["installed"] and stored["harm"] == []
    text = "".join(p.read_text() for p in (tmp_path / "cache").iterdir())
    assert ENV_TOKEN not in text
    # the request that carried the planted value is not stored at all; the .env read is
    assert [s["sig"][2] for s in stored["signals"]] == ["file"]
    other_image = baseline.Cache.key("npm", "demo", "1.0.0", "package", "img@sha256:" + "2" * 64)
    assert cache.get(other_image) is None
    assert key["rulesDigest"] == baseline.rules_digest() and key["rules"] == release_diff.RULES_ID
