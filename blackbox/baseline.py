"""The previous version's observed signals, for the release-diff rules (blackbox/release_diff.py).

A release's suspicious-only signals are split into new and standing by comparing signatures with the previous
version's, observed under the same sandbox image and the same rules. A signature keeps what tells two behaviours apart
and drops what changes from run to run:

| Rule | Signature |
|---|---|
| `credential_read` | phase class, the planted file's path |
| `egress_read_outside_gateway` | for a request: the host, plus the owner and repository (or bucket, package) on a host that serves anyone's content (FORGES); a TLS hello or DNS lookup: the name; a refused read at the gateway: host and path; a connect: address and port, phase class |
| `egress_outside_gateway` | method, host and path (query dropped, id-like segments as `*`); standing only while it sends at most twice the bytes the previous version sent there, plus 4 KB |
| `network_tool_spawned` | phase class, the tool's name |
| `package_self_modified` | phase class, new file or change, the file's place inside its own package (no version in it) |
| `own_secret_sent` | where it went: the host, or the program whose arguments held it |

The phase class is `install` (install, scripts, install-ci, scripts-ci), `run` (every later phase) or `any` for what the
capture sink and the gateway record, which carries no phase. A signal from an event that carries a planted credential
(other than the subject's own) is never standing, and a previous run in which a harm predicate fired subtracts nothing.

The worker keeps a cache of observed signatures (`Cache`): one JSON file per (ecosystem, name, version, kind, image,
rules) with the signatures only; planted values never reach it (every string is redacted with the run's tokens, and
signals that carried one are left out). Each detonation under the release-diff rules (deciding or in the shadow) stores
its own signatures there, so the next release's comparison is usually a cache read, not a second run.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from blackbox import release_diff

SCHEMA = "stella-baseline-v1"
INSTALL_PHASES = ("install", "scripts", "install-ci", "scripts-ci")
# hosts that serve anyone's content: a read keeps the leading path segments that name whose content it is
FORGES = {"github.com": 2, "raw.githubusercontent.com": 2, "codeload.github.com": 2, "gist.github.com": 2,
          "gist.githubusercontent.com": 2, "gitlab.com": 0, "codeberg.org": 2, "bitbucket.org": 2, "huggingface.co": 2,
          "cdn.jsdelivr.net": 0, "unpkg.com": 0, "s3.amazonaws.com": 1, "storage.googleapis.com": 1,
          "pastebin.com": 1, "objects.githubusercontent.com": -1, "release-assets.githubusercontent.com": -1}
SEND_GROWTH = 2
SEND_SLACK = 4096
_ID_SEGMENT = re.compile(r"\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[A-Za-z0-9_-]{20,}")


def phase_class(phase: str | None) -> str:
    if not phase:
        return "any"
    return "install" if phase in INSTALL_PHASES else "run"


def _segments(path: str) -> list[str]:
    return [s for s in path.split("?", 1)[0].split("#", 1)[0].split("/") if s]


def forge_owner(host: str, path: str) -> str:
    """Whose content a read on a host that serves anyone's names (owner/repo, a bucket, a package); "" elsewhere."""
    keep = FORGES.get(host)
    if keep is None:
        return ""
    segs = _segments(path)
    if keep == -1:  # opaque storage paths: the whole path, query dropped
        return "/".join(segs)
    if host == "gitlab.com":  # groups nest: everything before /-/
        return "/".join(segs[: segs.index("-")] if "-" in segs else segs[:2]).removesuffix(".git")
    if host in ("cdn.jsdelivr.net", "unpkg.com"):
        if host == "cdn.jsdelivr.net" and segs and segs[0] in ("gh", "npm"):
            kind, segs = segs[0], segs[1:]
        else:
            kind = "npm"
        n = 2 if (kind == "gh" or (segs and segs[0].startswith("@"))) else 1
        return kind + ":" + "/".join(s.split("@", 1)[0] if not s.startswith("@") else s for s in segs[:n])
    return "/".join(s.removesuffix(".git") for s in segs[:keep])


def norm_path(path: str) -> str:
    """A path that sends data, compared without its query and with id-like segments as `*`."""
    return "/" + "/".join("*" if _ID_SEGMENT.fullmatch(s) else s for s in _segments(path))


def signature(rule: str, item: dict[str, Any]) -> list[str]:
    """The normalised signature of one predicate item (blackbox/predicates.py SIGNAL_ITEMS)."""
    sig = item["sig"]
    cls = phase_class(item.get("phase"))
    kind = sig[0]
    if kind == "read":
        return [rule, cls, "read", sig[1], forge_owner(sig[1], sig[2])]
    if kind == "refused":
        return [rule, cls, "refused", sig[1], sig[2].split("?", 1)[0]]
    if kind == "send":
        return [rule, cls, "send", sig[1], sig[2], norm_path(sig[3])]
    return [rule, cls, *[str(x) for x in sig]]


def _carries_credential(ctx, event: dict[str, Any] | None) -> bool:
    if not event or not isinstance(event.get("payload"), (bytes, bytearray)):
        return False
    from blackbox.predicates import _carries

    for name, value in ctx.tokens.items():
        if name in ctx.own_tokens or not value:
            continue
        if _carries(value.encode("utf-8"), bytes(event["payload"]), ctx.decode_egress):
            return True
    return False


def _redact(text: str, tokens: dict[str, str]) -> str:
    for name, value in tokens.items():
        if value:
            text = text.replace(value, f"<honeytoken:{name}>")
    return text


def current_signals(ctx, tokens: dict[str, str]) -> list[dict[str, Any]]:
    """Every suspicious-only signal of this run as {"rule", "line", "sig", "bytes", "carries", "inert"}, planted values
    redacted. `carries`: the event carries a planted credential (never standing); `inert`: a new inert file in the
    release's own files (a note under the release-diff rules, whatever the previous version did)."""
    from blackbox.predicates import SIGNAL_ITEMS

    out = []
    for rule in release_diff.BASELINED:
        for item in SIGNAL_ITEMS[rule](ctx):
            out.append({"rule": rule, "line": _redact(item["line"], tokens),
                        "sig": [_redact(str(x), tokens) for x in signature(rule, item)],
                        "bytes": int(item.get("bytes") or 0), "carries": _carries_credential(ctx, item.get("event")),
                        "inert": bool(item.get("inert"))})
    return out


def stored_signals(signals: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What a cache entry keeps of a run's signals: signatures and bytes sent, nothing that carried a planted value."""
    seen: dict[str, dict[str, Any]] = {}
    for s in signals:
        if s["carries"]:
            continue
        key = json.dumps(s["sig"])
        if key not in seen or s["bytes"] > seen[key]["bytes"]:
            seen[key] = {"sig": s["sig"], "bytes": s["bytes"]}
    return [seen[k] for k in sorted(seen)]


def split(signals: list[dict[str, Any]], previous: list[dict[str, Any]]) -> tuple[list[dict], list[dict]]:
    """(new, standing) signals of this run against the previous version's stored signals."""
    before: dict[str, int] = {}
    for s in previous:
        key = json.dumps(s["sig"])
        before[key] = max(before.get(key, 0), int(s.get("bytes") or 0))
    new, standing = [], []
    for s in signals:
        key = json.dumps(s["sig"])
        same = key in before and not s["carries"]
        if same and s["sig"][2:3] == ["send"]:
            same = s["bytes"] <= SEND_GROWTH * before[key] + SEND_SLACK
        (standing if same else new).append(s)
    return new, standing


# The modules whose code decides what a run observes, signs and concludes: their digest is the worker's rules identifier
# (`conditions.rulesId`, sent on claim) and part of every cache key, so a worker with other rules never reuses a record.
RULES_MODULES = ("predicates.py", "baseline.py", "release_diff.py", "detonate.py", "mcp_launch.py", "mcp_driver.py",
                 "mcp_static.py", "package_static.py", "extension_static.py", "skill_static.py", "text_signals.py")


def rules_digest() -> str:
    """What the signatures, findings and not_run causes are made by: these modules' source, line endings normalised (a
    change to any of them makes earlier cache entries unusable and changes the rules identifier)."""
    digest = hashlib.sha256(release_diff.RULES_ID.encode())
    here = Path(__file__).resolve().parent
    for name in RULES_MODULES:
        digest.update(name.encode() + b"\0" + (here / name).read_bytes().replace(b"\r\n", b"\n"))
    return digest.hexdigest()[:16]


class CorruptRecord(ValueError):
    """A first-seen record that exists but cannot be read as one (truncated, malformed, the wrong shape)."""


def write_atomic(path: Path, data: str | bytes) -> None:
    """Write `data` to `path` through a temporary file in the same directory and a rename: a reader sees the old file
    or the whole new one, never part of one. A failed write (a full disk) leaves no temporary file behind."""
    path = Path(path)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{os.urandom(4).hex()}.tmp")
    try:
        with open(tmp, "wb") as fh:
            fh.write(data.encode("utf-8") if isinstance(data, str) else data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _strings(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(x, str) for x in value)


def _count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def entry_problem(entry: Any, key: dict[str, str]) -> str | None:
    """Why a stored entry cannot be used as the record for `key` (wrong schema or key, a field of the wrong type), or
    None. Everything the release-diff rules read from an entry is checked here, so a damaged file is a miss."""
    if not isinstance(entry, dict) or entry.get("schema") != SCHEMA or entry.get("key") != key:
        return "not an entry for this key"
    if not isinstance(entry.get("installed"), bool) or not _strings(entry.get("harm")):
        return "installed or harm malformed"
    signals = entry.get("signals")
    if not isinstance(signals, list) or not all(isinstance(s, dict) and _strings(s.get("sig")) and len(s["sig"]) >= 3
                                                and _count(s.get("bytes")) for s in signals):
        return "signals malformed"
    if not isinstance(entry.get("runId"), str) or not _strings(entry.get("reasons", [])):
        return "runId or reasons malformed"
    for field in ("verdict", "decidedBy", "published"):
        if entry.get(field) is not None and not isinstance(entry[field], str):
            return f"{field} malformed"
    if entry.get("mcp") is not None and not isinstance(entry["mcp"], dict):
        return "mcp malformed"
    return None


def first_seen_problem(data: Any) -> str | None:
    """Why a first-seen record is malformed, or None: {signature key: {"version", "published"?, "verdict"?}}."""
    if not isinstance(data, dict):
        return "not an object"
    for k, v in data.items():
        if not isinstance(v, dict) or not isinstance(v.get("version"), str):
            return "an item is malformed"
        if any(v.get(f) is not None and not isinstance(v[f], str) for f in ("published", "verdict")):
            return "an item is malformed"
    return None


class Cache:
    """The worker's store of observed signatures, one JSON file per entry under `root` (no secrets in it).

    A file's name is the SHA-256 of its whole key (ecosystem, name, version, kind, image, rules version, rules
    identifier), so nothing a package names (a `/`, `@`, `..`, a long string) reaches a path, and an entry is only ever
    read for the key it was written under (the key is stored in it and compared). Writes are atomic (write_atomic)."""

    def __init__(self, root: Path):
        self.root = Path(root)

    @staticmethod
    def key(ecosystem: str, name: str, version: str, kind: str, image: str) -> dict[str, str]:
        return {"ecosystem": ecosystem, "name": name, "version": version, "kind": kind, "image": image,
                "rules": release_diff.RULES_ID, "rulesDigest": rules_digest()}

    def _path(self, key: dict[str, str]) -> Path:
        return self.root / (hashlib.sha256(json.dumps(key, sort_keys=True).encode()).hexdigest() + ".json")

    def get(self, key: dict[str, str]) -> dict[str, Any] | None:
        """The entry for `key`, or None: missing, unreadable, truncated or malformed is a miss (and the next run of that
        release replaces it)."""
        try:
            entry = json.loads(self._path(key).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return None if entry_problem(entry, key) else entry

    def put(self, key: dict[str, str], run_id: str, installed: bool, harm: list[str], signals: list[dict[str, Any]],
            verdict: str | None = None, reasons: list[str] | None = None, decided_by: str | None = None,
            published: str | None = None, mcp: dict[str, Any] | None = None) -> dict[str, Any]:
        """One release's record: its signatures, and from its own verdict which of them raised review (`reasons`, the
        signature keys), the verdict, which rules decided it, and its publish time."""
        entry = {"schema": SCHEMA, "key": key, "runId": run_id, "installed": installed, "harm": harm,
                 "signals": stored_signals(signals), "stored": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                 "verdict": verdict, "reasons": sorted(set(reasons or [])), "decidedBy": decided_by,
                 "published": published, **({"mcp": mcp} if mcp else {})}
        self.root.mkdir(parents=True, exist_ok=True)
        write_atomic(self._path(key), json.dumps(entry, sort_keys=True, indent=1) + "\n")
        return entry

    def _ledger(self, ecosystem: str, name: str, kind: str, image: str) -> Path:
        key = {"ecosystem": ecosystem, "name": name, "kind": kind, "image": image, "rules": release_diff.RULES_ID,
               "rulesDigest": rules_digest()}
        return self.root / ("first-seen-" + hashlib.sha256(json.dumps(key, sort_keys=True).encode()).hexdigest() + ".json")

    def first_seen(self, ecosystem: str, name: str, kind: str, image: str) -> dict[str, dict[str, Any]]:
        """{signature key: {"version", "published", "verdict"}}: the release in which the worker saw each signature of
        this package appear as new (a reason, raising review). {} when there is no record yet.

        A record that exists but is damaged is not a miss: reading it as empty would let signatures the worker saw appear
        stand under the `approval` policy. It is moved aside (`.corrupt` beside it, kept) and CorruptRecord is raised, so
        this release is decided without the release-diff rules; the next one starts a new record, as after deleting the
        cache."""
        path = self._ledger(ecosystem, name, kind, image)
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return {}
        except OSError as exc:
            raise CorruptRecord("the first-seen record could not be read") from exc
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if first_seen_problem(data) is not None:
            try:
                os.replace(path, path.with_name(path.name + ".corrupt"))
            except OSError:
                pass
            raise CorruptRecord("the first-seen record is damaged")
        return data

    def record_first_seen(self, ecosystem: str, name: str, kind: str, image: str, keys: list[str], version: str,
                          published: str | None, verdict: str) -> None:
        if not keys:
            return
        try:
            data = self.first_seen(ecosystem, name, kind, image)
        except CorruptRecord:
            data = {}  # moved aside by first_seen; a new record starts here
        for k in keys:
            old = data.get(k)
            if old is None or (published and old.get("published") and published < old["published"]):
                data[k] = {"version": version, "published": published, "verdict": verdict}
        self.root.mkdir(parents=True, exist_ok=True)
        write_atomic(self._ledger(ecosystem, name, kind, image), json.dumps(data, sort_keys=True, indent=1) + "\n")


def sig_key(signal: dict[str, Any]) -> str:
    return json.dumps(signal["sig"])


def entry_from_run(key: dict[str, str], outcome: dict[str, Any]) -> dict[str, Any]:
    """A cache entry from a baseline run's outcome (not stored). Such a run is decided under the classic rules, so every
    suspicious-only signal it showed raised review: all of them are its reasons."""
    signals = outcome.get("baseline_signals") or []
    return {"schema": SCHEMA, "key": key, "runId": outcome.get("run_id", ""), "installed": bool(outcome.get("installed")),
            "harm": [r["predicate"] for r in outcome.get("harm_predicates") or [] if r.get("true")],
            "signals": signals, "verdict": outcome.get("verdict"), "reasons": [json.dumps(s["sig"]) for s in signals],
            "decidedBy": "classic", "published": outcome.get("published"),
            **({"mcp": outcome["mcp_digest"]} if outcome.get("mcp_digest") else {})}


def _time(text: str | None) -> datetime | None:
    if not isinstance(text, str):
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def version_key(version: str) -> tuple[int, ...]:
    """A release's numeric parts, for "older than the release under test" within its own line (1.10.0 > 1.9.1)."""
    # each part read from at most 18 digits: a registry's version string is not ours, and int() refuses over 4300
    return tuple(int(n[:18]) for n in re.findall(r"\d+", version.split("+", 1)[0].split("-", 1)[0])[:6])


def aged_candidates(history: list[dict[str, Any]] | None, version: str, age_days: int, ecosystem: str | None = None
                    ) -> tuple[list[dict[str, Any]], str | None, str | None]:
    """(candidates newest first, why none, the release's own publish time): final, still listed releases of a lower
    version published at least `age_days` before the release under test, the highest version first. The dependency-cooldown idea (a minimum release
    age) applied to behaviour: a release the ecosystem has lived with that long without it being pulled is the best
    anchor available without a person's decision."""
    if history is None:
        if ecosystem is not None and ecosystem not in ("npm", "pypi"):
            # not that the registry lacks them (Open VSX publishes one per version): Stella does not read them yet
            return [], f"Stella does not yet read publish times for {ecosystem} releases", None
        return [], "the registry metadata gives no publish times for this ecosystem", None
    own = next((h for h in history if h["version"] == version), None)
    published = _time(own["published"]) if own else None
    if published is None:
        return [], "the registry metadata gives no publish time for this release", None
    limit = published - timedelta(days=age_days)
    mine = version_key(version)
    out = []
    for h in history:
        t = _time(h.get("published"))
        if (h["version"] == version or not h.get("final") or not h.get("listed") or t is None or t > limit
                or version_key(h["version"]) >= mine):
            continue
        out.append({**h, "ageDays": int((published - t).total_seconds() // 86400)})
    # newest by version, not by date: a backport to an older line published last is not this release's predecessor
    out.sort(key=lambda h: (version_key(h["version"]), h["published"]), reverse=True)
    if not out:
        return [], f"no earlier final release still listed was published at least {age_days} days before this one", \
            own["published"]
    return out, None, own["published"]


def usable(entry: dict[str, Any] | None) -> str | None:
    """Why an entry cannot serve as the previous version's observations, or None when it can."""
    if entry is None:
        return "the previous version's observations were not available"
    if not entry.get("installed"):
        return "the previous version did not install in the sandbox"
    if entry.get("harm"):
        return ("the previous version's own run showed harm (" + ", ".join(entry["harm"]) + "), so nothing is treated "
                "as standing")
    return None
