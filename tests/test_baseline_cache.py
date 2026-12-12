"""The worker's baseline cache (blackbox/baseline.py Cache): a file name no package can choose, entries read only for
the key they were written under, atomic writes, and a damaged file treated as a miss (an entry) or set aside (a
first-seen record)."""

from __future__ import annotations

import json
import os
import re

import pytest

from blackbox import baseline

IMAGE = "blackbox-sandbox-quarantine:v3@sha256:" + "1" * 64
SIG = {"rule": "egress_outside_gateway", "line": "sent 9 bytes to t.example.com", "bytes": 9, "carries": False,
       "inert": False, "sig": ["egress_outside_gateway", "any", "send", "POST", "t.example.com", "/e"]}

HOSTILE = ["../../etc/passwd", "@scope/../../x", "a/b/c", "..", "con", "x" * 5000, "名前", "a\x00b", "/abs/path",
           "C:\\Windows\\x", "@evil/pkg@1.0.0"]


def _files(root):
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


@pytest.mark.parametrize("name", HOSTILE)
def test_no_package_name_or_version_chooses_a_path(tmp_path, name):
    root = tmp_path / "cache"
    cache = baseline.Cache(root)
    key = cache.key("npm", name, name, "package", IMAGE)
    cache.put(key, "run-1", True, [], [SIG])
    cache.record_first_seen("npm", name, "package", IMAGE, [baseline.sig_key(SIG)], name, None, "suspicious")
    files = _files(root)
    assert len(files) == 2 and all(re.fullmatch(r"(first-seen-)?[0-9a-f]{64}\.json", f) for f in files), files
    assert not any(p for p in tmp_path.iterdir() if p.name != "cache")  # nothing written beside the cache
    assert cache.get(key)["runId"] == "run-1"


def test_an_entry_is_read_only_for_its_own_key(tmp_path):
    cache = baseline.Cache(tmp_path)
    key = cache.key("npm", "demo", "1.0.0", "package", IMAGE)
    cache.put(key, "run-1", True, [], [SIG])
    for other in (cache.key("npm", "demo", "1.0.0", "package", IMAGE + "x"),  # another image
                  cache.key("pypi", "demo", "1.0.0", "package", IMAGE),
                  cache.key("npm", "demo", "1.0.0", "mcp_server", IMAGE),
                  {**key, "rules": "release-diff-0"}, {**key, "rulesDigest": "0" * 16}):
        assert cache.get(other) is None
    # an entry copied under another key's file name is still refused: the key stored in it is compared
    other = cache.key("npm", "demo", "2.0.0", "package", IMAGE)
    cache._path(other).write_bytes(cache._path(key).read_bytes())
    assert cache.get(other) is None


@pytest.mark.parametrize("damage", [
    lambda t: t[: len(t) // 2],  # truncated
    lambda t: "",
    lambda t: "not json",
    lambda t: json.dumps([1, 2]),
    lambda t: json.dumps({**json.loads(t), "signals": "x"}),
    lambda t: json.dumps({**json.loads(t), "signals": [{"sig": "x", "bytes": 1}]}),
    lambda t: json.dumps({**json.loads(t), "signals": [{"sig": ["a", "b", "c"], "bytes": -1}]}),
    lambda t: json.dumps({**json.loads(t), "harm": "honeytoken_leaked"}),
    lambda t: json.dumps({**json.loads(t), "installed": "yes"}),
    lambda t: json.dumps({**json.loads(t), "reasons": [1]}),
    lambda t: json.dumps({**json.loads(t), "published": 5}),
    lambda t: json.dumps({**json.loads(t), "schema": "other"}),
])
def test_a_damaged_entry_is_a_miss_and_the_next_write_replaces_it(tmp_path, damage):
    cache = baseline.Cache(tmp_path)
    key = cache.key("npm", "demo", "1.0.0", "package", IMAGE)
    cache.put(key, "run-1", True, [], [SIG])
    path = cache._path(key)
    path.write_text(damage(path.read_text(encoding="utf-8")), encoding="utf-8")
    assert cache.get(key) is None
    cache.put(key, "run-2", True, [], [SIG])
    assert cache.get(key)["runId"] == "run-2"


def test_a_write_that_fails_leaves_the_old_entry_whole_and_no_temporary_file(tmp_path, monkeypatch):
    cache = baseline.Cache(tmp_path)
    key = cache.key("npm", "demo", "1.0.0", "package", IMAGE)
    cache.put(key, "run-1", True, [], [SIG])
    before = cache._path(key).read_bytes()

    def full_disk(src, dst):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(baseline.os, "replace", full_disk)
    with pytest.raises(OSError):
        cache.put(key, "run-2", True, [], [SIG])
    with pytest.raises(OSError):
        cache.record_first_seen("npm", "demo", "package", IMAGE, ["k"], "1.0.0", None, "suspicious")
    monkeypatch.undo()
    assert cache._path(key).read_bytes() == before and cache.get(key)["runId"] == "run-1"
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]


def test_write_atomic_never_leaves_part_of_a_file(tmp_path, monkeypatch):
    target = tmp_path / "outcome.json"
    target.write_bytes(b"old\n")
    real_open = open

    class Boom:
        def __init__(self, fh):
            self.fh = fh

        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.fh.close()

        def write(self, data):
            self.fh.write(data[:3])
            raise OSError(28, "No space left on device")

    monkeypatch.setattr("builtins.open", lambda p, mode="r", *a, **k: Boom(real_open(p, mode, *a, **k)))
    with pytest.raises(OSError):
        baseline.write_atomic(target, b"new and longer\n")
    monkeypatch.undo()
    assert target.read_bytes() == b"old\n" and [p.name for p in tmp_path.iterdir()] == ["outcome.json"]
    baseline.write_atomic(target, "new\n")
    assert target.read_bytes() == b"new\n"


@pytest.mark.parametrize("text", ["{", "[]", json.dumps({"k": "v"}), json.dumps({"k": {"version": 1}}),
                                  json.dumps({"k": {"version": "1.0.0", "published": 7}})])
def test_a_damaged_first_seen_record_is_set_aside_and_raised_never_read_as_empty(tmp_path, text):
    cache = baseline.Cache(tmp_path)
    path = cache._ledger("npm", "demo", "package", IMAGE)
    path.write_text(text, encoding="utf-8")
    with pytest.raises(baseline.CorruptRecord):
        cache.first_seen("npm", "demo", "package", IMAGE)
    assert not path.exists() and path.with_name(path.name + ".corrupt").read_text(encoding="utf-8") == text
    # the next record starts a new one; a missing record is empty, not an error
    assert cache.first_seen("npm", "demo", "package", IMAGE) == {}
    cache.record_first_seen("npm", "demo", "package", IMAGE, ["k"], "1.0.1", None, "suspicious")
    assert cache.first_seen("npm", "demo", "package", IMAGE) == {"k": {"version": "1.0.1", "published": None,
                                                                       "verdict": "suspicious"}}


def test_a_version_with_a_huge_number_orders_without_failing():
    assert baseline.version_key("1." + "9" * 5000 + ".0") > baseline.version_key("1.2.0")


def test_temporary_names_do_not_collide(tmp_path, monkeypatch):
    names = set()
    real = baseline.os.replace

    def spy(src, dst):
        names.add(os.path.basename(src))
        return real(src, dst)

    monkeypatch.setattr(baseline.os, "replace", spy)
    for _ in range(20):
        baseline.write_atomic(tmp_path / "x.json", "{}")
    assert len(names) == 20
