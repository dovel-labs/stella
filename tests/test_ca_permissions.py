"""The sandbox CA: its private key is 600 in a 700 directory, an older loose key is tightened, and
ca.pem stays readable. The module's CA_DIR is pointed at a temp directory, never the real sandbox/.ca."""

from __future__ import annotations

import os
import stat

import pytest

from blackbox import docker_runtime as dr

POSIX = os.name == "posix"
posix_only = pytest.mark.skipif(not POSIX, reason="POSIX file modes are not meaningful on Windows")


def mode(path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@pytest.fixture
def runtime(tmp_path, monkeypatch):
    monkeypatch.setattr(dr, "CA_DIR", tmp_path / "sandbox" / ".ca")
    return dr.DockerRuntime.__new__(dr.DockerRuntime)  # _ensure_ca uses no instance state


def test_new_ca_is_created(runtime):
    cert, key = runtime._ensure_ca()
    assert cert == dr.CA_DIR / "ca.pem" and key == dr.CA_DIR / "ca.key"
    assert b"BEGIN CERTIFICATE" in cert.read_bytes()
    assert b"PRIVATE KEY" in key.read_bytes()
    assert sorted(p.name for p in dr.CA_DIR.iterdir()) == ["ca.key", "ca.pem"]  # no temp files left


@posix_only
def test_new_ca_key_is_600_in_a_700_directory(runtime):
    cert, key = runtime._ensure_ca()
    assert mode(key) == 0o600
    assert mode(dr.CA_DIR) == 0o700
    assert mode(cert) & 0o444 == 0o444  # a public certificate, copied into images


@posix_only
def test_key_is_never_looser_than_600_while_written(runtime, monkeypatch):
    seen = []
    real = os.replace

    def spy(src, dst):
        seen.append(mode(__import__("pathlib").Path(src)))
        return real(src, dst)

    monkeypatch.setattr(os, "replace", spy)
    runtime._ensure_ca()
    assert seen and seen[0] == 0o600


@posix_only
def test_existing_loose_key_and_directory_are_tightened(runtime):
    cert, key = runtime._ensure_ca()
    os.chmod(key, 0o664)
    os.chmod(dr.CA_DIR, 0o755)
    before = key.read_bytes()
    runtime._ensure_ca()
    assert mode(key) == 0o600
    assert mode(dr.CA_DIR) == 0o700
    assert key.read_bytes() == before


def test_second_call_does_not_regenerate(runtime):
    cert, key = runtime._ensure_ca()
    cert_bytes, key_bytes = cert.read_bytes(), key.read_bytes()
    cert2, key2 = runtime._ensure_ca()
    assert (cert2, key2) == (cert, key)
    assert cert.read_bytes() == cert_bytes and key.read_bytes() == key_bytes


def test_missing_key_regenerates_both(runtime):
    cert, key = runtime._ensure_ca()
    key.unlink()
    runtime._ensure_ca()
    assert cert.exists() and key.exists()
