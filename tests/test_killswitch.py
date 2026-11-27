"""Tests for gatekeep.killswitch (contracts-h1.md, Worker 3)."""
from pathlib import Path

import pytest

from gatekeep.killswitch import DEFAULT_FLAG_NAME, KillSwitch


def test_not_stopped_initially(tmp_path):
    ks = KillSwitch(tmp_path / "stop.flag")
    assert ks.is_stopped() is False


def test_request_stop_sets_stopped_and_creates_file(tmp_path):
    flag = tmp_path / "stop.flag"
    ks = KillSwitch(flag)
    ks.request_stop()
    assert ks.is_stopped() is True
    assert flag.exists()


def test_clear_removes_flag_and_resets(tmp_path):
    flag = tmp_path / "stop.flag"
    ks = KillSwitch(flag)
    ks.request_stop()
    assert ks.is_stopped() is True
    ks.clear()
    assert ks.is_stopped() is False
    assert not flag.exists()


def test_clear_when_no_flag_is_noop(tmp_path):
    ks = KillSwitch(tmp_path / "stop.flag")
    ks.clear()  # must not raise
    assert ks.is_stopped() is False


def test_flag_created_by_another_process_is_detected(tmp_path):
    # Kill switch must check the file on every call, not a cache:
    # a second process (here: the test itself) creating the file must
    # be visible to an already-constructed KillSwitch.
    flag = tmp_path / "stop.flag"
    ks = KillSwitch(flag)
    assert ks.is_stopped() is False
    flag.touch()
    assert ks.is_stopped() is True
    flag.unlink()
    assert ks.is_stopped() is False


def test_flag_deleted_externally_after_request_stop(tmp_path):
    # request_stop() also remembers the stop in-memory, so deleting the
    # file from outside does not silently un-stop this instance.
    flag = tmp_path / "stop.flag"
    ks = KillSwitch(flag)
    ks.request_stop()
    flag.unlink()
    assert ks.is_stopped() is True


def test_default_flag_path_is_cwd_dot_gatekeep_stop(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    ks = KillSwitch()
    assert ks.flag_path == Path(tmp_path) / DEFAULT_FLAG_NAME
    assert DEFAULT_FLAG_NAME == ".gatekeep-stop"
    assert ks.is_stopped() is False
    ks.request_stop()
    assert (tmp_path / ".gatekeep-stop").exists()
    ks.clear()
    assert not (tmp_path / ".gatekeep-stop").exists()


def test_request_stop_idempotent(tmp_path):
    ks = KillSwitch(tmp_path / "stop.flag")
    ks.request_stop()
    ks.request_stop()
    assert ks.is_stopped() is True


def test_accepts_string_path(tmp_path):
    ks = KillSwitch(str(tmp_path / "stop.flag"))
    ks.request_stop()
    assert ks.is_stopped() is True
