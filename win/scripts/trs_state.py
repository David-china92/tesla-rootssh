#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""记录「已经启用过哪些补丁/模块」，供车机重启后一键恢复使用。

车机重启后 bind-mount / xpin / 标志文件全丢，但 /home 会保留（fixip.sh 就在这）。
所以状态文件放 /home/tesla/.trs_state.json，重启后还能读回来照单重放。

结构：
  {"mcu": 1, "webcam_full": 1, "live": 1, "noflash": 1,
   "groups": ["vent","fsd"], "noelon": 0, "sr": 2, "eap": 1}
"""
import os
import sys
import json
import base64
from functools import wraps
from pathlib import Path
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mcu_mod  # noqa: E402

STATE = "/home/tesla/.trs_state.json"


def _ssh_ok(cmd, timeout=40):
    return mcu_mod.ssh_ok(cmd, timeout)


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("JSON 中存在重复字段")
        obj[key] = value
    return obj


def _get_strict():
    """区分「文件不存在」（返回 {}）与「SSH 失败/JSON 损坏」（返回 None），避免瞬时断连清空整份状态。"""
    ok, o, _ = _ssh_ok(
        "if [ -f %s ]; then cat %s; else echo __TRS_MISSING__; fi" % (STATE, STATE)
    )
    if not ok:
        return None
    s = (o or "").strip()
    if s == "__TRS_MISSING__":
        return {}
    if not s:
        return None
    try:
        d = json.loads(s, object_pairs_hook=_unique_object)
        if not isinstance(d, dict):
            return None
        groups = d.get("groups", [])
        if (not isinstance(groups, list)
                or not all(isinstance(g, str) and g and g == g.strip() for g in groups)
                or len(set(groups)) != len(groups)):
            return None
        side = d.get("sr", 0)
        if type(side) is not int or side not in (0, 2, 3):
            return None
        for name in ("mcu", "webcam_full", "live", "noflash", "noelon", "eap"):
            flag = d.get(name, 0)
            if type(flag) not in (int, bool) or flag not in (0, 1):
                return None
        return d
    except Exception:
        return None


def get(strict=False):
    d = _get_strict()
    return d if strict or isinstance(d, dict) else {}


_guard = threading.Lock()


def _single_writer(fn):
    """同一用户的本地进程互斥。无法取得锁时拒绝覆盖旧记录。"""
    @wraps(fn)
    def guarded(*args, **kwargs):
        with _guard:
            try:
                base = Path(os.environ.get("APPDATA") or Path.home()) if os.name == "nt" else (
                    Path.home() / "Library" / "Application Support")
                folder = base / "TeslaRootSSH"
                folder.mkdir(mode=0o700, parents=True, exist_ok=True)
                with (folder / "state.lock").open("a+b") as lock:
                    if os.name == "nt":
                        import msvcrt
                        lock.seek(0)
                        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return fn(*args, **kwargs)
            except OSError:
                return False
    return guarded


def put(d):
    s = json.dumps(d, ensure_ascii=False, separators=(",", ":"))
    b = base64.b64encode(s.encode("utf-8")).decode("ascii")
    tmp = STATE + ".tmp"
    ok, o, e = _ssh_ok(
        "mkdir -p /home/tesla && printf '%%s' '%s' | base64 -d > %s && mv -f %s %s && echo ok"
        % (b, tmp, tmp, STATE),
        timeout=30,
    )
    return ok and "ok" in (o or "")


@_single_writer
def set_flag(name, on):
    d = _get_strict()
    if d is None:
        return False
    if on:
        d[name] = 1
    else:
        d.pop(name, None)
    return put(d)


@_single_writer
def group(gid, on):
    d = _get_strict()
    if d is None:
        return False
    g = d.get("groups") or []
    if not isinstance(g, list):
        g = []
    if on and gid not in g:
        g.append(gid)
    if not on and gid in g:
        g = [x for x in g if x != gid]
    d["groups"] = g
    return put(d)


@_single_writer
def set_sr(side):
    d = _get_strict()
    if d is None:
        return False
    if side:
        d["sr"] = int(side)
    else:
        d.pop("sr", None)
    return put(d)


def summary():
    d = get()
    return {
        "mcu": bool(d.get("mcu")), "webcam_full": bool(d.get("webcam_full")),
        "live": bool(d.get("live")), "eap": bool(d.get("eap")),
        "noflash": bool(d.get("noflash")),
        "groups": d.get("groups") or [], "sr": int(d.get("sr") or 0),
    }
