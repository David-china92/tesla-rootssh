#!/usr/bin/env python3
"""车机库补丁组引擎（Tesla INFOZ 2026.26.200.11）。

vent / theater / drivemodes / otahide / summon / fsd 六组共用 /var/car-menu 下同一份
副本 + bind-mount 覆盖 /usr 原件，所以不能各自独占文件：本引擎每组只改自己那
几处字节（绝对目标值），启用 / 回退互不影响，也不动 /usr 原件。

noelon 是另一类：17 个后台服务换成 sleep 桩 + odin 三个网络脚本改名（非二进制）。

子命令：
  --list                 组清单（id / title / desc / kind）
  --status [--id ID]     查状态（不给 --id 就一次查全部）
  --apply  --id ID       启用一组
  --revert --id ID       回滚一组
"""
import os
import sys
import json
import argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mcu_mod  # noqa: E402  复用同一套 SSH 隧道
from tesla_groups import GROUPS, BY_ID, FILES, XPIN  # noqa: E402

# ---------------------------------------------------------------- no-elon 常量
NOELON_SVCS = [
    "hermes-teleforce", "service-shell", "screenshare", "hermes-grablogs",
    "hermes-eventlogs", "hermes-historylogs", "hermes-livestream",
    "hermes-dynamic-triggers", "data-upload-manager", "canlogs",
    "urgent-canlogs", "gtw-logger", "drmlognotify", "paniclognotify",
    "crashlognotify", "shell-history-monitor", "bwlogger",
]
NE_STUB = "/var/lib/mcu-root-utils/no_elon/disabled.run"
NE_MARK = "#__no_elon_stub__"
ODIN_W = "/var/car-menu/odin"
ODIN_FILES = [
    ("/opt/odin/odin_bundle/odin_bundle/networks/Common/lib/ICE_INFO_EXECUTE-SCRIPT.py",
     "ICE_INFO_EXECUTE-SCRIPT.py", "inputScript.value", "inputScriptX.value"),
    ("/opt/odin/odin_bundle/odin_bundle/networks/Common/lib/ICE_INFO_SV-COMMAND.py",
     "ICE_INFO_SV-COMMAND.py", "inputAction.value", "inputActionX.value"),
    ("/opt/odin/odin_bundle/odin_bundle/networks/Gen3/lib/CID_EXEC.py",
     "CID_EXEC.py", "path.value", "pathX.value"),
]

ALL_IDS = [g["id"] for g in GROUPS] + ["noelon"]
TITLES = dict([(g["id"], g["title"]) for g in GROUPS])
TITLES["noelon"] = "禁用后台服务 / 封堵远程执行面"
DESCS = dict([(g["id"], g["desc"]) for g in GROUPS])
DESCS["noelon"] = ("把 17 个后台 / 日志 / 直播服务的 run 换成 sleep 桩，"
                   "并改写 odin 三个网络脚本的参数名，让远程执行链失效。")
KINDS = dict([(g["id"], "lib") for g in GROUPS])
KINDS["noelon"] = "noelon"


def emit(o):
    print(json.dumps(o, ensure_ascii=False))


def _note_group(gid, on):
    """记录已启用的组，供车机重启后 restore.py 一键重放（失败不挡主流程）。"""
    try:
        import trs_state
        trs_state.group(gid, on)
    except Exception:
        pass


def tunnel_up():
    return mcu_mod.tunnel_up()


def ssh_ok(cmd, timeout=90):
    return mcu_mod.ssh_ok(cmd, timeout)


def _hexdd(copy_path, off, hexs):
    esc = "".join("\\x" + hexs[i:i + 2] for i in range(0, len(hexs), 2))
    return "printf '%s' | dd of=%s bs=1 seek=%d conv=notrunc 2>/dev/null" % (esc, copy_path, off)


# ---------------------------------------------------------------- 换构建的符号重定位

LAYOUT = "/var/car-menu/layout.json"   # 车机上缓存：{gid: {"sz": {...}, "n": int, "map": {key: {"off","old"}}}}
_LAYOUT = None                         # 本进程缓存


def _load_layout():
    ok, o, _ = ssh_ok("cat %s 2>/dev/null" % LAYOUT, timeout=30)
    s = (o or "").strip()
    if not ok or not s:
        return {}
    try:
        v = json.loads(s)
        return v if isinstance(v, dict) else {}
    except Exception:
        return {}


def _layout():
    global _LAYOUT
    if _LAYOUT is None:
        _LAYOUT = _load_layout()
    return _LAYOUT


def _save_layout(lay):
    global _LAYOUT
    ok, o, e = ssh_ok("mkdir -p %s && printf '%%s' %s > %s && echo ok"
                      % (os.path.dirname(LAYOUT), _q(json.dumps(lay, ensure_ascii=False)), LAYOUT),
                      timeout=30)
    _LAYOUT = lay if ok else None
    return ok


def _pkey(p):
    return "%s|%d|%s" % (p["var"], p["off"], p["old"].lower())


def _hit_poisoned(p, hit):
    """layout.json 里记的旧字节是否等于目标字节（说明是从已打补丁的副本上读的）。"""
    old = (hit.get("old") or "").lower()
    target = (hit.get("new") or p.get("new") or "").lower()
    return (not old) or old == target


def _layout_poisoned(gid, entry):
    """本组缓存是否有 old == 目标 new 的条目（被其它组先打补丁时可能毒化）。"""
    m = (entry or {}).get("map") or {}
    for p in BY_ID[gid]["patches"]:
        hit = m.get(_pkey(p))
        if hit and _hit_poisoned(p, hit):
            return True
    return False


def _entry_shared(a, b):
    """两条补丁是否指向同一处、同一目标字节（跨组共用，可幂等叠加）。"""
    if a["var"] != b["var"]:
        return False
    an, bn = (a.get("new") or "").lower(), (b.get("new") or "").lower()
    if an != bn:
        return False
    if a.get("sym") and b.get("sym") and a["sym"] == b["sym"]:
        return True
    if int(a["off"]) != int(b["off"]):
        return False
    return (a.get("old") or "").lower() == (b.get("old") or "").lower()


def _entry_shared_with_other(gid, p):
    """本组条目是否与其它库补丁组共用（同位置、同目标字节）。"""
    for other in GROUPS:
        oid = other["id"]
        if oid == gid or KINDS.get(oid) != "lib":
            continue
        for q in _eff_patches(oid):
            if _entry_shared(p, q):
                return True
    return False


def _unique_entry_indices(gid, eff=None):
    """该组不与任何其它组共享的独有条目下标。"""
    eff = eff if eff is not None else _eff_patches(gid)
    return [i for i, q in enumerate(eff) if not _entry_shared_with_other(gid, q)]


def _is_pure_union(gid, eff=None):
    """本组当前生效条目是否全部与其它组共享（无独有条目）。"""
    eff = eff if eff is not None else _eff_patches(gid)
    return bool(eff) and not _unique_entry_indices(gid, eff)


def _enabled_groups_state():
    """读取 /home/tesla/.trs_state.json 里记录的已启用组（失败返回空集）。"""
    try:
        import trs_state
        st = trs_state.get()
    except Exception:
        return set()
    if not isinstance(st, dict):
        return set()
    g = st.get("groups")
    if isinstance(g, list):
        return set(x for x in g if isinstance(x, str))
    return set()


def _other_engaged(other_gid, d):
    """其它组是否有自己的独有条目处于已打补丁状态。"""
    eff = _eff_patches(other_gid)
    for i in _unique_entry_indices(other_gid, eff):
        q = eff[i]
        cur = (d.get("bt", {}).get("%s_%d" % (other_gid, i)) or "").lower()
        if cur == (q.get("new") or "").lower():
            return True
    return False


def _all_entries_new(gid, d):
    eff = _eff_patches(gid)
    if not eff:
        return False
    for i, q in enumerate(eff):
        cur = (d.get("bt", {}).get("%s_%d" % (gid, i)) or "").lower()
        if cur != (q.get("new") or "").lower():
            return False
    return True


def _other_uses_shared(other_gid, d, enabled_groups):
    """回滚本组某处共享字节时，其它组是否仍需要它。

    - 有独有条目的组：看独有条目是否已打（避免被第三组写入的共享字节误触发）；
    - 纯并集组（全部条目都与其它组共享）：磁盘字节无法证明是谁打的，
      必须 trs_state 记录该组已启用且其全部有效条目为 new。
    """
    eff = _eff_patches(other_gid)
    if not eff:
        return False
    if _unique_entry_indices(other_gid, eff):
        return _other_engaged(other_gid, d)
    return bool(enabled_groups) and other_gid in enabled_groups and _all_entries_new(other_gid, d)


def _known_old_for(gid, all_lay, var, off, target, want_len):
    """从其它组已知条目找回原厂 old 字节，防止把已打补丁的副本字节当成 old 落盘。"""
    target = (target or "").lower()
    for other in GROUPS:
        oid = other["id"]
        if oid == gid or KINDS.get(oid) != "lib":
            continue
        kmap = ((all_lay.get(oid) or {}).get("map") or {})
        for q in other["patches"]:
            hit = kmap.get(_pkey(q))
            if hit and _hit_poisoned(q, hit):
                hit = None
            qoff = int(hit["off"]) if hit else int(q["off"])
            qold = (hit.get("old") if hit else q.get("old")) or ""
            qnew = (hit.get("new") if hit and hit.get("new") else q.get("new")) or ""
            if q.get("var") != var or qoff != int(off):
                continue
            if qnew.lower() != target:
                continue
            qo = qold.lower()
            if len(qo) == want_len and qo != target:
                return qo
    return None


def _eff_patches(gid):
    """本组实际生效的补丁表：内置 tesla_groups + layout.json 里记的符号重定位结果。

    换构建（如 2026.26.200.11 fsd-cn）时，tesla_groups 的硬编码偏移/原字节对不上；
    带 `sym`（mangled 导出符号名）的条目按 .dynsym 重新定位过，这里用重定位后的偏移。
    """
    g = BY_ID[gid]
    m = ((_layout().get(gid) or {}).get("map") or {})
    out = []
    for p in g["patches"]:
        e = dict(p)
        hit = m.get(_pkey(p))
        if hit and not _hit_poisoned(p, hit):
            e["off"] = int(hit["off"])
            e["old"] = hit["old"]
            if hit.get("new"):
                # 入口式重定位（原条目是函数体内的指令补丁，换构建后改成「函数入口直接 ret」）
                e["new"] = hit["new"]
            e["reloc"] = True
        out.append(e)
    return out


def _file_sizes(vars_):
    cmd = "; ".join("printf '%%s %%s\\n' %s \"$(stat -c %%s %s 2>/dev/null)\"" % (v, FILES[v]["copy"])
                    for v in vars_)
    ok, o, _ = ssh_ok(cmd, timeout=30)
    out = {}
    for line in (o or "").splitlines():
        part = line.split()
        if len(part) == 2:
            out[part[0]] = part[1]
    return out


def _ensure_layout(gid, vars_, force=False):
    """内置偏移对不上时，按 `.dynsym` 重定位带 sym 的条目并把结果缓存到 layout.json。

    返回 (relocated_count, notes)。不动文件内容（只定位），真正的核对在 _probe 之后。
    force=True：忽略 layout.json 里的旧缓存重算（缓存过期，如固件又换回去了）。
    """
    g = BY_ID[gid]
    all_lay = dict(_layout())
    cur = all_lay.get(gid) or {}
    sizes = _file_sizes(vars_)
    if cur and cur.get("sz") == sizes and not force:
        return int(cur.get("n") or 0), []
    m = {}
    notes = []
    layc = {}
    for p in g["patches"]:
        sym = p.get("sym")
        if not sym:
            continue
        var = p["var"]
        copy = FILES[var]["copy"]
        if var not in layc:
            layc[var] = mcu_mod._elf_layout(copy)
        lay = layc[var]
        if lay is None:
            continue
        r, err = mcu_mod._sym_off(copy, lay, sym)
        if r is None:
            notes.append("%s: %s" % (sym, err))
            continue
        if r["off"] == p["off"]:
            continue
        entry_new = p.get("entry_new")
        if entry_new:
            # 函数体内的指令补丁（如 otahide 的 3 处状态表达式）在新构建上按原偏移找不到；
            # 但函数本身有导出符号 → 改到函数入口直接 ret（等价于「这个更新就永远不发生」）。
            # 上游 fsd-cn 实测（issue #8）就是用入口 c3909090，行为一致。
            # 内置偏移本来就能对上（本构建）时仍用内置的指令级补丁，别改行为。
            aoff = mcu_mod._rd(copy, p["off"], len(p["old"]) // 2)
            if aoff is not None and aoff.hex() in (p["old"].lower(), p["new"].lower()):
                continue
            n = len(entry_new) // 2
            old = (r["old"] or "")[:n * 2]
            if len(old) != n * 2:
                notes.append("%s: 入口字节不够长" % sym)
                continue
            if old.lower() == entry_new.lower():
                rec = _known_old_for(gid, all_lay, var, r["off"], entry_new, n * 2)
                if not rec:
                    notes.append("%s: 副本已是目标字节（可能被其它组打过），未缓存该入口旧字节" % sym)
                    continue
                old = rec
            m[_pkey(p)] = {"off": r["off"], "old": old, "new": entry_new}
            continue
        old = (r["old"] or "")[:len(p["old"])]
        # 只接受入口字节长度一致（_probe 只读 len(new) 字节做比对，old 太长会永不匹配）
        if len(old) != len(p["old"]):
            notes.append("%s: 入口字节不够长" % sym)
            continue
        if old.lower() == p["new"].lower():
            rec = _known_old_for(gid, all_lay, var, r["off"], p["new"], len(p["old"]))
            if not rec:
                notes.append("%s: 副本已是目标字节（可能被其它组打过），未缓存旧字节" % sym)
                continue
            old = rec
        m[_pkey(p)] = {"off": r["off"], "old": old}
    all_lay[gid] = {"sz": sizes, "n": len(m), "map": m}
    _save_layout(all_lay)
    return len(m), notes


def _reloc_if_unknown(ids, d):
    """内置偏移对不上（换构建）且 layout 缓存丢失时，按 .dynsym 补算重定位。

    layout.json 在车机 /var/car-menu（临时文件系统，重启会丢）。丢了以后
    `_eff_patches` 只剩内置偏移 → status 全显示 unknown、revert 认不出已打过的
    字节。所以看到 unknown 就对带 sym 的组强制重算（.dynsym 有进程内缓存，很快），
    然后重探一次。返回 (d, notes)。
    """
    lay = _layout()
    todo = []
    for gid in ids:
        if KINDS[gid] != "lib":
            continue
        g = BY_ID[gid]
        if not any(p.get("sym") for p in g["patches"]):
            continue
        cur = lay.get(gid) or {}
        poisoned = _layout_poisoned(gid, cur)
        if _classify(g, d) != "unknown" and not poisoned:
            continue
        vars_ = sorted({p["var"] for p in g["patches"]})
        cur_sz = {v: d["sz"][v] for v in vars_ if d["sz"].get(v)}
        # 副本还没建齐（stat 读不到尺寸）时不重定位：否则 _ensure_layout 会落一个
        # sz 为空的缓存，把后续真正的重定位锁死
        if len(cur_sz) != len(vars_):
            continue
        # 只有「缓存缺失」或「本组各库尺寸和现在对不上（换了构建）」才重算；
        # 缓存有效时 unknown 说明真的是别的构建/被改过，别每次 status 都重算拖时间
        if not cur or cur.get("sz") != cur_sz or poisoned:
            todo.append(gid)
    if not todo:
        return d, []
    notes = []
    for gid in todo:
        vars_ = sorted({p["var"] for p in BY_ID[gid]["patches"]})
        n, nt = _ensure_layout(gid, vars_, force=True)
        notes.append("%s: 重定位 %d 处%s" % (gid, n, ("；" + "；".join(nt[:2])) if nt else ""))
    d2, _ = _probe(ids)
    return (d2 if d2 is not None else d), notes


# ---------------------------------------------------------------- 探测（一次 ssh 拿全）

def _probe(ids):
    """一次 ssh 取回所有组需要的字节与挂载状态。返回 (dict, err)。"""
    lib_ids = [i for i in ids if KINDS[i] == "lib"]
    vars_ = sorted({p["var"] for i in lib_ids for p in BY_ID[i]["patches"]})
    lines = ["echo __B__"]
    for var in vars_:
        f = FILES[var]
        lines.append("printf 'SZ %%s %%s\\n' %s \"$(stat -c %%s %s 2>/dev/null)\""
                     % (var, f["copy"]))
        lines.append("printf 'OG %%s %%s\\n' %s \"$(stat -c %%s %s 2>/dev/null)\""
                     % (var, f["path"]))
        lines.append("printf 'MT %%s %%s\\n' %s \"$(awk -v t=%s '$2==t{print 1}' /proc/mounts "
                     "2>/dev/null)\"" % (var, f["path"]))
    if lib_ids:
        lines.append("printf 'XP %%s\\n' \"$(cat %s 2>/dev/null || echo NA)\"" % XPIN)
    for gid in lib_ids:
        for i, p in enumerate(_eff_patches(gid)):
            n = len(p["new"]) // 2
            lines.append("printf 'BT %%s %%s %%s\\n' %s %d \"$(od -An -tx1 -j %d -N %d %s "
                         "2>/dev/null | tr -d ' \\n')\""
                         % (gid, i, p["off"], n, FILES[p["var"]]["copy"]))
    if "noelon" in ids:
        lines.append("printf 'NS %%s\\n' \"$(grep -l '%s' /etc/sv/*/run 2>/dev/null | wc -l "
                     "| tr -d ' ')\"" % NE_MARK)
        lines.append("printf 'NK %%s\\n' \"$([ -f %s ] && echo 1)\"" % NE_STUB)
        for _, base, _o, new in ODIN_FILES:
            lines.append("printf 'NO %%s %%s %%s\\n' %s \"$(grep -c '%s' %s/%s 2>/dev/null)\" "
                         "\"$(grep -c '%s' %s 2>/dev/null)\""
                         % (base, new, ODIN_W, base, new,
                            [x[0] for x in ODIN_FILES if x[1] == base][0]))
    lines.append("echo __E__")
    ok, o, e = ssh_ok("; ".join(lines), timeout=120)
    if not ok or "__B__" not in o:
        return None, (e or "无输出")
    body = o.split("__B__", 1)[1].split("__E__", 1)[0]

    d = {"sz": {}, "og": {}, "mt": {}, "bt": {}, "no": {}}
    for line in body.splitlines():
        p = line.split()
        if not p:
            continue
        tag = p[0]
        if tag == "SZ" and len(p) >= 3:
            d["sz"][p[1]] = p[2]
        elif tag == "OG" and len(p) >= 3:
            d["og"][p[1]] = p[2]
        elif tag == "MT" and len(p) >= 3:
            d["mt"][p[1]] = p[2]
        elif tag == "BT" and len(p) >= 4:
            d["bt"]["%s_%s" % (p[1], p[2])] = p[3] if p[3] != "-" else ""
        elif tag == "XP" and len(p) >= 2:
            d["xpin"] = p[1]
        elif tag == "NS" and len(p) >= 2:
            d["n_stub"] = p[1]
        elif tag == "NK" and len(p) >= 2:
            d["stub_file"] = p[1]
        elif tag == "NO" and len(p) >= 4:
            d["no"][p[1]] = (p[2], p[3])
    return d, ""


def _classify(g, d, enabled_groups=None):
    """off / on / staged / partial / unknown

    跨组共享同一条目时，磁盘字节不能单独证明本组已应用：
    - 有独有条目的组：独有条目全 old 即 off（共享字节是别的组打的，不误报）；
      独有条目全 new 且共享条目也全 new 才算 on；
    - 纯并集组（全部条目与其它组共享，如 fsd-cn 的 otahide）：必须 trs_state
      记录本组已启用且全部条目为 new 才算 on/partial，否则按 off 处理。
    """
    gid = g["id"]
    pats = _eff_patches(gid)
    if not pats:
        return "off"
    uniq, shared = [], []
    for i, p in enumerate(pats):
        cur = (d["bt"].get("%s_%d" % (gid, i)) or "").lower()
        if cur == p["new"].lower():
            st = "new"
        elif cur == p["old"].lower():
            st = "old"
        else:
            return "unknown"
        (shared if _entry_shared_with_other(gid, p) else uniq).append(st)
    if not uniq:
        if enabled_groups is not None and gid not in enabled_groups:
            return "off"
        if all(x == "new" for x in shared):
            return "on"
        if all(x == "old" for x in shared):
            return "off"
        return "partial"
    if all(x == "new" for x in uniq):
        return "on" if all(x == "new" for x in shared) else "partial"
    if any(x == "new" for x in uniq):
        return "partial"
    return "off"


def _state_lib(gid, d, enabled_groups=None):
    g = BY_ID[gid]
    st = _classify(g, d, enabled_groups)
    vars_ = sorted({p["var"] for p in g["patches"]})
    mounted = all(bool(d["mt"].get(v)) for v in vars_)
    if st == "on" and not mounted:
        st = "staged"
    return {"state": st, "patches": len(g["patches"]), "vars": vars_,
            "mounted": mounted,
            "xpin_off": d.get("xpin") in ("0", "NA")}  # NA = 无 xpin 模块，等同已关


def _state_noelon(d):
    n = int(d.get("n_stub") or 0)
    odin_done = True
    for _, base, _o, _n in ODIN_FILES:
        cur, orig = d["no"].get(base, ("0", "0"))
        if (cur or "0") in ("0", ""):
            odin_done = False
    if n >= 17 and odin_done:
        st = "on"
    elif n == 0 and not odin_done:
        st = "off"
    else:
        st = "partial"
    return {"state": st, "patches": 17 + len(ODIN_FILES), "svc_stubbed": n,
            "odin_patched": odin_done, "mounted": st == "on"}


def status(ids):
    if not tunnel_up():
        return {"ok": False, "msg": "SSH 隧道未连通（先做① U 盘 Root，再启动服务）"}
    d, err = _probe(ids)
    if d is None:
        return {"ok": False, "msg": "读取车机状态失败：%s" % err}
    d, rnotes = _reloc_if_unknown(ids, d)   # layout 缓存丢了（换构建）→ 补算
    lib_ids = [i for i in ids if KINDS[i] == "lib"]
    miss = []
    for var in sorted({p["var"] for i in lib_ids for p in BY_ID[i]["patches"]}):
        if d["og"].get(var) in (None, "", "0"):
            miss.append("找不到 %s" % FILES[var]["path"])
    out = {"ok": True, "xpin_off": d.get("xpin") in ("0", "NA"), "missing": miss, "groups": {}}
    enabled_groups = None
    for gid in lib_ids:
        if _is_pure_union(gid):
            enabled_groups = _enabled_groups_state()
            break
    for gid in ids:
        out["groups"][gid] = _state_lib(gid, d, enabled_groups) if KINDS[gid] == "lib" else _state_noelon(d)
    reloc = {}
    for gid in lib_ids:
        n = int(((_layout().get(gid) or {}).get("n")) or 0)
        if n:
            reloc[gid] = n
    if reloc:
        out["relocated"] = reloc  # 换构建：本组按 .dynsym 重定位过的条目数
    if rnotes:
        out["reloc_notes"] = rnotes
    return out


# ---------------------------------------------------------------- 启用（库组）

def apply_lib(gid):
    g = BY_ID[gid]
    steps = []

    ok, det, _skipped = mcu_mod.xpin_off()
    steps.append({"step": "关闭 xpin", "ok": ok, "detail": det})
    if not ok:
        return {"ok": False, "msg": "关闭 xpin 失败：%s" % det, "steps": steps}

    # 副本不存在才从原版复制（之后一直复用同一份，六组叠加）
    vars_ = sorted({p["var"] for p in g["patches"]})
    ens = ["mkdir -p /var/car-menu"]
    for var in vars_:
        f = FILES[var]
        ens.append("[ -f %s ] || { cp -f %s %s && chmod 644 %s; }"
                   % (f["copy"], f["path"], f["copy"], f["copy"]))
    ok, o, e = ssh_ok("; ".join(ens), timeout=180)
    steps.append({"step": "准备副本（%s）" % " / ".join(vars_), "ok": ok,
                  "detail": (o or e).strip()[:200]})
    if not ok:
        return {"ok": False, "msg": "复制副本失败：%s" % e, "steps": steps}

    # 逐处核对：必须是「原版」或「已打过」之一；对不上说明换构建 → 按 .dynsym 重定位后再核对
    d, err = _probe([gid])
    if d is None:
        return {"ok": False, "msg": "读取副本失败：%s" % err, "steps": steps}
    pats = _eff_patches(gid)

    def _bad(ps):
        out = []
        for i, p in enumerate(ps):
            cur = (d["bt"].get("%s_%d" % (gid, i)) or "").lower()
            if cur != p["old"].lower() and cur != p["new"].lower():
                out.append("%s@%d 期望 %s 或 %s，实得 %s"
                           % (p["var"], p["off"], p["old"], p["new"], cur or "空"))
        return out

    bad = _bad(pats)
    if bad and any(p.get("sym") for p in g["patches"]):
        # 内置偏移对不上：可能换构建（fsd-cn），也可能上次的重定位缓存已过期
        # （车机刷回原构建）→ 一律强制重算（.dynsym 已缓存，纯本地查询，很快）
        nrel, notes = _ensure_layout(gid, vars_, force=True)
        pats = _eff_patches(gid)
        d_new, _ = _probe([gid])
        if d_new is not None:
            d = d_new
        bad = _bad(pats)
        steps.append({"step": "按 .dynsym 重定位（换构建）", "ok": not bad,
                      "detail": "重定位 %d 处%s" % (nrel, ("；" + "；".join(notes[:2])) if notes else "")})
    if bad:
        nosym = sum(1 for p in pats if not p.get("sym"))
        return {"ok": False, "steps": steps,
                "msg": ("有 %d 处字节与预期不符（固件版本不同）。本组 %d 处里 %d 处没有导出符号、"
                        "无法按 .dynsym 重定位，这个构建仍需适配，已中止" % (len(bad), len(pats), nosym))
                       if nosym else
                       ("有 %d 处字节与预期不符，按 .dynsym 重定位后仍对不上，已中止" % len(bad)),
                "checks": [{"id": k + 1, "expect": b, "got": "", "ok": False}
                           for k, b in enumerate(bad[:8])]}

    cmds = [_hexdd(FILES[p["var"]]["copy"], p["off"], p["new"]) for p in pats]
    ok, o, e = ssh_ok(" && ".join(cmds), timeout=90)
    steps.append({"step": "写入补丁（%d 处）" % len(pats), "ok": ok,
                  "detail": (o or e).strip()[-200:]})
    if not ok:
        return {"ok": False, "msg": "写补丁失败：%s" % e, "steps": steps}

    d2, err2 = _probe([gid])
    checks = []
    if d2 is not None:
        for i, p in enumerate(pats):
            got = (d2["bt"].get("%s_%d" % (gid, i)) or "").lower()
            checks.append({"id": i + 1, "expect": p["new"].lower(), "got": got,
                           "ok": got == p["new"].lower()})
    allok = bool(checks) and all(x["ok"] for x in checks)
    steps.append({"step": "回读校验", "ok": allok,
                  "detail": "%d/%d 处一致" % (sum(1 for x in checks if x["ok"]), len(checks))})
    if not allok:
        return {"ok": False, "msg": "回读字节不符，已中止（未挂载）", "steps": steps,
                "checks": checks}

    for var in vars_:
        f = FILES[var]
        # 已经挂着的别再挂一层：叠加第二组时 mount --bind 同一对会再叠一层，
        # 回滚时只卸一次就留下残层（后面 umount 又会踩到它）。
        ok, o, e = ssh_ok("if awk -v t=%s '$2==t' /proc/mounts | grep -q .; then echo mounted; "
                          "else mount --bind %s %s && mount -o remount,bind,exec,nosuid,nodev %s "
                          "2>/dev/null && awk -v t=%s '$2==t{print \"mounted\"}' /proc/mounts; fi"
                          % (f["path"], f["copy"], f["path"], f["path"], f["path"]), timeout=60)
        steps.append({"step": "bind-mount %s" % var, "ok": ok and "mounted" in o,
                      "detail": (o or e).strip()})
        if not (ok and "mounted" in o):
            return {"ok": False, "msg": "bind-mount 失败（xpin 未关或只读）：%s" % e,
                    "steps": steps}

    for svc in sorted({FILES[v]["svc"] for v in vars_}):
        ok, o, e = ssh_ok("sv restart %s 2>/dev/null || sv start %s 2>/dev/null; sleep 6; "
                          "sv status %s 2>/dev/null | head -1" % (svc, svc, svc), timeout=90)
        steps.append({"step": "重启 %s" % svc, "ok": ok, "detail": (o or e).strip()})

    _note_group(gid, True)
    return {"ok": True,
            "msg": "已启用「%s」。车机重启后挂载失效，需回本页重跑。" % TITLES[gid],
            "steps": steps, "checks": checks}


# ---------------------------------------------------------------- 回滚（库组）

def revert_lib(gid):
    g = BY_ID[gid]
    steps = []
    d, err = _probe([gid])
    if d is None:
        return {"ok": False, "msg": "读取副本失败：%s" % err, "steps": steps}
    d, rnotes = _reloc_if_unknown([gid], d)   # 换构建 + 缓存丢失 → 补算后再认字节
    if rnotes:
        steps.append({"step": "按 .dynsym 重定位（换构建）", "ok": True, "detail": "；".join(rnotes)[:200]})

    # 其它组的状态先探测（用于判断共享字节是否仍被别的组需要）
    others = [x for x in ALL_IDS if KINDS[x] == "lib" and x != gid]
    d2, _ = _probe(others) if others else ({"bt": {}}, "")
    if d2 is None:
        d2 = {"bt": {}}
    enabled_groups = None
    pats = _eff_patches(gid)
    other_eff = {oid: _eff_patches(oid) for oid in others}

    cmds = []
    kept = 0
    for i, p in enumerate(pats):
        cur = (d["bt"].get("%s_%d" % (gid, i)) or "").lower()
        if cur != p["new"].lower():
            continue
        # 跨组共享同一处字节：若仍有其它组在用（有独有条目已打，或纯并集组记录已启用
        # 且全部条目为 new），跳过还原，避免回滚本组时拆掉/截断别的组的共享补丁字节
        shared_others = [oid for oid in others
                         if any(_entry_shared(p, q) for q in other_eff[oid])]
        uses_shared = False
        for oid in shared_others:
            if _unique_entry_indices(oid, other_eff[oid]):
                if _other_engaged(oid, d2):
                    uses_shared = True
                    break
            else:
                if enabled_groups is None:
                    enabled_groups = _enabled_groups_state()
                if _other_uses_shared(oid, d2, enabled_groups):
                    uses_shared = True
                    break
        if uses_shared:
            kept += 1
            continue
        cmds.append(_hexdd(FILES[p["var"]]["copy"], p["off"], p["old"]))
    if cmds:
        ok, o, e = ssh_ok(" && ".join(cmds), timeout=90)
        steps.append({"step": "还原原版字节（%d 处）" % len(cmds), "ok": ok,
                      "detail": (o or e).strip()[-200:]})
        if not ok:
            return {"ok": False, "msg": "还原原版字节失败：%s" % (e or o), "steps": steps}
    else:
        steps.append({"step": "还原原版字节", "ok": True,
                      "detail": "已无本组补丁字节" if not kept else "全部为共用补丁字节"})
    if kept:
        steps.append({"step": "保留共用补丁字节（%d 处）" % kept, "ok": True,
                      "detail": "仍被其它库补丁组使用，未还原"})

    # 还有别的组在用这份副本 → 保留挂载；没有 → 卸挂载 + 删副本
    # 还原写入后重新探测其它组：还原前的 d2 是旧字节，直接用来判 still 会误判
    d_after = d2
    if cmds and others:
        d_after2, _ = _probe(others)
        if d_after2 is not None:
            d_after = d_after2
    gui_guard = mcu_mod.gui_guard_active()   # A 区哨兵回放的 GUI 守卫也在用 CG 副本
    wf = mcu_mod.webcam_full_active()        # 「能力全放开」也在用 CG/CV 副本
    for var in sorted({p["var"] for p in g["patches"]}):
        still = (var == "CG" and gui_guard) or (wf and var in ("CG", "CV"))
        for gid2 in others:
            # 换构建（fsd-cn）时用 _eff_patches 取符号重定位后的真实偏移
            for i, p in enumerate(other_eff[gid2]):
                if p["var"] != var:
                    continue
                cur = (d_after["bt"].get("%s_%d" % (gid2, i)) or "").lower()
                if cur == p["new"].lower():
                    still = True
        f = FILES[var]
        if still:
            steps.append({"step": "保留 %s 挂载" % var, "ok": True,
                          "detail": "还有其它组、A 区 GUI 守卫或摄像头全放开在用这份副本"})
            continue
        # 先停用这份库的服务（进程还映射着 → umount EBUSY），再逐层卸（含 -l 兜底）
        svcs_using = sorted({FILES[v]["svc"] for v in {p["var"] for p in g["patches"]}})
        for _sv in svcs_using:
            ssh_ok("sv stop %s 2>/dev/null; sleep 1; echo stopped" % _sv, timeout=30)
        uok, udet = mcu_mod._umount_all(f["path"])
        ok, o, e = ssh_ok("rm -f %s; echo cleaned" % f["copy"], timeout=60)
        steps.append({"step": "卸载并清理 %s" % var, "ok": uok and ok,
                      "detail": ("%s；%s" % (udet, (o or e).strip()))[:200]})

    for svc in sorted({FILES[v]["svc"] for v in {p["var"] for p in g["patches"]}}):
        ok, o, e = ssh_ok("sv restart %s 2>/dev/null || sv start %s 2>/dev/null; sleep 5; sv status %s 2>/dev/null | head -1"
                          % (svc, svc, svc), timeout=90)
        steps.append({"step": "重启 %s" % svc, "ok": ok, "detail": (o or e).strip()})

    _note_group(gid, False)
    return {"ok": True, "msg": "已回滚「%s」" % TITLES[gid], "steps": steps}


# ---------------------------------------------------------------- no-elon

def apply_noelon():
    steps = []
    # 桩脚本：与上游同样四行（echo 提示 + sleep 2147483647 挂住不退出）
    stub_lines = [
        "#!/bin/sh",
        NE_MARK,
        "exec 2>&1",
        'echo "no_elon: this service is disabled"',
        "exec /bin/sleep 2147483647",
    ]
    svcs = " ".join(NOELON_SVCS)
    # printf '%s\n' 'line' ... 逐行写，避免 %s 没参数 → 空文件
    write_stub = ("printf '%s\\n' "
                  + " ".join(_q(x) for x in stub_lines)
                  + " > " + NE_STUB)
    script = (
        "mkdir -p /var/lib/mcu-root-utils/no_elon; "
        + write_stub + "; chmod 755 " + NE_STUB + "; "
        "for s in " + svcs + "; do [ -f /etc/sv/$s/run ] && ( grep -q '" + NE_MARK +
        "' /etc/sv/$s/run || { mount --bind " + NE_STUB + " /etc/sv/$s/run && "
        "mount -o remount,bind,exec /etc/sv/$s/run; } ); done; "
        "for s in " + svcs + "; do sv restart $s 2>/dev/null; done; "
        "grep -l '" + NE_MARK + "' /etc/sv/*/run 2>/dev/null | wc -l"
    )
    ok, o, e = ssh_ok("sh -c " + _q(script), timeout=180)
    n = (o or "").strip().splitlines()[-1].strip() if ok and (o or "").strip() else "0"
    steps.append({"step": "禁用 17 个后台服务（桩脚本）", "ok": ok and n == "17",
                  "detail": "已桩化 %s 个" % n})

    ens = ["mkdir -p %s" % ODIN_W]
    for orig, base, old, new in ODIN_FILES:
        copy = "%s/%s" % (ODIN_W, base)
        ens.append("cp -f %s %s && chmod 644 %s" % (orig, copy, copy))
        ens.append("sed -i 's/%s/%s/' %s" % (old.replace(".", "\\."), new, copy))
        ens.append("grep -c '%s' %s" % (new, copy))
    ok, o, e = ssh_ok("; ".join(ens), timeout=120)
    steps.append({"step": "改写 odin 三个网络脚本", "ok": ok,
                  "detail": (o or e).strip().splitlines()[-1][:80] if ok else (e or "")[:120]})

    if ok:
        mounts = " && ".join("mount --bind %s/%s %s" % (ODIN_W, b, orig)
                             for orig, b, _o, _n in ODIN_FILES)
        ok2, o2, e2 = ssh_ok(mounts + "; sv restart odin-engine 2>/dev/null; echo ok", timeout=90)
        steps.append({"step": "bind-mount odin 脚本并重启 odin-engine", "ok": ok2,
                      "detail": (o2 or e2).strip()[-120:]})

    st = status(["noelon"])
    good = bool(st.get("ok")) and st["groups"]["noelon"]["state"] == "on"
    if good:
        _note_group("noelon", True)
    return {"ok": good,
            "msg": "已禁用 17 个后台服务并封堵 odin 远程执行面" if good
                   else "部分步骤未完成，请看明细",
            "steps": steps}


def revert_noelon():
    steps = []
    svcs = " ".join(NOELON_SVCS)
    ok, o, e = ssh_ok("sh -c " + _q(
        "for s in %s; do umount /etc/sv/$s/run 2>/dev/null; sv restart $s 2>/dev/null; done; echo done"
        % svcs), timeout=180)
    steps.append({"step": "恢复 17 个服务（卸桩并重启）", "ok": ok, "detail": (o or e).strip()[-80:]})
    cmds = ["umount %s 2>/dev/null" % orig for orig, _b, _o, _n in ODIN_FILES]
    cmds += ["rm -f %s/%s" % (ODIN_W, b) for _o2, b, _o, _n in ODIN_FILES]
    ok, o, e = ssh_ok("; ".join(cmds) + "; sv restart odin-engine 2>/dev/null; echo done",
                      timeout=120)
    steps.append({"step": "恢复 odin 三个脚本", "ok": ok, "detail": (o or e).strip()[-80:]})
    _note_group("noelon", False)
    return {"ok": True, "msg": "已恢复后台服务与 odin 脚本", "steps": steps}


def _q(s):
    """单引号包裹（内嵌单引号转义）。"""
    return "'" + s.replace("'", "'\\''") + "'"


# ---------------------------------------------------------------- 入口

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--revert", action="store_true")
    ap.add_argument("--id")
    a = ap.parse_args()

    if a.list:
        emit({"ok": True, "groups": [
            {"id": i, "title": TITLES[i], "desc": DESCS[i], "kind": KINDS[i]}
            for i in ALL_IDS]})
        return

    if a.id and a.id not in KINDS:
        emit({"ok": False, "msg": "未知的组：%s（可用：%s）" % (a.id, ", ".join(ALL_IDS))})
        return

    if a.status:
        emit(status([a.id] if a.id else ALL_IDS))
        return

    if a.apply:
        if not a.id:
            emit({"ok": False, "msg": "需要 --id"})
            return
        if not tunnel_up():
            emit({"ok": False, "msg": "SSH 隧道未连通"})
            return
        emit(apply_noelon() if KINDS[a.id] == "noelon" else apply_lib(a.id))
        return

    if a.revert:
        if not a.id:
            emit({"ok": False, "msg": "需要 --id"})
            return
        if not tunnel_up():
            emit({"ok": False, "msg": "SSH 隧道未连通"})
            return
        emit(revert_noelon() if KINDS[a.id] == "noelon" else revert_lib(a.id))
        return

    emit({"ok": False, "msg": "需要 --list / --status / --apply / --revert 之一"})


if __name__ == "__main__":
    main()
