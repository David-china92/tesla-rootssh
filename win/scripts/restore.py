#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""车机重启后一键恢复已安装的补丁（bind-mount / xpin / 标志文件全丢）。

读 /home/tesla/.trs_state.json（/home 重启保留），把记录里启用过的模块按序重放：
  1) A 区 哨兵回放（mcu 或 live）
  2) 摄像头能力全放开（webcam_full）
  3) 不闪灯（noflash；A 区 apply 已在共享副本上补回，只有单开它时才单跑）
  4) B 区 库补丁组（groups 里的每个 id，noelon 只做一次）
  5) C 区 SR 增强（sr 门限值）
  6) EAP 无模块（eap）
"""
import os
import sys
import argparse
import json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mcu_mod  # noqa: E402
import car_patch  # noqa: E402
import sr_enhance  # noqa: E402
import eap_mod  # noqa: E402
import trs_state  # noqa: E402

STEP_TIMEOUT_MS = None


def emit(o):
    print(json.dumps(o, ensure_ascii=False))


def _flat_steps(res):
    return [{"step": s.get("step", ""), "ok": bool(s.get("ok"))} for s in (res.get("steps") or [])]


def restore():
    st = trs_state.get()
    steps = []
    if not st:
        return {"ok": False, "msg": "没有已安装记录（/home/tesla/.trs_state.json 不存在）", "steps": steps}
    if not mcu_mod.tunnel_up():
        return {"ok": False, "msg": "SSH 隧道未连通（先做 U 盘 Root + 启动服务）"}

    groups = st.get("groups") or []
    has_mcu = bool(st.get("mcu"))
    has_live = bool(st.get("live"))
    has_noelon = ("noelon" in groups) or bool(st.get("noelon"))
    warnings = []
    if has_noelon and (has_mcu or has_live):
        warn = ("冲突提示：状态同时记录了 noelon（会禁用 hermes-livestream）与 "
                "哨兵回放/实时哨兵，实时画面可能被 noelon 桩脚本挡住，建议二选一。")
        warnings.append(warn)
        steps.append({"step": "冲突检查（noelon 与实时哨兵）", "ok": True, "detail": warn})

    plan = []
    if has_mcu:
        # mcu_mod.apply() 第 9 步已经调 apply_live()，live 不用再单独跑一遍
        plan.append(("A区 哨兵回放", lambda: mcu_mod.apply()))
    elif has_live:
        plan.append(("A区 实时哨兵", lambda: _live()))
    if st.get("webcam_full"):
        plan.append(("摄像头能力全放开", lambda: mcu_mod.apply_webcam_full()))
    if st.get("noflash") and not has_mcu:
        # A 区 apply() 共享副本被重置时会自己补回不闪灯字节（第 4b 步），所以 mcu 在就不用单跑；
        # 单开「能力全放开」/ 只单开不闪灯时，共享副本是新建的，得单独打一次。
        plan.append(("不闪灯", lambda: mcu_mod.apply_noflash()))
    for gid in groups:
        if gid == "noelon":
            plan.append(("B区 禁用后台服务", lambda: car_patch.apply_noelon()))
        elif gid in car_patch.KINDS:
            plan.append(("B区 " + (_title(gid)), (lambda g=gid: car_patch.apply_lib(g))))
    if st.get("sr"):
        plan.append(("C区 SR 增强", lambda: sr_enhance.apply(side=int(st["sr"]))))
    if st.get("eap"):
        plan.append(("EAP 无模块", lambda: eap_mod.apply()))

    results = []
    for name, fn in plan:
        try:
            r = fn()
        except Exception as e:  # noqa: BLE001
            r = {"ok": False, "msg": str(e)}
        ok = bool(r.get("ok"))
        d = r.get("msg") or ""
        # 构建下整组安全跳过（例如 fsd-cn 的 summon 全部条目未适配）不算恢复失败
        if not ok and ("没有可应用的补丁条目" in d or "全部安全跳过" in d):
            steps.append({"step": name, "ok": True, "detail": ("本构建安全跳过：" + d)[:200]})
            warnings.append("%s 在当前构建安全跳过（未写入）" % name)
            results.append(r)
            continue
        if r.get("skipped"):
            subs = "；".join(x.get("sub", "") for x in r["skipped"])
            warnings.append("%s 安全跳过 %d 项：%s" % (name, len(r["skipped"]), subs))
        steps.append({"step": name, "ok": ok, "detail": d[:200]})
        results.append(r)
    bad = [s["step"] for s in steps if not s["ok"]]
    msg = ("已恢复 %d 个模块" % len(plan) if not bad
           else "有 %d 个模块失败：%s" % (len(bad), ", ".join(bad)))
    if warnings:
        msg += "；" + " ".join(warnings)
    return {"ok": not bad, "steps": steps, "msg": msg,
            "modules": [n for n, _ in plan], "warnings": warnings}


def _live():
    st, ok = mcu_mod.apply_live()
    return {"ok": ok, "steps": st, "msg": "实时哨兵已恢复" if ok else "实时哨兵恢复失败"}


def _title(gid):
    return car_patch.TITLES.get(gid, gid)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--restore", action="store_true")
    a = ap.parse_args()
    if a.status:
        emit({"ok": True, "state": trs_state.summary(), "raw": trs_state.get()})
    elif a.restore:
        emit(restore())
    else:
        emit({"ok": False, "msg": "需要 --status / --restore 之一"})


if __name__ == "__main__":
    main()
