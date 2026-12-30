#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""车机重启后一键恢复已安装的补丁与自定义组件（bind-mount / xpin / 标志文件全丢）。

读 /home/tesla/.trs_state.json（/home 重启保留），把记录里启用过的模块按序重放：
  1) B 区 库补丁组（groups 里的每个 id，noelon 只做一次）——先只写补丁/挂载，不重启
  2) A 区 哨兵回放（mcu 或 live）、摄像头能力全放开（webcam_full）、
     不闪灯（noflash；A 区 apply 已在共享副本上补回，只有单开它时才单跑）
  3) C 区 SR 增强（sr 门限值）
  4) 所有 QtCar 补丁写完后，统一重启受影响服务一次（不再每组重启）
  5) 重建录像标志文件 / 刷新摄像头开关（服务重启后）
  6) EAP 无模块（eap）
  7) 自定义组件（不写状态文件，按车机上是否存在自动恢复）：
     - Tailscale（/home/tailscale-kit）
     - MCU2-Model-Manager / 全屏 UI（/home/thirdparty/apviz-models）
     - AllPlay（/home/allplay-tesla）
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
SERVICE_ORDER = ["qtcar-carserver", "qtcar-vehicle", "qtcar", "hermes-livestream"]


def emit(o):
    print(json.dumps(o, ensure_ascii=False))


def _flat_steps(res):
    return [{"step": s.get("step", ""), "ok": bool(s.get("ok"))} for s in (res.get("steps") or [])]


def _append_steps(steps, res):
    for s in (res.get("steps") or []):
        steps.append({"step": s.get("step", ""), "ok": bool(s.get("ok")),
                      "detail": str(s.get("detail") or "")[:200]})


def _detect_custom():
    """探测车机上已安装的自定义组件。只读，不动任何东西。"""
    cmd = (
        "if [ -f /home/tailscale-kit/bin/tailscaled ]; then echo TAILSCALE=1; else echo TAILSCALE=0; fi; "
        "if [ -f /home/allplay-tesla/autostart.sh ]; then echo ALLPLAY=1; else echo ALLPLAY=0; fi; "
        "if [ -f /home/thirdparty/apviz-models/bin/apviz-modelsd ]; then echo MODEL=1; else echo MODEL=0; fi"
    )
    ok, out, _err = mcu_mod.ssh_ok(cmd, timeout=15)
    if not ok:
        return {}
    d = {}
    for line in (out or "").splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        if k in ("TAILSCALE", "ALLPLAY", "MODEL"):
            d[k.lower()] = v.strip() == "1"
    return d


def _tail(out, err, n=180):
    s = (out or err or "").strip()
    return s[-n:] if s else ""


def _ordered_services(services):
    s = set(services)
    return [x for x in SERVICE_ORDER if x in s] + sorted(s - set(SERVICE_ORDER))


def _restart_services_once(services):
    """所有补丁写入/挂载完成后，统一重启 QtCar 相关服务一次。"""
    svcs = _ordered_services(services)
    if not svcs:
        return {"ok": True, "msg": "无需重启", "steps": []}
    slist = " ".join(svcs)
    cmd = (
        "for s in %s; do sv restart $s 2>/dev/null || sv start $s 2>/dev/null; sleep 1; done; "
        "sleep 8; "
        "for s in %s; do printf 'SR %%s ' $s; sv status $s 2>/dev/null | head -1; done"
    ) % (slist, slist)
    _rc, out, err = mcu_mod.ssh(cmd, timeout=120)
    by = {}
    for line in (out or "").splitlines():
        if line.startswith("SR "):
            parts = line.split(None, 2)
            if len(parts) >= 3:
                by[parts[1]] = parts[2].strip()
    ok = True
    details = []
    for s in svcs:
        line = by.get(s, "")
        ok = ok and line.startswith("run:")
        details.append("%s=%s" % (s, line[:80] or "无状态"))
    steps = [{"step": "统一重启 QtCar 服务（仅一次）", "ok": ok, "detail": "; ".join(details)[:400]}]
    if ok and "qtcar" in svcs:
        ready, det = _wait_qtcar_ready(45)
        steps.append({"step": "等待 QtCar 显示就绪", "ok": ready, "detail": det})
        ok = ok and ready
    return {"ok": ok, "msg": "服务已统一重启并恢复" if ok else "统一重启后服务状态异常：" + "; ".join(details)[:300],
            "steps": steps}


def _restore_post_restart(has_mcu, has_live, webcam_full):
    """服务重启后再写一次录像标志文件与摄像头 DataValue，避免被重启清理。"""
    flags = []
    if has_mcu or webcam_full:
        flags.append(mcu_mod.FLAG)
    if webcam_full:
        flags.append(mcu_mod.FLAG_PHOTO)
    cmds = []
    if flags:
        cmds.append("mkdir -p /tmp/dashcam")
        for f in flags:
            cmds.append("printf '\\n' > %s" % f)
        cmds.append("chown tesla:tesla %s 2>/dev/null" % " ".join(flags))
        cmds.append("chmod 770 %s 2>/dev/null" % " ".join(flags))
    if has_mcu or webcam_full:
        cmds.append("/usr/local/bin/sdv FEATURE_CamViewerServiceEnabled true")
        cmds.append("/usr/local/bin/sdv GUI_CamViewerServiceEnabled true")
    if has_mcu or has_live:
        cmds.append("/usr/local/bin/sdv %s true" % mcu_mod.CAM_DV)
    if not cmds:
        return {"ok": True, "msg": "无需刷新摄像头标志", "steps": []}
    cmds.append("echo POST_OK")
    ok, out, err = mcu_mod.ssh_ok(" && ".join(cmds), timeout=60)
    ok = ok and "POST_OK" in (out or "")
    return {"ok": ok, "msg": "摄像头标志文件与开关已刷新" if ok else "刷新摄像头标志/开关失败：" + _tail(out, err),
            "steps": [{"step": "刷新摄像头标志/开关", "ok": ok, "detail": _tail(out, err)}]}


def _wait_qtcar_ready(timeout=60):
    """等 QtCar 的 X 显示真正可用且 PID 连续 2 秒稳定，再进入模型/全屏恢复。"""
    cmd = r'''
i=0; last=""; stable=0
while [ "$i" -lt %d ]; do
  p=$(pidof QtCar 2>/dev/null | awk '{print $1}')
  if [ -n "$p" ] && [ "$p" = "$last" ] && [ -S /tmp/.X11-unix/X0 ] && \
     DISPLAY=:0.0 timeout 2 xwininfo -root >/dev/null 2>&1; then
    stable=$((stable+1))
  else
    stable=0
  fi
  if [ "$stable" -ge 2 ]; then echo "QTCAR_READY pid=$p"; exit 0; fi
  last=$p
  sleep 1
  i=$((i+1))
done
echo QTCAR_TIMEOUT
exit 1
''' % int(timeout)
    rc, out, err = mcu_mod.ssh(cmd, timeout=int(timeout) + 15)
    return (rc == 0 and "QTCAR_READY" in (out or "")), _tail(out, err)


def _restore_tailscale():
    cmd = r'''
set -u
TS=/home/tailscale-kit
if [ ! -f "$TS/bin/tailscaled" ]; then echo TK_MISSING; exit 2; fi
mkdir -p /tmp/tailscale-kit
if ! awk '$2=="/tmp/tailscale-kit"' /proc/mounts 2>/dev/null | grep -q .; then
  mount --bind "$TS" /tmp/tailscale-kit 2>/dev/null || true
  mount -o remount,bind,exec,nosuid,nodev /tmp/tailscale-kit 2>/dev/null || true
fi
sh /tmp/tailscale-kit/bin/start-tailscaled.sh
P=$(cat /tmp/tailscale-kit/run/tailscaled.pid 2>/dev/null)
if [ -n "$P" ] && kill -0 "$P" 2>/dev/null; then
  if [ -d /sys/fs/cgroup/memory/system ]; then
    echo "$P" > /sys/fs/cgroup/memory/system/cgroup.procs 2>/dev/null || true
  fi
  echo "TK_OK pid=$P cgroup=$(grep memory /proc/$P/cgroup 2>/dev/null)"
  exit 0
fi
echo TK_FAIL
exit 1
'''
    rc, out, err = mcu_mod.ssh(cmd, timeout=80)
    ok = rc == 0 and "TK_OK" in (out or "")
    detail = _tail(out, err)
    steps = [{"step": "恢复 Tailscale", "ok": ok, "detail": detail}]
    return {"ok": ok, "msg": "Tailscale 已启动（已迁入 system cgroup）" if ok else "Tailscale 恢复失败：" + detail,
            "steps": steps}


def _restore_allplay():
    cmd = r'''
AP=/home/allplay-tesla/autostart.sh
if [ ! -f "$AP" ]; then echo AP_MISSING; exit 2; fi
alive() {
  pgrep -x allplay-rootd >/dev/null 2>&1 && pgrep -x carplay-supervi >/dev/null 2>&1
}
if alive; then echo AP_ALREADY; exit 0; fi
setsid /bin/sh "$AP" >> /home/allplay-tesla/autostart.log 2>&1 </dev/null &
i=0
while [ "$i" -lt 60 ]; do
  if alive; then echo AP_OK; exit 0; fi
  sleep 1
  i=$((i+1))
done
echo AP_TIMEOUT
exit 1
'''
    rc, out, err = mcu_mod.ssh(cmd, timeout=80)
    ok = rc == 0 and ("AP_OK" in (out or "") or "AP_ALREADY" in (out or ""))
    detail = _tail(out, err)
    if ok and "AP_ALREADY" in (out or ""):
        msg = "AllPlay 已在运行"
    elif ok:
        msg = "AllPlay 已启动"
    else:
        msg = "AllPlay 恢复失败（可能仍在等待 QtCar 显示就绪，请稍后重试）：" + detail
    return {"ok": ok, "msg": msg, "steps": [{"step": "恢复 AllPlay", "ok": ok, "detail": detail}]}


def _restore_model():
    """等 QtCar 就绪 → 注册图标 → 启动进程 → 按 state.json 恢复全屏运行时。"""
    import model_manager as mm
    steps = []
    ready, detail = _wait_qtcar_ready(60)
    steps.append({"step": "等待 QtCar 就绪", "ok": ready, "detail": detail})
    if not ready:
        return {"ok": False, "msg": "等待 QtCar 就绪超时，未恢复车辆模型/全屏", "steps": steps}

    st = mm._status_dict()
    if not st.get("ok"):
        steps.append({"step": "读取车辆模型状态", "ok": False, "detail": str(st.get("msg") or "")[:200]})
        return {"ok": False, "msg": "读取车辆模型状态失败：" + str(st.get("msg") or ""), "steps": steps}
    if not st.get("installed") or not st.get("helper"):
        return {"ok": False, "msg": "车辆模型已安装，但缺少全屏控制组件（helper）", "steps": steps}

    if not st.get("registered"):
        r = mm.action_register()
        _append_steps(steps, r)
        if not r.get("ok"):
            return {"ok": False, "msg": "注册「车辆模型」应用栏图标失败：" + str(r.get("msg") or ""), "steps": steps}
        ready, detail = _wait_qtcar_ready(45)
        steps.append({"step": "注册后等待 QtCar 就绪", "ok": ready, "detail": detail})
        if not ready:
            return {"ok": False, "msg": "注册图标后等待 QtCar 就绪超时", "steps": steps}
        st = mm._status_dict()

    if not st.get("running"):
        r = mm.action_start()
        _append_steps(steps, r)
        if not r.get("ok"):
            return {"ok": False, "msg": "启动车辆模型进程失败：" + str(r.get("msg") or ""), "steps": steps}
        st = mm._status_dict()

    want_fs = bool(st.get("fullscreen_state"))
    kind = st.get("fullscreen_kind") or ""
    if want_fs and not st.get("fullscreen_runtime"):
        if kind == "unsupported":
            steps.append({"step": "恢复全屏 UI", "ok": True, "detail": "当前固件不支持全屏 UI，安全跳过"})
        else:
            r = mm.action_fullscreen(True)
            _append_steps(steps, r)
            if not r.get("ok"):
                return {"ok": False, "msg": "恢复全屏 UI 失败：" + str(r.get("msg") or ""), "steps": steps}

    st = mm._status_dict()
    want_fs = bool(st.get("fullscreen_state"))
    fs_kind = st.get("fullscreen_kind") or ""
    fs_ok = (not want_fs) or bool(st.get("fullscreen_runtime")) or fs_kind == "unsupported"
    ok = bool(st.get("ok") and st.get("running") and st.get("registered") and fs_ok)
    if ok:
        if want_fs and st.get("fullscreen_runtime"):
            msg = "车辆模型已启动并注册，全屏 UI 已恢复"
        elif want_fs and fs_kind == "unsupported":
            msg = "车辆模型已启动并注册（当前固件不支持全屏 UI，已跳过）"
        else:
            msg = "车辆模型已启动并注册（全屏 UI 未开启）"
    else:
        msg = "车辆模型恢复未完成：running=%s registered=%s fullscreen=%s/%s" % (
            st.get("running"), st.get("registered"), st.get("fullscreen_runtime"), want_fs)
    steps.append({"step": "校验车辆模型与全屏状态", "ok": ok,
                  "detail": "running=%s registered=%s fullscreen_runtime=%s state=%s" % (
                      st.get("running"), st.get("registered"), st.get("fullscreen_runtime"), want_fs)})
    return {"ok": ok, "msg": msg, "steps": steps}


def restore():
    steps = []
    if not mcu_mod.tunnel_up():
        return {"ok": False, "msg": "SSH 隧道未连通（先做 U 盘 Root + 启动服务）", "steps": steps}

    st = trs_state.get() or {}
    custom = _detect_custom()
    if not st and not any(custom.values()):
        return {"ok": False, "msg": "没有已安装记录（/home/tesla/.trs_state.json 不存在，也未检测到自定义组件）",
                "steps": steps}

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

    need_services = set()
    if has_mcu:
        need_services.update(["qtcar-carserver", "qtcar", "hermes-livestream"])
    elif has_live:
        need_services.add("hermes-livestream")
    if st.get("webcam_full"):
        need_services.update(["qtcar-carserver", "qtcar", "qtcar-vehicle"])
    if st.get("noflash") and not has_mcu:
        need_services.add("qtcar-carserver")
    for gid in groups:
        if gid == "noelon" or gid not in car_patch.KINDS:
            continue
        for var in car_patch._group_vars(gid):
            need_services.add(car_patch.FILES[var]["svc"])

    plan = []
    # 先批量写 B 区库补丁（restart=False），把整轮恢复的 QtCar 重启合并到最后一次
    for gid in groups:
        if gid == "noelon":
            plan.append(("B区 禁用后台服务", lambda: car_patch.apply_noelon()))
        elif gid in car_patch.KINDS:
            plan.append(("B区 " + (_title(gid)), (lambda g=gid: car_patch.apply_lib(g, restart=False))))
    if has_mcu:
        # mcu_mod.apply() 第 9 步已经调 apply_live()，live 不用再单独跑一遍
        plan.append(("A区 哨兵回放", lambda: mcu_mod.apply(do_restart=False)))
    elif has_live:
        plan.append(("A区 实时哨兵", lambda: _live(do_restart=False)))
    if st.get("webcam_full"):
        plan.append(("摄像头能力全放开", lambda: mcu_mod.apply_webcam_full(do_restart=False)))
    if st.get("noflash") and not has_mcu:
        # A 区 apply() 共享副本被重置时会自己补回不闪灯字节（第 4b 步），所以 mcu 在就不用单跑；
        # 单开「能力全放开」/ 只单开不闪灯时，共享副本是新建的，得单独打一次。
        plan.append(("不闪灯", lambda: mcu_mod.apply_noflash(do_restart=False)))
    if st.get("sr"):
        plan.append(("C区 SR 增强", lambda: sr_enhance.apply(side=int(st["sr"]))))
    if need_services:
        plan.append(("统一重启 QtCar 服务", lambda: _restart_services_once(need_services)))
    if has_mcu or has_live or st.get("webcam_full"):
        plan.append(("刷新摄像头标志/开关",
                     lambda: _restore_post_restart(has_mcu, has_live, bool(st.get("webcam_full")))))
    if st.get("eap"):
        plan.append(("EAP 无模块", lambda: eap_mod.apply()))

    # 自定义组件：按车机上是否安装自动恢复，不要求写入 .trs_state.json
    if custom.get("tailscale"):
        plan.append(("自定义 Tailscale", _restore_tailscale))
    if custom.get("model"):
        plan.append(("自定义 车辆模型/全屏", _restore_model))
    if custom.get("allplay"):
        plan.append(("自定义 AllPlay", _restore_allplay))

    results = []
    for name, fn in plan:
        try:
            r = fn()
        except Exception as e:  # noqa: BLE001
            r = {"ok": False, "msg": str(e)}
        ok = bool(r.get("ok"))
        d = r.get("msg") or ""
        # 构建下整组安全跳过（例如 fsd-cn 的 summon 全部条目未适配）不算恢复失败
        if not ok and r.get("all_skipped"):
            steps.append({"step": name, "ok": True, "detail": ("本构建安全跳过：" + d)[:200]})
            warnings.append("%s 在当前构建安全跳过（未写入）" % name)
            results.append(r)
            continue
        if r.get("skipped"):
            subs = car_patch._skipped_summary(r["skipped"])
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


def _live(do_restart=True):
    st, ok = mcu_mod.apply_live(do_restart=do_restart)
    return {"ok": ok, "steps": st, "msg": "实时哨兵已恢复" if ok else "实时哨兵恢复失败"}


def _title(gid):
    return car_patch.TITLES.get(gid, gid)


def _custom_status():
    """--status 时附带只读的自定义组件探测结果。"""
    if not mcu_mod.tunnel_up():
        return {}
    return _detect_custom()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--restore", action="store_true")
    a = ap.parse_args()
    if a.status:
        emit({"ok": True, "state": trs_state.summary(), "raw": trs_state.get(), "custom": _custom_status()})
    elif a.restore:
        emit(restore())
    else:
        emit({"ok": False, "msg": "需要 --status / --restore 之一"})


if __name__ == "__main__":
    main()
