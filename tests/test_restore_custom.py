#!/usr/bin/env python3
"""一键恢复：自定义组件（Tailscale / 车辆模型全屏 / AllPlay）检测与恢复。"""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAC_DIR = os.path.join(ROOT, "mac")
if MAC_DIR not in sys.path:
    sys.path.insert(0, MAC_DIR)

import restore  # noqa: E402
import model_manager  # noqa: E402


class TestCustomDetection(unittest.TestCase):
    def test_detect_custom_parses_presence(self):
        out = "TAILSCALE=1\nALLPLAY=0\nMODEL=1\n"
        with mock.patch.object(restore.mcu_mod, "ssh_ok", return_value=(True, out, "")):
            d = restore._detect_custom()
        self.assertEqual(d, {"tailscale": True, "allplay": False, "model": True})

    def test_detect_custom_tunnel_failure_returns_empty(self):
        with mock.patch.object(restore.mcu_mod, "ssh_ok", return_value=(False, "", "down")):
            self.assertEqual(restore._detect_custom(), {})


class TestRestoreCustomPlan(unittest.TestCase):
    def test_restore_runs_custom_modules_even_without_state_file(self):
        called = []

        def fake(name):
            def _f():
                called.append(name)
                return {"ok": True, "msg": name + " ok"}
            return _f

        with mock.patch.object(restore.trs_state, "get", return_value={}), \
                mock.patch.object(restore.mcu_mod, "tunnel_up", return_value=True), \
                mock.patch.object(restore, "_detect_custom",
                                  return_value={"tailscale": True, "model": True, "allplay": True}), \
                mock.patch.object(restore, "_restore_tailscale", side_effect=fake("tailscale")), \
                mock.patch.object(restore, "_restore_model", side_effect=fake("model")), \
                mock.patch.object(restore, "_restore_allplay", side_effect=fake("allplay")):
            res = restore.restore()
        self.assertTrue(res["ok"], res)
        self.assertEqual(called, ["tailscale", "model", "allplay"])
        self.assertEqual(res["modules"], ["自定义 Tailscale", "自定义 车辆模型/全屏", "自定义 AllPlay"])

    def test_restore_skips_missing_custom_modules(self):
        called = []

        with mock.patch.object(restore.trs_state, "get", return_value={"groups": []}), \
                mock.patch.object(restore.mcu_mod, "tunnel_up", return_value=True), \
                mock.patch.object(restore, "_detect_custom",
                                  return_value={"tailscale": False, "model": False, "allplay": False}), \
                mock.patch.object(restore, "_restore_tailscale",
                                  side_effect=lambda: called.append("tailscale")) as m1, \
                mock.patch.object(restore, "_restore_model",
                                  side_effect=lambda: called.append("model")) as m2, \
                mock.patch.object(restore, "_restore_allplay",
                                  side_effect=lambda: called.append("allplay")) as m3:
            res = restore.restore()
        self.assertTrue(res["ok"], res)
        self.assertEqual(called, [])
        self.assertFalse(m1.called or m2.called or m3.called)

    def test_no_state_and_no_custom_returns_not_installed(self):
        with mock.patch.object(restore.trs_state, "get", return_value={}), \
                mock.patch.object(restore.mcu_mod, "tunnel_up", return_value=True), \
                mock.patch.object(restore, "_detect_custom",
                                  return_value={"tailscale": False, "model": False, "allplay": False}):
            res = restore.restore()
        self.assertFalse(res["ok"])
        self.assertIn("没有已安装记录", res["msg"])


class TestRestoreTailscaleAllPlay(unittest.TestCase):
    def test_tailscale_ok(self):
        with mock.patch.object(restore.mcu_mod, "ssh",
                               return_value=(0, "tailscaled 已启动\nTK_OK pid=123 cgroup=2:memory:/system\n", "")):
            r = restore._restore_tailscale()
        self.assertTrue(r["ok"])

    def test_tailscale_missing_fails(self):
        with mock.patch.object(restore.mcu_mod, "ssh", return_value=(2, "TK_MISSING\n", "")):
            r = restore._restore_tailscale()
        self.assertFalse(r["ok"])

    def test_allplay_already_running(self):
        with mock.patch.object(restore.mcu_mod, "ssh", return_value=(0, "AP_ALREADY\n", "")):
            r = restore._restore_allplay()
        self.assertTrue(r["ok"])
        self.assertIn("已在运行", r["msg"])

    def test_allplay_started(self):
        with mock.patch.object(restore.mcu_mod, "ssh", return_value=(0, "AP_OK\n", "")):
            r = restore._restore_allplay()
        self.assertTrue(r["ok"])
        self.assertIn("已启动", r["msg"])


class TestRestoreModel(unittest.TestCase):
    def _status(self, registered=False, running=False, fs_runtime=False, fs_state=True,
                kind="opens", installed=True, helper=True):
        return {"ok": True, "installed": installed, "helper": helper, "running": running,
                "registered": registered, "fullscreen_state": fs_state,
                "fullscreen_runtime": fs_runtime, "fullscreen_kind": kind,
                "msg": "status"}

    def test_model_sequence_register_start_fullscreen(self):
        calls = []
        st = {"registered": False, "running": False, "fs_runtime": False}

        def status():
            return self._status(registered=st["registered"], running=st["running"],
                                fs_runtime=st["fs_runtime"])

        def do_register():
            calls.append("register")
            st["registered"] = True
            return {"ok": True, "msg": "registered", "steps": [{"step": "注册应用栏图标", "ok": True, "detail": ""}]}

        def do_start():
            calls.append("start")
            st["running"] = True
            return {"ok": True, "msg": "started", "steps": [{"step": "启动车辆模型进程", "ok": True, "detail": ""}]}

        def do_fullscreen(on):
            calls.append("fullscreen:%s" % on)
            st["fs_runtime"] = True
            return {"ok": True, "msg": "fullscreen", "steps": [{"step": "切换全屏 UI", "ok": True, "detail": ""}]}

        with mock.patch.object(restore, "_wait_qtcar_ready", return_value=(True, "QTCAR_READY")), \
                mock.patch.object(model_manager, "_status_dict", side_effect=status), \
                mock.patch.object(model_manager, "action_register", side_effect=do_register), \
                mock.patch.object(model_manager, "action_start", side_effect=do_start), \
                mock.patch.object(model_manager, "action_fullscreen", side_effect=do_fullscreen):
            r = restore._restore_model()
        self.assertTrue(r["ok"], r)
        self.assertEqual(calls, ["register", "start", "fullscreen:True"])

    def test_model_already_ok_no_restarts(self):
        with mock.patch.object(restore, "_wait_qtcar_ready", return_value=(True, "QTCAR_READY")), \
                mock.patch.object(model_manager, "_status_dict",
                                  return_value=self._status(registered=True, running=True, fs_runtime=True)), \
                mock.patch.object(model_manager, "action_register") as reg, \
                mock.patch.object(model_manager, "action_start") as start, \
                mock.patch.object(model_manager, "action_fullscreen") as fs:
            r = restore._restore_model()
        self.assertTrue(r["ok"], r)
        self.assertFalse(reg.called or start.called or fs.called)

    def test_model_registered_running_but_runtime_false_only_fullscreen(self):
        calls = []
        with mock.patch.object(restore, "_wait_qtcar_ready", return_value=(True, "QTCAR_READY")), \
                mock.patch.object(model_manager, "_status_dict",
                                  side_effect=[self._status(registered=True, running=True, fs_runtime=False),
                                               self._status(registered=True, running=True, fs_runtime=True),
                                               self._status(registered=True, running=True, fs_runtime=True)]), \
                mock.patch.object(model_manager, "action_register") as reg, \
                mock.patch.object(model_manager, "action_start") as start, \
                mock.patch.object(model_manager, "action_fullscreen",
                                  side_effect=lambda on: (calls.append(on) or {"ok": True, "msg": "fs", "steps": []})):
            r = restore._restore_model()
        self.assertTrue(r["ok"], r)
        self.assertEqual(calls, [True])
        self.assertFalse(reg.called or start.called)

    def test_model_wait_timeout(self):
        with mock.patch.object(restore, "_wait_qtcar_ready", return_value=(False, "QTCAR_TIMEOUT")), \
                mock.patch.object(model_manager, "_status_dict") as st:
            r = restore._restore_model()
        self.assertFalse(r["ok"])
        self.assertFalse(st.called)


if __name__ == "__main__":
    unittest.main()
