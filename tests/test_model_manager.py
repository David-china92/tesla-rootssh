#!/usr/bin/env python3
"""Offline tests for the MCU2-Model-Manager RootSSH integration."""
import base64
import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mac"))
import model_manager as mm  # noqa: E402


class ModelManagerTests(unittest.TestCase):
    def test_bundled_package_hash(self):
        pkg = os.path.join(mm.asset_dir(), mm.PACKAGE_NAME)
        self.assertTrue(os.path.isfile(pkg), pkg)
        self.assertEqual(mm._sha256_local(pkg), mm.PACKAGE_SHA256)
        self.assertTrue(os.path.isfile(os.path.join(mm.asset_dir(), mm.HELPER_NAME)))

    def test_parse_helper_json(self):
        self.assertEqual(
            mm._parse_json('motd\n{"ok":true,"kind":"opens"}\n')["kind"], "opens")
        self.assertEqual(
            mm._parse_json('{"ok":false,"message":"x"}')["message"], "x")
        self.assertIsNone(mm._parse_json("not json"))

    def test_remote_sha_regex(self):
        sha = "a" * 64
        with mock.patch.object(mm.mcu_mod, "ssh", return_value=(0, "banner\n%s  /tmp/x\n" % sha, "")):
            self.assertEqual(mm._remote_sha("/tmp/x"), sha)
        with mock.patch.object(mm.mcu_mod, "ssh", return_value=(1, "", "boom")):
            self.assertEqual(mm._remote_sha("/tmp/x"), "")

    def test_status_from_probe_and_helper(self):
        state = {"active": "DooperJ/tesla-apviz-models/f1", "fullscreen_ui": False,
                 "pending": "", "content": "abc"}
        b64 = base64.b64encode(json.dumps(state).encode()).decode()
        probe_out = "\n".join([
            "ARCH=x86_64", "INSTALLED=1", "HELPER=1", "RUNNING=1",
            "REGISTERED=1", "MODEL_MOUNTED=1", "VERSION=0.2.0",
            "STATE_B64=" + b64, "APVIZ_SVC=run: apviz: (pid 1) 2s",
            "QTCAR_PID=42", "",
        ])
        helper_out = json.dumps({"ok": True, "kind": "opens", "expanded": False,
                                 "runtime": False, "state": False, "message": "支持自动展开"})

        def ssh(cmd, timeout=90):
            if "mcu2ctl fullscreen status" in cmd:
                return 0, helper_out, ""
            return 0, probe_out, ""

        with mock.patch.object(mm.mcu_mod, "tunnel_up", return_value=True), \
                mock.patch.object(mm.mcu_mod, "ssh", side_effect=ssh):
            s = mm._status_dict()
        self.assertTrue(s["ok"])
        self.assertTrue(s["installed"])
        self.assertTrue(s["running"])
        self.assertTrue(s["model_mounted"])
        self.assertEqual(s["active_model"], "DooperJ/tesla-apviz-models/f1")
        self.assertEqual(s["fullscreen_kind"], "opens")
        self.assertTrue(s["fullscreen_ok"])
        self.assertFalse(s["fullscreen_state"])
        self.assertFalse(s["fullscreen_runtime"])
        self.assertIn("自定义模型", s["msg"])

    def test_status_no_tunnel(self):
        with mock.patch.object(mm.mcu_mod, "tunnel_up", return_value=False):
            s = mm._status_dict()
        self.assertFalse(s["ok"])
        self.assertFalse(s["tunnel"])
        self.assertIn("SSH 隧道未连通", s["msg"])

    def test_status_uses_helper_state_when_state_file_missing(self):
        probe_out = "\n".join([
            "ARCH=x86_64", "INSTALLED=1", "HELPER=1", "RUNNING=0",
            "REGISTERED=0", "MODEL_MOUNTED=0", "VERSION=0.2.0",
            "STATE_B64=", "APVIZ_SVC=", "QTCAR_PID=", "",
        ])
        helper_out = json.dumps({"ok": True, "kind": "opens", "expanded": False,
                                 "runtime": False, "state": True, "message": "saved"})

        def ssh(cmd, timeout=90):
            return 0, (helper_out if "mcu2ctl fullscreen status" in cmd else probe_out), ""

        with mock.patch.object(mm.mcu_mod, "tunnel_up", return_value=True), \
                mock.patch.object(mm.mcu_mod, "ssh", side_effect=ssh):
            s = mm._status_dict()
        self.assertTrue(s["fullscreen_state"])
        self.assertFalse(s["fullscreen_runtime"])

    def test_install_rejects_missing_assets(self):
        with mock.patch.object(mm.mcu_mod, "tunnel_up", return_value=True), \
                mock.patch.object(mm, "asset_dir", return_value="/nonexistent-rootssh-assets"):
            r = mm.action_install()
        self.assertFalse(r["ok"])
        pkg_step = [x for x in r["steps"] if "检查本地安装包" in x["step"]]
        self.assertEqual(len(pkg_step), 1)
        self.assertFalse(pkg_step[0]["ok"])

    def test_install_success_uploads_verified_assets(self):
        calls = []
        helper_sha = mm._sha256_local(os.path.join(mm.asset_dir(), mm.HELPER_NAME))

        def upload(local, remote, timeout=240):
            calls.append(("upload", local, remote))
            return True, "mock"

        def remote_sha(remote):
            return mm.PACKAGE_SHA256 if remote.endswith(".tar.gz") else helper_sha

        def ssh(cmd, timeout=90):
            calls.append(("ssh", cmd, timeout))
            if cmd.strip() == "uname -m":
                return 0, "x86_64\n", ""
            return 0, "Installed to /home/thirdparty/apviz-models", ""

        with mock.patch.object(mm.mcu_mod, "tunnel_up", return_value=True), \
                mock.patch.object(mm, "_upload", side_effect=upload), \
                mock.patch.object(mm, "_remote_sha", side_effect=remote_sha), \
                mock.patch.object(mm.mcu_mod, "ssh", side_effect=ssh):
            r = mm.action_install()
        self.assertTrue(r["ok"], r)
        uploads = [c for c in calls if c[0] == "upload"]
        self.assertEqual([os.path.basename(c[1]) for c in uploads],
                         ["MCU2-Model-Manager-0.2.0.tar.gz", "mcu2ctl"])
        install_cmd = [c[1] for c in calls if c[0] == "ssh" and "install.sh" in c[1]][0]
        self.assertIn("scripts/stop.sh", install_cmd)
        self.assertIn("mcu2ctl", install_cmd)
        self.assertIn("rm -rf /usr/tesla/UI/assets/web-apps/tesla.apvizmodels", install_cmd)
        self.assertIn("printf '0.2.0", install_cmd)

    def test_fullscreen_stops_app_then_helper_then_starts(self):
        calls = []

        def ssh(cmd, timeout=90):
            calls.append(cmd)
            if "mcu2ctl fullscreen off" in cmd:
                return 0, json.dumps({"ok": True, "kind": "opens", "state": False,
                                      "message": "已关闭全屏 UI"}), ""
            return 0, "ok", ""

        st = {"ok": True, "installed": True, "helper": True, "running": True,
              "registered": True, "fullscreen_kind": "opens", "fullscreen_ok": True}
        with mock.patch.object(mm.mcu_mod, "tunnel_up", return_value=True), \
                mock.patch.object(mm, "_status_dict", return_value=st), \
                mock.patch.object(mm.mcu_mod, "ssh", side_effect=ssh):
            r = mm.action_fullscreen(False)
        self.assertTrue(r["ok"])
        self.assertIn("全屏 UI 已关闭", r["msg"])
        joined = "\n".join(calls)
        stop_at = joined.index("scripts/stop.sh")
        helper_at = joined.index("mcu2ctl fullscreen off")
        start_at = joined.index("scripts/start.sh")
        self.assertLess(stop_at, helper_at)
        self.assertLess(helper_at, start_at)

    def test_fullscreen_reports_restart_failure(self):
        st = {"ok": True, "installed": True, "helper": True, "running": True,
              "registered": True, "fullscreen_kind": "opens", "fullscreen_ok": True}

        def ssh(cmd, timeout=90):
            if "mcu2ctl fullscreen on" in cmd:
                return 0, json.dumps({"ok": True, "kind": "opens", "state": True}), ""
            if "scripts/start.sh" in cmd:
                return 1, "", "start failed"
            return 0, "ok", ""

        with mock.patch.object(mm.mcu_mod, "tunnel_up", return_value=True), \
                mock.patch.object(mm, "_status_dict", return_value=st), \
                mock.patch.object(mm, "_manager_alive", return_value=False), \
                mock.patch.object(mm.time, "sleep", return_value=None), \
                mock.patch.object(mm.mcu_mod, "ssh", side_effect=ssh):
            r = mm.action_fullscreen(True)
        self.assertFalse(r["ok"])
        self.assertIn("恢复车辆模型进程失败", r["msg"])

    def test_start_manager_tolerates_slow_pid_file(self):
        with mock.patch.object(mm.mcu_mod, "ssh", return_value=(1, "", "pid not ready")), \
                mock.patch.object(mm, "_manager_alive", side_effect=[False, True]), \
                mock.patch.object(mm.time, "sleep", return_value=None):
            ok, detail = mm._start_manager()
        self.assertTrue(ok)
        self.assertIn("随后已启动", detail)

    def test_fullscreen_timeout_does_not_restart_app(self):
        calls = []
        st = {"ok": True, "installed": True, "helper": True, "running": True,
              "registered": True, "fullscreen_kind": "opens", "fullscreen_ok": True}

        def ssh(cmd, timeout=90):
            calls.append(cmd)
            if "mcu2ctl fullscreen on" in cmd:
                return 124, "", "timeout"
            return 0, "ok", ""

        with mock.patch.object(mm.mcu_mod, "tunnel_up", return_value=True), \
                mock.patch.object(mm, "_status_dict", return_value=st), \
                mock.patch.object(mm.mcu_mod, "ssh", side_effect=ssh):
            r = mm.action_fullscreen(True)
        self.assertFalse(r["ok"])
        self.assertIn("超时", r["msg"])
        self.assertFalse(any("scripts/start.sh" in c for c in calls))


if __name__ == "__main__":
    unittest.main()
