#!/usr/bin/env python3
"""实车诊断（2026.26.200.11 fsd-cn）发现问题的回归测试。

覆盖：
  1. sr_enhance.status() 在无 xpin 固件（XP=NA）下 xpin_off 应为 True；
  2. mcu_mod.status() 的 webcam_full_ready 区分 B 区挂载 VAPI 与真实开启能力全放开；
  3. model_manager 识别 C 区 SR 增强挂载的 ap_visualization.zip，不误报自定义模型且
     action_factory() 拒绝误卸 SR 资源包；
  4. fixip.template.sh 与 lvm/ssh_agent.sh 提高 sshd MaxStartups/MaxSessions 防止限流丢连接；
  5. car_config.py 放宽 Tailscale 高延迟隧道超时；
  6. reapply_all.sh 委托 restore.py --restore，不硬写冲突的 FEATURE_fullSelfDriving；
  7. mac/ 与 win/scripts/ 共享文件逐字节一致。
"""
import base64
import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAC_DIR = os.path.join(ROOT, "mac")
WIN_SCRIPTS = os.path.join(ROOT, "win", "scripts")
sys.path.insert(0, MAC_DIR)

import mcu_mod  # noqa: E402
import model_manager as mm  # noqa: E402
import sr_enhance as SR  # noqa: E402


class TestCarDiagFixes(unittest.TestCase):
    def test_sr_status_xpin_off_accepts_na_and_zero(self):
        base = {
            "SZ": str(SR.FSD_CN_LIB_NEW_SIZE),
            "SZ2": str(SR.FSD_CN_ZIP_NEW_SIZE),
            "SH1": SR.FSD_CN_NEW_LIB,
            "SH2": "bb" * 32,
            "MTA": "1",
            "MTB": "1",
            "SV": "run: apviz: (pid 1) 10s",
        }
        for xp, expect in (("NA", True), ("0", True), ("1", False), ("", False)):
            st = dict(base, XP=xp)
            with mock.patch.object(SR, "tunnel_up", return_value=True), \
                    mock.patch.object(SR, "_stat_raw", return_value=(st, "")), \
                    mock.patch.object(SR, "_probe_patched_lib", return_value=True):
                r = SR.status()
            self.assertTrue(r["ok"])
            self.assertEqual(r["flags"]["xpin_off"], expect, f"XP={xp!r}")

    def test_mcu_status_webcam_full_ready_requires_state_not_just_vapi_mount(self):
        # 模拟实车状态：A 区 mcu + B 区 extras/drivemodes（三库均挂载，但未开 webcam_full）
        probe = "\n".join([
            "__BEGIN__",
            "xpin=NA",
            "bin=20882064",
            "patched=20882064",
            "mounted=yes",
            "flag=yes",
            "svc=run: qtcar-carserver: (pid 1) 100s",
            "sv=10",
            "hlmount=yes",
            "hlrun=run: hermes-livestream: (pid 2) 100s",
            'camdv="true"',
            "vapim=yes",
            "__END__",
        ])

        def fake_ssh_ok(cmd, timeout=90):
            if "__BEGIN__" in cmd:
                return True, probe, ""
            if "libQtCarGUI" in cmd:
                return True, "1\n", ""
            return True, "", ""

        with mock.patch.object(mcu_mod, "tunnel_up", return_value=True), \
                mock.patch.object(mcu_mod, "ssh_ok", side_effect=fake_ssh_ok), \
                mock.patch.object(mcu_mod, "_gui_meta", return_value={}), \
                mock.patch.object(mcu_mod, "gui_guard_active", return_value=True), \
                mock.patch.object(mcu_mod, "_noflash_ready", return_value=True):
            with mock.patch.object(mcu_mod, "webcam_full_active", return_value=False):
                r_off = mcu_mod.status()
            with mock.patch.object(mcu_mod, "webcam_full_active", return_value=True):
                r_on = mcu_mod.status()

        self.assertTrue(r_off["ok"])
        self.assertTrue(r_off["flags"]["xpin_off"])
        self.assertFalse(r_off["flags"]["webcam_full_ready"])
        self.assertTrue(r_on["flags"]["webcam_full_ready"])

    def test_model_manager_distinguishes_sr_zip_mount(self):
        self.assertTrue(mm._is_sr_zip_mount("/tesla/car-menu/ap_visualization.patch"))
        self.assertTrue(mm._is_sr_zip_mount("/home/tesla/car-menu/ap_visualization.patch"))
        self.assertTrue(mm._is_sr_zip_mount("/car-menu/ap_visualization.patch"))
        self.assertTrue(mm._is_sr_zip_mount("/tesla/car-menu/ap_visualization.new"))
        self.assertFalse(mm._is_sr_zip_mount("/thirdparty/apviz-models/data/models/f1.zip"))
        self.assertFalse(mm._is_sr_zip_mount(""))

        state = {"active": "", "fullscreen_ui": True}
        b64 = base64.b64encode(json.dumps(state).encode()).decode()
        probe_sr = "\n".join([
            "ARCH=x86_64", "INSTALLED=1", "HELPER=1", "RUNNING=1",
            "REGISTERED=1", "MODEL_MOUNTED=1",
            "MODEL_MOUNT_SRC=/tesla/car-menu/ap_visualization.patch",
            "VERSION=0.2.0", "STATE_B64=" + b64,
            "APVIZ_SVC=run: apviz: (pid 1) 10s", "QTCAR_PID=791", "",
        ])
        helper_out = json.dumps({"ok": True, "kind": "opens", "expanded": True,
                                 "runtime": True, "state": True, "message": "ok"})

        def ssh_sr(cmd, timeout=90):
            return 0, (helper_out if "mcu2ctl fullscreen status" in cmd else probe_sr), ""

        with mock.patch.object(mm.mcu_mod, "tunnel_up", return_value=True), \
                mock.patch.object(mm.mcu_mod, "ssh", side_effect=ssh_sr):
            s = mm._status_dict()
        self.assertTrue(s["ok"])
        self.assertFalse(s["model_mounted"])
        self.assertTrue(s["sr_zip_mounted"])
        self.assertIn("原厂 3D 模型", s["msg"])
        self.assertIn("SR 增强", s["msg"])

        # 非 SR 源挂载时仍识别为自定义模型
        probe_custom = probe_sr.replace(
            "MODEL_MOUNT_SRC=/tesla/car-menu/ap_visualization.patch",
            "MODEL_MOUNT_SRC=/thirdparty/apviz-models/data/models/f1.zip",
        )

        def ssh_custom(cmd, timeout=90):
            return 0, (helper_out if "mcu2ctl fullscreen status" in cmd else probe_custom), ""

        with mock.patch.object(mm.mcu_mod, "tunnel_up", return_value=True), \
                mock.patch.object(mm.mcu_mod, "ssh", side_effect=ssh_custom):
            s2 = mm._status_dict()
        self.assertTrue(s2["model_mounted"])
        self.assertFalse(s2["sr_zip_mounted"])

    def test_model_manager_factory_refuses_to_unmount_sr_zip(self):
        st = {
            "ok": True, "installed": True, "helper": True, "running": True,
            "registered": True, "model_mounted": False, "sr_zip_mounted": True,
        }
        with mock.patch.object(mm.mcu_mod, "tunnel_up", return_value=True), \
                mock.patch.object(mm, "_status_dict", return_value=st), \
                mock.patch.object(mm.mcu_mod, "ssh") as mssh:
            r = mm.action_factory()
        self.assertFalse(r["ok"])
        self.assertIn("SR 增强", r["msg"])
        mssh.assert_not_called()

    def test_sshd_configs_raise_maxstartups_and_maxsessions(self):
        for rel in ("fixip.template.sh", os.path.join("lvm", "ssh_agent.sh")):
            for base in (MAC_DIR, WIN_SCRIPTS):
                path = os.path.join(base, rel)
                with open(path, encoding="utf-8") as f:
                    txt = f.read()
                self.assertIn("MaxStartups 30:30:100", txt, path)
                self.assertIn("MaxSessions 20", txt, path)

    def test_car_config_timeouts_relaxed_for_tailscale(self):
        for path in (os.path.join(MAC_DIR, "car_config.py"),
                     os.path.join(WIN_SCRIPTS, "car_config.py")):
            with open(path, encoding="utf-8") as f:
                txt = f.read()
            self.assertIn('"ConnectTimeout=10"', txt, path)
            self.assertIn('ssh_run("echo __OK__", timeout=12)', txt, path)
            self.assertIn("timeout=45)", txt, path)

    def test_reapply_all_delegates_to_restore_without_fsd_flags(self):
        path = os.path.join(ROOT, "reapply_all.sh")
        with open(path, encoding="utf-8") as f:
            txt = f.read()
        self.assertIn("restore.py --restore", txt)
        self.assertNotIn("car_config.py --write", txt)
        self.assertNotIn("--id fsd", txt)

    def test_modified_shared_scripts_byte_identical_mac_win(self):
        for rel in (
            "sr_enhance.py",
            "mcu_mod.py",
            "model_manager.py",
            "fixip.template.sh",
            os.path.join("lvm", "ssh_agent.sh"),
        ):
            with open(os.path.join(MAC_DIR, rel), "rb") as f1, \
                    open(os.path.join(WIN_SCRIPTS, rel), "rb") as f2:
                self.assertEqual(f1.read(), f2.read(), rel)


if __name__ == "__main__":
    unittest.main()
