#!/usr/bin/env python3
"""Unit tests covering B1-B5 and M2/M3/M6 merge fixes."""
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAC_DIR = os.path.join(ROOT, "mac")
WIN_DIR = os.path.join(ROOT, "win", "scripts")
if MAC_DIR not in sys.path:
    sys.path.insert(0, MAC_DIR)

import mcu_mod  # noqa: E402
import car_patch  # noqa: E402
import eap_mod  # noqa: E402
import car_config  # noqa: E402
import restore  # noqa: E402
import agent_server  # noqa: E402


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestB1B2WebcamFull(unittest.TestCase):
    def test_apply_webcam_full_no_typeerror_no_xpin_and_abs_sdv(self):
        cmds = []

        def fake_ssh_ok(cmd, timeout=90):
            cmds.append(cmd)
            if "echo __NO_XPIN__" in cmd:
                return True, "__NO_XPIN__\n", ""
            if cmd.startswith("test -f "):
                return True, "ok\n", ""
            if "awk -v t=" in cmd and "{print 1}" in cmd:
                # _is_mounted -> BINPATH is mounted to trigger sv stop
                return True, ("1\n" if mcu_mod.BINPATH in cmd else ""), ""
            if "sv status " in cmd and "sv start" not in cmd and "sv restart" not in cmd:
                return True, "run: qtcar-carserver: (pid 123) 10s\n", ""
            if "sv stop " in cmd:
                return True, "stopped\n", ""
            if "mkdir -p /var/car-menu" in cmd:
                return True, "ok\n", ""
            if "awk -v t=" in cmd and '{print "m"}' in cmd:
                return True, "", ""
            if "mount --bind" in cmd:
                return True, "mounted\n", ""
            if "sv start " in cmd or "sv restart " in cmd:
                return True, "run: svc: (pid 200) 2s\n", ""
            if "remote_photobooth_enabled" in cmd:
                return True, "created\n", ""
            if "/usr/local/bin/sdv FEATURE_CamViewerServiceEnabled true" in cmd:
                return True, "sdv_ok\n", ""
            return True, "ok\n", ""

        patch_calls = []

        def fake_patch(copy, syms, skip_names=frozenset(), false_names=frozenset()):
            patch_calls.append((copy, len(cmds)))
            return {"ok": True, "written": [{"name": "x", "off": 0, "ok": True, "bytes": "b001c39090"}], "skipped": []}, None

        with mock.patch.object(mcu_mod, "tunnel_up", return_value=True), \
                mock.patch.object(mcu_mod, "ssh_ok", side_effect=fake_ssh_ok), \
                mock.patch.object(mcu_mod, "_patch_sym_entries", side_effect=fake_patch), \
                mock.patch.object(mcu_mod, "note_state"):
            res = mcu_mod.apply_webcam_full(do_restart=True)

        self.assertTrue(res["ok"], res)
        # B1: xpin tolerant（上游 xpin_off()：模块不存在时返回 __NO_XPIN__ 视为成功）
        self.assertTrue(any("else echo __NO_XPIN__" in c for c in cmds))
        # B1: absolute path /usr/local/bin/sdv with &&
        sdv_cmds = [c for c in cmds if "FEATURE_CamViewerServiceEnabled" in c]
        self.assertEqual(len(sdv_cmds), 1)
        self.assertIn("/usr/local/bin/sdv FEATURE_CamViewerServiceEnabled true && /usr/local/bin/sdv GUI_CamViewerServiceEnabled true && echo sdv_ok", sdv_cmds[0])
        # B2: QtCarServer chmod 755, shared libs chmod 644
        qcs_cp = [c for c in cmds if mcu_mod.PATCHED in c and "chmod " in c]
        self.assertEqual(len(qcs_cp), 1)
        self.assertIn("chmod 755 " + mcu_mod.PATCHED, qcs_cp[0])
        lib_cps = [c for c in cmds if (mcu_mod.GUI_COPY in c or mcu_mod.VAPI_COPY in c) and "chmod " in c]
        self.assertEqual(len(lib_cps), 2)
        for c in lib_cps:
            self.assertIn("chmod 644 ", c)
        # B2: sv stop qtcar-carserver happens BEFORE _patch_sym_entries(PATCHED)
        stop_idx = next(i for i, c in enumerate(cmds) if "sv stop qtcar-carserver" in c)
        qcs_patch_idx = next(idx for copy, idx in patch_calls if copy == mcu_mod.PATCHED)
        self.assertLess(stop_idx, qcs_patch_idx)
        # B2: sv start/restart runs after mount
        start_idx = next(i for i, c in enumerate(cmds) if "sv start qtcar-carserver" in c)
        self.assertGreater(start_idx, qcs_patch_idx)

    def test_apply_webcam_full_sdv_failure_reported(self):
        def fake_ssh_ok(cmd, timeout=90):
            if "echo __NO_XPIN__" in cmd:
                return True, "0\n", ""
            if cmd.startswith("test -f "):
                return False, "", "rc=1"
            if "remote_photobooth_enabled" in cmd:
                return True, "created\n", ""
            if "/usr/local/bin/sdv" in cmd:
                return False, "", "sdv not found"
            return True, "ok\n", ""

        with mock.patch.object(mcu_mod, "tunnel_up", return_value=True), \
                mock.patch.object(mcu_mod, "ssh_ok", side_effect=fake_ssh_ok), \
                mock.patch.object(mcu_mod, "note_state"):
            res = mcu_mod.apply_webcam_full(do_restart=True)
        self.assertFalse(res["ok"])
        sdv_step = [s for s in res["steps"] if "持久开关" in s["step"]][0]
        self.assertFalse(sdv_step["ok"])


class TestB3RevertMounts(unittest.TestCase):
    def test_revert_webcam_full_requires_tunnel(self):
        with mock.patch.object(mcu_mod, "tunnel_up", return_value=False):
            res = mcu_mod.revert_webcam_full()
        self.assertFalse(res["ok"])
        self.assertIn("隧道未连通", res["msg"])

    def test_revert_webcam_full_restarts_vapi_when_unused(self):
        cmds = []

        def fake_ssh_ok(cmd, timeout=90):
            cmds.append(cmd)
            return True, "ok\n", ""

        with mock.patch.object(mcu_mod, "tunnel_up", return_value=True), \
                mock.patch.object(mcu_mod, "_cv_patches_in_use", return_value=False), \
                mock.patch.object(mcu_mod, "_lib_in_use_by_groups", return_value=False), \
                mock.patch.object(mcu_mod, "_is_mounted", return_value=True), \
                mock.patch.object(mcu_mod, "_umount_all", return_value=(True, "left=0")), \
                mock.patch.object(mcu_mod, "ssh_ok", side_effect=fake_ssh_ok), \
                mock.patch.object(mcu_mod, "revert", return_value={"ok": True, "steps": []}), \
                mock.patch.object(mcu_mod, "note_state"):
            res = mcu_mod.revert_webcam_full()

        self.assertTrue(res["ok"], res)
        self.assertTrue(any("sv stop qtcar-vehicle" in c for c in cmds))
        self.assertTrue(any("rm -f " + mcu_mod.VAPI_COPY in c for c in cmds))
        self.assertTrue(any("sv start qtcar-vehicle" in c and "sv restart qtcar-vehicle" in c for c in cmds))

    def test_revert_webcam_full_preserves_vapi_when_b_uses_cv(self):
        cmds = []

        with mock.patch.object(mcu_mod, "tunnel_up", return_value=True), \
                mock.patch.object(mcu_mod, "_cv_patches_in_use", return_value=True), \
                mock.patch.object(mcu_mod, "_lib_in_use_by_groups", return_value=True), \
                mock.patch.object(mcu_mod, "_umount_all") as mock_umount, \
                mock.patch.object(mcu_mod, "ssh_ok", side_effect=lambda c, timeout=90: (cmds.append(c) or (True, "ok", ""))), \
                mock.patch.object(mcu_mod, "revert", return_value={"ok": True, "steps": []}), \
                mock.patch.object(mcu_mod, "note_state"):
            res = mcu_mod.revert_webcam_full()

        self.assertTrue(res["ok"], res)
        mock_umount.assert_not_called()
        self.assertFalse(any(mcu_mod.VAPI_COPY in c for c in cmds))
        self.assertTrue(any("保留 libQtCarVAPI 挂载" in s["step"] for s in res["steps"]))

    def test_car_patch_revert_lib_preserves_cg_cv_when_webcam_full_active(self):
        gid = "fsd"
        fake_d = {"bt": {f"{gid}_{i}": p["new"] for i, p in enumerate(car_patch.BY_ID[gid]["patches"])}}
        with mock.patch.object(car_patch, "_probe", side_effect=[(fake_d, ""), ({"bt": {}}, "")]), \
                mock.patch.object(car_patch, "ssh_ok", return_value=(True, "ok", "")), \
                mock.patch.object(car_patch.mcu_mod, "gui_guard_active", return_value=False), \
                mock.patch.object(car_patch.mcu_mod, "webcam_full_active", return_value=True), \
                mock.patch.object(car_patch.mcu_mod, "_umount_all") as mock_umount, \
                mock.patch.object(car_patch, "_note_group"):
            res = car_patch.revert_lib(gid)

        self.assertTrue(res["ok"], res)
        mock_umount.assert_not_called()
        kept = [s["step"] for s in res["steps"] if "保留" in s["step"]]
        self.assertTrue(any("CG" in k for k in kept))
        self.assertTrue(any("CV" in k for k in kept))

    def test_revert_gui_unmounts_residual_mount_without_guard_file(self):
        cmds = []

        def fake_ssh_ok(cmd, timeout=90):
            cmds.append(cmd)
            return True, "ok\n", ""

        with mock.patch.object(mcu_mod, "_gui_meta", return_value=None), \
                mock.patch.object(mcu_mod, "_is_mounted", return_value=True), \
                mock.patch.object(mcu_mod, "_cg_patches_in_use", return_value=False), \
                mock.patch.object(mcu_mod, "_umount_all", return_value=(True, "left=0")) as mock_umount, \
                mock.patch.object(mcu_mod, "ssh_ok", side_effect=fake_ssh_ok):
            steps = mcu_mod.revert_gui()

        mock_umount.assert_called_once_with(mcu_mod.GUI_LIB)
        self.assertTrue(any("sv stop qtcar" in c for c in cmds))
        self.assertTrue(any("rm -f " + mcu_mod.GUI_COPY in c for c in cmds))
        self.assertTrue(any("sv start qtcar" in c for c in cmds))
        self.assertTrue(all(s["ok"] for s in steps))


class TestB4EapAndFixip(unittest.TestCase):
    def test_eap_mod_no_bare_ldvs_and_keepalive_record_orig_guard(self):
        self.assertEqual(eap_mod.LDVS, "/usr/local/bin/ldvs")
        ka = eap_mod._keepalive_rendered()
        self.assertIn('LDVS="/usr/local/bin/ldvs"', ka)
        # Ensure no bare `ldvs` command remains in executable lines of keepalive
        for line in ka.splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s.startswith("log "):
                continue
            self.assertIsNone(re.search(r'(?<![/$"\w])ldvs\b', s), f"bare ldvs in line: {s}")
        self.assertIn('[ -s "$TMP" ]', ka)

    def test_install_autostart_hook_inserts_before_exit0_and_roundtrips(self):
        with tempfile.TemporaryDirectory() as td:
            fixip = os.path.join(td, "fixip.sh")
            orig_content = "#!/bin/sh\necho hi\nif true; then exit 0; fi\necho tail\nexit 0\n"
            with open(fixip, "w", encoding="utf-8") as f:
                f.write(orig_content)

            def run_local(cmd, timeout=30):
                # Redirect /tmp/eap.hook.tmp and /tmp/fixip.sh.tmp into temp dir
                c = cmd.replace("/tmp/eap.hook.tmp", os.path.join(td, "hook.tmp"))
                c = c.replace("/tmp/fixip.sh.tmp", os.path.join(td, "fixip.tmp"))
                p = subprocess.run(["/bin/sh", "-c", c], capture_output=True, text=True)
                return p.returncode == 0, p.stdout, p.stderr

            with mock.patch.object(eap_mod, "FIXIP", fixip), \
                    mock.patch.object(eap_mod, "ssh_ok", side_effect=run_local):
                ok1, out1 = eap_mod._install_autostart_hook()
                self.assertTrue(ok1, out1)
                self.assertEqual(out1, "inserted")
                with open(fixip, encoding="utf-8") as f:
                    after = f.read()
                self.assertIn(eap_mod.HOOK_BEGIN, after)
                self.assertIn(eap_mod.HOOK_END, after)
                self.assertLess(after.index(eap_mod.HOOK_END), after.rindex("exit 0"))
                self.assertTrue(after.rstrip().endswith("exit 0"))

                # Idempotent second install
                ok2, out2 = eap_mod._install_autostart_hook()
                self.assertTrue(ok2)
                self.assertEqual(out2, "already")

                # Remove restores original content
                okr, outr = eap_mod._remove_autostart_hook()
                self.assertTrue(okr, outr)
                with open(fixip, encoding="utf-8") as f:
                    restored = f.read()
                self.assertEqual(restored, orig_content)

    def test_install_autostart_hook_appends_when_no_exit0(self):
        with tempfile.TemporaryDirectory() as td:
            fixip = os.path.join(td, "fixip.sh")
            with open(fixip, "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\necho no_exit\n")

            def run_local(cmd, timeout=30):
                c = cmd.replace("/tmp/eap.hook.tmp", os.path.join(td, "hook.tmp"))
                c = c.replace("/tmp/fixip.sh.tmp", os.path.join(td, "fixip.tmp"))
                p = subprocess.run(["/bin/sh", "-c", c], capture_output=True, text=True)
                return p.returncode == 0, p.stdout, p.stderr

            with mock.patch.object(eap_mod, "FIXIP", fixip), \
                    mock.patch.object(eap_mod, "ssh_ok", side_effect=run_local):
                ok, out = eap_mod._install_autostart_hook()
                self.assertTrue(ok, out)
                with open(fixip, encoding="utf-8") as f:
                    after = f.read()
                self.assertIn("echo no_exit", after)
                self.assertIn(eap_mod.HOOK_BEGIN, after)

    def test_fixip_templates_trailing_newline_and_minus_f(self):
        for p in (os.path.join(MAC_DIR, "fixip.template.sh"),
                  os.path.join(WIN_DIR, "fixip.template.sh")):
            with open(p, "rb") as f:
                raw = f.read()
            self.assertTrue(raw.endswith(b"\n"), p)
            txt = raw.decode("utf-8")
            self.assertIn("[ -f /home/tailscale-kit/bin/tailscaled ]", txt)
            self.assertNotIn("[ -x /home/tailscale-kit/bin/tailscaled ]", txt)


class TestB5ParityAndBoolSame(unittest.TestCase):
    def test_mac_win_scripts_parity(self):
        for fname in ("mcu_mod.py", "car_patch.py", "eap_mod.py", "tesla_groups.py",
                      "fixip.template.sh", "restore.py", "agent_server.py"):
            with open(os.path.join(MAC_DIR, fname), "rb") as fm, \
                    open(os.path.join(WIN_DIR, fname), "rb") as fw:
                self.assertEqual(fm.read(), fw.read(), f"mismatch in {fname}")

    def test_car_config_parse_ldvs_and_bool_same_both_platforms(self):
        win_cc = _load_module("win_car_config", os.path.join(WIN_DIR, "car_config.py"))
        sample = "Name,Value\nVAPI_autopilot,Enhanced\nFEATURE_foo,true\nLEGACY_key=42\n"
        for mod in (car_config, win_cc):
            parsed = mod.parse_ldvs(sample)
            self.assertEqual(parsed["VAPI_autopilot"], "Enhanced")
            self.assertEqual(parsed["FEATURE_foo"], "true")
            self.assertEqual(parsed["LEGACY_key"], "42")
            self.assertNotIn("Name", parsed)
            # Bool comparisons
            self.assertTrue(mod._bool_same("true", "1"))
            self.assertTrue(mod._bool_same("false", "0"))
            self.assertFalse(mod._bool_same("true", "false"))
            # Non-bool comparisons must NOT false-positive
            self.assertFalse(mod._bool_same("2", "3"))
            self.assertFalse(mod._bool_same("Basic", "Enhanced"))
            self.assertFalse(mod._bool_same("", "false"))
            self.assertFalse(mod._bool_same("1", "2"))
            self.assertTrue(mod._bool_same("Enhanced", "Enhanced"))
            self.assertTrue(mod._bool_same("2", "2"))


class TestM2M3M6Fixes(unittest.TestCase):
    def test_restore_skips_duplicate_live_and_warns_noelon_conflict(self):
        called = []
        fake_state = {"mcu": 1, "live": 1, "groups": ["noelon"]}
        with mock.patch.object(restore.trs_state, "get", return_value=fake_state), \
                mock.patch.object(restore.mcu_mod, "tunnel_up", return_value=True), \
                mock.patch.object(restore.mcu_mod, "apply", side_effect=lambda: (called.append("mcu") or {"ok": True, "msg": "ok"})), \
                mock.patch.object(restore, "_live", side_effect=lambda: (called.append("live") or {"ok": True, "msg": "ok"})), \
                mock.patch.object(restore.car_patch, "apply_noelon", side_effect=lambda: (called.append("noelon") or {"ok": True, "msg": "ok"})):
            res = restore.restore()

        self.assertEqual(called, ["mcu", "noelon"])
        self.assertTrue(res["ok"])
        self.assertTrue(res.get("warnings"))
        self.assertIn("冲突提示", res["msg"])

    def _sym_lay(self):
        return {
            "segs": [(0x1000, 0x0, 0x2000)],
            "secs": {
                ".dynstr": {"off": 100, "size": 200},
                ".dynsym": {"off": 400, "size": 48},
            },
        }

    def test_sym_off_pulls_dynsym_base64_once_and_indexes_locally(self):
        import base64
        import struct
        mcu_mod._DYN_CACHE.clear()
        rec = struct.pack("<IBBHQQ", 5, 0, 0, 1, 0x1020, 16)
        blob = rec + b"\x00" * 24
        cmds = []

        def fake_ssh_ok(cmd, timeout=90):
            cmds.append(cmd)
            if "base64" in cmd:
                return True, base64.b64encode(blob).decode(), ""
            return True, "0\n", ""

        with mock.patch.object(mcu_mod, "_sym_stname", return_value=(5, None)), \
                mock.patch.object(mcu_mod, "ssh_ok", side_effect=fake_ssh_ok), \
                mock.patch.object(mcu_mod, "_rd", return_value=b"\x55\x48\x89\xe5\x90\x90"):
            r, err = mcu_mod._sym_off("/fake", self._sym_lay(), "_Z3foov")
            r2, err2 = mcu_mod._sym_off("/fake", self._sym_lay(), "_Z3foov")

        self.assertIsNone(err)
        self.assertEqual(r["off"], 0x20)
        self.assertIsNone(err2)
        self.assertEqual(r2["off"], 0x20)
        # .dynsym 只拉一次（base64），第二个符号走本地索引（_DYN_CACHE）
        pulls = [c for c in cmds if "base64" in c]
        self.assertEqual(len(pulls), 1, cmds)
        self.assertIn("tail -c +401 /fake", pulls[0])
        self.assertIn("head -c 48", pulls[0])
        self.assertFalse(any("dd if=" in c for c in cmds))
        mcu_mod._DYN_CACHE.clear()

    def test_sym_off_fallback_uses_tail_head_not_dd(self):
        import struct
        mcu_mod._DYN_CACHE.clear()
        rec = struct.pack("<IBBHQQ", 5, 0, 0, 1, 0x1020, 16)
        cmds = []

        def fake_ssh_ok(cmd, timeout=90):
            cmds.append(cmd)
            if "base64" in cmd:
                return False, "", "timeout"
            return True, "0\n", ""

        with mock.patch.object(mcu_mod, "_sym_stname", return_value=(5, None)), \
                mock.patch.object(mcu_mod, "ssh_ok", side_effect=fake_ssh_ok), \
                mock.patch.object(mcu_mod, "_rd", side_effect=[rec, b"\x55\x48\x89\xe5\x90\x90"]):
            r, err = mcu_mod._sym_off("/fake", self._sym_lay(), "_Z3foov")

        self.assertIsNone(err)
        self.assertEqual(r["off"], 0x20)
        self.assertFalse(any("dd if=" in c for c in cmds))
        self.assertTrue(any("tail -c +401 /fake" in c and "head -c 48" in c for c in cmds))
        mcu_mod._DYN_CACHE.clear()

    def test_xpin_off_skips_missing_module_and_noflash_helpers(self):
        cmds = []

        def fake_ssh_ok(cmd, timeout=90):
            cmds.append(cmd)
            if "else echo __NO_XPIN__" in cmd:
                return True, "__NO_XPIN__\n", ""
            return True, "ok\n", ""

        with mock.patch.object(mcu_mod, "ssh_ok", side_effect=fake_ssh_ok):
            ok, det, skipped = mcu_mod.xpin_off()
            ok2, det2 = mcu_mod.xpin_on()
        self.assertTrue(ok)
        self.assertTrue(skipped)
        self.assertIn("SKIP_NO_XPIN", det)
        self.assertTrue(ok2)
        self.assertIn("__NO_XPIN__", det2)
        self.assertEqual(mcu_mod.HEADLIGHT_OLD, "415741")
        self.assertEqual(mcu_mod.HEADLIGHT_NEW, "31c0c3")
        self.assertEqual(mcu_mod.SYM_HEADLIGHT, "_ZN20WebcamCommandHandler18headlightTimerTickEv")

    def test_tesla_groups_keep_fsd_cn_offsets_and_sym_names(self):
        import tesla_groups
        by_id = {g["id"]: g for g in tesla_groups.GROUPS}
        self.assertIn("extras", by_id)
        self.assertIn("media", by_id)
        fsd = by_id["fsd"]["patches"]
        # fsd-cn 实测偏移保留，同时带上 mangled 符号名供换构建时按 .dynsym 重定位
        has = [p for p in fsd if p["var"] == "CG" and "hasFSDControl" in p["sub"]][0]
        self.assertEqual(has["off"], 57967088)
        self.assertEqual(has.get("sym"), "_ZN12VehicleUtils13hasFSDControlEv")
        for g in ("vent", "theater", "otahide", "fsd"):
            for p in by_id[g]["patches"]:
                if "sym" in p:
                    self.assertTrue(p["sym"].startswith("_Z"))

    def test_agent_server_log_swallows_errors(self):
        with mock.patch.object(agent_server, "LOG", mock.Mock(open=mock.Mock(side_effect=OSError("disk full")))):
            # Should not raise
            agent_server.log("test line")


if __name__ == "__main__":
    unittest.main()
