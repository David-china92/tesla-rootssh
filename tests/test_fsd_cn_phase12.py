#!/usr/bin/env python3
"""Phase 1 + Phase 2 fsd-cn adaptation regression tests."""
import base64
import hashlib
import importlib.util
import json
import os
import struct
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAC_DIR = os.path.join(ROOT, "mac")
WIN_DIR = os.path.join(ROOT, "win", "scripts")
for d_ in (MAC_DIR,):
    if d_ not in sys.path:
        sys.path.insert(0, d_)

import car_patch  # noqa: E402
import tesla_groups  # noqa: E402
import mcu_mod  # noqa: E402
import car_config  # noqa: E402
import qtcarserver  # noqa: E402


def _sym_lay():
    return {
        "segs": [(0x1000, 0x0, 0x2000)],
        "secs": {
            ".dynstr": {"off": 100, "size": 200},
            ".dynsym": {"off": 400, "size": 48},
        },
    }


class TestPhase1Noelon(unittest.TestCase):
    def test_state_noelon_dynamic_target_count(self):
        ok_odin = {"ICE_INFO_EXECUTE-SCRIPT.py": ("1", "0"),
                   "ICE_INFO_SV-COMMAND.py": ("1", "0"),
                   "CID_EXEC.py": ("1", "0")}
        # fsd-cn: 16/16 存在目标都桩化 + odin 完成 → on
        d = {"n_stub": "16", "n_target": "16", "no": ok_odin}
        st = car_patch._state_noelon(d)
        self.assertEqual(st["state"], "on")
        self.assertEqual(st["svc_total"], 16)
        self.assertEqual(st["patches"], 16 + len(car_patch.ODIN_FILES))
        # 原版 17/17
        st17 = car_patch._state_noelon({"n_stub": "17", "n_target": "17", "no": ok_odin})
        self.assertEqual(st17["state"], "on")
        # 16/17 仍为 partial，不误判完成
        st_bad = car_patch._state_noelon({"n_stub": "16", "n_target": "17", "no": ok_odin})
        self.assertEqual(st_bad["state"], "partial")
        # 全未桩且 odin 未改 → off
        st_off = car_patch._state_noelon({
            "n_stub": "0", "n_target": "16",
            "no": {k: ("0", "0") for k in ok_odin}})
        self.assertEqual(st_off["state"], "off")
        # 目标数为 0 不能算完成
        st_zero = car_patch._state_noelon({"n_stub": "0", "n_target": "0", "no": ok_odin})
        self.assertNotEqual(st_zero["state"], "on")

    def test_probe_queries_actual_existing_target_services(self):
        cmds = []

        def fake_ssh_ok(cmd, timeout=90):
            cmds.append(cmd)
            body = ["echo __B__", "NS 16", "NT 16", "NK 1"]
            for _, base, _o, _n in car_patch.ODIN_FILES:
                body.append("NO %s 1 0" % base)
            body.append("echo __E__")
            return True, "\n".join(body) + "\n", ""

        with mock.patch.object(car_patch, "ssh_ok", side_effect=fake_ssh_ok):
            d, err = car_patch._probe(["noelon"])
        self.assertEqual(err, "")
        self.assertEqual(d["n_target"], "16")
        self.assertEqual(d["n_stub"], "16")
        joined = "\n".join(cmds)
        self.assertIn("NT ", joined)
        self.assertIn("data-upload-manager", joined)
        self.assertEqual(car_patch._state_noelon(d)["state"], "on")

    def test_apply_noelon_dynamic_count_success_and_failure(self):
        cmds = []

        def fake_ssh_ok(cmd, timeout=90):
            cmds.append(cmd)
            if "__NE__" in cmd:
                return True, "noise\n__NE__ 16 16\n", ""
            if "mkdir -p /var/car-menu/odin" in cmd:
                return True, "1\n1\n1\n", ""
            if "mount --bind /var/car-menu/odin" in cmd:
                return True, "ok\n", ""
            return True, "ok\n", ""

        with mock.patch.object(car_patch, "ssh_ok", side_effect=fake_ssh_ok), \
                mock.patch.object(car_patch, "status",
                                  return_value={"ok": True, "groups": {"noelon": {"state": "on"}}}), \
                mock.patch.object(car_patch, "_note_group"):
            res = car_patch.apply_noelon()
        self.assertTrue(res["ok"], res)
        self.assertTrue(res["steps"][0]["ok"])
        self.assertIn("16/16", res["steps"][0]["detail"])
        self.assertIn("16 个后台服务", res["msg"])
        self.assertIn("__NE__", "\n".join(cmds))

        def fake_fail(cmd, timeout=90):
            if "__NE__" in cmd:
                return True, "__NE__ 16 15\n", ""
            if "mkdir -p /var/car-menu/odin" in cmd:
                return True, "1\n1\n1\n", ""
            return True, "ok\n", ""

        with mock.patch.object(car_patch, "ssh_ok", side_effect=fake_fail), \
                mock.patch.object(car_patch, "status",
                                  return_value={"ok": True, "groups": {"noelon": {"state": "partial"}}}), \
                mock.patch.object(car_patch, "_note_group"):
            res2 = car_patch.apply_noelon()
        self.assertFalse(res2["ok"])
        self.assertFalse(res2["steps"][0]["ok"])
        self.assertIn("15/16", res2["steps"][0]["detail"])


class TestPhase1SymsAndReloc(unittest.TestCase):
    def test_extras_media_all_have_syms_matching_fsd_cn_offsets(self):
        exp = {
            "extras": [
                ("CG", 57918048, "_ZN12VehicleUtils19supportsVentShutoffEv"),
                ("CV", 7284608, "_ZN12VehicleUtils19supportsVentShutoffEv"),
                ("CG", 57924880, "_ZN12VehicleUtils24hasTractionControlSliderEv"),
                ("CV", 7291440, "_ZN12VehicleUtils24hasTractionControlSliderEv"),
                ("CG", 57904864, "_ZN12VehicleUtils19isSmartShiftEnabledEv"),
                ("CV", 7271424, "_ZN12VehicleUtils19isSmartShiftEnabledEv"),
                ("CG", 57970000, "_ZN12VehicleUtils18hasFSDStopsControlEv"),
                ("CV", 7336560, "_ZN12VehicleUtils18hasFSDStopsControlEv"),
                ("CG", 57970160, "_ZN12VehicleUtils23hasFSDFollowCipvOnGreenEv"),
                ("CV", 7336720, "_ZN12VehicleUtils23hasFSDFollowCipvOnGreenEv"),
                ("CG", 57970336, "_ZN12VehicleUtils24isFSDStopsControlAllowedEv"),
                ("CV", 7336896, "_ZN12VehicleUtils24isFSDStopsControlAllowedEv"),
                ("CG", 57851136, "_ZN12VehicleUtils15hasFSDStopsMapsEv"),
                ("CV", 7217696, "_ZN12VehicleUtils15hasFSDStopsMapsEv"),
                ("CG", 57940704, "_ZN12VehicleUtils23isStopsLocationApprovedEv"),
                ("CV", 7307264, "_ZN12VehicleUtils23isStopsLocationApprovedEv"),
                ("CG", 37540960, "_ZN20SoftwareInstallPopup9canUpdateEv"),
            ],
            "media": [
                ("CG", 44200640, "_ZN14TheaterManager14theaterAllowedEi"),
                ("CG", 49444928, "_ZN12VideoManager28allowVideoPlaybackInAllGearsEv"),
                ("CG", 57838912, "_ZN12VehicleUtils27fullscreenAppsInGearAllowedEv"),
                ("CG", 38158704, "_ZN21ScheduleStatusBarItem22updateAvailableChangedEv"),
                ("CG", 50403312, "_ZN24SoftwareUpdateStatusItem10updateIconEv"),
                ("CG", 41744304, "_ZN21SoftwareUpdateManager11gearChangedEv"),
            ],
        }
        for gid, rows in exp.items():
            ps = tesla_groups.BY_ID[gid]["patches"]
            self.assertEqual(len(ps), len(rows), gid)
            for p, (var, off, sym) in zip(ps, rows):
                self.assertEqual(p["var"], var)
                self.assertEqual(p["off"], off)
                self.assertEqual(p.get("sym"), sym)
                self.assertTrue(p["sym"].startswith("_Z"))
                self.assertTrue(p["old"] and p["new"])
                self.assertEqual(len(p["old"]) % 2, 0)
                self.assertEqual(len(p["new"]) % 2, 0)

    def test_sym_off_reads_enough_bytes_for_long_old(self):
        mcu_mod._DYN_CACHE.clear()
        rec = struct.pack("<IBBHQQ", 5, 0, 0, 1, 0x1020, 16)
        reads = []

        def fake_rd(path, off, n, timeout=90):
            reads.append((path, off, n))
            return b"\x11" * n

        with mock.patch.object(mcu_mod, "_sym_stname", return_value=(5, None)), \
                mock.patch.object(mcu_mod, "_dynsym_blob", return_value=(rec + b"\x00" * 24, None)), \
                mock.patch.object(mcu_mod, "_rd", side_effect=fake_rd):
            r, err = mcu_mod._sym_off("/fake", _sym_lay(), "_Zlongfunc")
            self.assertIsNone(err)
            self.assertGreaterEqual(reads[-1][2], 32)
            self.assertEqual(len(r["old"]), 64)
            r2, err2 = mcu_mod._sym_off("/fake", _sym_lay(), "_Zlongfunc", n=12)
            self.assertIsNone(err2)
            self.assertEqual(reads[-1][2], 12)
            self.assertEqual(len(r2["old"]), 24)

    def test_ensure_layout_relocates_12byte_old_and_reports_short(self):
        fake_g = {
            "id": "fakegrp", "title": "t", "desc": "d",
            "patches": [
                {"sub": "long", "var": "CG", "off": 111,
                 "old": "aa" * 12, "sym": "_ZN3Foo3barEv", "new": "bb" * 12},
            ],
        }
        saved = {}
        with mock.patch.dict(car_patch.BY_ID, {"fakegrp": fake_g}), \
                mock.patch.object(car_patch, "_layout", return_value={}), \
                mock.patch.object(car_patch, "_file_sizes", return_value={"CG": "100"}), \
                mock.patch.object(car_patch, "_save_layout", side_effect=lambda l: saved.setdefault("l", l) or True), \
                mock.patch.object(mcu_mod, "_elf_layout", return_value={"segs": [], "secs": {}}), \
                mock.patch.object(mcu_mod, "_sym_off",
                                  return_value=({"off": 222, "old": "cc" * 32, "size": 50}, None)) as ms:
            n, notes = car_patch._ensure_layout("fakegrp", ["CG"], force=True)
        self.assertEqual(n, 1)
        self.assertEqual(notes, [])
        self.assertGreaterEqual(ms.call_args.kwargs.get("n", 32), 32)
        lay = saved["l"]["fakegrp"]["map"]
        key = next(iter(lay))
        self.assertEqual(lay[key]["off"], 222)
        self.assertEqual(lay[key]["old"], "cc" * 12)

        with mock.patch.dict(car_patch.BY_ID, {"fakegrp": fake_g}), \
                mock.patch.object(car_patch, "_layout", return_value={}), \
                mock.patch.object(car_patch, "_file_sizes", return_value={"CG": "100"}), \
                mock.patch.object(car_patch, "_save_layout", return_value=True), \
                mock.patch.object(mcu_mod, "_elf_layout", return_value={"segs": [], "secs": {}}), \
                mock.patch.object(mcu_mod, "_sym_off",
                                  return_value=({"off": 222, "old": "cc" * 4, "size": 50}, None)):
            n2, notes2 = car_patch._ensure_layout("fakegrp", ["CG"], force=True)
        self.assertEqual(n2, 0)
        self.assertTrue(any("入口字节不够长" in x for x in notes2), notes2)

    def test_patch_sym_entries_missing_symbol_is_loud_failure(self):
        r_ok = {"off": 16, "old": "4157415641", "size": 80, "vaddr": 0x20, "sym": "_Zfoo"}
        cmds = []

        def fake_ssh_ok(cmd, timeout=90):
            cmds.append(cmd)
            if "echo P0" in cmd:
                return True, "P0 b001c39090\n", ""
            return True, "", ""

        targets = [("foo", "_Zfoo"), ("bar", "_Zbar")]
        with mock.patch.object(mcu_mod, "_elf_layout", return_value={"segs": [], "secs": {}}), \
                mock.patch.object(mcu_mod, "_sym_off",
                                  side_effect=[(r_ok, None), (None, "在 .dynstr 里找不到符号名 _Zbar")]), \
                mock.patch.object(mcu_mod, "ssh_ok", side_effect=fake_ssh_ok):
            pr, err = mcu_mod._patch_sym_entries("/fake", targets)
        self.assertIsNone(err)
        self.assertFalse(pr["ok"])
        self.assertEqual(len(pr["missing"]), 1)
        self.assertEqual(pr["missing"][0]["name"], "bar")
        self.assertTrue(any(s["name"] == "bar" and s["status"].startswith("miss") for s in pr["skipped"]))
        self.assertTrue(pr["written"][0]["ok"])


class TestPhase1LocateAndConfig(unittest.TestCase):
    def _known_file(self, good=True):
        fd, path = tempfile.mkstemp()
        os.close(fd)
        total = 0xC1852C + 16
        buf = bytearray(total)
        k = qtcarserver.KNOWN["2026.26.200.11"]
        for p in k["patches"]:
            old = bytes.fromhex(p["old"])
            buf[p["offset"]:p["offset"] + len(old)] = old
        if not good:
            buf[0xC183F7] = 0x00
        with open(path, "wb") as f:
            f.write(buf)
        return path, hashlib.sha256(bytes(buf)).hexdigest()

    def test_qtcarserver_fallback_refuses_non_known_build(self):
        path, sha = self._known_file(good=True)
        try:
            with mock.patch.object(qtcarserver, "_load_deps",
                                   side_effect=ImportError("No module named 'capstone'")):
                r = qtcarserver.locate(path)
            self.assertTrue(r["ok"], r)
            self.assertEqual(r["source"], "builtin")
            self.assertEqual(r["sha256"], sha)
            self.assertIn("内置偏移", r["note"])
        finally:
            os.unlink(path)

        path2, sha2 = self._known_file(good=False)
        try:
            with mock.patch.object(qtcarserver, "_load_deps",
                                   side_effect=ImportError("No module named 'elftools'")):
                r2 = qtcarserver.locate(path2)
            self.assertFalse(r2["ok"])
            self.assertIn("缺少 capstone/pyelftools", r2["msg"])
            self.assertIn("不能套用", r2["msg"])
            self.assertEqual(r2["sha256"], sha2)
            # 已知 fsd-cn 哈希时给明确提示
            with mock.patch.object(qtcarserver, "FSD_CN_LIB_SHA256",
                                   {sha2: "libQtCarGUI.so.1.0.0"}):
                r3 = qtcarserver.locate(path2)
            self.assertFalse(r3["ok"])
            self.assertIn("fsd-cn", r3["msg"])
            self.assertIn("libQtCarGUI", r3["msg"])
        finally:
            os.unlink(path2)

    def test_car_config_dump_marks_live_missing_keys_and_export(self):
        catalog = [
            {"key": "K_PRESENT", "kind": "Bool", "module": "M", "desc": "d1", "default": "false"},
            {"key": "K_MISSING", "kind": "Bool", "module": "M", "desc": "d2", "default": "true"},
        ]
        live = {"K_PRESENT": "true"}
        with mock.patch.object(car_config, "load_catalog", return_value=catalog), \
                mock.patch.object(car_config, "tunnel_up", return_value=True), \
                mock.patch.object(car_config, "read_live", return_value=(live, None)), \
                mock.patch.object(car_config, "save_initial"), \
                mock.patch.object(car_config, "load_initial", return_value={}):
            d = car_config.dump()
        self.assertEqual(d["total"], 2)
        self.assertEqual(d["live_missing"], 1)
        it = {x["key"]: x for x in d["items"]}
        self.assertFalse(it["K_PRESENT"]["live_missing"])
        self.assertEqual(it["K_PRESENT"]["source"], "live")
        self.assertEqual(it["K_PRESENT"]["current"], "true")
        self.assertTrue(it["K_MISSING"]["live_missing"])
        self.assertEqual(it["K_MISSING"]["source"], "default")
        self.assertEqual(it["K_MISSING"]["current"], "true")
        # 保持旧字段向后兼容
        for k in ("key", "kind", "module", "desc", "default", "current",
                  "initial", "changed", "editable"):
            self.assertIn(k, it["K_MISSING"])
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "cfg.csv")
            with mock.patch.object(car_config, "dump", return_value=d), \
                    mock.patch.object(car_config, "ensure_backup"):
                car_config.export_csv(out)
            with open(out, encoding="utf-8-sig") as f:
                txt = f.read()
            self.assertIn("车机是否有此键", txt)
            self.assertIn("本构建无此键", txt)

    def test_car_config_dump_offline_does_not_mark_missing(self):
        catalog = [{"key": "K1", "kind": "Bool", "module": "M", "desc": "d", "default": "false"}]
        with mock.patch.object(car_config, "load_catalog", return_value=catalog), \
                mock.patch.object(car_config, "tunnel_up", return_value=False), \
                mock.patch.object(car_config, "load_initial", return_value={}):
            d = car_config.dump()
        self.assertTrue(d["offline"])
        self.assertEqual(d["live_missing"], 0)
        self.assertFalse(d["items"][0]["live_missing"])
        self.assertEqual(d["items"][0]["source"], "offline")


class TestPhase2DataAndProfiles(unittest.TestCase):
    def setUp(self):
        self._orig_prof = car_patch._PROFILE
        car_patch._PROFILE = "fsd-cn"

    def tearDown(self):
        car_patch._PROFILE = self._orig_prof

    def test_detect_profile_and_per_build_entries(self):
        self.assertEqual(car_patch.detect_profile({"CG": "79864856"}), "fsd-cn")
        self.assertEqual(car_patch.detect_profile({"CV": 13733768, "CU": 5391480}), "fsd-cn")
        self.assertEqual(car_patch.detect_profile({"CG": 87861240}), "default")
        self.assertEqual(car_patch.detect_profile({}), "default")
        self.assertEqual(car_patch.detect_profile({"CG": "79864856", "CV": "1"}), "default")
        # AP 限速双构建表
        g = tesla_groups.BY_ID["drivemodes"]
        ap = [p for p in g["patches"] if p["sub"] == "AP 速度限制（2 处）"]
        self.assertEqual([p["off"] for p in ap], [7900101, 7932238])
        e_f = [car_patch._entry_for_build(p, "fsd-cn")[0] for p in ap]
        e_d = [car_patch._entry_for_build(p, "default")[0] for p in ap]
        self.assertEqual([(x["off"], x["old"], x["new"]) for x in e_f],
                         [(7531762, "83e07f", "83c880"), (7537822, "83e001", "31c090")])
        self.assertEqual([(x["off"], x["old"], x["new"]) for x in e_d],
                         [(7900101, "83e07f", "83c880"), (7932238, "83e001", "31c090")])
        # 跳过条目
        intro = tesla_groups.BY_ID["vent"]["patches"][1]
        self.assertIsNone(car_patch._entry_for_build(intro, "fsd-cn")[0])
        self.assertIn("fsd-cn", car_patch._entry_for_build(intro, "fsd-cn")[1])
        self.assertIsNotNone(car_patch._entry_for_build(intro, "default")[0])
        uss2 = [p for p in g["patches"] if "USS" in p["sub"]][1]
        self.assertIsNone(car_patch._entry_for_build(uss2, "fsd-cn")[0])
        self.assertIsNotNone(car_patch._entry_for_build(uss2, "default")[0])

    def test_fsd_cn_effective_counts_and_skips(self):
        exp = {
            "vent": (1, 1), "theater": (3, 9), "drivemodes": (18, 6),
            "otahide": (4, 0), "summon": (0, 3), "fsd": (24, 0),
            "extras": (17, 0), "media": (6, 0),
        }
        for gid, (neff, nskip) in exp.items():
            eff = car_patch._eff_patches(gid, "fsd-cn")
            sk = car_patch._skipped_entries(gid, "fsd-cn")
            self.assertEqual(len(eff), neff, gid)
            self.assertEqual(len(sk), nskip, gid)
            for x in sk:
                self.assertTrue(x["reason"])
        # fsd-cn 关键站点
        dm = {(p["var"], p["off"]): p for p in car_patch._eff_patches("drivemodes", "fsd-cn")}
        self.assertIn(("CV", 7531762), dm)
        self.assertEqual(dm[("CV", 7531762)]["old"], "83e07f")
        self.assertIn(("CV", 7537822), dm)
        self.assertEqual(dm[("CV", 7537822)]["old"], "83e001")
        self.assertIn(("CV", 9494911), dm)
        self.assertEqual(dm[("CV", 9494911)]["old"], "0f85e3000000")
        self.assertEqual(dm[("CV", 9494911)]["new"], "909090909090")
        self.assertIn(("CV", 7212768), dm)
        self.assertEqual(dm[("CV", 7212768)]["sym"], "_ZN12VehicleUtils19isSmartShiftAllowedEv")
        # 原版构建保持原有条目数且不跳过
        for gid in ("vent", "theater", "drivemodes", "otahide", "summon", "fsd"):
            self.assertEqual(len(car_patch._eff_patches(gid, "default")),
                             len(tesla_groups.BY_ID[gid]["patches"]), gid)
            self.assertEqual(car_patch._skipped_entries(gid, "default"), [], gid)

    def test_effective_entries_have_no_conflicting_overlaps(self):
        for prof in ("fsd-cn", "default"):
            allp = []
            for g in tesla_groups.GROUPS:
                for i, p in enumerate(car_patch._eff_patches(g["id"], prof)):
                    allp.append((g["id"], p))
            for a in range(len(allp)):
                for b in range(a + 1, len(allp)):
                    ga, pa = allp[a]
                    gb, pb = allp[b]
                    if pa["var"] != pb["var"]:
                        continue
                    a0, a1 = int(pa["off"]), int(pa["off"]) + len(pa["new"]) // 2
                    b0, b1 = int(pb["off"]), int(pb["off"]) + len(pb["new"]) // 2
                    if a0 < b1 and b0 < a1:
                        self.assertEqual(a0, b0, (prof, ga, gb, pa, pb))
                        self.assertEqual(pa["new"].lower(), pb["new"].lower(),
                                         (prof, ga, gb, pa, pb))
                        self.assertEqual((pa.get("sym")), (pb.get("sym")),
                                         (prof, ga, gb, pa, pb))

    def test_shared_entries_do_not_misreport_group_state(self):
        # extras 应用后：共享字节 new，但 drivemodes 自己的独有条目仍 old → drivemodes off
        overlay = {}
        for p in car_patch._eff_patches("extras", "fsd-cn"):
            overlay[(p["var"], int(p["off"]))] = p["new"]

        def probe_for(gids):
            bt = {}
            for gid in gids:
                for i, p in enumerate(car_patch._eff_patches(gid, "fsd-cn")):
                    bt["%s_%d" % (gid, i)] = overlay.get(
                        (p["var"], int(p["off"])), p["old"]).lower()
            return {"bt": bt}

        d = probe_for(["extras", "drivemodes"])
        self.assertEqual(car_patch._classify(tesla_groups.BY_ID["extras"], d), "on")
        self.assertEqual(car_patch._classify(tesla_groups.BY_ID["drivemodes"], d), "off")
        # 再把 drivemodes 也应用 → on
        for p in car_patch._eff_patches("drivemodes", "fsd-cn"):
            overlay[(p["var"], int(p["off"]))] = p["new"]
        d2 = probe_for(["extras", "drivemodes"])
        self.assertEqual(car_patch._classify(tesla_groups.BY_ID["drivemodes"], d2), "on")

    def test_revert_keeps_shared_bytes_used_by_other_group(self):
        gid = "extras"
        g = tesla_groups.BY_ID[gid]
        eff = car_patch._eff_patches(gid, "fsd-cn")
        d_self = {"bt": {"%s_%d" % (gid, i): p["new"] for i, p in enumerate(eff)}}
        others = [x for x in car_patch.ALL_IDS if x in car_patch.KINDS and car_patch.KINDS[x] == "lib" and x != gid]
        bt_others = {}
        for og in others:
            for i, p in enumerate(car_patch._eff_patches(og, "fsd-cn")):
                bt_others["%s_%d" % (og, i)] = p["new"]
        cmds = []

        def fake_ssh(cmd, timeout=90):
            cmds.append(cmd)
            return True, "ok\n", ""

        d_other = {"bt": bt_others}
        kept_expected = 0
        for p in eff:
            shared_others = [oid for oid in others
                             if any(car_patch._entry_shared(p, q)
                                    for q in car_patch._eff_patches(oid, "fsd-cn"))]
            if shared_others and any(car_patch._other_engaged(oid, d_other, eff)
                                     for oid in shared_others):
                kept_expected += 1
        with mock.patch.object(car_patch, "_layout", return_value={}), \
                mock.patch.object(car_patch, "_probe", side_effect=[(d_self, ""), ({"bt": bt_others}, "")]), \
                mock.patch.object(car_patch, "ssh_ok", side_effect=fake_ssh), \
                mock.patch.object(car_patch.mcu_mod, "gui_guard_active", return_value=False), \
                mock.patch.object(car_patch.mcu_mod, "webcam_full_active", return_value=False), \
                mock.patch.object(car_patch.mcu_mod, "_umount_all", return_value=(True, "left=0")), \
                mock.patch.object(car_patch, "_note_group"):
            res = car_patch.revert_lib(gid)
        self.assertTrue(res["ok"], res)
        restore_steps = [s for s in res["steps"] if s["step"].startswith("还原原版字节")]
        self.assertTrue(restore_steps)
        n_revert = len(eff) - kept_expected
        self.assertTrue(n_revert == 0 or ("（%d 处）" % n_revert) in restore_steps[0]["step"])
        kept_steps = [s for s in res["steps"] if s["step"].startswith("保留共用补丁字节")]
        self.assertTrue(kept_steps)
        self.assertIn("（%d 处）" % kept_expected, kept_steps[0]["step"])

    def test_ui_copy_and_platform_parity(self):
        with open(os.path.join(MAC_DIR, "app", "RootSSH", "main.swift"), encoding="utf-8") as f:
            sw = f.read()
        self.assertIn('junc_supported', sw)
        self.assertIn("本构建跳过", sw)
        self.assertIn("本构建无此键", sw)
        self.assertIn("同偏移共用条目", sw)
        with open(os.path.join(ROOT, "win", "PageMcu.cs"), encoding="utf-8") as f:
            cs = f.read()
        self.assertIn("junc_supported", cs)
        self.assertIn("路口鸟瞰（本构建跳过）", cs)
        self.assertIn("同偏移共用条目", cs)
        for gid in ("vent", "theater", "drivemodes", "otahide", "summon"):
            self.assertIn(tesla_groups.BY_ID[gid]["title"], cs)
        with open(os.path.join(ROOT, "win", "PageConfig.cs"), encoding="utf-8") as f:
            pc = f.read()
        self.assertIn("live_missing", pc)
        self.assertIn("本构建无此键", pc)
        # 除 car_config 平台差异外共享 Python 文件逐字节一致
        for fn in ("tesla_groups.py", "car_patch.py", "mcu_mod.py", "qtcarserver.py", "restore.py"):
            with open(os.path.join(MAC_DIR, fn), "rb") as f:
                a = f.read()
            with open(os.path.join(WIN_DIR, fn), "rb") as f:
                b = f.read()
            self.assertEqual(a, b, fn)


class TestRestoreSkipped(unittest.TestCase):
    def test_restore_treats_all_skipped_group_as_warning_not_failure(self):
        import restore
        calls = []

        def fake_apply(gid):
            calls.append(gid)
            if gid == "summon":
                return {"ok": False, "msg": "本构建下本组没有可应用的补丁条目（全部安全跳过），已中止"}
            return {"ok": True, "msg": "已启用 extras", "steps": [],
                    "skipped": [{"sub": "x", "reason": "r"}]}

        with mock.patch.object(restore.trs_state, "get",
                               return_value={"groups": ["summon", "extras"]}), \
                mock.patch.object(restore.mcu_mod, "tunnel_up", return_value=True), \
                mock.patch.object(restore.car_patch, "apply_lib", side_effect=fake_apply):
            res = restore.restore()
        self.assertTrue(res["ok"], res)
        self.assertEqual(calls, ["summon", "extras"])
        self.assertTrue(any("安全跳过" in w for w in res["warnings"]))
        summon_step = [s for s in res["steps"] if "禁用后台服务" in s["step"] or "召唤" in s["step"]]
        self.assertTrue(summon_step and summon_step[0]["ok"])


if __name__ == "__main__":
    unittest.main()
