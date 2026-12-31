"""Local-only tests for configuration snapshots, exports and uninstall boundaries."""
import csv
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("config_under_test", ROOT / "mac/car_config.py")
config = importlib.util.module_from_spec(spec)
spec.loader.exec_module(config)

A, B = "ABC12345678901234", "ABC12345678901235"
CATALOG = [dict(key=k, kind="Bool", module="test", desc='逗号,引号"\n换行', default="false")
           for k in ("ONE", "TWO")]


class ConfigTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        for patch in (mock.patch.object(config, "BACKUP", folder.name),
                      mock.patch.object(config, "load_catalog", return_value=CATALOG),
                      mock.patch.object(config, "tunnel_up", return_value=False),
                      mock.patch.object(config, "ssh_run", side_effect=AssertionError("no network"))):
            patch.start()
            self.addCleanup(patch.stop)

    def snapshot(self, vals):
        with mock.patch.object(config, "read_live", return_value=(vals, None)):
            return config.dump()

    def test_platform_parity(self):
        self.assertEqual((ROOT / "mac/car_config.py").read_bytes(),
                         (ROOT / "win/scripts/car_config.py").read_bytes())

    def test_legacy_untouched_and_separate_vehicles(self):
        old = self.dir / "initial_config.json"
        old.write_text('{"vals":{"ONE":"legacy"}}')
        a = self.snapshot({"VIN": A, "ONE": "true", "private": "exclude"})
        b = self.snapshot({"VIN": B, "ONE": "false"})
        self.assertNotEqual(a["vehicle"], b["vehicle"])
        self.assertEqual(a["changed"], 0)
        self.assertEqual(b["changed"], 0)
        self.assertEqual(self.snapshot({"VIN": A, "ONE": "false"})["changed"], 1)
        self.assertEqual(old.read_text(), '{"vals":{"ONE":"legacy"}}')
        self.assertEqual(config.load_initial(a["vehicle"]), {"ONE": "true"})
        self.assertNotIn(A, Path(config.initial_path(a["vehicle"])).read_text())

    def test_missing_invalid_or_ambiguous_identity(self):
        for data in ({}, {"VIN": "bad"}, {"VIN": "0"*17}, {"VIN": A, "OTHER_VIN": B}):
            r = self.snapshot(dict(data, ONE="false"))
            self.assertIsNone(r["vehicle"])
            self.assertTrue(r["backup_warning"])
            self.assertEqual(r["changed"], 0)
        self.assertFalse(list(self.dir.iterdir()))

    def test_offline_and_defaults_never_marked_changed(self):
        self.snapshot({"VIN": A, "ONE": "true", "TWO": "true"})
        for data in [None, {"VIN": A, "ONE": "1"}]:
            r = self.snapshot(data)
            self.assertEqual(r["changed"], 0)
            self.assertFalse(r["items"][1]["editable"])
        self.assertFalse(self.snapshot({"VIN": A, "ONE": "[list]"})["items"][0]["editable"])

    def test_empty_failed_truncated_reads_leave_no_backup(self):
        for text in ["__TRS_BEGIN__\n__TRS_END__", "__TRS_BEGIN__\nONE,true",
                     "__TRS_BEGIN__\nONE,true\n__TRS_END__",
                     "__TRS_BEGIN__\nONE,true\n__TRS_LDVS_RC=1\n__TRS_END__"]:
            with mock.patch.object(config, "ssh_run", return_value=(0, text, "")):
                self.assertTrue(config.dump()["offline"])
        self.assertFalse(list(self.dir.iterdir()))

    def test_restore_refuses_wrong_vehicle_missing_key_or_unchanged(self):
        v = self.snapshot({"VIN": A, "ONE": "true"})["vehicle"]
        with mock.patch.object(config, "write_item") as write:
            self.assertFalse(config.restore_item("ONE", None)["ok"])
            for data in (None, {"VIN": B, "ONE": "false"}, {"VIN": A}, {"ONE": "false"}):
                with mock.patch.object(config, "read_live", return_value=(data, None)):
                    self.assertFalse(config.restore_item("ONE", v)["ok"])
            with mock.patch.object(config, "read_live", return_value=({"VIN": A, "ONE": "1"}, None)):
                self.assertTrue(config.restore_item("ONE", v)["skipped"])
            write.assert_not_called()

    def test_preserve_invalid_backup(self):
        v = config.vehicle_id({"VIN": A})
        path = Path(config.initial_path(v))
        data = {"VIN": A, "ONE": "false"}
        for raw in ("", "{", "null", json.dumps({"vehicle": "other", "vals": {"ONE": "true"}})):
            path.write_text(raw)
            self.assertTrue(self.snapshot(data)["backup_warning"])
            with mock.patch.object(config, "read_live", return_value=(data, None)):
                self.assertFalse(config.restore_item("ONE", v)["ok"])
            self.assertEqual(path.read_text(), raw)

    def test_first_snapshot_wins_race(self):
        v = config.vehicle_id({"VIN": A})
        barrier = threading.Barrier(2)
        link = config.os.link

        def sync_link(*args):
            barrier.wait(timeout=5)
            return link(*args)

        with mock.patch.object(config.os, "link", side_effect=sync_link), ThreadPoolExecutor(2) as pool:
            list(pool.map(lambda x: config.save_initial({"ONE": x}, v), ("true", "false")))
        self.assertIn(config.load_initial(v)["ONE"], ("true", "false"))
        self.assertEqual(len(list(self.dir.iterdir())), 1)

    def test_disk_full_preserves_old_export_and_cleans_temp(self):
        path = self.dir / "table.csv"
        path.write_text("old")
        with mock.patch.object(config, "read_live", return_value=({"VIN": A, "ONE": "true"}, None)), \
             mock.patch.object(config.os, "fsync", side_effect=OSError("disk full")):
            self.assertTrue(config.dump()["backup_warning"])
            with self.assertRaises(OSError):
                config.export_csv(str(path))
        self.assertEqual(list(self.dir.iterdir()), [path])
        self.assertEqual(path.read_text(), "old")

    def test_export_special_characters(self):
        path = self.dir / "table.csv"
        with mock.patch.object(config, "read_live", return_value=(None, "offline")):
            config.export_csv(str(path))
        with path.open(encoding="utf-8-sig", newline="") as f:
            rows = list(csv.reader(f))
        self.assertEqual([len(r) for r in rows], [8, 8, 8])
        self.assertEqual(rows[1][4], CATALOG[0]["desc"])
        self.assertEqual(rows[1][-1], "-")

    def test_duplicate_identity_and_quoted_boolean(self):
        for sep in (",", "="):
            self.assertFalse(config.vehicle_id(config.parse_ldvs(f"VIN{sep}{A}\nVIN{sep}{B}\n")))
        data = config.parse_ldvs(f'VIN,{A}\nONE,"false"\nTWO,"a,b"\n')
        self.assertEqual(data["TWO"], "a,b")
        self.assertTrue(self.snapshot(data)["items"][0]["editable"])

    def test_later_keys_do_not_replace_primary(self):
        d = self.snapshot({"VIN": A, "ONE": "true"})
        primary = Path(config.initial_path(d["vehicle"]))
        old = primary.read_bytes()
        r = self.snapshot({"VIN": A, "ONE": "false", "TWO": "false"})
        self.assertEqual(r["items"][1]["initial"], "false")
        r = self.snapshot({"VIN": A, "ONE": "false", "TWO": "true"})
        self.assertEqual(r["changed"], 2)
        self.assertEqual(primary.read_bytes(), old)

    def test_no_write_without_baseline_or_when_selection_is_stale(self):
        data = {"VIN": A, "ONE": "false"}
        self.assertFalse(self.snapshot({"ONE": "true"})["editable"])
        with mock.patch.object(config.os, "fsync", side_effect=OSError("full")):
            self.assertFalse(self.snapshot(data)["editable"])
        r = self.snapshot(data)
        token = r["items"][0]["snapshot"]
        with mock.patch.object(config, "write_item") as write:
            for vals in (dict(data, VIN=B), dict(data, ONE="true"), {"VIN": A}):
                with mock.patch.object(config, "read_live", return_value=(vals, None)):
                    self.assertFalse(config.checked_change("ONE", r["vehicle"], token, "true")["ok"])
            write.assert_not_called()

    def test_restore_rechecks_preview_and_backup(self):
        data = {"VIN": A, "ONE": "2"}
        r = self.snapshot(data)
        current = dict(data, ONE="3")
        token = self.snapshot(current)["items"][0]["snapshot"]
        with mock.patch.object(config, "write_item") as write:
            with mock.patch.object(config, "read_live", return_value=(dict(data, ONE="4"), None)):
                self.assertFalse(config.restore_item("ONE", r["vehicle"], token)["ok"])
            path = Path(config.initial_path(r["vehicle"]))
            obj = json.loads(path.read_text())
            obj["vals"]["ONE"] = "5"
            path.write_text(json.dumps(obj))
            with mock.patch.object(config, "read_live", return_value=(current, None)):
                self.assertFalse(config.restore_item("ONE", r["vehicle"], token)["ok"])
            write.assert_not_called()

    def test_model_preview_is_key_specific(self):
        data = {"VIN": A, "ONE": "false", "TWO": "false"}
        result = self.snapshot(data)
        one, two = result["items"]
        self.assertNotEqual(one["snapshot"], two["snapshot"])
        with mock.patch.object(config, "write_item", return_value={"ok": True}) as stub, \
                mock.patch.object(config, "read_live", return_value=(data, None)):
            self.assertFalse(config.checked_change("ONE", result["vehicle"], two["snapshot"], "true")["ok"])
            self.assertTrue(config.checked_change("ONE", result["vehicle"], one["snapshot"], "true")["ok"])
            stub.assert_called_once_with("ONE", "true")

    def test_corrupt_supplement_is_not_ignored(self):
        data = {"VIN": A, "ONE": "true"}
        r = self.snapshot(data)
        data["TWO"] = "false"
        self.snapshot(data)
        folder = Path(config.initial_path(r["vehicle"]) + ".d")
        extra = next(folder.glob("*.json"))
        extra.write_text("{")
        result = self.snapshot(data)
        self.assertTrue(result["backup_warning"])
        self.assertEqual(result["editable"], 0)
        self.assertEqual(extra.read_text(), "{")

    def test_competing_new_items_do_not_overwrite(self):
        v = self.snapshot({"VIN": A, "ONE": "false"})["vehicle"]
        barrier = threading.Barrier(2)
        link = config.os.link

        def publish(src, target):
            barrier.wait(5)
            return link(src, target)

        with mock.patch.object(config.os, "link", side_effect=publish), ThreadPoolExecutor(2) as pool:
            list(pool.map(lambda x: config.save_initial({"TWO": x}, v), ("false", "true")))
        values = config.load_initial(v)
        self.assertEqual(values["ONE"], "false")
        self.assertIn(values["TWO"], ("false", "true"))
        folder = Path(config.initial_path(v) + ".d")
        self.assertEqual(len(list(folder.iterdir())), 1)

    def test_export_cannot_replace_records(self):
        for name in ("initial_config.json", "config_changes.csv", "CONFIG_CHANGES.CSV", "backup.JSON"):
            dest = self.dir / name
            dest.write_text("keep")
            with self.assertRaises(ValueError):
                config.export_csv(str(dest))
            self.assertEqual(dest.read_text(), "keep")


class StateProtectionTests(unittest.TestCase):
    def setUp(self):
        import sys
        sys.path.insert(0, str(ROOT / "mac"))
        self.addCleanup(sys.path.remove, str(ROOT / "mac"))
        import trs_state, restore, model_manager, sr_enhance
        self.state, self.restore = trs_state, restore
        self.model, self.sr = model_manager, sr_enhance
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        for patch in (mock.patch.dict("os.environ", {"HOME": td.name, "APPDATA": td.name}),
                      mock.patch.object(restore.mcu_mod, "ssh", side_effect=AssertionError("offline only")),
                      mock.patch.object(restore.mcu_mod, "tunnel_up", return_value=True)):
            patch.start()
            self.addCleanup(patch.stop)

    def test_failed_state_read_never_claims_success(self):
        with mock.patch.object(self.restore, "_detect_custom") as detect:
            for ok, text in ((False, ""), (True, ""), (True, "{"), (True, '{"groups":42}')):
                with mock.patch.object(self.state, "_ssh_ok", return_value=(ok, text, "")):
                    self.assertFalse(self.restore.restore()["ok"])
            detect.assert_not_called()

    def test_concurrent_local_updates_are_serialized(self):
        current = {}
        first_read = threading.Event()
        release = threading.Event()

        def read():
            value = current.copy()
            first_read.set()
            self.assertTrue(release.wait(3))
            return value

        def put(value):
            current.clear()
            current.update(value)
            return True

        with mock.patch.object(self.state, "_get_strict", side_effect=read), \
                mock.patch.object(self.state, "put", side_effect=put), ThreadPoolExecutor(2) as pool:
            first = pool.submit(self.state.set_flag, "X", True)
            self.assertTrue(first_read.wait(3))
            second = pool.submit(self.state.set_flag, "Y", True)
            release.set()
            self.assertTrue(first.result() and second.result())
        self.assertEqual(current, {"X": 1, "Y": 1})

    def test_model_refuses_unknown_or_layered_sources(self):
        for source, count in (("", "1"), ("/other/file", "1"),
                              ("/thirdparty/apviz-models/data/models/file", "2")):
            vals = dict(MODEL_MOUNTED="1", MODEL_LAYERS=count, MODEL_MOUNT_SRC=source,
                        ARCH="x86_64", HELPER="1", INSTALLED="1")
            with mock.patch.object(self.model, "_probe_raw", return_value=(vals, "")), \
                    mock.patch.object(self.model, "_run_helper", return_value=(0, "{}", "")) as helper:
                self.assertFalse(self.model.action_factory()["ok"])
                self.assertFalse(any(call.args[0] == "factory" for call in helper.call_args_list))

    def test_rollback_failure_retains_record(self):
        sr = self.sr
        prof = sr.PROFILE_ORIG
        good = {"SH1": prof["orig_lib"], "SH2": prof["orig_zip"]}
        for left, restarted, status in [(1, True, "run: apviz"), (0, False, ""), (0, True, "down: apviz")]:
            with mock.patch.object(sr, "tunnel_up", return_value=True), \
                    mock.patch.object(sr, "ssh_ok", return_value=(True, "CLEANED", "")) as calls, \
                    mock.patch.object(sr, "_clear_layers", return_value=(left, "", "", "")), \
                    mock.patch.object(sr.mcu_mod, "legacy_cleanup", return_value={"ok": True}), \
                    mock.patch.object(sr, "_svc_restart", return_value=(restarted, status)), \
                    mock.patch.object(sr, "_stat_raw", return_value=(good, "")), \
                    mock.patch.object(sr, "_svc_status", return_value=""), \
                    mock.patch.object(self.state, "set_sr") as update:
                self.assertFalse(sr.revert()["ok"])
                update.assert_not_called()
                if left:
                    self.assertFalse(any("rm -f" in call.args[0] for call in calls.call_args_list))


@unittest.skipUnless(Path("/bin/sh").is_file(), "requires POSIX shell")
class UninstallTests(unittest.TestCase):
    def test_only_verified_local_fixture_files_are_removed(self):
        s = (ROOT / "car/install.sh").read_text()
        funcs = s[s.index("is_kit_dir() {"):s.index("# ----", s.index("remove_kit_files() {"))]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            app = root / "kit"
            (app / "bin").mkdir(parents=True)
            extra = app / "bin/user-data"
            extra.write_text("keep")

            def run(folder):
                return subprocess.run(["/bin/sh", "-c", funcs +
                    '\nINSTALL_DIR="$1"; CANDIDATE_DIRS="$2"; find_existing_dir && remove_kit_files',
                    "test", str(folder), str(app)], capture_output=True).returncode

            self.assertNotEqual(run(app), 0)
            (app / "config.env").write_text("# tailscale-kit test\n")
            for name in ("start-tailscaled.sh", "stop-tailscaled.sh", "ts"):
                (app / "bin" / name).touch()
            self.assertNotEqual(run(root / "absent"), 0)
            alias = root / "alias"
            alias.symlink_to(app)
            self.assertNotEqual(run(alias), 0)
            self.assertEqual(run(app), 0)
            self.assertFalse((app / "config.env").exists())
            self.assertEqual(extra.read_text(), "keep")


@unittest.skipUnless(Path("/bin/sh").is_file(), "requires POSIX shell")
class LocalSaveTests(unittest.TestCase):
    def test_backup_failure_leaves_original(self):
        # Exercise the actual shell sequencing with local, constant fixture paths.
        swift = (ROOT / "mac/app/RootSSH/main.swift").read_text()
        cs = (ROOT / "win/PageFiles.cs").read_text()
        mac = next(line for line in swift.splitlines() if 'ssh("cp -f ' in line)
        mac = mac.split('ssh("', 1)[1].rsplit('")', 1)[0]
        mac = mac.replace(r'\(Backend.q(path + ".bak"))', 'sample.bak')
        mac = mac.replace(r'\(Backend.q(path))', 'sample').replace(r'\(Backend.q(b64))', 'bmV3')
        win = next(line for line in cs.splitlines() if 'var cmd = $"cp -a ' in line)
        win = win.split('$"', 1)[1].rsplit('";', 1)[0]
        win = win.replace('{Shq(openedFile + ".bak")}', 'sample.bak')
        win = win.replace('{Shq(openedFile + ".trs_new")}', 'sample.trs_new')
        win = win.replace('{Shq(openedFile)}', 'sample')
        for cmd in (mac, win):
            with self.subTest(cmd=cmd), tempfile.TemporaryDirectory() as td:
                original = Path(td) / 'sample'
                original.write_text('old')
                (Path(td) / 'sample.trs_new').write_text('new')
                self.assertNotIn('(', cmd)
                self.assertNotIn('$', cmd)
                result = subprocess.run(['/bin/sh', '-c', 'cp() { return 1; }; ' + cmd],
                                        cwd=td, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(b'__OK__', result.stdout)
                self.assertEqual(original.read_text(), 'old')
