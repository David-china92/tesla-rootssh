"""Local-only tests for configuration snapshots, exports and uninstall boundaries."""
import csv
import importlib.util
import json
from pathlib import Path
import shutil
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

    def test_real_car_vin_fields_and_unrelated_vin_like_keys(self):
        vin_hash = config.vehicle_id({"VIN": A})
        for fields in ({"VAPI_apeSettingsVIN": A},
                       {"VAPI_apeBackupSettingsVIN": A},
                       {"VAPI_apeSettingsVIN": A, "VAPI_apeBackupSettingsVIN": A}):
            self.assertEqual(config.vehicle_id(fields), vin_hash)
        self.assertFalse(config.vehicle_id({"VAPI_apeSettingsVIN": A,
                                            "VAPI_apeBackupSettingsVIN": B}))
        self.assertFalse(config.vehicle_id({"VAPI_apeSettingsVIN": "bad"}))
        self.assertFalse(config.vehicle_id({"FEATURE_allowVinInChargingTelemetry": "true",
                                            "GUI_vinClipAssociation": "false"}))
        r = self.snapshot({"VAPI_apeSettingsVIN": A,
                           "VAPI_apeBackupSettingsVIN": A, "ONE": "true"})
        self.assertEqual(r["vehicle"], vin_hash)
        self.assertEqual(r["editable"], 1)
        self.assertEqual(r["changed"], 0)
        self.assertNotIn(A, Path(config.initial_path(vin_hash)).read_text())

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
        data = {"VIN": A, "ONE": "false"}
        r = self.snapshot(data)
        current = dict(data, ONE="true")
        token = self.snapshot(current)["items"][0]["snapshot"]
        self.assertIsNotNone(token)
        with mock.patch.object(config, "write_item") as write:
            with mock.patch.object(config, "read_live", return_value=(dict(data, ONE="1"), None)):
                self.assertFalse(config.restore_item("ONE", r["vehicle"], token)["ok"])
            path = Path(config.initial_path(r["vehicle"]))
            obj = json.loads(path.read_text())
            obj["vals"]["ONE"] = "0"
            path.write_text(json.dumps(obj))
            with mock.patch.object(config, "read_live", return_value=(current, None)):
                self.assertFalse(config.restore_item("ONE", r["vehicle"], token)["ok"])
            write.assert_not_called()

    def test_incomplete_quotes_never_create_initial_values(self):
        for bad in ('"false', 'false"', '"', '"false"tail"', '"x","false"'):
            for sep in (",", "="):
                raw = f"__TRS_BEGIN__\nVIN,{A}\nONE{sep}{bad}\n__TRS_LDVS_RC=0\n__TRS_END__"
                with mock.patch.object(config, "ssh_run", return_value=(0, raw, "")):
                    self.assertTrue(config.dump()["offline"])
                self.assertFalse(list(self.dir.iterdir()))
        self.assertEqual(config.parse_ldvs('ONE,"a,b"\nTWO,"a""b"'), {"ONE":"a,b", "TWO":'a"b'})

    def test_invalid_switch_cannot_enter_restore_plan(self):
        bad = self.snapshot({"VIN": A, "ONE": "2"})
        self.assertFalse(bad["items"][0]["editable"])
        self.assertFalse(list(self.dir.iterdir()))
        data = {"VIN": A, "ONE": "true"}
        good = self.snapshot(data)
        vehicle = good["vehicle"]
        path = Path(config.initial_path(vehicle))
        for invalid in ('"false', '2', '[]', '@invalid'):
            body = json.dumps({"vehicle": vehicle, "vals": {"ONE": invalid}})
            path.write_text(body)
            result = self.snapshot(data)
            self.assertTrue(result["backup_warning"])
            self.assertEqual((result["changed"], result["editable"]), (0, 0))
            self.assertIsNone(result["items"][0]["snapshot"])
            token = config._snapshot(vehicle, "ONE", "true", invalid)
            with mock.patch.object(config, "read_live", return_value=(data, None)), \
                    mock.patch.object(config, "write_item") as write:
                self.assertFalse(config.restore_item("ONE", vehicle, token)["ok"])
                write.assert_not_called()
            self.assertEqual(path.read_text(), body)

    def test_duplicate_json_keys_stop_restore_without_replacing_file(self):
        data = {"VIN": A, "ONE": "true"}
        vehicle = self.snapshot(data)["vehicle"]
        path = Path(config.initial_path(vehicle))
        for raw in ('{"vehicle":"ID","vals":{"ONE":"true","ONE":"false"}}',
                    '{"vehicle":"ID","vehicle":"ID","vals":{"ONE":"false"}}'):
            raw = raw.replace("ID", vehicle)
            path.write_text(raw)
            result = self.snapshot(data)
            self.assertTrue(result["backup_warning"])
            self.assertEqual((result["changed"], result["editable"]), (0, 0))
            self.assertEqual(path.read_text(), raw)

    def test_numeric_catalog_value_is_not_a_boolean_switch(self):
        with mock.patch.object(config, "load_catalog", return_value=[dict(CATALOG[0], default="0")]):
            self.snapshot({"VIN": A, "ONE": "0"})
            result = self.snapshot({"VIN": A, "ONE": "1"})
            self.assertEqual(result["items"][0]["initial"], "0")
            self.assertEqual((result["changed"], result["editable"]), (0, 0))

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

    def test_state_rejects_ambiguous_flags_or_groups(self):
        for text in ('{"live":"false"}', '{"live":2}', '{"live":1.0}', '{"sr":false}',
                     '{"live":0,"live":1}', '{"groups":["x","x"]}', '{"groups":[" "]}'):
            with self.subTest(text=text), mock.patch.object(self.state, "_ssh_ok", return_value=(True, text, "")):
                self.assertIsNone(self.state.get(strict=True))
        with mock.patch.object(self.state, "_ssh_ok", return_value=(True, '{"live":false,"mcu":1}', "")):
            self.assertEqual(self.state.get(strict=True), {"live":False, "mcu":1})

    def test_incomplete_custom_status_stops_before_cleanup(self):
        for ok, out in ((False, ""), (True, ""), (True, "MODEL=0"),
                        (True, "MODEL=0\nTAILSCALE=0\nALLPLAY=2"),
                        (True, "MODEL=0\nTAILSCALE=0\nALLPLAY=0\nMODEL=1")):
            with mock.patch.object(self.state, "get", return_value={"groups":[]}), \
                    mock.patch.object(self.restore.mcu_mod, "ssh_ok", return_value=(ok, out, "")), \
                    mock.patch.object(self.restore.mcu_mod, "legacy_cleanup") as cleanup:
                result = self.restore.restore()
                self.assertFalse(result["ok"])
                self.assertIn("自定义组件",result["msg"])
                cleanup.assert_not_called()

    def test_failed_status_does_not_publish_partial_state(self):
        with mock.patch.object(self.state, "get", return_value={"groups": []}), \
                mock.patch.object(self.restore, "_custom_status", return_value=None), \
                mock.patch.object(self.restore, "emit") as emit, \
                mock.patch("sys.argv", ["restore.py", "--status"]):
            self.restore.main()
        result = emit.call_args.args[0]
        self.assertFalse(result["ok"])
        self.assertNotIn("state", result)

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


class EditorRegressionTests(unittest.TestCase):
    """Compile the editor decision paths in isolation, with no real transport or UI."""

    @unittest.skipUnless(shutil.which("swiftc"), "Swift compiler required")
    def test_mac_path_identity_draft_and_stale_save(self):
        source = (ROOT / "mac/app/RootSSH/main.swift").read_text(encoding="utf-8")
        entry = source[source.index("struct FileEntry:"):source.index("// MARK: - 后端")]
        fields = source[source.index("    @Published var files:"):source.index("    private var refreshingStatus")]
        methods = source[source.index("    fileprivate func canReplaceFileText"):source.index("    func exportFile(")]
        harness = r'''
import Foundation
enum FileRecovery {
    static func stage(_ data: Data) throws -> URL { fatalError("unexpected write") }
}
''' + entry + '''
@MainActor final class Backend {
''' + fields.replace("@Published ", "") + r'''
    var replies = [(Int32, String)]()
    var prompts = 0
    static func q(_ ignored: String) -> String { "unused" }
    func confirmDedicated(title: String, text: String, okTitle: String) -> Bool {
        prompts += 1
        return false
    }
    func ssh(_ ignored: String, fileContent: Bool = false) async -> (Int32, String) {
        precondition(fileContent)
        return replies.removeFirst()
    }
''' + methods + r'''
}
@main struct Test {
    @MainActor static func main() async {
        let b = Backend()
        let one = "caf\u{e9}", two = "cafe\u{301}"
        b.replies = [(0,"f|3|\(one)\nf|3|\(two)\n"), (0,"3\n__CUT__\nold")]
        await b.listFiles("/fixture")
        precondition(Set(b.files.map(\.id)).count == 2)
        let path = "/fixture/" + two
        await b.readFile(path)
        let selected = b.files.first { $0.id == b.openedFileID }
        precondition(selected!.path.utf8.elementsEqual(path.utf8))
        b.fileText = "draft"
        await b.saveFile("/fixture/" + one)
        b.replies = [(0,"3\n__CUT__\nnew"), (0,"f|3|\(one)\n")]
        await b.saveFile(path)
        precondition(!b.savingFile && b.fileText == "draft")
        await b.listFiles("/fixture")
        precondition(b.prompts == 1 && b.fileText == "draft" && !b.canCloseWindow())
    }
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "Check.swift"
            script.write_text(harness, encoding="utf-8")
            binary = Path(tmp) / "check"
            subprocess.run(["swiftc", "-parse-as-library", str(script), "-o", str(binary)],
                           check=True, cwd=tmp, timeout=90)
            subprocess.run([str(binary)], check=True, cwd=tmp, timeout=10)

    @unittest.skipUnless(shutil.which("swiftc"), "Swift compiler required")
    def test_filtered_restore_rejects_empty_hidden_or_changed_rows(self):
        source = (ROOT / "mac/app/RootSSH/main.swift").read_text(encoding="utf-8")
        start = source.index("    private func restoreVisible(")
        restore = source[start:source.index("    private func exportTable", start)]
        harness = r'''
struct CfgItem { let key: String; let changed: Bool; let snapshot: String? }
final class TestBackend {
    struct DataSet { let offline = false; let vehicle: String? = "test" }
    var cfg: DataSet? = DataSet()
    var prompts = 0
    var onConfirm: () -> Void = {}
    var applied = [[String]]()
    func confirmDedicated(title: String, text: String, okTitle: String) -> Bool {
        prompts += 1
        onConfirm()
        return true
    }
    func restoreConfig(_ changes: [CfgItem]) async { applied.append(changes.map(\.key)) }
}
@main final class FilterTest {
    let backend = TestBackend()
    var filtered = [CfgItem]()
''' + restore + r'''
    static func main() async {
        let ui = FilterTest()
        let a = CfgItem(key: "A", changed: true, snapshot: "a")
        let b = CfgItem(key: "B", changed: true, snapshot: "b")
        await ui.restoreVisible([])
        await ui.restoreVisible([a])
        ui.filtered = [b]
        await ui.restoreVisible([a])
        precondition(ui.backend.prompts == 0)
        await ui.restoreVisible([b])
        ui.backend.onConfirm = { ui.filtered = [a] }
        await ui.restoreVisible([b])
        precondition(ui.backend.prompts == 2 && ui.backend.applied == [["B"]])
    }
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "Filter.swift"
            binary = Path(tmp) / "filter"
            script.write_text(harness, encoding="utf-8")
            subprocess.run(["swiftc", "-swift-version", "5", "-parse-as-library", str(script), "-o", str(binary)],
                           check=True, cwd=tmp, timeout=90)
            subprocess.run([str(binary)], check=True, cwd=tmp, timeout=15)

    @unittest.skipUnless(shutil.which("dotnet"), ".NET 10 SDK required")
    def test_windows_matching_save_and_batch_refresh(self):
        installed = subprocess.check_output(["dotnet", "--list-sdks"], text=True, timeout=15)
        if not any(line.startswith("10.") for line in installed.splitlines()):
            self.skipTest(".NET 10 SDK required")
        files = (ROOT / "win/PageFiles.cs").read_text(encoding="utf-8")
        page = (ROOT / "win/PageConfig.cs").read_text(encoding="utf-8")
        save = files[files.index("        save.Click +="):files.index("            if (!ServiceMgr.PortUp")]
        guard = save.split("=>", 1)[1].strip()[1:]
        visible = page[page.index("        List<Row> VisibleChanges()"):page.index("        void UpdateButtons()")]
        batch = page[page.index("        Task Batch("):page.index("        root.Disposed +=")]
        run = page[page.index("    private static Func<Func<Task>"):page.index("    internal static (string vehicle")]
        code = r'''
class Test {
    record Row(string key, bool changed);
    record DataGridViewRow(Row Tag);
    static bool busy;
''' + run + r'''
    static async Task Main() {
        bool saving = false, reading = false;
        string openedFile = "fixture", savedText = "last";
        var editor = new { Text = "last" };
        bool skipped = false;
        void SetStatus(string value) => skipped = true;
        void Save() {
''' + guard + r'''
            throw new Exception("unchanged file must not reach the backup operation");
        }
        Save();
        if (!skipped) throw new Exception("missing skip");
        var grid = new { Rows = new List<DataGridViewRow>() };
''' + visible + r'''
        if (VisibleChanges().Count != 0) throw new Exception("empty filter included changes");
        grid.Rows.Add(new(new Row("A", true)));
        grid.Rows.Add(new(new Row("B", false)));
        if (VisibleChanges().Single().key != "A") throw new Exception("wrong visible row");
        grid.Rows.RemoveAt(0);
        if (VisibleChanges().Count != 0) throw new Exception("hidden change still selected");
        int reads = 0;
        Task ReadAndRefresh() { reads++; return Task.CompletedTask; }
        async Task RunExclusive(Func<Task> action, bool propagate = false) {
            busy = true;
            try { await action(); } finally { busy = false; }
        }
''' + batch + r'''
        await RunBatchAsync(() => Task.CompletedTask);
        try { await RunBatchAsync(() => throw new IOException()); } catch (IOException) {}
        if (reads != 2 || busy) throw new Exception("refresh not run on both paths");
    }
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "Check.csproj").write_text(
                '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework>'
                '<OutputType>Exe</OutputType><ImplicitUsings>enable</ImplicitUsings>'
                '<Nullable>enable</Nullable></PropertyGroup></Project>', encoding="utf-8")
            (work / "Program.cs").write_text(code, encoding="utf-8")
            subprocess.run(["dotnet", "build", "--source", tmp, "-p:NuGetAudit=false", "-v:q"],
                           check=True, cwd=tmp, timeout=90)
            subprocess.run(["dotnet", str(work / "bin/Debug/net10.0/Check.dll")],
                           check=True, cwd=tmp, timeout=15)
