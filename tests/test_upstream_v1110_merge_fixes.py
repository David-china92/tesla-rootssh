#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""回归测试：合并上游 v1.1.10（12f28af）后审查发现的问题。

1. Swift 编译：main.swift 缺 confirmDedicated() 的闭合括号 + --write-probe 里
   gd/gsrc/gerr/gtotal/gbps 重复声明。这里用 swiftc 真编译/类型检查，不只 grep 源码。
2. 旧版本一键恢复记录里的 extras / media（本次合并已移除的过渡组）必须明确报未恢复，
   不能默默跳过并返回成功。
3. 双端 U 盘标题不能写「不会清空现有文件」（与确认弹窗和数据损坏风险矛盾）。
4. Windows 回退组清单不能残留已删除的 extras / media。
5. Windows SR 文案不能再说 fsd-cn 跳过路口鸟瞰（当前代码 fsd-cn 已支持尾桩）。
6. Mac 配置页筛选后的「可改 / 已改」统计须与筛选结果一致（不是全表）。
7. Windows PageConfig.Success() 不得有清空 catalog / 置 offlineMode 的副作用。
"""
import os
import re
import shutil
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAC = os.path.join(ROOT, "mac")
WIN = os.path.join(ROOT, "win")
if MAC not in sys.path:
    sys.path.insert(0, MAC)

SWIFT_MAIN = os.path.join(MAC, "app", "RootSSH", "main.swift")
SWIFT_DISK = os.path.join(MAC, "app", "RootSSH", "DiskWriter.swift")


def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


class SwiftBuildTests(unittest.TestCase):
    """用真实 Swift 编译器校验（不是 grep）：合并遗漏闭合括号/重复声明会在这里失败。"""

    @unittest.skipUnless(shutil.which("swiftc"), "需要 swiftc")
    def test_main_swift_parses(self):
        cp = subprocess.run(["swiftc", "-parse", SWIFT_MAIN],
                            capture_output=True, text=True)
        self.assertEqual(cp.returncode, 0, cp.stderr[:2000])

    @unittest.skipUnless(shutil.which("swiftc"), "需要 swiftc")
    def test_main_swift_typechecks_together_with_diskwriter(self):
        # 与 mac/build.sh 相同的编译参数做全量类型检查（能抓出重复声明/缺括号）
        sdk = subprocess.run(["xcrun", "--show-sdk-path"], capture_output=True,
                             text=True).stdout.strip()
        if not sdk:
            self.skipTest("无 macOS SDK")
        args = ["swiftc", "-swift-version", "5", "-parse-as-library", "-typecheck",
                "-target", "arm64-apple-macosx13.0", "-sdk", sdk,
                "-framework", "SwiftUI", "-framework", "AppKit",
                SWIFT_MAIN, SWIFT_DISK]
        cp = subprocess.run(args, capture_output=True, text=True)
        self.assertEqual(cp.returncode, 0, cp.stderr[:2000])

    def test_no_duplicate_geometry_probe_locals(self):
        sw = _read(SWIFT_MAIN)
        # --write-probe 里同一作用域只能有一份 gd 声明
        self.assertEqual(sw.count("let gd = DiskWriter.geometryDiag(dev)"), 1)
        self.assertEqual(sw.count("let gsrc = DiskWriter.esc(gd.g?.source ?? \"\")"), 1)

    def test_confirm_dedicated_closed_before_lvmtriendly(self):
        sw = _read(SWIFT_MAIN)
        i = sw.index("func confirmDedicated(")
        j = sw.index("nonisolated static func lvmFriendly(")
        seg = sw[i:j]
        self.assertIn("return alert.runModal() == .alertSecondButtonReturn", seg)
        self.assertIn("\n    }\n", seg)


class UxCopyTests(unittest.TestCase):
    def test_remove_cmd_disk_title_does_not_claim_safe(self):
        for p in (SWIFT_MAIN, os.path.join(WIN, "PageHome.cs")):
            s = _read(p)
            self.assertNotIn("不会清空现有文件", s, p)
            self.assertIn("REMOVE_CMD 盘（只写末尾 N-2 扇区，不保证保留现有文件", s, p)

    def test_win_group_seed_has_no_removed_groups(self):
        cs = _read(os.path.join(WIN, "PageMcu.cs"))
        seed_start = cs.index("IEnumerable<(string id, string title, string desc)> GroupSeed()")
        seed_end = cs.index("\n    }", seed_start)
        seed = cs[seed_start:seed_end]
        self.assertNotIn('yield return ("extras"', seed)
        self.assertNotIn('yield return ("media"', seed)
        self.assertIn('yield return ("fullscreen"', seed)

    def test_win_sr_copy_reflects_fsd_cn_tail_stub_support(self):
        cs = _read(os.path.join(WIN, "PageMcu.cs"))
        self.assertNotIn("fsd-cn 构建自动安全跳过路口鸟瞰", cs)
        self.assertIn("0x2624a0", cs)

    def test_mac_config_filtered_counts(self):
        sw = _read(SWIFT_MAIN)
        # 状态行必须用筛选后的 rows/changes，不能用全表 c.editable / c.changed
        self.assertIn("可改 \\(rows.filter(\\.editable).count)   |   已改 \\(changes.count)", sw)
        self.assertNotIn("可改 \\(c.editable)   |   已改 \\(c.changed)", sw)


class WinSuccessSideEffectTests(unittest.TestCase):
    def test_pageconfig_success_has_no_cache_side_effects(self):
        cs = _read(os.path.join(WIN, "PageConfig.cs"))
        i = cs.index("internal static bool Success(string output)")
        j = cs.index("\n    }", i)
        body = cs[i:j]
        for bad in ("catalog.Clear()", "missingCount = 0", "offlineMode = true"):
            self.assertNotIn(bad, body, bad)
        self.assertIn("TryGetProperty(\"ok\"", body)


class RestoreLegacyCompatTests(unittest.TestCase):
    """restore.py 对旧版本记录（extras/media）的兼容（双端同一份文件）。"""

    def test_restore_and_win_copy_identical(self):
        with open(os.path.join(MAC, "restore.py"), "rb") as f:
            a = f.read()
        with open(os.path.join(WIN, "scripts", "restore.py"), "rb") as f:
            b = f.read()
        self.assertEqual(a, b)

    def test_restore_reports_unknown_groups(self):
        import restore
        from unittest import mock

        def _run(groups):
            with mock.patch.object(restore.trs_state, "get", return_value={"groups": groups}), \
                    mock.patch.object(restore.mcu_mod, "tunnel_up", return_value=True), \
                    mock.patch.object(restore.mcu_mod, "legacy_cleanup",
                                      return_value={"ok": True, "skipped": True, "mounts": [],
                                                    "removed": False, "detail": ""}), \
                    mock.patch.object(restore, "_detect_custom", return_value={}):
                return restore.restore()

        for gs in (["extras"], ["media"], ["extras", "media"]):
            res = _run(gs)
            self.assertFalse(res["ok"], (gs, res))
            self.assertEqual(sorted(res["unrestored_groups"]), sorted(gs))
            self.assertEqual(res["modules"], [])
            self.assertTrue(any("未恢复" in str(s.get("detail") or "") for s in res["steps"]))


if __name__ == "__main__":
    unittest.main()
