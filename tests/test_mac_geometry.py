#!/usr/bin/env python3
"""macOS 写盘几何信息三路回退与写前节点复核回归测试。"""
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


class TestMacDiskWriterGeometry(unittest.TestCase):
    def test_disk_writer_geometry_three_paths_and_diagnostics(self):
        sw = _read("mac/app/RootSSH/DiskWriter.swift")
        for token in (
            "import IOKit",
            "static func geometryDiag",
            "IOBSDNameMatching",
            "IORegistryEntryCreateCFProperty",
            '"Size" as CFString',
            '"BlockSize" as CFString',
            "static func diskutilGeometry",
            "static func geometryWithUnmount",
            "static func geometryHint",
            "geometryErrText",
            'source: "ioctl"',
            'source: "iokit"',
            'source: "diskutil"',
        ):
            self.assertIn(token, sw, token)
        # 原来的裸报错不能再出现（必须带三路诊断）
        self.assertNotIn('msg = "读不到设备几何信息（\\(dev)）"; return done()', sw)

    def test_main_write_probe_and_node_recheck(self):
        msw = _read("mac/app/RootSSH/main.swift")
        for token in (
            "--write-probe",
            "geom_source",
            "geom_err",
            "geom_total",
            "geom_bps",
            "FileManager.default.fileExists(atPath: target.device)",
            "FileManager.default.fileExists(atPath: selectedDisk)",
        ):
            self.assertIn(token, msw, token)

    def test_readme_documents_geometry_fallback(self):
        md = _read("README.md")
        self.assertIn("读不到设备几何信息", md)
        self.assertIn("iokit", md)

    def test_page_mcu_outtext_rename(self):
        cs = _read("win/PageMcu.cs")
        self.assertIn("var outText = sb.ToString();", cs)
        self.assertNotIn("var s = sb.ToString();", cs)


if __name__ == "__main__":
    unittest.main()
