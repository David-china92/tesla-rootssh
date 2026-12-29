#!/usr/bin/env python3
"""Offline tests for disk backup format, identity checks, idle detection and write/restore states."""
import hashlib
import json
import os
import struct
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mac"))
import usbdisk  # noqa: E402

BPS = 512


def make_info(total_bytes=65536, bps=512, name="TestUSB", uuid="UUID-1"):
    info = dict(
        node="/dev/rdisk9", raw="/dev/rdisk9", model=name,
        total_bytes=total_bytes, bps=bps, sectors=total_bytes // 512,
        media_name=name, uuid=uuid,
        id_source="uuid" if uuid else "attributes",
        internal=False, os_internal=False, whole_disk=True,
        content="", removable=True, readonly_media=False,
    )
    info["media_id"] = usbdisk.media_identity(info)
    return info


class BackupFormatTests(unittest.TestCase):
    def test_roundtrip_and_kind(self):
        info = make_info()
        data = bytes(range(256)) * 2
        raw = usbdisk.build_backup_bytes("original", data, info, 126, 0, 126 * 512, "/dev/rdisk9")
        header, parsed = usbdisk.parse_backup(raw)
        self.assertEqual(header["format"], usbdisk.BACKUP_FORMAT)
        self.assertEqual(header["kind"], "original")
        self.assertEqual(header["media_id"], info["media_id"])
        self.assertEqual(header["total_bytes"], info["total_bytes"])
        self.assertEqual(header["bps"], info["bps"])
        self.assertEqual(header["lba"], 126)
        self.assertEqual(header["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(parsed, data)

    def test_reject_legacy_empty_truncated_and_corrupt(self):
        info = make_info()
        data = b"\x11" * BPS
        raw = usbdisk.build_backup_bytes("original", data, info, 126, 0, 126 * 512, "/dev/rdisk9")
        # legacy raw 512-byte backup (old format)
        with self.assertRaises(ValueError):
            usbdisk.parse_backup(data)
        # empty file
        with self.assertRaises(ValueError):
            usbdisk.parse_backup(b"")
        # truncated header
        with self.assertRaises(ValueError):
            usbdisk.parse_backup(raw[:12])
        # truncated data: header says 512 bytes but only 100 remain
        with self.assertRaises(ValueError):
            usbdisk.parse_backup(raw[:-100])
        # corrupted data (sha mismatch)
        bad = bytearray(raw)
        bad[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            usbdisk.parse_backup(bytes(bad))
        # empty data with matching header data_len=0 still rejected
        hdr = json.loads(raw[len(usbdisk.BACKUP_MAGIC):raw.find(b"\n", len(usbdisk.BACKUP_MAGIC))].decode())
        hdr["data_len"] = 0
        hdr["sha256"] = hashlib.sha256(b"").hexdigest()
        raw_empty = (usbdisk.BACKUP_MAGIC + json.dumps(hdr).encode() + b"\n")
        with self.assertRaises(ValueError):
            usbdisk.parse_backup(raw_empty)

    def test_validate_backup_for_disk_rejects_mismatch(self):
        info = make_info()
        data = b"\x22" * BPS
        raw = usbdisk.build_backup_bytes("original", data, info, 126, 0, 126 * 512, "/dev/rdisk9")
        header, parsed = usbdisk.parse_backup(raw)
        self.assertTrue(usbdisk.validate_backup_for_disk(header, parsed, info, 126, 0, 126 * 512))

        other = make_info(uuid="UUID-OTHER")
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(header, parsed, other, 126, 0, 126 * 512)
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(header, parsed, make_info(total_bytes=131072), 126, 0, 126 * 512)
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(header, parsed, info, 125, 0, 125 * 512)
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(header, parsed[:-1], info, 126, 0, 126 * 512)
        snap = usbdisk.build_backup_bytes("snapshot", data, info, 126, 0, 126 * 512, "/dev/rdisk9")
        sh, sd = usbdisk.parse_backup(snap)
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(sh, sd, info, 126, 0, 126 * 512)

    def test_classify_sector_kind(self):
        self.assertEqual(usbdisk.classify_sector_kind(b"\x00" * 512), "original")
        sec = usbdisk.build_payload_sector(b"/bin/true")
        self.assertEqual(usbdisk.classify_sector_kind(sec), "snapshot")

    def test_find_backup_selects_original_and_refuses_legacy_or_snapshot(self):
        info = make_info()
        data = b"\x33" * BPS
        snap_data = usbdisk.build_payload_sector(b"/bin/true")
        with tempfile.TemporaryDirectory() as td, \
                mock.patch.object(usbdisk, "backup_root", return_value=td):
            # only legacy file -> refuse
            with open(os.path.join(td, "rdisk9_LBA126_20200101_000000.bak"), "wb") as f:
                f.write(data)
            with self.assertRaises(ValueError) as cm:
                usbdisk.find_backup_for_disk("/dev/rdisk9", info)
            self.assertIn("旧版", str(cm.exception))

            # snapshot only -> refuse
            snap = usbdisk.build_backup_bytes("snapshot", snap_data, info, 126, 0, 126 * 512, "/dev/rdisk9")
            with open(os.path.join(td, "rdisk9_LBA126_20200101_000001.bak"), "wb") as f:
                f.write(snap)
            with self.assertRaises(ValueError) as cm:
                usbdisk.find_backup_for_disk("/dev/rdisk9", info)
            self.assertIn("快照", str(cm.exception))

            # add original -> selects original, not snapshot
            orig = usbdisk.build_backup_bytes("original", data, info, 126, 0, 126 * 512, "/dev/rdisk9")
            orig_path = os.path.join(td, "rdisk9_LBA126_20200101_000002.bak")
            with open(orig_path, "wb") as f:
                f.write(orig)
            path, header, parsed = usbdisk.find_backup_for_disk("/dev/rdisk9", info)
            self.assertEqual(path, orig_path)
            self.assertEqual(header["kind"], "original")
            self.assertEqual(parsed, data)

            # wrong identity backup is refused
            other = make_info(uuid="UUID-OTHER")
            wrong = usbdisk.build_backup_bytes("original", data, other, 126, 0, 126 * 512, "/dev/rdisk9")
            with open(os.path.join(td, "wrong.bak"), "wb") as f:
                f.write(wrong)
            with tempfile.TemporaryDirectory() as td2, \
                    mock.patch.object(usbdisk, "backup_root", return_value=td2):
                with open(os.path.join(td2, "wrong.bak"), "wb") as f:
                    f.write(wrong)
                with self.assertRaises(ValueError) as cm:
                    usbdisk.find_backup_for_disk("/dev/rdisk9", info)
                self.assertIn("不匹配", str(cm.exception))


class LayoutTests(unittest.TestCase):
    def test_blank_disk_is_idle(self):
        idle, reason = usbdisk.target_region_status(b"\x00" * BPS, lambda n: b"\x00" * BPS,
                                                    65536, BPS, 126 * 512, BPS)
        self.assertTrue(idle, reason)

    @staticmethod
    def _mbr(start, count):
        mbr = bytearray(BPS)
        e = 446
        mbr[e + 4] = 0x0C
        struct.pack_into("<I", mbr, e + 8, start)
        struct.pack_into("<I", mbr, e + 12, count)
        mbr[510:512] = b"\x55\xaa"
        return bytes(mbr)

    def test_mbr_partition_covering_target_not_idle(self):
        total = 65536
        mbr = self._mbr(1, 127)
        idle, reason = usbdisk.target_region_status(mbr, lambda n: b"\x00" * BPS,
                                                    total, BPS, 126 * 512, BPS)
        self.assertFalse(idle)
        self.assertIn("MBR 分区", reason)

    def test_mbr_partition_before_target_is_idle(self):
        total = 65536
        mbr = self._mbr(1, 100)
        idle, reason = usbdisk.target_region_status(mbr, lambda n: b"\x00" * BPS,
                                                    total, BPS, 126 * 512, BPS)
        self.assertTrue(idle, reason)

    def test_superfloppy_not_provable(self):
        boot = bytearray(BPS)
        boot[0:3] = b"\xeb\x58\x90"
        boot[510:512] = b"\x55\xaa"
        idle, reason = usbdisk.target_region_status(bytes(boot), lambda n: b"\x00" * BPS,
                                                    65536, BPS, 126 * 512, BPS)
        self.assertFalse(idle)

    def test_gpt_backup_metadata_not_idle(self):
        total_blocks = 65536 // 512
        mbr = bytearray(BPS)
        e = 446
        mbr[e + 4] = 0xEE
        struct.pack_into("<I", mbr, e + 8, 1)
        struct.pack_into("<I", mbr, e + 12, total_blocks - 1)
        mbr[510:512] = b"\x55\xaa"
        hdr = bytearray(BPS)
        hdr[0:8] = b"EFI PART"
        struct.pack_into("<Q", hdr, 72, 2)      # partition entries LBA
        struct.pack_into("<I", hdr, 80, 128)    # entries
        struct.pack_into("<I", hdr, 84, 128)    # entry size -> 32 blocks
        blocks = {1: bytes(hdr)}
        idle, reason = usbdisk.target_region_status(
            bytes(mbr), lambda n: blocks.get(n, b"\x00" * BPS), 65536, BPS, 126 * 512, BPS)
        self.assertFalse(idle)
        self.assertIn("备份 GPT", reason)

    def test_eligible_reason_filters_system_and_odd_media(self):
        info = make_info()
        self.assertEqual(usbdisk.eligible_reason(info), "")
        internal = make_info(); internal["internal"] = True
        self.assertIn("内置", usbdisk.eligible_reason(internal))
        optical = make_info(bps=2352)
        self.assertIn("块长", usbdisk.eligible_reason(optical))
        part = make_info(); part["whole_disk"] = False
        self.assertIn("整盘", usbdisk.eligible_reason(part))
        noid = make_info(name="", uuid="")
        self.assertIn("介质标识", usbdisk.eligible_reason(noid))


class DeviceFlowTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dev_path = os.path.join(self.td.name, "disk9.img")
        self.total = 65536
        self.initial = bytes([0xA5]) * self.total
        with open(self.dev_path, "wb") as f:
            f.write(self.initial)
        self.bdir = os.path.join(self.td.name, "backups")
        os.makedirs(self.bdir)
        self.info = make_info(total_bytes=self.total)
        self.info["node"] = self.dev_path
        self.info["raw"] = self.dev_path
        self.info["sectors"] = self.total // 512
        self.info["media_id"] = usbdisk.media_identity(self.info)
        self.off = (self.total // 512 - 2) * 512

        self.patches = [
            mock.patch.object(usbdisk, "disk_info", side_effect=lambda dev: self.info),
            mock.patch.object(usbdisk, "backup_root", return_value=self.bdir),
            mock.patch.object(usbdisk, "unmount_volumes",
                              return_value=dict(before=[], after=[], rc=0, msg="")),
            mock.patch.object(usbdisk, "disk_flags", return_value={}),
            mock.patch.object(usbdisk, "check_target_idle",
                              return_value=(True, "目标扇区位于所有分区/分区表元数据之外")),
        ]
        for p in self.patches:
            p.start()
        self.p_open = mock.patch.object(
            usbdisk, "open_disk_write",
            side_effect=lambda info: (open(info["raw"], "r+b"), info["raw"], []))
        self.p_open.start()

    def tearDown(self):
        self.p_open.stop()
        for p in reversed(self.patches):
            p.stop()
        self.td.cleanup()

    def read_dev(self):
        with open(self.dev_path, "rb") as f:
            return f.read()

    def test_write_then_snapshot_then_restore_original(self):
        r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        self.assertEqual(r["write_state"], "成功")
        self.assertEqual(r["verify_state"], "一致（整块 512 字节）")
        self.assertEqual(r["rollback_state"], "不需要")
        self.assertEqual(r["kind"], "original")
        disk = self.read_dev()
        self.assertEqual(disk[self.off:self.off + 512],
                         usbdisk.build_payload_sector(b"/bin/true"))
        # second write: current sector already has payload -> snapshot backup
        r2 = usbdisk.write_tail("/dev/rdisk9", b"/bin/false")
        self.assertEqual(r2["kind"], "snapshot")
        self.assertNotEqual(r2["backup"], r["backup"])
        # restore must use original backup and restore original bytes
        path, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        self.assertEqual(header["kind"], "original")
        rr = usbdisk.restore_sector("/dev/rdisk9", header, data)
        self.assertEqual(rr["write_state"], "成功")
        self.assertEqual(rr["verify_state"], "一致（整块 512 字节）")
        self.assertEqual(self.read_dev(), self.initial)
        # snapshot cannot be restored
        with open(os.path.join(self.bdir, r2["backup"]), "rb") as f:
            snap_raw = f.read()
        sh, sd = usbdisk.parse_backup(snap_raw)
        with self.assertRaises(ValueError):
            usbdisk.restore_sector("/dev/rdisk9", sh, sd)

    def test_backup_failure_aborts_before_modifying_disk(self):
        with mock.patch.object(usbdisk, "save_backup",
                               side_effect=IOError("备份原扇区失败，已中止写入（未修改原盘）：磁盘满")):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
            self.assertIn("未修改原盘", str(cm.exception))
        self.assertEqual(self.read_dev(), self.initial)

    def test_write_verify_failure_rolls_back_and_reports_states(self):
        with mock.patch.object(usbdisk, "_verify_block", return_value="短读（只读到 0 / 512 字节）"):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        msg = str(cm.exception)
        self.assertIn("写入=成功", msg)
        self.assertIn("验证=失败", msg)
        self.assertIn("回退=成功", msg)
        self.assertEqual(self.read_dev(), self.initial)

    def test_restore_verify_failure_rolls_back_to_pre_restore_content(self):
        r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        path, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        before = self.read_dev()
        with mock.patch.object(usbdisk, "_verify_block", return_value="短读（只读到 0 / 512 字节）"):
            with self.assertRaises(IOError) as cm:
                usbdisk.restore_sector("/dev/rdisk9", header, data)
        msg = str(cm.exception)
        self.assertIn("写入=成功", msg)
        self.assertIn("验证=失败", msg)
        self.assertIn("回退=成功", msg)
        self.assertEqual(self.read_dev(), before)
        self.assertTrue(r["backup"])

    def test_restore_rejects_truncated_backup_and_unknown_identity(self):
        r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        path, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        with self.assertRaises(ValueError):
            usbdisk.restore_sector("/dev/rdisk9", header, data[:-1])
        header2 = dict(header); header2["media_id"] = ""
        with self.assertRaises(ValueError):
            usbdisk.restore_sector("/dev/rdisk9", header2, data)
        # disk unchanged
        self.assertIn(usbdisk.build_payload_sector(b"/bin/true"), self.read_dev()[self.off:self.off + 512])

    def test_write_requires_dedicated_confirmation_when_not_idle(self):
        with mock.patch.object(usbdisk, "check_target_idle",
                               return_value=(False, "目标扇区落在 MBR 分区内（起始扇区 2048，扇区数 126）")):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
            self.assertIn("已拒绝写入", str(cm.exception))
            self.assertEqual(self.read_dev(), self.initial)
            r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true", allow_dedicated=True)
            self.assertTrue(r["write_state"] == "成功")
            self.assertFalse(r["idle"])


if __name__ == "__main__":
    unittest.main()
