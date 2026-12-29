#!/usr/bin/env python3
"""Offline tests for disk backup format, identity checks, layout/idle checks,
write/restore states, locking, CLI behavior and shared Swift/C# format samples."""
import builtins
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mac"))
import usbdisk  # noqa: E402
import make_usb  # noqa: E402

BPS = 512


def sha(b):
    return hashlib.sha256(bytes(b)).hexdigest()


def make_info(total_bytes=65536, bps=512, name="TestUSB", uuid="UUID-1"):
    info = dict(
        node="/dev/rdisk9", raw="/dev/rdisk9", model=name,
        total_bytes=total_bytes, bps=bps, sectors=total_bytes // 512,
        media_name=name, uuid=uuid,
        id_source="uuid" if uuid else ("attributes" if name else ""),
        internal=False, os_internal=False, whole_disk=True,
        content="", removable=True, readonly_media=False, writable_media=True,
    )
    info["media_id"] = usbdisk.media_identity(info)
    return info


def geometry(total, bps):
    off = (total // 512 - 2) * 512
    sector_off = off // bps * bps
    return sector_off, off - sector_off, sector_off // bps


def make_backup_bytes(info, data, kind="original", payload=None, layout_sha=None):
    bps = info["bps"]
    sector_off, in_sector, lba = geometry(info["total_bytes"], bps)
    data = bytes(data)
    if payload is None:
        payload = usbdisk.build_payload_sector(b"/bin/true")
    expected_post = bytearray(data)
    expected_post[in_sector:in_sector + 512] = payload
    if layout_sha is None:
        layout_sha = "a" * 64
    return usbdisk.build_backup_bytes(
        kind, data, info, lba, in_sector, sector_off, info["node"],
        layout_sha, sha(expected_post), sha(payload))


class BackupFormatTests(unittest.TestCase):
    def test_roundtrip_and_fields(self):
        info = make_info()
        sector_off, in_sector, lba = geometry(info["total_bytes"], info["bps"])
        data = bytes((i * 7 + 3) & 0xFF for i in range(BPS))
        raw = make_backup_bytes(info, data)
        header, parsed = usbdisk.parse_backup(raw)
        self.assertEqual(header["format"], usbdisk.BACKUP_FORMAT)
        self.assertEqual(header["kind"], "original")
        self.assertEqual(header["media_id"], info["media_id"])
        self.assertEqual(header["id_source"], "uuid")
        self.assertEqual(header["total_bytes"], info["total_bytes"])
        self.assertEqual(header["bps"], info["bps"])
        self.assertEqual(header["lba"], lba)
        self.assertEqual(header["in_sector"], in_sector)
        self.assertEqual(header["sha256"], sha(data))
        self.assertEqual(len(header["layout_sha256"]), 64)
        self.assertEqual(len(header["post_sha256"]), 64)
        self.assertEqual(len(header["payload_sha256"]), 64)
        self.assertEqual(parsed, data)

    def test_reject_legacy_empty_truncated_corrupt_and_bad_types(self):
        info = make_info()
        data = b"\x11" * BPS
        raw = make_backup_bytes(info, data)
        for bad in (data, b"", raw[:12], raw[:-100]):
            with self.assertRaises(ValueError):
                usbdisk.parse_backup(bad)
        corrupt = bytearray(raw)
        corrupt[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            usbdisk.parse_backup(bytes(corrupt))
        header, parsed = usbdisk.parse_backup(raw)
        # float/string numeric fields and missing new fields must be rejected strictly
        for mutate in (
            lambda h: h.update({"lba": float(h["lba"]) + 0.5}),
            lambda h: h.update({"bps": str(h["bps"])}),
            lambda h: h.update({"lba": True}),
            lambda h: h.pop("layout_sha256"),
            lambda h: h.update({"post_sha256": "xyz"}),
            lambda h: h.update({"kind": "weird"}),
            lambda h: h.update({"data_len": 1}),
        ):
            h2 = dict(header); mutate(h2)
            raw2 = (usbdisk.BACKUP_MAGIC
                    + json.dumps(h2, ensure_ascii=False).encode("utf-8")
                    + b"\n" + parsed)
            with self.assertRaises(ValueError):
                usbdisk.parse_backup(raw2)

    def test_validate_backup_record_digest_type_and_content(self):
        info = make_info()
        sector_off, in_sector, lba = geometry(info["total_bytes"], info["bps"])
        data = b"\x22" * BPS
        raw = make_backup_bytes(info, data)
        header, parsed = usbdisk.parse_backup(raw)
        self.assertTrue(usbdisk.validate_backup_for_disk(
            header, parsed, info, lba, in_sector, sector_off, require_strong=True))

        # equal-length changed data must fail digest re-check at restore entry
        tampered = bytearray(parsed); tampered[10] ^= 0xFF
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(
                header, bytes(tampered), info, lba, in_sector, sector_off)
        # kind/content mismatch: original header with trigger payload content
        payload = usbdisk.build_payload_sector(b"/bin/true")
        raw_snap = make_backup_bytes(info, payload, kind="original", payload=payload)
        h_snap, d_snap = usbdisk.parse_backup(raw_snap)
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(
                h_snap, d_snap, info, lba, in_sector, sector_off)

        # identity/capacity/position/kind mismatches
        other = make_info(uuid="UUID-OTHER")
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(header, parsed, other, lba, in_sector, sector_off)
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(
                header, parsed, make_info(total_bytes=131072), lba, in_sector, sector_off)
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(header, parsed, info, lba + 1, in_sector, sector_off)
        snap = make_backup_bytes(info, payload, kind="snapshot", payload=payload)
        sh, sd = usbdisk.parse_backup(snap)
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(sh, sd, info, lba, in_sector, sector_off)

    def test_weak_identity_rejected_for_auto_but_explicit_allowed(self):
        weak = make_info(uuid="", name="SameUSB")
        sector_off, in_sector, lba = geometry(weak["total_bytes"], weak["bps"])
        data = b"\x33" * BPS
        raw = make_backup_bytes(weak, data)
        header, parsed = usbdisk.parse_backup(raw)
        self.assertEqual(header["id_source"], "attributes")
        with self.assertRaises(ValueError) as cm:
            usbdisk.validate_backup_for_disk(
                header, parsed, weak, lba, in_sector, sector_off, require_strong=True)
        self.assertIn("介质标识不足", str(cm.exception))
        # explicit restore (require_strong=False) still validates identity/digest/type
        self.assertTrue(usbdisk.validate_backup_for_disk(
            header, parsed, weak, lba, in_sector, sector_off, require_strong=False))
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(
                header, parsed, make_info(uuid="", name="OtherUSB"), lba, in_sector, sector_off,
                require_strong=False)

    def test_find_backup_isolates_bad_headers_and_refuses_weak(self):
        info = make_info()
        sector_off, in_sector, lba = geometry(info["total_bytes"], info["bps"])
        data = b"\x44" * BPS
        payload = usbdisk.build_payload_sector(b"/bin/true")
        with tempfile.TemporaryDirectory() as td, \
                mock.patch.object(usbdisk, "backup_root", return_value=td):
            with open(os.path.join(td, "legacy.bak"), "wb") as f:
                f.write(data)
            with self.assertRaises(ValueError) as cm:
                usbdisk.find_backup_for_disk("/dev/rdisk9", info)
            self.assertIn("旧版", str(cm.exception))

            snap = make_backup_bytes(info, payload, kind="snapshot", payload=payload)
            with open(os.path.join(td, "snap.bak"), "wb") as f:
                f.write(snap)
            with self.assertRaises(ValueError) as cm:
                usbdisk.find_backup_for_disk("/dev/rdisk9", info)
            self.assertIn("快照", str(cm.exception))

            # malformed snapshot header (invalid total_bytes type) must not break search
            h_snap, d_snap = usbdisk.parse_backup(snap)
            bad = dict(h_snap); bad["total_bytes"] = "not-a-number"
            bad_raw = (usbdisk.BACKUP_MAGIC
                       + json.dumps(bad, ensure_ascii=False).encode("utf-8")
                       + b"\n" + d_snap)
            with open(os.path.join(td, "bad_snap.bak"), "wb") as f:
                f.write(bad_raw)

            orig = make_backup_bytes(info, data)
            orig_path = os.path.join(td, "orig.bak")
            with open(orig_path, "wb") as f:
                f.write(orig)
            path, header, parsed = usbdisk.find_backup_for_disk("/dev/rdisk9", info)
            self.assertEqual(path, orig_path)
            self.assertEqual(header["kind"], "original")
            self.assertEqual(parsed, data)

            # weak current disk -> auto restore refused
            weak = make_info(uuid="", name="SameUSB")
            with self.assertRaises(ValueError) as cm:
                usbdisk.find_backup_for_disk("/dev/rdisk9", weak)
            self.assertIn("介质标识不足", str(cm.exception))

            # weak backup file on strong disk -> skipped, reported as weak
            with tempfile.TemporaryDirectory() as td2, \
                    mock.patch.object(usbdisk, "backup_root", return_value=td2):
                weak_raw = make_backup_bytes(weak, data)
                with open(os.path.join(td2, "weak.bak"), "wb") as f:
                    f.write(weak_raw)
                with self.assertRaises(ValueError) as cm:
                    usbdisk.find_backup_for_disk("/dev/rdisk9", info)
                self.assertIn("介质标识不足", str(cm.exception))

    def test_shared_swift_csharp_format_sample(self):
        info = make_info(uuid="UUID-1")
        sector_off, in_sector, lba = geometry(info["total_bytes"], info["bps"])
        data = bytes((i * 11 + 5) & 0xFF for i in range(BPS))
        payload = usbdisk.build_payload_sector(b"/bin/true")
        expected_post = bytearray(data)
        expected_post[in_sector:in_sector + 512] = payload
        # header written in Swift/C# style: sorted keys, escaped non-ASCII, all v2 fields
        header = {
            "format": "trs-bak-2", "kind": "original",
            "media_id": info["media_id"], "media_name": "Tesla\\u4e13\\u7528U\\u76d8",
            "id_source": "uuid", "total_bytes": info["total_bytes"], "bps": info["bps"],
            "lba": lba, "in_sector": in_sector, "sector_offset": sector_off,
            "created": "2026-01-02T03:04:05", "sha256": sha(data), "data_len": len(data),
            "device": "/dev/rdisk9", "layout_sha256": "b" * 64,
            "post_sha256": sha(expected_post), "payload_sha256": sha(payload),
        }
        raw = (b"TRSBAK2\n" + json.dumps(header, sort_keys=True, ensure_ascii=True).encode("utf-8")
               + b"\n" + data)
        h, d = usbdisk.parse_backup(raw)
        self.assertEqual(d, data)
        self.assertTrue(usbdisk._validate_backup_record(h, d))
        # serial (Windows) sample parses too
        h2 = dict(h); h2["id_source"] = "serial"
        raw2 = (b"TRSBAK2\n" + json.dumps(h2, sort_keys=True).encode("utf-8") + b"\n" + data)
        h2p, d2 = usbdisk.parse_backup(raw2)
        self.assertEqual(h2p["id_source"], "serial")


class LayoutTests(unittest.TestCase):
    @staticmethod
    def _mbr(start, count):
        mbr = bytearray(BPS)
        e = 446
        mbr[e + 4] = 0x0C
        struct.pack_into("<I", mbr, e + 8, start)
        struct.pack_into("<I", mbr, e + 12, count)
        mbr[510:512] = b"\x55\xaa"
        return bytes(mbr)

    def test_unknown_or_zero_layout_is_not_idle(self):
        total = 65536
        # all-zero first block must NOT be treated as idle (unknown layout)
        idle, reason = usbdisk.target_region_status(
            b"\x00" * BPS, lambda n: b"\x00" * BPS, total, BPS, 126 * 512, BPS)
        self.assertFalse(idle)
        self.assertIn("布局未知", reason)
        # empty MBR (55AA but no partition entries) also not idle
        empty_mbr = bytearray(BPS); empty_mbr[510:512] = b"\x55\xaa"
        idle, reason = usbdisk.target_region_status(
            bytes(empty_mbr), lambda n: b"\x00" * BPS, total, BPS, 126 * 512, BPS)
        self.assertFalse(idle)
        # superfloppy / boot sector not idle
        boot = bytearray(BPS); boot[0:3] = b"\xeb\x58\x90"; boot[510:512] = b"\x55\xaa"
        idle, reason = usbdisk.target_region_status(
            bytes(boot), lambda n: b"\x00" * BPS, total, BPS, 126 * 512, BPS)
        self.assertFalse(idle)

    def test_mbr_partition_and_target_block_checks(self):
        total = 65536
        mbr = self._mbr(1, 127)
        idle, reason = usbdisk.target_region_status(
            mbr, lambda n: b"\x00" * BPS, total, BPS, 126 * 512, BPS)
        self.assertFalse(idle)
        self.assertIn("MBR 分区", reason)
        # valid partition before target, target block zero -> provably idle
        mbr2 = self._mbr(1, 100)
        idle, reason = usbdisk.target_region_status(
            mbr2, lambda n: b"\x00" * BPS, total, BPS, 126 * 512, BPS)
        self.assertTrue(idle, reason)
        # target block has data -> not idle
        def read_nonzero(n):
            return b"\x01" * BPS if n == 126 else b"\x00" * BPS
        idle, reason = usbdisk.target_region_status(
            mbr2, read_nonzero, total, BPS, 126 * 512, BPS)
        self.assertFalse(idle)
        self.assertIn("已有数据", reason)
        # invalid MBR entry parameters -> not idle
        bad = bytearray(mbr2)
        struct.pack_into("<I", bad, 446 + 8, 0)
        idle, reason = usbdisk.target_region_status(
            bytes(bad), lambda n: b"\x00" * BPS, total, BPS, 126 * 512, BPS)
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
        struct.pack_into("<Q", hdr, 72, 2)
        struct.pack_into("<I", hdr, 80, 128)
        struct.pack_into("<I", hdr, 84, 128)
        blocks = {1: bytes(hdr)}
        idle, reason = usbdisk.target_region_status(
            bytes(mbr), lambda n: blocks.get(n, b"\x00" * BPS), 65536, BPS, 126 * 512, BPS)
        self.assertFalse(idle)
        self.assertIn("备份 GPT", reason)

    def test_eligible_reason_filters_system_readonly_unknown_and_odd_media(self):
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
        ro = make_info(); ro["readonly_media"] = True
        self.assertIn("只读", usbdisk.eligible_reason(ro))
        unk = make_info(); unk["writable_media"] = None
        self.assertIn("无法确认可写", usbdisk.eligible_reason(unk))

    def test_layout_fingerprint_detects_changes(self):
        total = 65536
        mbr = self._mbr(1, 100)
        fp1 = usbdisk.layout_fingerprint_from_blocks(
            mbr, lambda n: b"\x00" * BPS, total, BPS)
        mbr2 = bytearray(mbr); mbr2[400] ^= 0xFF
        fp2 = usbdisk.layout_fingerprint_from_blocks(
            bytes(mbr2), lambda n: b"\x00" * BPS, total, BPS)
        self.assertNotEqual(fp1, fp2)


class DeviceNameTests(unittest.TestCase):
    def test_partition_and_trailing_device_names_rejected_before_diskutil(self):
        for bad in ("/dev/rdisk12s3", "/dev/disk12s3", "/dev/rdisk12x",
                    "/dev/rdisk12 ", "rdisk12s1", "/dev/disk", ""):
            with self.assertRaises(ValueError):
                usbdisk._base_disk(bad)
        for good, want in (("/dev/rdisk12", "rdisk12"), ("/dev/disk3", "disk3"),
                           ("rdisk7", "rdisk7")):
            self.assertEqual(usbdisk._base_disk(good), want)
        with mock.patch.object(usbdisk._sp, "run") as run:
            with self.assertRaises(ValueError):
                usbdisk.disk_info("/dev/rdisk12s3")
            run.assert_not_called()
        with mock.patch.object(usbdisk._sp, "run") as run:
            with self.assertRaises(ValueError):
                usbdisk.unmount_volumes("/dev/rdisk12s3")
            run.assert_not_called()


class DeviceFlowTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dev_path = os.path.join(self.td.name, "disk9.img")
        self.total = 65536
        self.bps = 512
        self.initial = bytes((i * 37 + 11) & 0xFF for i in range(self.total))
        with open(self.dev_path, "wb") as f:
            f.write(self.initial)
        self.bdir = os.path.join(self.td.name, "backups")
        os.makedirs(self.bdir)
        self.info = make_info(total_bytes=self.total, bps=self.bps)
        self.info["node"] = self.dev_path
        self.info["raw"] = self.dev_path
        self.info["sectors"] = self.total // 512
        self.info["media_id"] = usbdisk.media_identity(self.info)
        self.sector_off, self.in_sector, self.lba = geometry(self.total, self.bps)
        self.swapped = False
        self.other_info = None
        self.close_wrapper = False
        self.patches = [
            mock.patch.object(usbdisk, "disk_info", side_effect=lambda dev: (
                self.other_info if self.swapped and self.other_info is not None else self.info)),
            mock.patch.object(usbdisk, "backup_root", return_value=self.bdir),
            mock.patch.object(usbdisk, "unmount_volumes",
                              return_value=dict(before=[], after=[], rc=0, ok=True, msg="")),
            mock.patch.object(usbdisk, "disk_flags", return_value={}),
            mock.patch.object(usbdisk, "check_target_idle",
                              return_value=(True, "目标扇区位于所有分区/分区表元数据之外且当前为空")),
        ]
        for p in self.patches:
            p.start()
        self.p_open = mock.patch.object(usbdisk, "open_disk_write", side_effect=self._open_disk)
        self.p_open.start()

    def _open_disk(self, info):
        f = open(info["raw"], "r+b")
        if self.close_wrapper:
            class CloseErr:
                def __init__(self, inner):
                    self._inner = inner
                def __getattr__(self, name):
                    return getattr(self._inner, name)
                def close(self):
                    self._inner.close()
                    raise OSError(5, "模拟关闭失败")
            return CloseErr(f), info["raw"], []
        return f, info["raw"], []

    def tearDown(self):
        self.p_open.stop()
        for p in reversed(self.patches):
            p.stop()
        self.td.cleanup()

    def read_dev(self):
        with open(self.dev_path, "rb") as f:
            return f.read()

    def write_dev(self, data):
        with open(self.dev_path, "r+b") as f:
            f.seek(0); f.write(data); f.truncate(); f.flush(); os.fsync(f.fileno())

    def test_write_then_snapshot_then_restore_original(self):
        r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        self.assertEqual(r["write_state"], "成功")
        self.assertEqual(r["verify_state"], "一致（整块 512 字节）")
        self.assertEqual(r["rollback_state"], "不需要")
        self.assertEqual(r["kind"], "original")
        disk = self.read_dev()
        self.assertEqual(disk[self.sector_off:self.sector_off + 512],
                         usbdisk.build_payload_sector(b"/bin/true"))
        with open(os.path.join(self.bdir, r["backup"]), "rb") as f:
            h, d = usbdisk.parse_backup(f.read())
        self.assertEqual(h["kind"], "original")
        self.assertEqual(len(h["layout_sha256"]), 64)
        self.assertEqual(len(h["post_sha256"]), 64)
        self.assertEqual(len(h["payload_sha256"]), 64)
        # second write on same disk -> snapshot backup, original still kept
        r2 = usbdisk.write_tail("/dev/rdisk9", b"/bin/false")
        self.assertEqual(r2["kind"], "snapshot")
        self.assertNotEqual(r2["backup"], r["backup"])
        path, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        self.assertEqual(header["kind"], "original")
        rr = usbdisk.restore_sector("/dev/rdisk9", header, data)
        self.assertEqual(rr["write_state"], "成功")
        self.assertEqual(rr["verify_state"], "一致（整块 512 字节）")
        self.assertEqual(self.read_dev(), self.initial)
        with open(os.path.join(self.bdir, r2["backup"]), "rb") as f:
            sh, sd = usbdisk.parse_backup(f.read())
        with self.assertRaises(ValueError):
            usbdisk.restore_sector("/dev/rdisk9", sh, sd)

    def test_4096_neighbor_protection_layout_change_and_target_only_restore(self):
        self.bps = 4096
        self.info = make_info(total_bytes=self.total, bps=self.bps)
        self.info["node"] = self.dev_path; self.info["raw"] = self.dev_path
        self.info["media_id"] = usbdisk.media_identity(self.info)
        self.sector_off, self.in_sector, self.lba = geometry(self.total, self.bps)
        self.assertEqual((self.lba, self.in_sector), (15, 3072))
        r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        path, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        # change non-target bytes in same 4096 logical block -> restore must abort
        changed = bytearray(self.read_dev())
        changed[self.sector_off] ^= 0xFF
        self.write_dev(bytes(changed))
        with self.assertRaises(IOError) as cm:
            usbdisk.restore_sector("/dev/rdisk9", header, data)
        self.assertIn("非目标字节已变化", str(cm.exception))
        self.assertEqual(self.read_dev(), bytes(changed))
        # target region overwritten with unrelated data (non-target unchanged) -> abort
        self.write_dev(self.initial)
        usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        path, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        changed2 = bytearray(self.read_dev())
        changed2[self.sector_off + self.in_sector:self.sector_off + self.in_sector + 512] = b"\x00" * 512
        self.write_dev(bytes(changed2))
        with self.assertRaises(IOError) as cm:
            usbdisk.restore_sector("/dev/rdisk9", header, data)
        self.assertIn("目标区内容与预期写入后状态不符", str(cm.exception))
        self.assertEqual(self.read_dev(), bytes(changed2))
        # restore original, then write again with different payload: restore only replaces target
        self.write_dev(self.initial)
        usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        path, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        usbdisk.write_tail("/dev/rdisk9", b"/bin/false")
        rr = usbdisk.restore_sector("/dev/rdisk9", header, data)
        self.assertEqual(rr["write_state"], "成功")
        restored = self.read_dev()
        self.assertEqual(restored, self.initial)
        # layout change (MBR first block) aborts restore before writing
        self.write_dev(self.initial)
        usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        path, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        changed = bytearray(self.read_dev())
        changed[0] ^= 0xFF
        self.write_dev(bytes(changed))
        with self.assertRaises(IOError) as cm:
            usbdisk.restore_sector("/dev/rdisk9", header, data)
        self.assertIn("布局已变化", str(cm.exception))
        self.assertTrue(r["backup"])

    def test_identity_mismatch_and_same_model_swap(self):
        r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        path, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        # expected identity mismatch aborts before modifying
        before = self.read_dev()
        with self.assertRaises(usbdisk.IdentityMismatch):
            usbdisk.write_tail("/dev/rdisk9", b"/bin/true",
                               expect={"media_id": "0" * 64})
        self.assertEqual(self.read_dev(), before)
        # same model/capacity/bps but different UUID -> different media id, refuse restore
        swapped = make_info(total_bytes=self.total, bps=self.bps, uuid="UUID-OTHER")
        swapped["node"] = self.dev_path; swapped["raw"] = self.dev_path
        swapped["media_id"] = usbdisk.media_identity(swapped)
        with self.assertRaises(ValueError):
            usbdisk.find_backup_for_disk("/dev/rdisk9", swapped)
        with self.assertRaises(usbdisk.IdentityMismatch):
            usbdisk.restore_sector("/dev/rdisk9", header, data, expect={"media_id": swapped["media_id"]})
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(header, data, swapped, self.lba, self.in_sector, self.sector_off)
        # write with expected mismatch detected after open too
        with self.assertRaises(usbdisk.IdentityMismatch):
            usbdisk.write_tail("/dev/rdisk9", b"/bin/true",
                               expect={"total_bytes": self.total + 1})
        self.assertTrue(r["backup"])

    def test_weak_identity_auto_restore_refused_explicit_allowed(self):
        self.info = make_info(total_bytes=self.total, bps=self.bps, uuid="", name="SameUSB")
        self.info["node"] = self.dev_path; self.info["raw"] = self.dev_path
        self.info["media_id"] = usbdisk.media_identity(self.info)
        self.assertEqual(self.info["id_source"], "attributes")
        r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        with open(os.path.join(self.bdir, r["backup"]), "rb") as f:
            h, d = usbdisk.parse_backup(f.read())
        self.assertEqual(h["id_source"], "attributes")
        with self.assertRaises(ValueError) as cm:
            usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        self.assertIn("介质标识不足", str(cm.exception))
        with self.assertRaises(ValueError):
            usbdisk.restore_sector("/dev/rdisk9", h, d, require_strong=True)
        rr = usbdisk.restore_sector("/dev/rdisk9", h, d, require_strong=False)
        self.assertEqual(rr["write_state"], "成功")
        self.assertEqual(self.read_dev(), self.initial)

    def test_backup_failure_aborts_before_modifying_disk(self):
        with mock.patch.object(usbdisk, "save_backup",
                               side_effect=IOError("备份原扇区失败，已中止写入（未修改原盘）：磁盘满")):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
            self.assertIn("未修改原盘", str(cm.exception))
        self.assertEqual(self.read_dev(), self.initial)

    def test_close_error_triggers_rollback_and_reports_states(self):
        self.close_wrapper = True
        with self.assertRaises(IOError) as cm:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        msg = str(cm.exception)
        self.assertIn("写入=失败", msg)
        self.assertIn("验证=未执行", msg)
        self.assertIn("回退=成功", msg)
        self.assertEqual(self.read_dev(), self.initial)

    def test_fsync_failure_on_write_rolls_back_and_backup_fsync_aborts(self):
        real_fsync = os.fsync
        state = {"n": 0}
        def fail_second(fd):
            state["n"] += 1
            if state["n"] == 2:
                raise OSError(5, "Input/output error")
            return real_fsync(fd)
        with mock.patch.object(usbdisk.os, "fsync", side_effect=fail_second):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        msg = str(cm.exception)
        self.assertIn("写入=失败", msg)
        self.assertIn("回退=成功", msg)
        self.assertEqual(self.read_dev(), self.initial)
        # backup fsync failure (first fsync) must abort before modifying disk
        state2 = {"n": 0}
        def fail_first(fd):
            state2["n"] += 1
            if state2["n"] == 1:
                raise OSError(5, "Input/output error")
            return real_fsync(fd)
        with mock.patch.object(usbdisk.os, "fsync", side_effect=fail_first):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        self.assertIn("未修改原盘", str(cm.exception))
        self.assertEqual(self.read_dev(), self.initial)

    def test_real_short_read_and_rollback_failure(self):
        # real _verify_block on a truncated file: must report short read without IndexError
        with open(self.dev_path, "r+b") as f:
            f.truncate(self.sector_off + 100)
        msg = usbdisk._verify_block("/dev/rdisk9", self.info, self.dev_path,
                                    self.sector_off, self.bps, self.initial[self.sector_off:self.sector_off + self.bps])
        self.assertIn("短读（只读到 100 / 512 字节）", msg)
        # restore original file for flow tests
        self.write_dev(self.initial)
        real_verify = usbdisk._verify_block
        def short_verify(dev, info, path, sector_off, bps, expected):
            with open(path, "rb") as src:
                chunk = src.read(sector_off + 10)
            tpath = path + ".short"
            with open(tpath, "wb") as f:
                f.write(chunk)
            try:
                return real_verify(dev, info, tpath, sector_off, bps, expected)
            finally:
                os.remove(tpath)
        with mock.patch.object(usbdisk, "_verify_block", side_effect=short_verify):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        msg = str(cm.exception)
        self.assertIn("短读", msg)
        self.assertIn("验证=失败", msg)
        self.assertIn("回退=成功", msg)
        self.assertEqual(self.read_dev(), self.initial)
        # rollback failure: deny r+b open of the device after verify fails
        real_open = builtins.open
        rw_calls = {"n": 0}
        def deny_rw(path, mode="r", *a, **k):
            if os.path.abspath(str(path)) == os.path.abspath(self.dev_path) and "r+b" in mode:
                rw_calls["n"] += 1
                if rw_calls["n"] >= 2:
                    raise PermissionError(13, "Permission denied")
            return real_open(path, mode, *a, **k)
        with mock.patch.object(usbdisk, "_verify_block", side_effect=short_verify), \
                mock.patch("builtins.open", side_effect=deny_rw):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        msg = str(cm.exception)
        self.assertIn("验证=失败", msg)
        self.assertIn("回退=失败", msg)
        self.assertNotEqual(self.read_dev(), self.initial)

    def test_rollback_refused_when_identity_changes(self):
        real_verify = usbdisk._verify_block
        swapped = make_info(total_bytes=self.total, bps=self.bps, uuid="UUID-SWAPPED")
        swapped["node"] = self.dev_path; swapped["raw"] = self.dev_path
        swapped["media_id"] = usbdisk.media_identity(swapped)
        self.other_info = swapped
        def swap_then_verify(dev, info, path, sector_off, bps, expected):
            self.swapped = True
            return real_verify(dev, info, path, sector_off, bps, expected)
        with mock.patch.object(usbdisk, "_verify_block", side_effect=swap_then_verify):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        msg = str(cm.exception)
        self.assertIn("验证=失败", msg)
        self.assertIn("回退=未执行", msg)
        self.assertNotEqual(self.read_dev(), self.initial)

    def test_same_disk_lock_and_backup_publish_no_overwrite(self):
        # holding the disk lock makes a concurrent operation fail
        with usbdisk._DiskLock(self.info):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
            self.assertIn("占用", str(cm.exception))
        self.assertEqual(self.read_dev(), self.initial)
        # two backups in the same second must not overwrite each other
        payload = usbdisk.build_payload_sector(b"/bin/true")
        block = self.initial[self.sector_off:self.sector_off + self.bps]
        expected_post = bytearray(block)
        expected_post[self.in_sector:self.in_sector + 512] = payload
        args = (self.info, self.lba, self.in_sector, self.sector_off, self.dev_path,
                "c" * 64, sha(expected_post), sha(payload))
        with mock.patch.object(usbdisk.time, "strftime", return_value="20260101_000000"):
            n1, p1, _ = usbdisk.save_backup("original", block, *args)
            n2, p2, _ = usbdisk.save_backup("original", block, *args)
        self.assertNotEqual(p1, p2)
        self.assertTrue(os.path.exists(p1) and os.path.exists(p2))
        # existing target path must not be replaced; only our own new file is published
        with open(p1, "rb") as f:
            before = f.read()
        with mock.patch.object(usbdisk.time, "strftime", return_value="20260101_000000"):
            n3, p3, _ = usbdisk.save_backup("original", block, *args)
        self.assertNotEqual(p3, p1)
        with open(p1, "rb") as f:
            self.assertEqual(f.read(), before)
        self.assertTrue(n1 and n2 and n3)

    def test_make_usb_restore_paths_and_weak_warning(self):
        usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        res0 = make_usb.restore("/dev/rdisk9", confirmed=False)
        self.assertFalse(res0["ok"])
        res = make_usb.restore("/dev/rdisk9", confirmed=True)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["verify_state"], "一致（整块 512 字节）")
        self.assertEqual(self.read_dev(), self.initial)
        # explicit weak backup restore allowed but warns
        self.info = make_info(total_bytes=self.total, bps=self.bps, uuid="", name="SameUSB")
        self.info["node"] = self.dev_path; self.info["raw"] = self.dev_path
        self.info["media_id"] = usbdisk.media_identity(self.info)
        r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        res2 = make_usb.restore("/dev/rdisk9", bak=os.path.join(self.bdir, r["backup"]),
                                confirmed=True)
        self.assertTrue(res2["ok"], res2)
        self.assertIn("缺少 UUID", res2["msg"])
        self.assertEqual(self.read_dev(), self.initial)

    def test_make_usb_restore_cli_and_exit_codes(self):
        # restore without --yes -> JSON failure + exit code 1
        cp = subprocess.run([sys.executable, "make_usb.py", "--restore", "/dev/rdisk99"],
                            cwd=os.path.join(ROOT, "mac"), capture_output=True, text=True)
        self.assertEqual(cp.returncode, 1, cp.stderr)
        j = json.loads(cp.stdout.strip().splitlines()[-1])
        self.assertFalse(j["ok"])
        self.assertIn("--yes", j["msg"])
        # partition path passed to --device is rejected before touching diskutil, exit 1
        cp2 = subprocess.run([sys.executable, "make_usb.py", "--device", "/dev/rdisk12s3",
                              "--ips", "127.0.0.1", "--yes"],
                             cwd=os.path.join(ROOT, "mac"), capture_output=True, text=True)
        self.assertEqual(cp2.returncode, 1, cp2.stderr)
        j2 = json.loads(cp2.stdout.strip().splitlines()[-1])
        self.assertFalse(j2["ok"])
        self.assertIn("只支持整盘设备名", j2["msg"])
        # old unprotected whole-image device entry is disabled
        cp3 = subprocess.run([sys.executable, "usbdisk.py", "--device", "/dev/rdisk99", "--yes"],
                             cwd=os.path.join(ROOT, "mac"), capture_output=True, text=True)
        self.assertNotEqual(cp3.returncode, 0)
        self.assertIn("已停用", cp3.stderr + cp3.stdout)


if __name__ == "__main__":
    unittest.main()
