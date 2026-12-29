#!/usr/bin/env python3
"""Offline tests for v3 backup format/chain, strict identity, layout/idle checks,
writes/restore states, shared locking, CLI exit codes and native shared samples."""
import builtins
import hashlib
import json
import os
import shutil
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


def make_backup_bytes(info, data, kind="original", payload=None, layout_sha=None, **kw):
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
        layout_sha, sha(expected_post), sha(payload), **kw)


def make_valid_mbr(total, bps):
    mbr = bytearray(bps)
    if bps == 512:
        start, count = 1, 100
    else:
        start, count = 8, 112  # 4096..61440, 均对齐 4096，且不覆盖目标块
    e = 446
    mbr[e] = 0x00
    mbr[e + 4] = 0x0C
    struct.pack_into("<I", mbr, e + 8, start)
    struct.pack_into("<I", mbr, e + 12, count)
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr)


def make_gpt_disk(total=65536, bps=512):
    """构造有效 GPT 盘：目标块 N-2 落在备份 GPT 分区项区域内（标准布局）。"""
    total_blocks = total // bps
    ent_blocks = 32          # 128 * 128 / 512
    part_lba = 2
    first_usable = part_lba + ent_blocks       # 34
    last_usable = total_blocks - 1 - ent_blocks - 1  # 94
    img = bytearray((i * 13 + 7) & 0xFF for i in range(total))

    mbr = bytearray(bps)
    mbr[446] = 0x00
    mbr[446 + 4] = 0xEE
    struct.pack_into("<I", mbr, 446 + 8, 1)
    struct.pack_into("<I", mbr, 446 + 12, total // 512 - 1)
    mbr[510:512] = b"\x55\xaa"
    img[0:bps] = mbr

    entries = bytearray(ent_blocks * bps)
    part_type = bytes(range(1, 17))
    unique = bytes(range(101, 117))
    entries[0:16] = part_type
    entries[16:32] = unique
    struct.pack_into("<Q", entries, 32, first_usable)
    struct.pack_into("<Q", entries, 40, first_usable + 6)
    # 第二项保持全零（合法空表项）

    def header(my_lba, alt_lba, part_entry_lba):
        h = bytearray(bps)
        h[0:8] = b"EFI PART"
        struct.pack_into("<I", h, 8, 0x00010000)
        struct.pack_into("<I", h, 12, 92)
        struct.pack_into("<Q", h, 24, my_lba)
        struct.pack_into("<Q", h, 32, alt_lba)
        struct.pack_into("<Q", h, 40, first_usable)
        struct.pack_into("<Q", h, 48, last_usable)
        h[56:72] = bytes(range(51, 67))
        struct.pack_into("<Q", h, 72, part_entry_lba)
        struct.pack_into("<I", h, 80, 128)
        struct.pack_into("<I", h, 84, 128)
        return bytes(h)

    pri_hdr = header(1, total_blocks - 1, part_lba)
    bak_part_lba = total_blocks - 1 - ent_blocks
    bak_hdr = header(total_blocks - 1, 1, bak_part_lba)
    img[bps:bps * 2] = pri_hdr
    img[part_lba * bps:(part_lba + ent_blocks) * bps] = entries
    img[bak_part_lba * bps:(bak_part_lba + ent_blocks) * bps] = entries
    img[(total_blocks - 1) * bps:total_blocks * bps] = bak_hdr
    # 目标块 = N-2（512 块）位于备份分区项块数组内；初始内容为 entries 片段
    return bytes(img)


class BackupFormatTests(unittest.TestCase):
    def test_roundtrip_and_v3_fields(self):
        info = make_info()
        sector_off, in_sector, lba = geometry(info["total_bytes"], info["bps"])
        data = bytes((i * 7 + 3) & 0xFF for i in range(BPS))
        raw = make_backup_bytes(info, data)
        header, parsed = usbdisk.parse_backup(raw)
        self.assertEqual(header["format"], usbdisk.BACKUP_FORMAT)
        self.assertEqual(usbdisk.BACKUP_FORMAT, "trs-bak-3")
        self.assertEqual(header["kind"], "original")
        self.assertEqual(header["media_id"], info["media_id"])
        self.assertEqual(header["id_source"], "uuid")
        self.assertEqual(header["total_bytes"], info["total_bytes"])
        self.assertEqual(header["bps"], info["bps"])
        self.assertEqual(header["lba"], lba)
        self.assertEqual(header["in_sector"], in_sector)
        self.assertEqual(header["sha256"], sha(data))
        for k in ("layout_sha256", "post_sha256", "payload_sha256"):
            self.assertEqual(len(header[k]), 64, k)
        self.assertEqual(len(header["record_id"]), 32)
        self.assertEqual(len(header["chain_id"]), 32)
        self.assertEqual(header["prev_record_id"], "")
        self.assertEqual(header["prev_sha256"], "")
        self.assertIsInstance(header["created_epoch"], int)
        self.assertEqual(parsed, data)

    def test_reject_legacy_v2_empty_truncated_corrupt_and_bad_fields(self):
        info = make_info()
        data = b"\x11" * BPS
        raw = make_backup_bytes(info, data)
        for bad in (data, b"", raw[:12], raw[:-100]):
            with self.assertRaises(ValueError):
                usbdisk.parse_backup(bad)
        corrupt = bytearray(raw); corrupt[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            usbdisk.parse_backup(bytes(corrupt))
        # 上一版本 v2 明确拒绝并说明版本差异
        header, parsed = usbdisk.parse_backup(raw)
        v2_raw = b"TRSBAK2\n" + json.dumps(header).encode("utf-8") + b"\n" + parsed
        with self.assertRaises(ValueError) as cm:
            usbdisk.parse_backup(v2_raw)
        self.assertIn("旧版", str(cm.exception))
        self.assertIn("trs-bak-2", str(cm.exception))
        # strict field types / ranges / timestamps / record ids
        for mutate in (
            lambda h: h.update({"lba": float(h["lba"]) + 0.5}),
            lambda h: h.update({"bps": str(h["bps"])}),
            lambda h: h.update({"lba": True}),
            lambda h: h.update({"created": "not-a-time"}),
            lambda h: h.update({"created_epoch": str(h["created_epoch"])}),
            lambda h: h.update({"created_epoch": 0}),
            lambda h: h.update({"record_id": "xyz"}),
            lambda h: h.update({"chain_id": "a" * 31}),
            lambda h: h.update({"prev_record_id": "a" * 32, "prev_sha256": ""}),
            lambda h: h.update({"prev_record_id": "a" * 32, "prev_sha256": "b" * 64}),
            lambda h: h.update({"layout_sha256": "xyz"}),
            lambda h: h.update({"kind": "weird"}),
            lambda h: h.update({"data_len": 1}),
            lambda h: h.update({"format": "trs-bak-2"}),
            lambda h: h.update({"id_source": "attributes"}),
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
            header, parsed, info, lba, in_sector, sector_off))
        # equal-length changed data must fail digest re-check at restore entry
        tampered = bytearray(parsed); tampered[10] ^= 0xFF
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(
                header, bytes(tampered), info, lba, in_sector, sector_off)
        # kind/content mismatch
        payload = usbdisk.build_payload_sector(b"/bin/true")
        raw_snap = make_backup_bytes(info, payload, kind="original", payload=payload)
        h_snap, d_snap = usbdisk.parse_backup(raw_snap)
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(
                h_snap, d_snap, info, lba, in_sector, sector_off)
        other = make_info(uuid="UUID-OTHER")
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(header, parsed, other, lba, in_sector, sector_off)
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(
                header, parsed, make_info(total_bytes=131072), lba, in_sector, sector_off)
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(header, parsed, info, lba + 1, in_sector, sector_off)
        snap = make_backup_bytes(info, payload, kind="snapshot", payload=payload,
                                 prev_record_id="a" * 32, prev_sha256="b" * 64)
        sh, sd = usbdisk.parse_backup(snap)
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(sh, sd, info, lba, in_sector, sector_off)

    def test_weak_identity_rejected_everywhere(self):
        weak = make_info(uuid="", name="SameUSB")
        self.assertEqual(weak["id_source"], "attributes")
        self.assertIn("UUID", usbdisk.eligible_reason(weak))
        with self.assertRaises(IOError) as cm:
            usbdisk.validate_target("/dev/rdisk9", weak)
        self.assertIn("UUID", str(cm.exception))
        # cannot even build a v3 backup with weak identity
        data = b"\x33" * BPS
        with self.assertRaises(ValueError):
            make_backup_bytes(weak, data)
        # explicit restore path also requires strong identity
        weak_backup = make_backup_bytes(make_info(), data)
        h, d = usbdisk.parse_backup(weak_backup)
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(
                h, d, weak, geometry(weak["total_bytes"], weak["bps"])[2],
                geometry(weak["total_bytes"], weak["bps"])[1],
                geometry(weak["total_bytes"], weak["bps"])[0])

    def test_find_backup_isolates_bad_headers_and_selects_by_validated_epoch(self):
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

            snap = make_backup_bytes(info, payload, kind="snapshot", payload=payload,
                                     prev_record_id="a" * 32, prev_sha256="b" * 64)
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

            orig = make_backup_bytes(info, data,
                                     created="2026-01-01T00:00:00", created_epoch=100)
            orig_path = os.path.join(td, "orig.bak")
            with open(orig_path, "wb") as f:
                f.write(orig)
            path, header, parsed = usbdisk.find_backup_for_disk("/dev/rdisk9", info)
            self.assertEqual(path, orig_path)
            self.assertEqual(header["kind"], "original")
            self.assertEqual(parsed, data)

            # epoch ordering (even if string timestamp is lexicographically older)
            newer = make_backup_bytes(info, data,
                                      created="2025-01-01T00:00:00", created_epoch=200)
            newer_path = os.path.join(td, "newer.bak")
            with open(newer_path, "wb") as f:
                f.write(newer)
            path2, header2, _ = usbdisk.find_backup_for_disk("/dev/rdisk9", info)
            self.assertEqual(path2, newer_path)
            self.assertEqual(header2["created_epoch"], 200)

            # weak current disk refused
            weak = make_info(uuid="", name="SameUSB")
            with self.assertRaises((ValueError, IOError)) as cm:
                usbdisk.find_backup_for_disk("/dev/rdisk9", weak)
            self.assertIn("UUID", str(cm.exception))

    def test_shared_v3_sample_and_v2_rejection(self):
        info = make_info(uuid="UUID-1")
        sector_off, in_sector, lba = geometry(info["total_bytes"], info["bps"])
        data = bytes((i * 11 + 5) & 0xFF for i in range(BPS))
        payload = usbdisk.build_payload_sector(b"/bin/true")
        expected_post = bytearray(data)
        expected_post[in_sector:in_sector + 512] = payload
        header = {
            "format": "trs-bak-3", "kind": "original",
            "media_id": info["media_id"], "media_name": "Tesla\\u4e13\\u7528U\\u76d8",
            "id_source": "uuid", "total_bytes": info["total_bytes"], "bps": info["bps"],
            "lba": lba, "in_sector": in_sector, "sector_offset": sector_off,
            "created": "2026-01-02T03:04:05", "created_epoch": 1767323045,
            "sha256": sha(data), "data_len": len(data),
            "device": "/dev/rdisk9", "layout_sha256": "b" * 64,
            "post_sha256": sha(expected_post), "payload_sha256": sha(payload),
            "record_id": "a" * 32, "chain_id": "c" * 32,
            "prev_record_id": "", "prev_sha256": "",
        }
        raw = (b"TRSBAK3\n" + json.dumps(header, sort_keys=True, ensure_ascii=True).encode("utf-8")
               + b"\n" + data)
        h, d = usbdisk.parse_backup(raw)
        self.assertEqual(d, data)
        self.assertTrue(usbdisk._validate_backup_record(h, d))
        # C#/Swift 风格（键顺序不同、无 ensure_ascii）也可解析
        raw_cs = (b"TRSBAK3\n" + json.dumps(header, separators=(",", ":")).encode("utf-8")
                  + b"\n" + data)
        hcs, dcs = usbdisk.parse_backup(raw_cs)
        self.assertEqual(hcs["record_id"], "a" * 32)
        self.assertEqual(dcs, data)
        # C# 平台强标识样本（id_source=serial）可结构化解析并通过记录校验；
        # macOS 的盘级校验仍要求 uuid（validate_backup_for_disk 会拒绝 serial）
        h_serial = dict(header); h_serial["id_source"] = "serial"
        raw_serial = (b"TRSBAK3\n" + json.dumps(h_serial, sort_keys=True).encode("utf-8")
                      + b"\n" + data)
        hs, ds = usbdisk.parse_backup(raw_serial)
        self.assertEqual(hs["id_source"], "serial")
        self.assertTrue(usbdisk._validate_backup_record(hs, ds))
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(hs, ds, info, lba, in_sector, sector_off)
        # 上一版本 TRSBAK2 被明确拒绝
        with self.assertRaises(ValueError) as cm:
            usbdisk.parse_backup(b"TRSBAK2\n" + json.dumps(header).encode() + b"\n" + data)
        self.assertIn("旧版", str(cm.exception))


class LayoutTests(unittest.TestCase):
    @staticmethod
    def _mbr_entry(start, count, status=0, ptype=0x0C):
        mbr = bytearray(BPS)
        e = 446
        mbr[e] = status
        mbr[e + 4] = ptype
        struct.pack_into("<I", mbr, e + 8, start)
        struct.pack_into("<I", mbr, e + 12, count)
        mbr[510:512] = b"\x55\xaa"
        return mbr

    def test_unknown_zero_empty_and_invalid_layouts_not_idle(self):
        total = 65536
        # all-zero first block
        idle, reason = usbdisk.target_region_status(
            b"\x00" * BPS, lambda n: b"\x00" * BPS, total, BPS, 126 * 512, BPS)
        self.assertFalse(idle); self.assertIn("布局无效", reason)
        # empty MBR
        empty = bytearray(BPS); empty[510:512] = b"\x55\xaa"
        idle, reason = usbdisk.target_region_status(
            bytes(empty), lambda n: b"\x00" * BPS, total, BPS, 126 * 512, BPS)
        self.assertFalse(idle)
        # superfloppy
        boot = bytearray(BPS); boot[0:3] = b"\xeb\x58\x90"; boot[510:512] = b"\x55\xaa"
        idle, reason = usbdisk.target_region_status(
            bytes(boot), lambda n: b"\x00" * BPS, total, BPS, 126 * 512, BPS)
        self.assertFalse(idle)
        # invalid status bit with otherwise valid partition
        bad_status = self._mbr_entry(1, 100, status=0x7F)
        idle, reason = usbdisk.target_region_status(
            bytes(bad_status), lambda n: b"\x00" * BPS, total, BPS, 126 * 512, BPS)
        self.assertFalse(idle); self.assertIn("状态位", reason)
        # partial entry (type set but count 0) must not be silently dropped
        partial = self._mbr_entry(1, 100)
        off = 446 + 16
        partial[off + 4] = 0x0C
        struct.pack_into("<I", partial, off + 8, 1)
        struct.pack_into("<I", partial, off + 12, 0)
        idle, reason = usbdisk.target_region_status(
            bytes(partial), lambda n: b"\x00" * BPS, total, BPS, 126 * 512, BPS)
        self.assertFalse(idle); self.assertIn("残缺", reason)
        # overlapping partitions
        overlap = self._mbr_entry(1, 100)
        off = 446 + 16
        overlap[off + 4] = 0x0C
        struct.pack_into("<I", overlap, off + 8, 50)
        struct.pack_into("<I", overlap, off + 12, 40)
        idle, reason = usbdisk.target_region_status(
            bytes(overlap), lambda n: b"\x00" * BPS, total, BPS, 126 * 512, BPS)
        self.assertFalse(idle); self.assertIn("交叠", reason)
        # 4Kn misaligned partition (start 1*512 not aligned to 4096)
        mis = bytearray(4096)
        mis[0:512] = self._mbr_entry(1, 100)
        idle, reason = usbdisk.target_region_status(
            bytes(mis), lambda n: b"\x00" * 4096, 65536, 4096, 61440, 4096)
        self.assertFalse(idle); self.assertIn("对齐", reason)

    def test_mbr_partition_and_target_block_checks(self):
        total = 65536
        mbr = self._mbr_entry(1, 127)
        idle, reason = usbdisk.target_region_status(
            bytes(mbr), lambda n: b"\x00" * BPS, total, BPS, 126 * 512, BPS)
        self.assertFalse(idle); self.assertIn("MBR 分区", reason)
        mbr2 = self._mbr_entry(1, 100)
        idle, reason = usbdisk.target_region_status(
            bytes(mbr2), lambda n: b"\x00" * BPS, total, BPS, 126 * 512, BPS)
        self.assertTrue(idle, reason)
        def read_nonzero(n):
            return b"\x01" * BPS if n == 126 else b"\x00" * BPS
        idle, reason = usbdisk.target_region_status(
            bytes(mbr2), read_nonzero, total, BPS, 126 * 512, BPS)
        self.assertFalse(idle); self.assertIn("已有数据", reason)

    def test_gpt_layout_validation_and_backup_region(self):
        img = make_gpt_disk(65536, 512)
        def rb(n):
            return img[n * 512:(n + 1) * 512]
        lay = usbdisk.analyze_layout(img[:512], rb, len(img), 512)
        self.assertTrue(lay["valid"], lay["error"])
        self.assertEqual(len(lay["fingerprint"]), 64)
        idle, reason = usbdisk.target_region_status(
            img[:512], rb, len(img), 512, 126 * 512, 512)
        self.assertFalse(idle)
        self.assertIn("备份 GPT", reason)
        # 损坏备份头字段 -> 布局无效/未知
        bad = bytearray(img)
        bad[127 * 512 + 32] ^= 0xFF
        lay_bad = usbdisk.analyze_layout(bytes(bad[:512]),
                                         lambda n: bytes(bad[n * 512:(n + 1) * 512]),
                                         len(bad), 512)
        self.assertFalse(lay_bad["valid"])
        # 主/备分区项不一致 -> 布局无效
        bad2 = bytearray(img)
        bad2[126 * 512] ^= 0xFF  # 备份分区项块
        lay_bad2 = usbdisk.analyze_layout(bytes(bad2[:512]),
                                          lambda n: bytes(bad2[n * 512:(n + 1) * 512]),
                                          len(bad2), 512)
        self.assertFalse(lay_bad2["valid"])

    def test_eligible_reason_filters(self):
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
        weak = make_info(uuid="", name="SameUSB")
        self.assertIn("UUID", usbdisk.eligible_reason(weak))
        ro = make_info(); ro["readonly_media"] = True
        self.assertIn("只读", usbdisk.eligible_reason(ro))
        unk = make_info(); unk["writable_media"] = None
        self.assertIn("无法确认可写", usbdisk.eligible_reason(unk))


class MountCheckTests(unittest.TestCase):
    def test_unmount_query_failure_is_unknown_not_empty(self):
        def fake_run(args, **kw):
            class R:
                returncode = 1
                stdout = ""
                stderr = "boom"
            return R()
        with mock.patch.object(usbdisk._sp, "run", side_effect=fake_run):
            um = usbdisk.unmount_volumes("/dev/rdisk9")
            self.assertFalse(um["ok"])
            self.assertIn("无法核对", um["msg"])
            self.assertLess(um["rc"], 0)

    def test_associated_volumes_follows_apfs_container(self):
        calls = []
        def fake_run(args, **kw):
            calls.append(args)
            class R:
                returncode = 0
                stdout = ""
                stderr = ""
            if args[0] == "mount":
                R.stdout = ""
                return R()
            if args[0] == "diskutil" and args[1] == "list":
                dev = args[-1]
                if dev == "/dev/disk9":
                    R.stdout = (b'<?xml version="1.0"?><plist version="1.0"><dict>'
                                b'<key>AllDisks</key><array><string>disk9</string>'
                                b'<string>disk9s1</string></array></dict></plist>')
                elif dev == "/dev/disk12":
                    R.stdout = (b'<?xml version="1.0"?><plist version="1.0"><dict>'
                                b'<key>AllDisks</key><array><string>disk12</string>'
                                b'<string>disk12s1</string></array></dict></plist>')
                else:
                    R.returncode = 1
                return R()
            if args[0] == "diskutil" and args[1] == "info":
                dev = args[-1]
                if dev == "/dev/disk9s1":
                    R.stdout = (b'<?xml version="1.0"?><plist version="1.0"><dict>'
                                b'<key>APFSContainerReference</key><string>disk12</string>'
                                b'<key>MountPoint</key><string></string></dict></plist>')
                elif dev == "/dev/disk12s1":
                    R.stdout = (b'<?xml version="1.0"?><plist version="1.0"><dict>'
                                b'<key>MountPoint</key><string>/Volumes/X</string>'
                                b'<key>Mounted</key><true/></dict></plist>')
                else:
                    R.stdout = (b'<?xml version="1.0"?><plist version="1.0"><dict>'
                                b'<key>MountPoint</key><string></string></dict></plist>')
                return R()
            R.returncode = 1
            return R()
        with mock.patch.object(usbdisk._sp, "run", side_effect=fake_run):
            vols = usbdisk._associated_volumes("disk9")
        self.assertEqual(vols, ["/dev/disk12s1"])
        self.assertTrue(any(a[:2] == ["diskutil", "list"] and a[-1] == "/dev/disk12" for a in calls))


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
        base = bytearray((i * 37 + 11) & 0xFF for i in range(self.total))
        base[0:self.bps] = make_valid_mbr(self.total, self.bps)
        self.initial = bytes(base)
        with open(self.dev_path, "wb") as f:
            f.write(self.initial)
        self.bdir = os.path.join(self.td.name, "backups")
        os.makedirs(self.bdir)
        self.info = self._info(make_info(total_bytes=self.total, bps=self.bps))
        self.sector_off, self.in_sector, self.lba = geometry(self.total, self.bps)
        self.swapped = False
        self.other_info = None
        self.close_wrapper = False
        self.open_hook = None
        self.patches = [
            mock.patch.object(usbdisk, "disk_info", side_effect=lambda dev: (
                self.other_info if self.swapped and self.other_info is not None else self.info)),
            mock.patch.object(usbdisk, "backup_root", return_value=self.bdir),
            mock.patch.object(usbdisk, "unmount_volumes",
                              return_value=dict(before=[], after=[], rc=0, ok=True, msg="")),
            mock.patch.object(usbdisk, "disk_flags", return_value={}),
            mock.patch.object(usbdisk, "check_target_idle",
                              return_value=(True, "目标扇区位于所有分区/分区表元数据之外且当前为空")),
            mock.patch.object(usbdisk, "_handle_geometry",
                              side_effect=lambda fd: (self.total, self.bps)),
        ]
        for p in self.patches:
            p.start()
        self.p_open = mock.patch.object(usbdisk, "open_disk_write", side_effect=self._open_disk)
        self.p_open.start()

    def _info(self, info):
        info["node"] = self.dev_path
        info["raw"] = self.dev_path
        info["sectors"] = self.total // 512
        info["media_id"] = usbdisk.media_identity(info)
        return info

    def _open_disk(self, info):
        f = open(info["raw"], "r+b")
        if self.open_hook:
            self.open_hook()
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

    def test_write_chain_restore_and_noop(self):
        r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        self.assertEqual(r["write_state"], "成功")
        self.assertEqual(r["verify_state"], "一致（整块 512 字节）")
        self.assertEqual(r["rollback_state"], "不需要")
        self.assertEqual(r["kind"], "original")
        disk = self.read_dev()
        self.assertEqual(disk[self.sector_off:self.sector_off + 512],
                         usbdisk.build_payload_sector(b"/bin/true"))
        with open(os.path.join(self.bdir, r["backup"]), "rb") as f:
            h1, d1 = usbdisk.parse_backup(f.read())
        self.assertEqual(h1["kind"], "original")
        self.assertEqual(h1["format"], "trs-bak-3")
        self.assertEqual(len(h1["layout_sha256"]), 64)
        # second write -> snapshot linked to original chain
        r2 = usbdisk.write_tail("/dev/rdisk9", b"/bin/false")
        self.assertEqual(r2["kind"], "snapshot")
        self.assertNotEqual(r2["backup"], r["backup"])
        with open(os.path.join(self.bdir, r2["backup"]), "rb") as f:
            h2, d2 = usbdisk.parse_backup(f.read())
        self.assertEqual(h2["chain_id"], h1["chain_id"])
        self.assertEqual(h2["prev_record_id"], h1["record_id"])
        self.assertEqual(h2["prev_sha256"], h1["post_sha256"])
        # restore original via validated chain after repeated write
        path, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        self.assertEqual(header["kind"], "original")
        rr = usbdisk.restore_sector("/dev/rdisk9", header, data)
        self.assertEqual(rr["write_state"], "成功")
        self.assertEqual(rr["verify_state"], "一致（整块 512 字节）")
        self.assertEqual(self.read_dev(), self.initial)
        # restore again -> already original, return without writing
        before = os.stat(self.dev_path).st_mtime_ns
        rr2 = usbdisk.restore_sector("/dev/rdisk9", header, data)
        self.assertEqual(rr2["write_state"], "未执行（已是原文）")
        self.assertEqual(rr2["verify_state"], "一致（整块 512 字节）")
        self.assertEqual(self.read_dev(), self.initial)
        self.assertEqual(os.stat(self.dev_path).st_mtime_ns, before)
        # snapshot cannot be restored
        with self.assertRaises(ValueError):
            usbdisk.restore_sector("/dev/rdisk9", h2, d2)

    def test_4096_neighbor_layout_target_state_and_target_only_restore(self):
        self.bps = 4096
        self.info = self._info(make_info(total_bytes=self.total, bps=4096))
        self.sector_off, self.in_sector, self.lba = geometry(self.total, 4096)
        self.assertEqual((self.lba, self.in_sector), (15, 3072))
        base = bytearray((i * 37 + 11) & 0xFF for i in range(self.total))
        base[0:4096] = make_valid_mbr(self.total, 4096)
        self.initial = bytes(base)
        self.write_dev(self.initial)
        self.assertEqual(usbdisk.write_tail("/dev/rdisk9", b"/bin/true")["kind"], "original")
        path, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        # non-target bytes changed in same 4096 logical block -> abort
        changed = bytearray(self.read_dev()); changed[self.sector_off] ^= 0xFF
        self.write_dev(bytes(changed))
        with self.assertRaises(IOError) as cm:
            usbdisk.restore_sector("/dev/rdisk9", header, data)
        self.assertIn("摘要与已验证写入记录不符", str(cm.exception))
        self.assertEqual(self.read_dev(), bytes(changed))
        # target region overwritten but feature bytes still look like trigger -> abort (no guessing)
        self.write_dev(self.initial)
        usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        path, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        fake = bytearray(self.read_dev())
        fake[self.sector_off + self.in_sector:self.sector_off + self.in_sector + 512] = \
            usbdisk.build_payload_sector(b"/bin/true")
        fake[self.sector_off + self.in_sector + 511] ^= 0xFF  # last byte changed
        self.write_dev(bytes(fake))
        with self.assertRaises(IOError) as cm:
            usbdisk.restore_sector("/dev/rdisk9", header, data)
        self.assertIn("摘要与已验证写入记录不符", str(cm.exception))
        self.assertEqual(self.read_dev(), bytes(fake))
        # restore original; rewrite with different payload; restore replaces target only
        self.write_dev(self.initial)
        usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        path, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        usbdisk.write_tail("/dev/rdisk9", b"/bin/false")
        rr = usbdisk.restore_sector("/dev/rdisk9", header, data)
        self.assertEqual(rr["write_state"], "成功")
        self.assertEqual(self.read_dev(), self.initial)
        # layout change -> abort
        self.write_dev(self.initial)
        usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        path, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        changed2 = bytearray(self.read_dev()); changed2[0] ^= 0xFF
        self.write_dev(bytes(changed2))
        with self.assertRaises(IOError) as cm:
            usbdisk.restore_sector("/dev/rdisk9", header, data)
        self.assertIn("布局已变化", str(cm.exception))

    def test_gpt_restore_with_layout_override_and_real_idle(self):
        img = make_gpt_disk(self.total, 512)
        self.initial = img
        self.write_dev(img)
        self.info = self._info(make_info(total_bytes=self.total, bps=512))
        def real_idle(dev, info=None):
            info = info or self.info
            bps = info["bps"]
            off, _, _ = usbdisk._payload_offset(info["total_bytes"], bps)
            with open(self.dev_path, "rb") as f:
                def rb(n):
                    f.seek(int(n) * bps); return f.read(bps)
                return usbdisk.target_region_status(rb(0), rb, info["total_bytes"], bps, off, bps)
        with mock.patch.object(usbdisk, "check_target_idle", side_effect=real_idle):
            idle, reason = usbdisk.check_target_idle("/dev/rdisk9", self.info)
            self.assertFalse(idle)
            self.assertIn("备份 GPT", reason)
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
            self.assertIn("已拒绝写入", str(cm.exception))
            r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true", allow_dedicated=True)
            self.assertEqual(r["write_state"], "成功")
            path, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
            rr = usbdisk.restore_sector("/dev/rdisk9", header, data)
            self.assertEqual(rr["write_state"], "成功")
            self.assertEqual(self.read_dev(), img)
            rr2 = usbdisk.restore_sector("/dev/rdisk9", header, data)
            self.assertEqual(rr2["write_state"], "未执行（已是原文）")
            self.assertEqual(self.read_dev(), img)

    def test_default_refuse_when_not_idle_and_accept_with_dedicated(self):
        # MBR partition covering target -> real idle check says not provable
        mbr = bytearray(self.initial)
        struct.pack_into("<I", mbr, 446 + 12, 127)  # partition covers up to end
        # keep count aligned: 1..127 -> end 128*512=65536 covers target
        self.write_dev(bytes(mbr))
        self.initial = bytes(mbr)
        def real_idle(dev, info=None):
            info = info or self.info
            bps = info["bps"]
            off, _, _ = usbdisk._payload_offset(info["total_bytes"], bps)
            with open(self.dev_path, "rb") as f:
                def rb(n):
                    f.seek(int(n) * bps); return f.read(bps)
                return usbdisk.target_region_status(rb(0), rb, info["total_bytes"], bps, off, bps)
        with mock.patch.object(usbdisk, "check_target_idle", side_effect=real_idle):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
            self.assertIn("已拒绝写入", str(cm.exception))
            self.assertEqual(self.read_dev(), self.initial)
            r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true", allow_dedicated=True)
            self.assertEqual(r["write_state"], "成功")
            self.assertFalse(r["idle"])

    def test_identity_mismatch_swap_before_after_open_and_before_find(self):
        r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        path, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        before = self.read_dev()
        with self.assertRaises(usbdisk.IdentityMismatch):
            usbdisk.write_tail("/dev/rdisk9", b"/bin/true", expect={"media_id": "0" * 64})
        self.assertEqual(self.read_dev(), before)
        # same model/capacity different UUID -> refuse
        swapped = self._info(make_info(total_bytes=self.total, bps=512, uuid="UUID-OTHER"))
        with self.assertRaises((ValueError, IOError)):
            usbdisk.find_backup_for_disk("/dev/rdisk9", swapped)
        with self.assertRaises(usbdisk.IdentityMismatch):
            usbdisk.restore_sector("/dev/rdisk9", header, data, expect={"media_id": swapped["media_id"]})
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(header, data, swapped,
                                             self.lba, self.in_sector, self.sector_off)
        # swap between initial check and open -> detected on opened handle
        other = self._info(make_info(total_bytes=self.total, bps=512, uuid="UUID-SWAP"))
        self.other_info = other
        self.open_hook = lambda: setattr(self, "swapped", True)
        with self.assertRaises(usbdisk.IdentityMismatch):
            usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        self.open_hook = None
        self.swapped = False
        self.other_info = None
        # make_usb restore checks expect before searching backups (no backups here)
        emptydir = os.path.join(self.td.name, "empty_backups")
        os.makedirs(emptydir, exist_ok=True)
        with mock.patch.object(usbdisk, "backup_root", return_value=emptydir):
            res = make_usb.restore("/dev/rdisk9", confirmed=True,
                                   expect={"media_id": "0" * 64})
        self.assertFalse(res["ok"])
        self.assertTrue(res["identity_mismatch"])
        self.assertIn("不一致", res["msg"])
        self.assertTrue(r["backup"])

    def test_weak_identity_rollback_refused(self):
        weak = self._info(make_info(total_bytes=self.total, bps=512, uuid="", name="SameUSB"))
        block = self.initial[self.sector_off:self.sector_off + self.bps]
        msg = usbdisk._rollback_block("/dev/rdisk9", weak, self.dev_path,
                                      self.sector_off, self.bps, block)
        self.assertIn("未执行", msg)
        self.assertIn("UUID", msg)
        # weak target cannot be written/restored at all
        with mock.patch.object(usbdisk, "disk_info", return_value=weak):
            with self.assertRaises(IOError):
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")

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

    def test_real_short_read_rollback_failure_and_restore_verify_rollback(self):
        # direct real short read on truncated file
        with open(self.dev_path, "r+b") as f:
            f.truncate(self.sector_off + 100)
        msg = usbdisk._verify_block("/dev/rdisk9", self.info, self.dev_path, self.sector_off,
                                    self.bps,
                                    self.initial[self.sector_off:self.sector_off + self.bps])
        self.assertIn("短读（只读到 100 / 512 字节）", msg)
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

        # write verify failure -> rollback success
        with mock.patch.object(usbdisk, "_verify_block", side_effect=short_verify):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        msg = str(cm.exception)
        self.assertIn("短读", msg); self.assertIn("验证=失败", msg); self.assertIn("回退=成功", msg)
        self.assertEqual(self.read_dev(), self.initial)

        # restore verify failure -> rollback to pre-restore content
        usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        _, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        before = self.read_dev()
        with mock.patch.object(usbdisk, "_verify_block", side_effect=short_verify):
            with self.assertRaises(IOError) as cm:
                usbdisk.restore_sector("/dev/rdisk9", header, data)
        msg = str(cm.exception)
        self.assertIn("短读", msg); self.assertIn("验证=失败", msg); self.assertIn("回退=成功", msg)
        self.assertEqual(self.read_dev(), before)

        # rollback failure (deny r+b open after first)
        real_open = builtins.open
        rw_calls = {"n": 0}
        def deny_rw(path, mode="r", *a, **k):
            if os.path.abspath(str(path)) == os.path.abspath(self.dev_path) and "r+b" in mode:
                rw_calls["n"] += 1
                if rw_calls["n"] >= 2:
                    raise PermissionError(13, "Permission denied")
            return real_open(path, mode, *a, **k)
        self.write_dev(self.initial)
        with mock.patch.object(usbdisk, "_verify_block", side_effect=short_verify), \
                mock.patch("builtins.open", side_effect=deny_rw):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        msg = str(cm.exception)
        self.assertIn("验证=失败", msg); self.assertIn("回退=失败", msg)
        self.assertNotEqual(self.read_dev(), self.initial)

    def test_rollback_refused_when_identity_changes(self):
        real_verify = usbdisk._verify_block
        swapped = self._info(make_info(total_bytes=self.total, bps=512, uuid="UUID-SWAPPED"))
        self.other_info = swapped
        def swap_then_verify(dev, info, path, sector_off, bps, expected):
            self.swapped = True
            return real_verify(dev, info, path, sector_off, bps, expected)
        with mock.patch.object(usbdisk, "_verify_block", side_effect=swap_then_verify):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        msg = str(cm.exception)
        self.assertIn("验证=失败", msg); self.assertIn("回退=未执行", msg)
        self.assertNotEqual(self.read_dev(), self.initial)

    def test_shared_lock_covers_selection_and_publish_no_overwrite(self):
        self.assertTrue(usbdisk.LOCK_DIR.startswith("/tmp/"))
        with usbdisk._DiskLock(self.info) as lk:
            self.assertTrue(lk.path.startswith("/tmp/tesla-rootssh-locks/"))
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
            self.assertIn("占用", str(cm.exception))
            # lock must cover selecting the backup: find_backup_for_disk not called
            with mock.patch.object(usbdisk, "find_backup_for_disk") as find_mock:
                res = make_usb.restore("/dev/rdisk9", confirmed=True)
                self.assertFalse(res["ok"])
                find_mock.assert_not_called()
            self.assertEqual(self.read_dev(), self.initial)
        # same-second backups must not overwrite each other
        payload = usbdisk.build_payload_sector(b"/bin/true")
        block = self.initial[self.sector_off:self.sector_off + self.bps]
        expected_post = bytearray(block)
        expected_post[self.in_sector:self.in_sector + 512] = payload
        args = (self.info, self.lba, self.in_sector, self.sector_off, self.dev_path,
                "c" * 64, sha(expected_post), sha(payload))
        real_strftime = usbdisk.time.strftime
        def fake_strftime(fmt, *a):
            if fmt == '%Y%m%d_%H%M%S':
                return "20260101_000000"
            return real_strftime(fmt, *a)
        with mock.patch.object(usbdisk.time, "strftime", side_effect=fake_strftime):
            n1, p1, _ = usbdisk.save_backup("original", block, *args)
            n2, p2, _ = usbdisk.save_backup("original", block, *args)
        self.assertNotEqual(p1, p2)
        self.assertTrue(os.path.exists(p1) and os.path.exists(p2))
        with open(p1, "rb") as f:
            before = f.read()
        with mock.patch.object(usbdisk.time, "strftime", side_effect=fake_strftime):
            n3, p3, _ = usbdisk.save_backup("original", block, *args)
        self.assertNotEqual(p3, p1)
        with open(p1, "rb") as f:
            self.assertEqual(f.read(), before)
        self.assertTrue(n1 and n2 and n3)

    def test_make_usb_restore_paths_and_cli(self):
        usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        res0 = make_usb.restore("/dev/rdisk9", confirmed=False)
        self.assertFalse(res0["ok"])
        res = make_usb.restore("/dev/rdisk9", confirmed=True)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["verify_state"], "一致（整块 512 字节）")
        self.assertEqual(self.read_dev(), self.initial)
        # explicit --bak restore works with strong v3
        usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        path, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        res2 = make_usb.restore("/dev/rdisk9", bak=path, confirmed=True)
        self.assertTrue(res2["ok"], res2)
        self.assertEqual(self.read_dev(), self.initial)
        # explicit weak/old v2 is rejected
        with open(path, "rb") as f:
            old = b"TRSBAK2\n" + json.dumps(header).encode() + b"\n" + data
        old_path = os.path.join(self.bdir, "old_v2.bak")
        with open(old_path, "wb") as f:
            f.write(old)
        res3 = make_usb.restore("/dev/rdisk9", bak=old_path, confirmed=True)
        self.assertFalse(res3["ok"])
        self.assertIn("旧版", res3["msg"])
        # restore without --yes -> exit 1 JSON
        cp = subprocess.run([sys.executable, "make_usb.py", "--restore", "/dev/rdisk99"],
                            cwd=os.path.join(ROOT, "mac"), capture_output=True, text=True)
        self.assertEqual(cp.returncode, 1, cp.stderr)
        j = json.loads(cp.stdout.strip().splitlines()[-1])
        self.assertFalse(j["ok"]); self.assertIn("--yes", j["msg"])
        # partition path rejected before diskutil
        cp2 = subprocess.run([sys.executable, "make_usb.py", "--device", "/dev/rdisk12s3",
                              "--ips", "127.0.0.1", "--yes"],
                             cwd=os.path.join(ROOT, "mac"), capture_output=True, text=True)
        self.assertEqual(cp2.returncode, 1, cp2.stderr)
        j2 = json.loads(cp2.stdout.strip().splitlines()[-1])
        self.assertFalse(j2["ok"]); self.assertIn("只支持整盘设备名", j2["msg"])
        # --inspect / --diag invalid device -> JSON ok=false + exit 1
        for flag in ("--inspect", "--diag"):
            cp3 = subprocess.run([sys.executable, "make_usb.py", flag, "/dev/rdisk12s3"],
                                 cwd=os.path.join(ROOT, "mac"), capture_output=True, text=True)
            self.assertEqual(cp3.returncode, 1, cp3.stderr)
            j3 = json.loads(cp3.stdout.strip().splitlines()[-1])
            self.assertFalse(j3["ok"])
            self.assertIn("整盘设备名", j3["msg"])
        # old unprotected whole-image device entry disabled
        cp4 = subprocess.run([sys.executable, "usbdisk.py", "--device", "/dev/rdisk99", "--yes"],
                             cwd=os.path.join(ROOT, "mac"), capture_output=True, text=True)
        self.assertNotEqual(cp4.returncode, 0)
        self.assertIn("已停用", cp4.stderr + cp4.stdout)

    @unittest.skipUnless(sys.platform == "darwin" and shutil.which("swiftc"), "需要 macOS + swiftc")
    def test_swift_native_sample_layout_and_result_parser(self):
        td = tempfile.mkdtemp(prefix="dwtest")
        try:
            # MBR fake disk for layout compatibility
            img = bytearray(self.total)
            img[0:512] = make_valid_mbr(self.total, 512)
            disk_path = os.path.join(td, "layout.img")
            with open(disk_path, "wb") as f:
                f.write(img)
            harness = os.path.join(td, "main.swift")
            with open(harness, "w", encoding="utf-8") as f:
                f.write(r'''
import Foundation
let disk = CommandLine.arguments[1]
if let fp = DiskWriter.layoutFingerprint(dev: disk, total: 65536, bps: 512) {
    print("FP=\(fp)")
}
let data = [UInt8](repeating: 0x5A, count: 512)
if let b = DiskWriter.buildBackupBytes(kind: "original", data: data, dev: "/dev/disk9",
    mediaId: String(repeating: "a", count: 64), mediaName: "TestUSB", idSource: "uuid",
    total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512,
    layoutSha: String(repeating: "b", count: 64), postSha: String(repeating: "c", count: 64),
    payloadSha: String(repeating: "d", count: 64), chainId: String(repeating: "e", count: 32),
    prevRecordId: "", prevSha256: "", recordId: String(repeating: "f", count: 32),
    created: "2026-01-01T00:00:00", createdEpoch: 1767225600) {
    try! b.write(to: URL(fileURLWithPath: disk + ".bak"))
    print("WROTE=\(b.count)")
}
let p1 = ResultParser.parse("{\"ok\":true,\"write_state\":\"成功\",\"verify_state\":\"一致\"}\r__EXIT=1\r")
print("P1=\(p1.markerCount)|\(p1.exitCode ?? -9)|\(p1.json != nil)")
let p2 = ResultParser.parse("{\"ok\":true}\n__EXIT=1\n__EXIT=0\n")
print("P2=\(p2.markerCount)")
let p3 = ResultParser.parse("garbage\n")
print("P3=\(p3.markerCount)|\(p3.json != nil)")
''')
            exe = os.path.join(td, "probe")
            cp = subprocess.run(["swiftc", "-swift-version", "5",
                                 os.path.join(ROOT, "mac/app/RootSSH/DiskWriter.swift"),
                                 harness, "-o", exe],
                                capture_output=True, text=True)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            run = subprocess.run([exe, disk_path], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            out = run.stdout.splitlines()
            swift_fp = [x for x in out if x.startswith("FP=")][0].split("=", 1)[1]
            with open(disk_path, "rb") as f:
                img = f.read()
            def rb(n):
                return img[n * 512:(n + 1) * 512]
            py_fp = usbdisk.layout_fingerprint_from_blocks(img[:512], rb, len(img), 512)
            self.assertEqual(swift_fp, py_fp)
            with open(disk_path + ".bak", "rb") as f:
                raw = f.read()
            h, d = usbdisk.parse_backup(raw)
            self.assertEqual(h["format"], "trs-bak-3")
            self.assertEqual(h["record_id"], "f" * 32)
            self.assertEqual(h["chain_id"], "e" * 32)
            self.assertEqual(len(d), 512)
            usbdisk._validate_backup_record(h, d)
            self.assertIn("P1=1|1|true", out)
            self.assertIn("P2=2", out)
            self.assertIn("P3=0|false", out)
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_csharp_source_has_v3_contract(self):
        # 本机无 .NET SDK，静态核对 C# 源码包含与 Python/Swift 对齐的 v3 字段与关键约束
        src = open(os.path.join(ROOT, "win", "UsbDisk.cs"), encoding="utf-8").read()
        for token in ("TRSBAK3", "trs-bak-3", "record_id", "chain_id",
                      "prev_record_id", "prev_sha256", "created_epoch",
                      "layout_sha256", "post_sha256", "payload_sha256",
                      "IOCTL_STORAGE_QUERY_PROPERTY", "IsBoot", "IsSystem"):
            self.assertIn(token, src)
        self.assertNotIn("IsActive", src)


if __name__ == "__main__":
    unittest.main()
