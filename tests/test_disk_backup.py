#!/usr/bin/env python3
"""Offline tests for v5 single original backup, strict identity/layout, lock preflight,
write/restore states, CLI, Swift native sample and shared format contract."""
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
import zlib
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mac"))
import usbdisk  # noqa: E402
import make_usb  # noqa: E402
_REAL_DISK_INFO = usbdisk.disk_info
_REAL_UNMOUNT = usbdisk.unmount_volumes

BPS = 512
UUID1 = "11111111-2222-3333-4444-555555555555"
UUID2 = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
UUID3 = "12345678-1234-5678-9abc-def012345678"


def sha(b):
    return hashlib.sha256(bytes(b)).hexdigest()


def make_info(total_bytes=65536, bps=512, name="TestUSB", uuid=UUID1):
    info = dict(
        node="/dev/rdisk9", raw="/dev/rdisk9", model=name,
        total_bytes=total_bytes, bps=bps, sectors=total_bytes // 512,
        media_name=name, uuid=uuid,
        id_source="uuid" if usbdisk.is_valid_uuid(uuid) else ("attributes" if name else ""),
        internal=False, os_internal=False, whole_disk=True,
        content="", removable=True, readonly_media=False, writable_media=True,
    )
    info["media_id"] = usbdisk.media_identity(info)
    return info


def geometry(total, bps):
    off = (total // 512 - 2) * 512
    sector_off = off // bps * bps
    return sector_off, off - sector_off, sector_off // bps


def make_valid_mbr(total, bps):
    """MBR 分区起始/块数按设备逻辑块计；分区位于目标块之前。"""
    mbr = bytearray(bps)
    if bps == 512:
        start, count = 1, 100
    else:
        start, count = 1, 8  # 4Kn: 逻辑块 1..8，远离目标块 15
    e = 446
    mbr[e] = 0x00
    mbr[e + 4] = 0x0C
    struct.pack_into("<I", mbr, e + 8, start)
    struct.pack_into("<I", mbr, e + 12, count)
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr)


def _le32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def _fix_gpt_header_crc(h):
    h = bytearray(h)
    h[16:20] = b"\x00\x00\x00\x00"
    crc = zlib.crc32(bytes(h[:_le32(h, 12)])) & 0xFFFFFFFF
    struct.pack_into("<I", h, 16, crc)
    return bytes(h)


def make_gpt_disk(total=65536, bps=512):
    """构造带 GUID/CRC 的有效 GPT 盘；512 块时目标块落在备份分区项内，4Kn 时落在备份头块内。"""
    total_blocks = total // bps
    num, esz = 128, 128
    ent_bytes = num * esz
    ent_blocks = (ent_bytes + bps - 1) // bps
    part_lba = 2
    bak_lba = total_blocks - 1 - ent_blocks
    first_usable = part_lba + ent_blocks
    last_usable = total_blocks - 1 - ent_blocks - 1
    assert last_usable > first_usable + 2
    img = bytearray((i * 13 + 7) & 0xFF for i in range(total))

    mbr = bytearray(bps)
    mbr[446] = 0x00
    mbr[446 + 4] = 0xEE
    struct.pack_into("<I", mbr, 446 + 8, 1)
    struct.pack_into("<I", mbr, 446 + 12, min(total_blocks - 1, 0xFFFFFFFF))
    mbr[510:512] = b"\x55\xaa"
    img[0:bps] = mbr

    entries = bytearray(ent_blocks * bps)
    entries[0:16] = bytes(range(1, 17))
    entries[16:32] = bytes(range(101, 117))
    struct.pack_into("<Q", entries, 32, first_usable)
    struct.pack_into("<Q", entries, 40, min(first_usable + 2, last_usable))
    entries_crc = zlib.crc32(bytes(entries[:ent_bytes])) & 0xFFFFFFFF
    disk_guid = bytes(range(51, 67))

    def header(my_lba, alt_lba, part_entry_lba):
        h = bytearray(bps)
        h[0:8] = b"EFI PART"
        struct.pack_into("<I", h, 8, 0x00010000)
        struct.pack_into("<I", h, 12, 92)
        struct.pack_into("<Q", h, 24, my_lba)
        struct.pack_into("<Q", h, 32, alt_lba)
        struct.pack_into("<Q", h, 40, first_usable)
        struct.pack_into("<Q", h, 48, last_usable)
        h[56:72] = disk_guid
        struct.pack_into("<Q", h, 72, part_entry_lba)
        struct.pack_into("<I", h, 80, num)
        struct.pack_into("<I", h, 84, esz)
        struct.pack_into("<I", h, 88, entries_crc)
        return _fix_gpt_header_crc(bytes(h))

    pri_hdr = header(1, total_blocks - 1, part_lba)
    bak_hdr = header(total_blocks - 1, 1, bak_lba)
    img[bps:2 * bps] = pri_hdr
    img[part_lba * bps:(part_lba + ent_blocks) * bps] = entries
    img[bak_lba * bps:(bak_lba + ent_blocks) * bps] = entries
    img[(total_blocks - 1) * bps:total_blocks * bps] = bak_hdr
    return bytes(img)


def image_layout_fp(img, bps):
    def rb(n):
        return img[n * bps:(n + 1) * bps]
    lay = usbdisk.analyze_layout(img[:bps], rb, len(img), bps)
    return lay["fingerprint"] if lay["valid"] else ""


def make_backup_bytes(info, data, layout_sha=None, payload=None, **kw):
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
        data, info, lba, in_sector, sector_off, info["node"],
        layout_sha, sha(expected_post), sha(payload), **kw)


def make_legacy_v5_bytes(info, data, layout_sha=None, payload=None, **kw):
    """上一版 trs-bak-5 原始备份（无 identity_key/header_sha256，仅用于迁移/旧版拒绝测试）。"""
    sector_off, in_sector, lba = geometry(info["total_bytes"], info["bps"])
    data = bytes(data)
    if payload is None:
        payload = usbdisk.build_payload_sector(b"/bin/true")
    post = bytearray(data)
    post[in_sector:in_sector + 512] = payload
    if layout_sha is None:
        layout_sha = "a" * 64
    kw.setdefault("created", "2026-01-01T00:00:00")
    kw.setdefault("created_epoch", 100)
    h = {
        "format": "trs-bak-5",
        "media_id": info.get("media_id") or info["media_id"],
        "media_name": info.get("media_name") or info.get("model") or "",
        "id_source": "uuid",
        "total_bytes": int(info["total_bytes"]),
        "bps": int(info["bps"]),
        "lba": int(lba),
        "in_sector": int(in_sector),
        "sector_offset": int(sector_off),
        "created": kw["created"],
        "created_epoch": int(kw["created_epoch"]),
        "sha256": sha(data),
        "data_len": len(data),
        "device": info.get("node", "/dev/rdisk9"),
        "layout_sha256": layout_sha,
        "post_sha256": sha(post),
        "payload_sha256": sha(payload),
    }
    return b"TRSBAK5\n" + json.dumps(h, ensure_ascii=False, sort_keys=True).encode("utf-8") + b"\n" + data


class BackupFormatTests(unittest.TestCase):
    def test_roundtrip_v5_fields_no_chain_or_status(self):
        info = make_info()
        sector_off, in_sector, lba = geometry(info["total_bytes"], info["bps"])
        data = bytes((i * 7 + 3) & 0xFF for i in range(BPS))
        raw = make_backup_bytes(info, data)
        header, parsed = usbdisk.parse_backup(raw)
        self.assertEqual(header["format"], "trs-bak-6")
        self.assertEqual(raw[:8], b"TRSBAK6\n")
        for removed in ("kind", "status", "record_id", "chain_id", "prev_record_id", "prev_sha256"):
            self.assertNotIn(removed, header)
        expected_keys = {
            "format", "identity_key", "media_id", "media_name", "id_source", "total_bytes", "bps",
            "lba", "in_sector", "sector_offset", "created", "created_epoch", "sha256",
            "data_len", "device", "layout_sha256", "post_sha256", "payload_sha256",
            "header_sha256",
        }
        self.assertEqual(set(header), expected_keys)
        self.assertEqual(header["media_id"], info["media_id"])
        self.assertEqual(header["id_source"], "uuid")
        self.assertEqual(header["lba"], lba)
        self.assertEqual(header["in_sector"], in_sector)
        self.assertEqual(header["sha256"], sha(data))
        for k in ("layout_sha256", "post_sha256", "payload_sha256"):
            self.assertEqual(len(header[k]), 64, k)
        self.assertIsInstance(header["created_epoch"], int)
        self.assertEqual(parsed, data)

    def test_reject_legacy_v2_v3_v4_empty_truncated_corrupt_bad_fields(self):
        info = make_info()
        data = b"\x11" * BPS
        raw = make_backup_bytes(info, data)
        for bad in (data, b"", raw[:12], raw[:-100]):
            with self.assertRaises(ValueError):
                usbdisk.parse_backup(bad)
        corrupt = bytearray(raw); corrupt[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            usbdisk.parse_backup(bytes(corrupt))
        header, parsed = usbdisk.parse_backup(raw)
        for magic, fmt, must in ((b"TRSBAK2\n", "trs-bak-2", "trs-bak-2"),
                                 (b"TRSBAK3\n", "trs-bak-3", "trs-bak-3"),
                                 (b"TRSBAK4\n", "trs-bak-4", "trs-bak-4"),
                                 (b"TRSBAK5\n", "trs-bak-5", "trs-bak-5")):
            h = dict(header); h["format"] = fmt
            raw_old = magic + json.dumps(h).encode("utf-8") + b"\n" + parsed
            with self.assertRaises(ValueError) as cm:
                usbdisk.parse_backup(raw_old)
            self.assertIn("旧版", str(cm.exception))
            self.assertIn(must, str(cm.exception))
        for mutate in (
            lambda h: h.update({"lba": float(h["lba"]) + 0.5}),
            lambda h: h.update({"bps": str(h["bps"])}),
            lambda h: h.update({"lba": True}),
            lambda h: h.update({"created": "not-a-time"}),
            lambda h: h.update({"created_epoch": str(h["created_epoch"])}),
            lambda h: h.update({"created_epoch": 0}),
            lambda h: h.update({"layout_sha256": "xyz"}),
            lambda h: h.update({"data_len": 1}),
            lambda h: h.update({"format": "trs-bak-4"}),
            lambda h: h.update({"id_source": "attributes"}),
            lambda h: h.update({"media_id": "f" * 64}),
            lambda h: h.update({"identity_key": ""}),
            lambda h: h.pop("header_sha256"),
            lambda h: h.pop("sha256"),
            lambda h: h.pop("payload_sha256"),
        ):
            h2 = dict(header); mutate(h2)
            raw2 = (usbdisk.BACKUP_MAGIC
                    + json.dumps(h2, ensure_ascii=False).encode("utf-8")
                    + b"\n" + parsed)
            with self.assertRaises(ValueError):
                usbdisk.parse_backup(raw2)

    def test_validate_record_digest_type_and_strong_identity(self):
        info = make_info()
        sector_off, in_sector, lba = geometry(info["total_bytes"], info["bps"])
        data = b"\x22" * BPS
        raw = make_backup_bytes(info, data)
        header, parsed = usbdisk.parse_backup(raw)
        self.assertTrue(usbdisk.validate_backup_for_disk(header, parsed, info, lba, in_sector, sector_off))
        tampered = bytearray(parsed); tampered[10] ^= 0xFF
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(header, bytes(tampered), info, lba, in_sector, sector_off)
        # weak/placeholder UUID 均被拒绝
        for uuid in ("", "00000000-0000-0000-0000-000000000000",
                     "ffffffff-ffff-ffff-ffff-ffffffffffff", "not-a-uuid"):
            weak = make_info(uuid=uuid, name="SameUSB")
            self.assertIn("UUID", usbdisk.eligible_reason(weak))
            with self.assertRaises(IOError):
                usbdisk.validate_target("/dev/rdisk9", weak)
        with self.assertRaises(ValueError):
            make_backup_bytes(make_info(uuid="", name="SameUSB"), data)
        self.assertTrue(usbdisk.is_valid_uuid(UUID1))
        self.assertFalse(usbdisk.is_valid_uuid("00000000-0000-0000-0000-000000000000"))
        # Windows serial sample parses but is refused by macOS disk validation
        h_serial = dict(header); h_serial["id_source"] = "serial"
        h_serial["header_sha256"] = usbdisk._header_integrity(h_serial)
        raw_serial = usbdisk.BACKUP_MAGIC + json.dumps(h_serial).encode() + b"\n" + parsed
        hse, dse = usbdisk.parse_backup(raw_serial)
        self.assertTrue(usbdisk._validate_backup_record(hse, dse))
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(hse, dse, info, lba, in_sector, sector_off)

    def test_find_backup_unique_match_only_no_time_or_content_guess(self):
        total, bps = 65536, 512
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        dev_path = os.path.join(td.name, "disk.img")
        bdir = os.path.join(td.name, "backups")
        os.makedirs(bdir)
        info = make_info(); info["node"] = dev_path; info["raw"] = dev_path
        info["media_id"] = usbdisk.media_identity(info)
        sector_off, in_sector, lba = geometry(total, bps)
        block0 = make_valid_mbr(total, bps)
        layout_sha = image_layout_fp(block0 + b"\x00" * (total - bps), bps)
        payload = usbdisk.build_payload_sector(b"/bin/true")

        def disk_for(orig_block):
            arr = bytearray((i * 37 + 11) & 0xFF for i in range(total))
            arr[:bps] = block0
            post = bytearray(orig_block)
            post[in_sector:in_sector + 512] = payload
            arr[sector_off:sector_off + bps] = post
            with open(dev_path, "wb") as f:
                f.write(arr)

        base_block = bytes((i * 19 + 5) & 0xFF for i in range(bps))
        orig_a = bytearray(base_block); orig_a[in_sector:in_sector + 512] = b"\x11" * 512
        orig_b = bytearray(base_block); orig_b[in_sector:in_sector + 512] = b"\x22" * 512
        disk_for(orig_a)

        def put(name, raw):
            p = os.path.join(bdir, name)
            with open(p, "wb") as f:
                f.write(raw)
            return p
        with mock.patch.object(usbdisk, "backup_root", return_value=bdir), \
             mock.patch.object(usbdisk, "_legacy_backup_dirs", return_value=[]):
            with self.assertRaises(ValueError) as cm:
                usbdisk.find_backup_for_disk(dev_path, info)
            self.assertIn("没有找到", str(cm.exception))
            put("legacy.bak", b"TRSBAK3\n{}")
            with self.assertRaises(ValueError) as cm:
                usbdisk.find_backup_for_disk(dev_path, info)
            self.assertIn("旧版", str(cm.exception))
            os.remove(os.path.join(bdir, "legacy.bak"))
            # 单个匹配原件可唯一确定
            old_a = make_backup_bytes(info, orig_a, payload=payload, layout_sha=layout_sha,
                                      created="2026-01-01T00:00:00", created_epoch=100)
            pa = put("a.bak", old_a)
            path, header, data = usbdisk.find_backup_for_disk(dev_path, info)
            self.assertEqual(path, pa)
            # 同内容多文件也不按时间猜，一律要求人工核对
            newer = make_backup_bytes(info, orig_a, payload=payload, layout_sha=layout_sha,
                                      created="2025-01-01T00:00:00", created_epoch=200)
            pnew = put("a_newer.bak", newer)
            with self.assertRaises(ValueError) as cm:
                usbdisk.find_backup_for_disk(dev_path, info)
            self.assertIn("无法自动确定备份", str(cm.exception))
            self.assertIn("人工核对", str(cm.exception))
            os.remove(pnew)
            # 不同原件均能匹配同一写后盘面 -> 仍拒绝
            b_raw = make_backup_bytes(info, orig_b, payload=payload, layout_sha=layout_sha,
                                      created="2025-01-01T00:00:00", created_epoch=200)
            put("b.bak", b_raw)
            with self.assertRaises(ValueError) as cm:
                usbdisk.find_backup_for_disk(dev_path, info)
            self.assertIn("无法自动确定备份", str(cm.exception))
            self.assertIn("人工核对", str(cm.exception))
            os.remove(os.path.join(bdir, "b.bak"))
            # 布局不符 -> 拒绝
            wrong_layout = make_backup_bytes(info, orig_a, payload=payload,
                                             layout_sha="c" * 64)
            os.remove(pa)
            put("wrong_layout.bak", wrong_layout)
            with self.assertRaises(ValueError) as cm:
                usbdisk.find_backup_for_disk(dev_path, info)
            self.assertIn("布局", str(cm.exception))
            os.remove(os.path.join(bdir, "wrong_layout.bak"))
            put("a.bak", old_a)
            # 盘面被外部改 -> 摘要不符拒绝
            disk_for(orig_a)
            with open(dev_path, "rb") as df:
                arr = bytearray(df.read())
            arr[sector_off + 10] ^= 0x5A
            with open(dev_path, "wb") as f:
                f.write(arr)
            with self.assertRaises(ValueError) as cm:
                usbdisk.find_backup_for_disk(dev_path, info)
            self.assertIn("摘要", str(cm.exception))

    def test_shared_v5_sample(self):
        info = make_info()
        sector_off, in_sector, lba = geometry(info["total_bytes"], info["bps"])
        data = bytes((i * 11 + 5) & 0xFF for i in range(BPS))
        payload = usbdisk.build_payload_sector(b"/bin/true")
        expected_post = bytearray(data); expected_post[in_sector:in_sector + 512] = payload
        header = {
            "format": "trs-bak-6",
            "identity_key": usbdisk._norm_uuid(info["uuid"]),
            "media_id": info["media_id"], "media_name": "Tesla\u4e13\u7528U\u76d8",
            "id_source": "uuid", "total_bytes": info["total_bytes"], "bps": info["bps"],
            "lba": lba, "in_sector": in_sector, "sector_offset": sector_off,
            "created": "2026-01-02T03:04:05", "created_epoch": 1767323045,
            "sha256": sha(data), "data_len": len(data), "device": "/dev/rdisk9",
            "layout_sha256": "b" * 64, "post_sha256": sha(expected_post),
            "payload_sha256": sha(payload),
        }
        header["header_sha256"] = usbdisk._header_integrity(header)
        raw = b"TRSBAK6\n" + json.dumps(header, sort_keys=True, ensure_ascii=True).encode() + b"\n" + data
        h, d = usbdisk.parse_backup(raw)
        self.assertTrue(usbdisk._validate_backup_record(h, d))
        raw_cs = b"TRSBAK6\n" + json.dumps(header, separators=(",", ":")).encode() + b"\n" + data
        hcs, dcs = usbdisk.parse_backup(raw_cs)
        self.assertEqual(hcs["format"], "trs-bak-6"); self.assertEqual(dcs, data)
        # 跨语言/空白差异头部完整性不变：修改 media_id 未重算 -> 头部完整性拒绝
        bad = dict(header); bad["media_id"] = "c" * 64
        raw_bad = b"TRSBAK6\n" + json.dumps(bad, sort_keys=True).encode() + b"\n" + data
        with self.assertRaises(ValueError) as cm:
            usbdisk.parse_backup(raw_bad)
        self.assertIn("完整性", str(cm.exception))
        # serial 样本保持旧跨平台解析行为（macOS 盘校验拒绝）
        hs = dict(header); hs["id_source"] = "serial"
        hs["header_sha256"] = usbdisk._header_integrity(hs)
        raw_serial = b"TRSBAK6\n" + json.dumps(hs, sort_keys=True).encode() + b"\n" + data
        hse, dse = usbdisk.parse_backup(raw_serial)
        self.assertEqual(hse["id_source"], "serial")
        self.assertTrue(usbdisk._validate_backup_record(hse, dse))
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(hse, dse, info, lba, in_sector, sector_off)
        # 旧版 v5 可通过专用迁移解析器识别，但当前 parse_backup 拒绝
        legacy = make_legacy_v5_bytes(info, data)
        with self.assertRaises(ValueError) as cm:
            usbdisk.parse_backup(legacy)
        self.assertIn("trs-bak-5", str(cm.exception))
        lh, ld = usbdisk.parse_legacy_v5_backup(legacy)
        self.assertEqual(lh["format"], "trs-bak-5"); self.assertEqual(ld, data)


    def test_permissions_not_relax_parent_and_report_failure(self):
        with tempfile.TemporaryDirectory() as td:
            parent = os.path.join(td, "parent_mode")
            os.makedirs(parent)
            os.chmod(parent, 0o751)
            child = os.path.join(parent, "backups")
            with mock.patch.object(usbdisk, "BACKUP_DIR", child):
                self.assertEqual(usbdisk.backup_root(create=True), child)
                self.assertEqual(os.stat(child).st_mode & 0o777, 0o700)
                self.assertEqual(os.stat(parent).st_mode & 0o777, 0o751)
            with mock.patch.object(usbdisk, "BACKUP_DIR", child), \
                 mock.patch.object(usbdisk.os, "chmod", side_effect=PermissionError(13, "denied")):
                with self.assertRaises(IOError) as cm:
                    usbdisk.backup_root(create=True)
                self.assertIn("无法创建/设置备份目录", str(cm.exception))

    def test_shared_backup_dir_not_home_and_permissions(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = os.path.join(td, "shared_backups")
            with mock.patch.object(usbdisk, "BACKUP_DIR", tmp):
                self.assertTrue(usbdisk.BACKUP_DIR.startswith("/Library/Application Support/") is False)
                self.assertEqual(usbdisk.backup_root(create=False), tmp)
                self.assertFalse(os.path.exists(tmp))
                self.assertEqual(usbdisk.backup_root(create=True), tmp)
                self.assertTrue(os.path.isdir(tmp))
                self.assertEqual(os.stat(tmp).st_mode & 0o777, 0o700)
        self.assertTrue(usbdisk.BACKUP_DIR.startswith("/Library/Application Support/"))
        self.assertNotIn(os.path.expanduser("~"), usbdisk.BACKUP_DIR)
        # 普通用户预检只读扫描：目录不存在或无权创建目录时不能因 makedirs 失败而无 JSON
        with tempfile.TemporaryDirectory() as td:
            missing = os.path.join(td, "missing_backups")
            with mock.patch.object(usbdisk, "BACKUP_DIR", missing):
                with mock.patch.object(usbdisk.os, "makedirs",
                                       side_effect=PermissionError(13, "denied")):
                    self.assertEqual(usbdisk.backup_root(create=False), missing)
                    info = make_info()
                    info["content"] = "FDisk_partition_scheme"
                    with mock.patch.object(usbdisk, "validate_target", return_value=info):
                        res = make_usb.preflight("/dev/rdisk9")
                    self.assertTrue(res["ok"], res)
                    self.assertFalse(res["has_backup"])
                    self.assertEqual(res["backup_state"], "none")
                    with self.assertRaises(IOError):
                        usbdisk.backup_root(create=True)
                self.assertFalse(os.path.exists(missing))


class LayoutTests(unittest.TestCase):
    @staticmethod
    def _mbr_entry(start, count, status=0, ptype=0x0C, bps=BPS):
        mbr = bytearray(bps)
        e = 446
        mbr[e] = status; mbr[e + 4] = ptype
        struct.pack_into("<I", mbr, e + 8, start)
        struct.pack_into("<I", mbr, e + 12, count)
        mbr[510:512] = b"\x55\xaa"
        return bytes(mbr)

    def test_unknown_and_invalid_layouts_not_idle(self):
        total = 65536
        idle, reason = usbdisk.target_region_status(
            b"\x00" * BPS, lambda n: b"\x00" * BPS, total, BPS, 126 * 512, BPS)
        self.assertFalse(idle); self.assertIn("布局无效", reason)
        empty = bytearray(BPS); empty[510:512] = b"\x55\xaa"
        idle, _ = usbdisk.target_region_status(bytes(empty), lambda n: b"\x00" * BPS, total, BPS, 126 * 512, BPS)
        self.assertFalse(idle)
        bad_status = self._mbr_entry(1, 100, status=0x7F)
        idle, reason = usbdisk.target_region_status(bad_status, lambda n: b"\x00" * BPS, total, BPS, 126 * 512, BPS)
        self.assertFalse(idle); self.assertIn("状态位", reason)
        partial = bytearray(self._mbr_entry(1, 100))
        off = 446 + 16; partial[off + 4] = 0x0C
        struct.pack_into("<I", partial, off + 8, 1); struct.pack_into("<I", partial, off + 12, 0)
        idle, reason = usbdisk.target_region_status(bytes(partial), lambda n: b"\x00" * BPS, total, BPS, 126 * 512, BPS)
        self.assertFalse(idle); self.assertIn("残缺", reason)
        overlap = bytearray(self._mbr_entry(1, 100))
        overlap[off + 4] = 0x0C; struct.pack_into("<I", overlap, off + 8, 50); struct.pack_into("<I", overlap, off + 12, 40)
        idle, reason = usbdisk.target_region_status(bytes(overlap), lambda n: b"\x00" * BPS, total, BPS, 126 * 512, BPS)
        self.assertFalse(idle); self.assertIn("交叠", reason)

    def test_mbr_uses_logical_block_units_and_target_512_semantics(self):
        # 512 块
        mbr = self._mbr_entry(1, 127)
        idle, reason = usbdisk.target_region_status(mbr, lambda n: b"\x00" * BPS, 65536, BPS, 126 * 512, BPS)
        self.assertFalse(idle); self.assertIn("MBR 分区", reason)
        mbr2 = self._mbr_entry(1, 100)
        idle, reason = usbdisk.target_region_status(mbr2, lambda n: b"\x00" * BPS, 65536, BPS, 126 * 512, BPS)
        self.assertTrue(idle, reason)
        # 4Kn：128 个 4096 块 -> 总 512KB；分区从逻辑块 8 开始共 120 块 -> 覆盖末块
        total4k = 128 * 4096
        target4k = (total4k // 512 - 2) * 512  # 独立 512 字节目标偏移语义，对齐到块 127 内 3072
        mbr_bad = self._mbr_entry(8, 120, bps=4096)
        idle, reason = usbdisk.target_region_status(
            mbr_bad, lambda n: b"\x00" * 4096, total4k, 4096, target4k, 4096)
        self.assertFalse(idle); self.assertIn("MBR 分区", reason)
        # 4Kn 分区 1..8 块不覆盖目标块 127 -> 空闲
        mbr_ok = self._mbr_entry(1, 8, bps=4096)
        idle, reason = usbdisk.target_region_status(
            mbr_ok, lambda n: b"\x00" * 4096, total4k, 4096, target4k, 4096)
        self.assertTrue(idle, reason)
        # 目标块已有数据 -> occupied
        def rb_nonzero(n):
            return b"\x01" * 4096 if n == 127 else b"\x00" * 4096
        idle, reason = usbdisk.target_region_status(
            mbr_ok, rb_nonzero, total4k, 4096, target4k, 4096)
        self.assertFalse(idle); self.assertIn("已有数据", reason)

    def test_gpt_crc_guid_and_4k_layout(self):
        for bps in (512, 4096):
            img = make_gpt_disk(65536, bps)
            def rb(n, img=img, bps=bps):
                return img[n * bps:(n + 1) * bps]
            lay = usbdisk.analyze_layout(img[:bps], rb, len(img), bps)
            self.assertTrue(lay["valid"], (bps, lay["error"]))
            idle, reason = usbdisk.target_region_status(img[:bps], rb, len(img), bps,
                                                        geometry(65536, bps)[0], bps)
            self.assertFalse(idle); self.assertIn("备份 GPT", reason)
        # 改备份头 GUID 并重算 CRC -> GUID 不一致被拒
        img = bytearray(make_gpt_disk(65536, 512))
        bak_off = 127 * 512
        bh = bytearray(img[bak_off:bak_off + 512])
        bh[56] ^= 0xFF
        img[bak_off:bak_off + 512] = _fix_gpt_header_crc(bytes(bh))
        lay = usbdisk.analyze_layout(bytes(img[:512]),
                                     lambda n: bytes(img[n * 512:(n + 1) * 512]), len(img), 512)
        self.assertFalse(lay["valid"]); self.assertIn("GUID", lay["error"])
        # 篡改主头 CRC
        img2 = bytearray(make_gpt_disk(65536, 512))
        img2[512 + 16] ^= 0xFF
        lay2 = usbdisk.analyze_layout(bytes(img2[:512]),
                                      lambda n: bytes(img2[n * 512:(n + 1) * 512]), len(img2), 512)
        self.assertFalse(lay2["valid"]); self.assertIn("CRC", lay2["error"])
        # 篡改主分区项 CRC
        img3 = bytearray(make_gpt_disk(65536, 512))
        img3[2 * 512 + 32] ^= 0xFF
        lay3 = usbdisk.analyze_layout(bytes(img3[:512]),
                                      lambda n: bytes(img3[n * 512:(n + 1) * 512]), len(img3), 512)
        self.assertFalse(lay3["valid"]); self.assertIn("CRC", lay3["error"])
        # 保护分区类型 0xEE 被改坏但主备 GPT 头仍完整 -> 与 GPT 结构冲突，非法/禁止
        for bps in (512, 4096):
            bad = bytearray(make_gpt_disk(65536, bps))
            bad[446 + 4] = 0x0C  # 0xEE -> 0x0C
            def rb_bad(n, bad=bad, bps=bps):
                return bytes(bad[n * bps:(n + 1) * bps])
            lay4 = usbdisk.analyze_layout(bytes(bad[:bps]), rb_bad, len(bad), bps)
            self.assertFalse(lay4["valid"])
            self.assertIn("GPT", lay4["error"])
            st, reason = usbdisk._target_state_from_layout(
                lay4, bytes(bad[geometry(65536, bps)[0]:geometry(65536, bps)[0] + bps]),
                bps, geometry(65536, bps)[0], bps)
            self.assertEqual(st, "forbidden"); self.assertIn("布局无效", reason)

    def test_gpt_probe_read_failure_is_forbidden_512_and_4k(self):
        for bps in (512, 4096):
            img = make_gpt_disk(65536, bps)
            total_blocks = len(img) // bps
            # 普通 MBR（无 0xEE）时必须探测 LBA1 与末块；任一短读/失败都禁止变更
            for label, fail_lba in (("主头", 1), ("备份头", total_blocks - 1)):
                block0 = make_valid_mbr(65536, bps)
                def rb(n, fail_lba=fail_lba, bps=bps):
                    if n == fail_lba:
                        return b"\x00" * (bps - 8)  # 短读
                    return b"\x00" * bps
                lay = usbdisk.analyze_layout(block0, rb, 65536, bps)
                self.assertFalse(lay["valid"], (bps, label))
                self.assertIn("GPT", lay["error"])
                self.assertIn("读取失败", lay["error"])
                self.assertIn(label, lay["error"])
                lay_none = usbdisk.analyze_layout(
                    block0, lambda n, fail_lba=fail_lba: None if n == fail_lba else b"\x00" * bps,
                    65536, bps)
                self.assertFalse(lay_none["valid"])
                self.assertIn("读取失败", lay_none["error"])
                target = geometry(65536, bps)[0]
                st, reason = usbdisk._target_state_from_layout(
                    lay_none, b"\x00" * bps, bps, target, bps)
                self.assertEqual(st, "forbidden")
                self.assertIn("布局无效", reason)
            # 正常普通 MBR（探测块都为 0）仍有效
            ok = usbdisk.analyze_layout(make_valid_mbr(65536, bps),
                                        lambda n: b"\x00" * bps, 65536, bps)
            self.assertTrue(ok["valid"], (bps, ok["error"]))

    def test_eligible_reason_filters(self):
        info = make_info()
        self.assertEqual(usbdisk.eligible_reason(info), "")
        for mut, word in ((lambda d: d.update(internal=True), "内置"),
                          (lambda d: d.update(bps=2352), "块长"),
                          (lambda d: d.update(whole_disk=False), "整盘"),
                          (lambda d: d.update(readonly_media=True), "只读"),
                          (lambda d: d.update(writable_media=None), "无法确认可写")):
            d = make_info(); mut(d)
            self.assertIn(word, usbdisk.eligible_reason(d))
        for uuid in ("", "00000000-0000-0000-0000-000000000000"):
            d = make_info(uuid=uuid, name="SameUSB")
            self.assertIn("UUID", usbdisk.eligible_reason(d))


class MountCheckTests(unittest.TestCase):
    def test_unmount_query_failure_is_unknown(self):
        class R:
            returncode = 1; stdout = ""; stderr = "boom"
        with mock.patch.object(usbdisk._sp, "run", return_value=R()):
            um = usbdisk.unmount_volumes("/dev/rdisk9")
            self.assertFalse(um["ok"]); self.assertIn("无法核对", um["msg"]); self.assertLess(um["rc"], 0)

    def test_associated_volumes_follows_apfs_container(self):
        calls = []
        def fake_run(args, **kw):
            calls.append(args)
            class R:
                returncode = 0; stdout = ""; stderr = ""
            if args[0] == "mount":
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
            R.returncode = 1; return R()
        with mock.patch.object(usbdisk._sp, "run", side_effect=fake_run):
            vols = usbdisk._associated_volumes("disk9")
        self.assertEqual(vols, ["/dev/disk12s1"])


class DeviceNameTests(unittest.TestCase):
    def test_partition_trailing_names_rejected_before_diskutil(self):
        for bad in ("/dev/rdisk12s3", "/dev/disk12s3", "/dev/rdisk12x",
                    "/dev/rdisk12 ", "rdisk12s1", "/dev/disk", ""):
            with self.assertRaises(ValueError):
                usbdisk._base_disk(bad)
        for good, want in (("/dev/rdisk12", "rdisk12"), ("/dev/disk3", "disk3"), ("rdisk7", "rdisk7")):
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
        self.initial = self._make_initial(self.total, self.bps)
        with open(self.dev_path, "wb") as f:
            f.write(self.initial)
        self.bdir = os.path.join(self.td.name, "backups")
        os.makedirs(self.bdir)
        self.info = self._info(make_info(total_bytes=self.total, bps=self.bps))
        self.sector_off, self.in_sector, self.lba = geometry(self.total, self.bps)
        self.swapped = False
        self.disk_calls = 0
        self.swap_after = None
        self.other_info = None
        self.close_wrapper = False
        self.open_hook = None
        self.unmount_hook = None
        self.patches = [
            mock.patch.object(usbdisk, "disk_info", side_effect=self._disk_info),
            mock.patch.object(usbdisk, "backup_root", return_value=self.bdir),
            mock.patch.object(usbdisk, "unmount_volumes", side_effect=self._unmount),
            mock.patch.object(usbdisk, "disk_flags", return_value={}),
            mock.patch.object(usbdisk, "_handle_geometry", side_effect=lambda fd: (self.total, self.bps)),
            mock.patch.object(usbdisk, "_external_physical_nodes", side_effect=lambda: [self.info["node"]]),
            mock.patch.object(usbdisk, "_legacy_backup_dirs", return_value=[]),
        ]
        for p in self.patches:
            p.start()
        self.p_open = mock.patch.object(usbdisk, "open_disk_write", side_effect=self._open_disk)
        self.p_open.start()

    def _make_initial(self, total, bps):
        arr = bytearray((i * 37 + 11) & 0xFF for i in range(total))
        arr[0:bps] = make_valid_mbr(total, bps)
        off, ins, _ = geometry(total, bps)
        arr[off:off + bps] = b"\x00" * bps
        return bytes(arr)

    def _info(self, info):
        info["node"] = self.dev_path; info["raw"] = self.dev_path
        info["sectors"] = self.total // 512
        info["media_id"] = usbdisk.media_identity(info)
        return info

    def _disk_info(self, dev):
        self.disk_calls += 1
        if self.swap_after is not None and self.disk_calls > self.swap_after and self.other_info:
            return self.other_info
        if self.swapped and self.other_info is not None:
            return self.other_info
        return self.info

    def _unmount(self, dev, info=None):
        if self.unmount_hook:
            self.unmount_hook()
        return dict(before=[], after=[], rc=0, ok=True, msg="")

    def _open_disk(self, info):
        f = open(info["raw"], "r+b")
        if self.open_hook:
            self.open_hook()
        if self.close_wrapper:
            class CloseErr:
                def __init__(self, inner): self._inner = inner
                def __getattr__(self, name): return getattr(self._inner, name)
                def close(self):
                    self._inner.close(); raise OSError(5, "模拟关闭失败")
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

    def _clear_backups(self):
        for f in os.listdir(self.bdir):
            os.remove(os.path.join(self.bdir, f))

    def _write_overwrite(self, cmd, allow_dedicated=True, **kw):
        """两步确认：先取得当时候选/状态，再绑定该候选/状态重试。"""
        try:
            return usbdisk.write_tail("/dev/rdisk9", cmd, allow_dedicated=allow_dedicated,
                                      overwrite_backup=True, **kw)
        except usbdisk.BackupConflict as e:
            if not e.candidate:
                raise
            return usbdisk.write_tail("/dev/rdisk9", cmd, allow_dedicated=allow_dedicated,
                                      overwrite_backup=True, overwrite_candidate=e.candidate,
                                      overwrite_state=e.state, **kw)

    def test_write_original_backup_refuse_overwrite_archive_restore_noop(self):
        r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        self.assertEqual(r["write_state"], "成功")
        self.assertEqual(r["verify_state"], "一致（整块 512 字节）")
        self.assertNotIn("kind", r)
        disk = self.read_dev()
        self.assertEqual(disk[self.sector_off:self.sector_off + 512],
                         usbdisk.build_payload_sector(b"/bin/true"))
        first_backup = os.path.join(self.bdir, r["backup"])
        with open(first_backup, "rb") as f:
            h1, d1 = usbdisk.parse_backup(f.read())
        self.assertEqual(h1["format"], "trs-bak-6")
        self.assertNotIn("status", h1)
        self.assertEqual(d1, self.initial[self.sector_off:self.sector_off + 512])
        # 第二次制作：目标已有数据需确认专用盘；同盘已有原始备份默认拒绝
        with self.assertRaises(IOError) as cm:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/false")
        self.assertIn("无法证明目标扇区空闲", str(cm.exception))
        before_disk = self.read_dev()
        with self.assertRaises(IOError) as cm:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True)
        msg = str(cm.exception)
        self.assertIn("该盘已有原始备份", msg)
        self.assertIn("--overwrite-backup", msg)
        self.assertIn("未修改原盘", msg)
        self.assertEqual(self.read_dev(), before_disk)
        self.assertEqual(len(os.listdir(self.bdir)), 1)
        # 存在多份匹配原始备份时即使显式覆盖也拒绝歧义覆盖
        dup_path = os.path.join(self.bdir, "duplicate.bak")
        shutil.copyfile(first_backup, dup_path)
        with self.assertRaises(IOError) as cm:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True,
                               overwrite_backup=True)
        self.assertIn("多份原始备份", str(cm.exception))
        self.assertEqual(self.read_dev(), before_disk)
        os.remove(dup_path)
        # 显式 overwrite_backup：旧原件归档 .old（不参与自动扫描），保存新的唯一 .bak
        r2 = self._write_overwrite(b"/bin/false")
        self.assertEqual(r2["write_state"], "成功")
        self.assertEqual(self.read_dev()[self.sector_off:self.sector_off + 512],
                         usbdisk.build_payload_sector(b"/bin/false"))
        baks = sorted(f for f in os.listdir(self.bdir) if f.endswith(".bak"))
        olds = sorted(f for f in os.listdir(self.bdir) if ".bak.old" in f)
        self.assertEqual(len(baks), 1)
        self.assertEqual(len(olds), 1)
        self.assertEqual(olds[0], r["backup"] + ".old")
        # 自动恢复只看到唯一的 .bak，不扫描 .old
        path, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        self.assertEqual(os.path.basename(path), baks[0])
        self.assertNotEqual(path, first_backup)
        self.assertEqual(data, before_disk[self.sector_off:self.sector_off + 512])
        rr = usbdisk.restore_sector("/dev/rdisk9", header, data)
        self.assertEqual(rr["write_state"], "成功")
        self.assertEqual(self.read_dev(), before_disk)
        before = os.stat(self.dev_path).st_mtime_ns
        rr2 = usbdisk.restore_sector("/dev/rdisk9", header, data)
        self.assertEqual(rr2["write_state"], "未执行（已是原文）")
        self.assertEqual(os.stat(self.dev_path).st_mtime_ns, before)
        # .old 不参与自动恢复（无 .bak 时自动恢复不选它）；显式 --bak 校验通过可恢复
        baks_path = os.path.join(self.bdir, baks[0])
        os.remove(baks_path)
        with self.assertRaises(ValueError) as cm:
            usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        self.assertIn("没有找到", str(cm.exception))
        rr3 = usbdisk.restore_auto("/dev/rdisk9", bak_path=first_backup + ".old")
        self.assertEqual(rr3["write_state"], "成功")
        self.assertEqual(self.read_dev(), self.initial)

    def test_4096_neighbor_layout_target_state_restore(self):
        self.bps = 4096
        self.info = self._info(make_info(total_bytes=self.total, bps=4096))
        self.sector_off, self.in_sector, self.lba = geometry(self.total, 4096)
        self.assertEqual((self.lba, self.in_sector), (15, 3072))
        self.initial = self._make_initial(self.total, 4096)
        self.write_dev(self.initial)
        r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        self.assertEqual(r["write_state"], "成功")
        path, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        # 非目标字节变化 -> 摘要不符中止
        written = self.read_dev()
        changed = bytearray(written); changed[self.sector_off] ^= 0xFF
        self.write_dev(bytes(changed))
        with self.assertRaises(IOError) as cm:
            usbdisk.restore_sector("/dev/rdisk9", header, data)
        self.assertIn("摘要", str(cm.exception))
        # 触发特征仍在但末字节变了 -> 仍拒绝（不猜特征）
        self.write_dev(written)
        fake = bytearray(written)
        fake[self.sector_off + self.in_sector + 511] ^= 0xFF
        self.write_dev(bytes(fake))
        with self.assertRaises(IOError) as cm:
            usbdisk.restore_sector("/dev/rdisk9", header, data)
        self.assertIn("摘要", str(cm.exception))
        # 正常恢复只替换目标 512 字节，4Kn 邻区保持
        self.write_dev(written)
        rr = usbdisk.restore_sector("/dev/rdisk9", header, data)
        self.assertEqual(rr["write_state"], "成功")
        self.assertEqual(self.read_dev(), self.initial)
        # 布局变化 -> 拒绝且不写
        self.write_dev(written)
        changed2 = bytearray(written); changed2[0] ^= 0xFF
        self.write_dev(bytes(changed2))
        with self.assertRaises(IOError) as cm:
            usbdisk.restore_sector("/dev/rdisk9", header, data)
        self.assertIn("布局", str(cm.exception))
        self.assertEqual(self.read_dev(), bytes(changed2))

    def test_gpt_forbidden_write_and_restore_rejected_512_and_4k(self):
        for bps in (512, 4096):
            img = make_gpt_disk(self.total, bps)
            self.bps = bps
            self.initial = img
            self.write_dev(img)
            self.info = self._info(make_info(total_bytes=self.total, bps=bps))
            self.sector_off, self.in_sector, self.lba = geometry(self.total, bps)
            # 新制作：GPT 元数据区域硬拒绝，即使确认专用盘
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true", allow_dedicated=True)
            self.assertIn("GPT", str(cm.exception))
            self.assertEqual(self.read_dev(), img)
            # 即便伪造/旧版已产生的 GPT 备份，本版本也禁止恢复覆盖 GPT 元数据
            layout_sha = image_layout_fp(img, bps)
            orig_block = img[self.sector_off:self.sector_off + bps]
            payload = usbdisk.build_payload_sector(b"/bin/true")
            post_block = bytearray(orig_block)
            post_block[self.in_sector:self.in_sector + 512] = payload
            raw = usbdisk.build_backup_bytes(
                orig_block, self.info, self.lba, self.in_sector,
                self.sector_off, self.info["node"], layout_sha, sha(post_block), sha(payload))
            bp = os.path.join(self.bdir, "gpt_%d.bak" % bps)
            with open(bp, "wb") as f:
                f.write(raw)
            written = bytearray(img)
            written[self.sector_off + self.in_sector:self.sector_off + self.in_sector + 512] = payload
            self.write_dev(bytes(written))
            header, data = usbdisk.parse_backup(raw)
            with self.assertRaises(IOError) as cm:
                usbdisk.restore_sector("/dev/rdisk9", header, data)
            self.assertIn("GPT", str(cm.exception))
            self.assertEqual(self.read_dev(), bytes(written))

    def test_default_refuse_not_idle_and_accept_with_dedicated(self):
        mbr = bytearray(self.initial)
        struct.pack_into("<I", mbr, 446 + 12, 127)  # blocks 1..127 覆盖目标块 126
        self.initial = bytes(mbr)
        self.write_dev(self.initial)
        with self.assertRaises(IOError) as cm:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        self.assertIn("无法证明目标扇区空闲", str(cm.exception))
        self.assertEqual(self.read_dev(), self.initial)
        r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true", allow_dedicated=True)
        self.assertEqual(r["write_state"], "成功")
        self.assertFalse(r["idle"])

    def test_identity_swap_before_lock_after_lock_after_open_and_expect_before_find(self):
        r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        path, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        before = self.read_dev()
        with self.assertRaises(usbdisk.IdentityMismatch):
            usbdisk.write_tail("/dev/rdisk9", b"/bin/true", expect={"media_id": "0" * 64})
        self.assertEqual(self.read_dev(), before)
        swapped = self._info(make_info(total_bytes=self.total, bps=512, uuid=UUID2))
        with self.assertRaises((ValueError, IOError)):
            usbdisk.find_backup_for_disk("/dev/rdisk9", swapped)
        with self.assertRaises(usbdisk.IdentityMismatch):
            usbdisk.restore_sector("/dev/rdisk9", header, data, expect={"media_id": swapped["media_id"]})
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(header, data, swapped,
                                             self.lba, self.in_sector, self.sector_off)
        # 打开后换盘（先把盘恢复为初始空白目标块）
        self.initial = self._make_initial(self.total, 512)
        self.write_dev(self.initial)
        other = self._info(make_info(total_bytes=self.total, bps=512, uuid=UUID3))
        self.other_info = other
        self.open_hook = lambda: setattr(self, "swapped", True)
        with self.assertRaises(usbdisk.IdentityMismatch):
            usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        self.open_hook = None; self.swapped = False
        # 锁前换盘（首次校验 A，锁内 B）：不得改用 B，也不得为 B 选备份
        self.initial = self._make_initial(self.total, 512)
        self.write_dev(self.initial)
        self.info = self._info(make_info(total_bytes=self.total, bps=512, uuid=UUID1))
        self.sector_off, self.in_sector, self.lba = geometry(self.total, 512)
        self.other_info = self._info(make_info(total_bytes=self.total, bps=512, uuid=UUID3))
        self.disk_calls = 0; self.swap_after = 1
        with self.assertRaises(usbdisk.IdentityMismatch):
            usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        self.assertEqual(self.read_dev(), self.initial)
        # restore_auto: 首次 A、锁内 B -> 在查找备份前结束（不调用 find）
        self.disk_calls = 0; self.swap_after = 1
        with mock.patch.object(usbdisk, "find_backup_for_disk") as find_mock:
            with self.assertRaises(usbdisk.IdentityMismatch):
                usbdisk.restore_auto("/dev/rdisk9")
            find_mock.assert_not_called()
        self.swap_after = None; self.other_info = None; self.swapped = False
        # make_usb.restore 先核对 expect 再查找备份
        emptydir = os.path.join(self.td.name, "empty_backups")
        os.makedirs(emptydir, exist_ok=True)
        with mock.patch.object(usbdisk, "backup_root", return_value=emptydir):
            res = make_usb.restore("/dev/rdisk9", confirmed=True,
                                   expect={"media_id": "0" * 64})
        self.assertFalse(res["ok"]); self.assertTrue(res["identity_mismatch"])
        self.assertTrue(r["backup"])

    def test_unmount_mutations_detected_and_identity_recheck_before_unmount(self):
        # 卸载后布局变化（block0 被改）-> 中止，不写 payload
        def mutate_layout():
            data = bytearray(self.read_dev()); data[0] ^= 0xFF; self.write_dev(bytes(data))
        self.unmount_hook = mutate_layout
        with self.assertRaises(usbdisk.IdentityMismatch):
            usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        self.unmount_hook = None
        self.assertNotIn(usbdisk.build_payload_sector(b"/bin/true"),
                         self.read_dev()[self.sector_off:self.sector_off + 512])
        # 卸载后目标块被外部改 -> 中止
        self.initial = self._make_initial(self.total, 512)
        self.write_dev(self.initial)
        def mutate_target():
            data = bytearray(self.read_dev()); data[self.sector_off] ^= 0xA5; self.write_dev(bytes(data))
        self.unmount_hook = mutate_target
        with self.assertRaises(usbdisk.IdentityMismatch):
            usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        self.unmount_hook = None
        # 卸载前换盘 -> 在调用 unmount 前结束
        self.write_dev(self.initial)
        self.other_info = self._info(make_info(total_bytes=self.total, bps=512, uuid=UUID2))
        self.disk_calls = 0; self.swap_after = 2  # validate initial(1), lock recheck(2), before-unmount(3)->other
        with mock.patch.object(usbdisk, "unmount_volumes", wraps=self._unmount) as um:
            with self.assertRaises(usbdisk.IdentityMismatch):
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
            um.assert_not_called()
        self.swap_after = None; self.other_info = None

    def test_weak_placeholder_duplicate_identity(self):
        weak = self._info(make_info(total_bytes=self.total, bps=512,
                                    uuid="00000000-0000-0000-0000-000000000000", name="SameUSB"))
        self.assertIn("UUID", usbdisk.eligible_reason(weak))
        block = self.initial[self.sector_off:self.sector_off + self.bps]
        msg = usbdisk._rollback_block("/dev/rdisk9", weak, self.dev_path,
                                      self.sector_off, self.bps, block, block, "a" * 64)
        self.assertIn("未执行", msg)
        # 重复介质标识：外接盘列表出现同 id -> 拒绝
        with mock.patch.object(usbdisk, "_external_physical_nodes",
                               return_value=[self.info["node"], "/dev/rdisk8"]):
            with self.assertRaises(IOError) as cm:
                usbdisk.validate_target("/dev/rdisk9", self.info)
        self.assertIn("相同 UUID", str(cm.exception))
        # 占位 UUID 在 disk_info 中会退化为 attributes
        fake_pl = {"MediaName": "SameUSB", "TotalSize": 65536, "DeviceBlockSize": 512,
                   "WritableMedia": True, "ReadOnlyMedia": False, "Internal": False,
                   "OSInternalMedia": False, "WholeDisk": True, "DiskUUID": "00000000-0000-0000-0000-000000000000"}
        class R:
            returncode = 0; stdout = b""
        with mock.patch.object(usbdisk, "disk_info", side_effect=lambda dev: _REAL_DISK_INFO(dev)), \
             mock.patch.object(usbdisk._sp, "run",
                               return_value=mock.Mock(returncode=0, stdout=__import__("plistlib").dumps(fake_pl))):
            info = usbdisk.disk_info("/dev/rdisk9")
        self.assertEqual(info["id_source"], "attributes")

    def test_backup_failure_close_fsync_rollback(self):
        with mock.patch.object(usbdisk, "save_backup",
                               side_effect=IOError("备份原扇区失败，已中止写入（未修改原盘）：磁盘满")):
            with self.assertRaises(IOError):
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        self.assertEqual(self.read_dev(), self.initial)
        self._clear_backups()
        # close 失败 -> 当前盘面仍为本次写后块，安全回退
        self.close_wrapper = True
        with self.assertRaises(IOError) as cm:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        self.assertIn("回退=成功", str(cm.exception))
        self.close_wrapper = False
        self.assertEqual(self.read_dev(), self.initial)
        self._clear_backups()
        # 写入 fsync 失败 -> 回退；备份 fsync 失败 -> 未修改原盘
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
        self.assertIn("回退=成功", str(cm.exception))
        self.assertEqual(self.read_dev(), self.initial)
        self._clear_backups()
        state2 = {"n": 0}
        def fail_first(fd):
            state2["n"] += 1
            if state2["n"] == 1:
                raise OSError(5, "Input/output error")
            return real_fsync(fd)
        with mock.patch.object(usbdisk.os, "fsync", side_effect=fail_first):
            with self.assertRaises(IOError):
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        self.assertEqual(self.read_dev(), self.initial)
        self.assertEqual([f for f in os.listdir(self.bdir) if f.endswith(".bak")], [])

    def test_real_short_read_rollback_statuses_and_restore_verify(self):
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
        with mock.patch.object(usbdisk, "_verify_block", side_effect=short_verify):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        self.assertIn("回退=成功", str(cm.exception))
        self.assertEqual(self.read_dev(), self.initial)
        self._clear_backups()
        # 恢复验证失败 -> 安全回退
        usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        _, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        before = self.read_dev()
        with mock.patch.object(usbdisk, "_verify_block", side_effect=short_verify):
            with self.assertRaises(IOError) as cm:
                usbdisk.restore_sector("/dev/rdisk9", header, data)
        self.assertIn("回退=成功", str(cm.exception))
        self.assertEqual(self.read_dev(), before)
        # 回退写回后读回身份变化 -> “已写回但无法验证”
        good = self.info
        other = self._info(make_info(total_bytes=self.total, bps=512, uuid=UUID2))
        orig_block = before[self.sector_off:self.sector_off + self.bps]
        post_block = bytearray(orig_block)
        post_block[self.in_sector:self.in_sector + 512] = usbdisk.build_payload_sector(b"/bin/false")
        post_block = bytes(post_block)
        self.write_dev(self.initial[:self.sector_off] + post_block + self.initial[self.sector_off + self.bps:])
        layout_sha = image_layout_fp(self.read_dev(), 512)
        calls = {"n": 0}
        def side(dev):
            calls["n"] += 1
            if calls["n"] >= 3:
                return other
            return good
        with mock.patch.object(usbdisk, "disk_info", side_effect=side):
            rb = usbdisk._rollback_block("/dev/rdisk9", good, self.dev_path,
                                         self.sector_off, self.bps, orig_block, post_block,
                                         layout_sha)
        self.assertIn("已写回但无法验证", rb)

    def test_shared_lock_cross_process_and_selection(self):
        self.assertTrue(usbdisk.LOCK_DIR.startswith("/tmp/"))
        with usbdisk._DiskLock(self.info) as lk:
            self.assertTrue(lk.path.startswith("/tmp/tesla-rootssh-locks/"))
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
            self.assertIn("占用", str(cm.exception))
            with mock.patch.object(usbdisk, "find_backup_for_disk") as find_mock:
                res = make_usb.restore("/dev/rdisk9", confirmed=True)
                self.assertFalse(res["ok"]); find_mock.assert_not_called()
        # 跨进程持锁
        code = ("import sys, json; sys.path.insert(0, %r); import usbdisk; "
                "info=json.loads(sys.argv[1]); lk=usbdisk._DiskLock(info); lk.__enter__(); "
                "print('LOCKED', flush=True); sys.stdin.readline(); lk.__exit__(None,None,None)"
                % os.path.join(ROOT, "mac"))
        proc = subprocess.Popen([sys.executable, "-c", code, json.dumps(self.info)],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(proc.stdout.readline().strip(), "LOCKED")
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
            self.assertIn("占用", str(cm.exception))
        finally:
            try:
                proc.stdin.write("\n"); proc.stdin.flush()
            except Exception:
                pass
            proc.wait(timeout=5)

    def test_target_short_read_forbidden_before_occupied(self):
        lay = usbdisk.analyze_layout(make_valid_mbr(65536, 512),
                                     lambda n: b"\x00" * 512, 65536, 512)
        self.assertTrue(lay["valid"])
        # 即使目标落在分区内，目标块整块读失败也必须先报 Forbidden（不得当 Occupied）
        mbr_cover = bytearray(make_valid_mbr(65536, 512))
        struct.pack_into("<I", mbr_cover, 446 + 12, 127)
        lay2 = usbdisk.analyze_layout(bytes(mbr_cover), lambda n: b"\x00" * 512, 65536, 512)
        st, reason = usbdisk._target_state_from_layout(lay2, b"", 512, 126 * 512, 512)
        self.assertEqual(st, "forbidden")
        self.assertIn("读目标扇区失败", reason)
        # 真实流程：截断设备使目标块短读 -> 在卸载前停止
        with open(self.dev_path, "r+b") as f:
            f.truncate(self.sector_off + 10)
        with mock.patch.object(usbdisk, "unmount_volumes", wraps=self._unmount) as um:
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true", allow_dedicated=True)
            um.assert_not_called()
        self.assertIn("GPT 备份头探测块读取失败", str(cm.exception))

    def test_rollback_refuses_external_change_and_layout_change(self):
        layout_sha = image_layout_fp(self.initial, 512)
        orig = self.initial[self.sector_off:self.sector_off + 512]
        post = bytearray(orig)
        post[self.in_sector:self.in_sector + 512] = usbdisk.build_payload_sector(b"/bin/true")
        post = bytes(post)
        # 盘面被外部改成第三种内容（既非原文也非本次写后块）-> 禁止自动整块回写
        external = bytearray(post); external[10] ^= 0x5A
        self.write_dev(self.initial[:self.sector_off] + bytes(external)
                       + self.initial[self.sector_off + 512:])
        msg = usbdisk._rollback_block("/dev/rdisk9", self.info, self.dev_path,
                                      self.sector_off, self.bps, orig, post, layout_sha)
        self.assertIn("未执行", msg)
        self.assertIn("外部修改", msg)
        self.assertEqual(self.read_dev()[self.sector_off:self.sector_off + 512], bytes(external))
        # 当前盘面恰为本次写后块 -> 安全回写原文
        self.write_dev(self.initial[:self.sector_off] + post
                       + self.initial[self.sector_off + 512:])
        msg2 = usbdisk._rollback_block("/dev/rdisk9", self.info, self.dev_path,
                                       self.sector_off, self.bps, orig, post, layout_sha)
        self.assertIn("成功", msg2)
        self.assertEqual(self.read_dev(), self.initial)
        # 布局变化 -> 禁止回退
        changed = bytearray(self.initial); changed[0] ^= 0xFF
        self.write_dev(bytes(changed)[:self.sector_off] + post
                       + bytes(changed)[self.sector_off + 512:])
        msg3 = usbdisk._rollback_block("/dev/rdisk9", self.info, self.dev_path,
                                       self.sector_off, self.bps, orig, post, layout_sha)
        self.assertIn("未执行", msg3)
        self.assertIn("布局", msg3)
        # 写入后验证失败且盘面在验证前被外部改动 -> 回退拒绝，外部改动保留
        self.write_dev(self.initial)
        self._clear_backups()
        real_verify = usbdisk._verify_block
        def verify_then_mutate(dev, info, path, sector_off, bps, expected):
            data = bytearray(self.read_dev()); data[self.sector_off + 20] ^= 0x77
            self.write_dev(bytes(data))
            return real_verify(dev, info, path, sector_off, bps, expected)
        with mock.patch.object(usbdisk, "_verify_block", side_effect=verify_then_mutate):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        msg4 = str(cm.exception)
        self.assertIn("回退=未执行", msg4)
        self.assertIn("外部修改", msg4)
        self.assertEqual(self.read_dev()[self.sector_off + 20],
                         usbdisk.build_payload_sector(b"/bin/true")[20] ^ 0x77)

    def test_restore_rejects_uncertain_or_multiple_same_disk_candidates(self):
        # 用 4Kn：目标只占块内 512 字节，非目标邻区可不同，从而 A/B 写后摘要确实不同
        self.bps = 4096
        self.initial = self._make_initial(self.total, 4096)
        self.write_dev(self.initial)
        self.info = self._info(make_info(total_bytes=self.total, bps=4096))
        self.sector_off, self.in_sector, self.lba = geometry(self.total, 4096)
        usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        path, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        layout_sha = header["layout_sha256"]
        orig_a = self.initial[self.sector_off:self.sector_off + self.bps]
        orig_b = bytearray(orig_a); orig_b[1] ^= 0xFF
        payload = usbdisk.build_payload_sector(b"/bin/true")
        post_a = bytearray(orig_a); post_a[self.in_sector:self.in_sector + 512] = payload
        post_b = bytearray(orig_b); post_b[self.in_sector:self.in_sector + 512] = payload
        self.assertNotEqual(sha(post_a), sha(post_b))
        raw_b = usbdisk.build_backup_bytes(bytes(orig_b), self.info, self.lba, self.in_sector,
                                           self.sector_off, self.info["node"], layout_sha,
                                           sha(post_b), sha(payload))
        bpath = os.path.join(self.bdir, "b_valid.bak")
        with open(bpath, "wb") as f:
            f.write(raw_b)
        # A、B 两份同盘同布局原件都有效且只有 A 匹配当前写后摘要，也必须按候选计数拒绝
        with self.assertRaises(ValueError) as cm:
            usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        msg = str(cm.exception)
        self.assertIn("无法自动确定备份", msg)
        self.assertIn("2 份", msg)
        self.assertIn("人工核对", msg)
        # 制作侧也计 2 份，覆盖也拒绝
        with self.assertRaises(IOError) as cm:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True,
                               overwrite_backup=True)
        self.assertIn("多份原始备份", str(cm.exception))
        # 一份可读 A + 一份截断 B -> 无法核实候选，拒绝自动选择 A
        with open(bpath, "wb") as f:
            f.write(raw_b[:-20])
        with self.assertRaises(ValueError) as cm:
            usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        msg = str(cm.exception)
        self.assertIn("无法核实", msg); self.assertIn("损坏的候选", msg)
        self.assertIn("人工核对", msg)
        # 一份可读 A + 一份权限不足 B（读取失败） -> 同样拒绝
        with open(bpath, "wb") as f:
            f.write(raw_b)
        real_open = builtins.open
        def fake_open(p, *a, **kw):
            if os.path.abspath(str(p)) == os.path.abspath(bpath):
                raise PermissionError(13, "denied", bpath)
            return real_open(p, *a, **kw)
        with mock.patch("builtins.open", side_effect=fake_open):
            with self.assertRaises(ValueError) as cm:
                usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        msg = str(cm.exception)
        self.assertIn("无法核实", msg); self.assertIn("损坏的候选", msg)
        self.assertIn("人工核对", msg)
        # 移除不确定候选后唯一 A 才可自动恢复
        os.remove(bpath)
        got_path, got_h, got_d = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        self.assertEqual(got_path, path)
        self.assertEqual(got_d, data)

    def test_backup_scan_errors_layout_change_and_no_silent_new(self):
        r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        backup_path = os.path.join(self.bdir, r["backup"])
        disk_after = self.read_dev()
        # 目录枚举异常不能当空目录：写/恢复/preflight 均阻止并要求人工核对
        real_listdir = os.listdir
        def bad_listdir(p):
            if os.path.abspath(str(p)) == os.path.abspath(self.bdir):
                raise PermissionError(13, "denied", self.bdir)
            return real_listdir(p)
        with mock.patch.object(usbdisk.os, "listdir", side_effect=bad_listdir):
            self.assertEqual(usbdisk.backup_usage(self.info)["state"], "dir_error")
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True,
                                   overwrite_backup=True)
            self.assertIn("无法枚举备份目录", str(cm.exception))
            self.assertIn("人工核对", str(cm.exception))
            with self.assertRaises(ValueError) as cm:
                usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
            self.assertIn("无法扫描备份目录", str(cm.exception))
            self.assertIn("人工核对", str(cm.exception))
        self.assertEqual(self.read_dev(), disk_after)
        self.assertEqual(os.listdir(self.bdir), [r["backup"]])
        # 唯一原件不可读不能当无备份：不得未经覆盖授权再次制作
        real_open = builtins.open
        def fail_open(p, *a, **kw):
            if os.path.abspath(str(p)) == os.path.abspath(backup_path):
                raise PermissionError(13, "denied", backup_path)
            return real_open(p, *a, **kw)
        with mock.patch("builtins.open", side_effect=fail_open):
            usage = usbdisk.backup_usage(self.info)
            self.assertEqual(usage["state"], "uncertain")
            self.assertIn("人工核对", usage["reason"])
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True)
            self.assertIn("人工核对", str(cm.exception))
            with self.assertRaises(ValueError) as cm:
                usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
            self.assertIn("人工核对", str(cm.exception))
        self.assertEqual(os.listdir(self.bdir), [r["backup"]])
        # 首块变化（布局改变）后仍按盘识别旧件，默认拒绝且不静默新增 .bak
        changed = bytearray(self.read_dev())
        struct.pack_into("<I", changed, 446 + 12, 99)
        self.write_dev(bytes(changed))
        with self.assertRaises(usbdisk.BackupConflict) as cm:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True)
        self.assertEqual(cm.exception.state, "layout_changed")
        self.assertIn("布局", str(cm.exception))
        self.assertIn("人工核对", str(cm.exception))
        self.assertEqual(os.listdir(self.bdir), [r["backup"]])
        mm = dict(self.info); mm["content"] = "FDisk_partition_scheme"
        with mock.patch.object(usbdisk, "validate_target", return_value=mm):
            pre = make_usb.preflight("/dev/rdisk9")
        self.assertTrue(pre["ok"]); self.assertTrue(pre["has_backup"])
        self.assertTrue(pre["needs_overwrite_confirmation"])
        # 显式覆盖：归档旧件并只留一份新 .bak
        r2 = self._write_overwrite(b"/bin/false")
        self.assertEqual(r2["write_state"], "成功")
        self.assertEqual(len([f for f in os.listdir(self.bdir) if f.endswith(".bak")]), 1)
        self.assertEqual([f for f in os.listdir(self.bdir) if ".bak.old" in f],
                         [r["backup"] + ".old"])

    def test_precheck_failure_and_rollback_restore_previous_active_backup(self):
        r1 = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        a_path = os.path.join(self.bdir, r1["backup"])
        before = self.read_dev()
        # 最终写前复检失败（尚未写）：删除新备份，原活动备份 A 未被归档
        real_hm = usbdisk._handle_matches
        calls = {"n": 0}
        def fail_second(dev, info, fd):
            calls["n"] += 1
            if calls["n"] == 2:
                return False, "模拟最终复检失败"
            return real_hm(dev, info, fd)
        with mock.patch.object(usbdisk, "_handle_matches", side_effect=fail_second):
            with self.assertRaises(usbdisk.IdentityMismatch) as cm:
                self._write_overwrite(b"/bin/false")
        self.assertIn("最终复检失败", str(cm.exception))
        self.assertEqual(self.read_dev(), before)
        self.assertEqual(sorted(os.listdir(self.bdir)), [r1["backup"]])
        # 写后校验失败且回退成功：删除新备份并还原原活动备份 A
        with mock.patch.object(usbdisk, "_verify_block", return_value="模拟写后校验失败"):
            with self.assertRaises(IOError) as cm:
                self._write_overwrite(b"/bin/false")
        msg = str(cm.exception)
        self.assertIn("回读校验失败", msg)
        self.assertIn("回退=成功", msg)
        self.assertIn("已还原原活动备份", msg)
        self.assertEqual(self.read_dev(), before)
        self.assertEqual(sorted(os.listdir(self.bdir)), [r1["backup"]])
        p, _, _ = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        self.assertEqual(p, a_path)
        # 回退因外部改动未执行：保留新备份与归档旧备份，并提示人工核对及路径
        def mutate_verify(dev, info, path, off, bps, expected):
            arr = bytearray(self.read_dev())
            arr[self.sector_off + 7] ^= 0x55
            self.write_dev(bytes(arr))
            return "模拟外部改动后校验失败"
        with mock.patch.object(usbdisk, "_verify_block", side_effect=mutate_verify):
            with self.assertRaises(IOError) as cm:
                self._write_overwrite(b"/bin/false")
        msg = str(cm.exception)
        self.assertIn("回退=未执行", msg)
        self.assertIn("人工核对", msg)
        self.assertIn(r1["backup"] + ".old", msg)
        files = os.listdir(self.bdir)
        self.assertTrue(any(f.endswith(".bak") for f in files))
        self.assertEqual([f for f in files if ".bak.old" in f], [r1["backup"] + ".old"])

    def test_list_disks_duplicate_uuid_and_unverifiable_peer(self):
        a = dict(self._info(make_info(uuid=UUID1, name="NameA")))
        a.update(node="/dev/disk9", raw="/dev/rdisk9")
        b = dict(self._info(make_info(uuid=UUID1, name="NameB")))
        b.update(node="/dev/disk8", raw="/dev/rdisk8", media_name="NameB", model="NameB")
        b["media_id"] = usbdisk.media_identity(b)
        self.assertNotEqual(a["media_id"], b["media_id"])
        with mock.patch.object(usbdisk, "_external_physical_nodes",
                               return_value=["/dev/disk9", "/dev/disk8"]), \
             mock.patch.object(usbdisk, "disk_info",
                               side_effect=lambda dev: b if "disk8" in dev else a):
            res = make_usb.list_disks()
        self.assertEqual(len(res), 2)
        for it in res:
            self.assertFalse(it["eligible"])
            self.assertIn("规范化 UUID", it["reason"])
            self.assertIn("重复", it["reason"])
        # 其它盘 UUID 无法核实 -> 可用盘也必须排除并说明原因
        w = dict(self._info(make_info(uuid="", name="Weak")))
        w.update(node="/dev/disk8", raw="/dev/rdisk8")
        with mock.patch.object(usbdisk, "_external_physical_nodes",
                               return_value=["/dev/disk9", "/dev/disk8"]), \
             mock.patch.object(usbdisk, "disk_info",
                               side_effect=lambda dev: w if "disk8" in dev else a):
            res = make_usb.list_disks()
        by = {it["device"]: it for it in res}
        self.assertFalse(by["/dev/disk9"]["eligible"])
        self.assertIn("无法核实可靠 UUID", by["/dev/disk9"]["reason"])
        # 单一有效盘正常可用
        with mock.patch.object(usbdisk, "_external_physical_nodes",
                               return_value=["/dev/disk9"]), \
             mock.patch.object(usbdisk, "disk_info", side_effect=lambda dev: a):
            res = make_usb.list_disks()
        self.assertTrue(res[0]["eligible"], res)

    def test_backup_file_permissions_and_preflight_dir_error(self):
        r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        self.assertEqual(os.stat(os.path.join(self.bdir, r["backup"])).st_mode & 0o777, 0o600)
        # 预检与提权操作读取同一备份目录（普通用户可读）：明确返回需要确认
        mm = dict(self.info); mm["content"] = "FDisk_partition_scheme"
        with mock.patch.object(usbdisk, "validate_target", return_value=mm):
            res = make_usb.preflight("/dev/rdisk9")
        self.assertTrue(res["ok"]); self.assertTrue(res["has_backup"])
        self.assertEqual(res["backup_state"], "needs_confirm")
        self.assertTrue(res["needs_overwrite_confirmation"])
        # 目录无权限/枚举失败时 preflight 返回目录错误 JSON 而非抛异常
        real_listdir = os.listdir
        def bad_listdir(p):
            if os.path.abspath(str(p)) == os.path.abspath(self.bdir):
                raise PermissionError(13, "denied", self.bdir)
            return real_listdir(p)
        with mock.patch.object(usbdisk, "validate_target", return_value=mm), \
             mock.patch.object(usbdisk.os, "listdir", side_effect=bad_listdir):
            res = make_usb.preflight("/dev/rdisk9")
        # 仅属主可读的备份目录：普通用户预检无法列出时返回“需提权复核”而非无备份/崩溃
        self.assertTrue(res["ok"], res)
        self.assertFalse(res["forbidden"])
        self.assertEqual(res["backup_state"], "needs_elevated_check")
        self.assertFalse(res["has_backup"])
        self.assertFalse(res["needs_overwrite_confirmation"])
        self.assertIn("管理员身份复核", res["reason"])
        # 实际写入身份遇到目录枚举失败仍必须阻止并要求人工核对
        with mock.patch.object(usbdisk, "validate_target", return_value=mm), \
             mock.patch.object(usbdisk.os, "listdir", side_effect=bad_listdir):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True,
                                   overwrite_backup=True)
        self.assertIn("无法枚举备份目录", str(cm.exception))
        self.assertIn("人工核对", str(cm.exception))

    def test_identity_header_integrity_and_normalized_ownership(self):
        uuidx = "abcdef12-3456-7890-abcd-ef1234567890"
        self.info["uuid"] = uuidx
        self.info["media_id"] = usbdisk.media_identity(self.info)
        layout_sha = image_layout_fp(self.initial, 512)
        orig = self.initial[self.sector_off:self.sector_off + self.bps]
        payload = usbdisk.build_payload_sector(b"/bin/true")
        post = bytearray(orig); post[self.in_sector:self.in_sector + 512] = payload
        raw_ok = usbdisk.build_backup_bytes(orig, self.info, self.lba, self.in_sector,
                                            self.sector_off, self.info["node"], layout_sha,
                                            sha(post), sha(payload))
        p_ok = os.path.join(self.bdir, "ok.bak")
        with open(p_ok, "wb") as f:
            f.write(raw_ok)
        # 唯一下原始备份可识别
        self.assertEqual(usbdisk.backup_usage(self.info, layout_sha)["state"], "needs_confirm")
        # 篡改决定归属的 media_id 一个十六进制字符（不重算头部摘要）-> 完整性失败/uncertain，不是其他盘/none
        magic = usbdisk.BACKUP_MAGIC
        rest = raw_ok[len(magic):]
        nl = rest.find(b"\n")
        h = json.loads(rest[:nl].decode("utf-8"))
        h["media_id"] = ("0" if h["media_id"][0] != "0" else "1") + h["media_id"][1:]
        raw_bad = magic + json.dumps(h, ensure_ascii=False, sort_keys=True).encode() + b"\n" + rest[nl + 1:]
        with open(p_ok, "wb") as f:
            f.write(raw_bad)
        with self.assertRaises(ValueError) as cm:
            usbdisk.parse_backup(raw_bad)
        self.assertIn("完整性", str(cm.exception))
        usage = usbdisk.backup_usage(self.info, layout_sha)
        self.assertEqual(usage["state"], "uncertain")
        self.assertIn("人工核对", usage["reason"])
        with self.assertRaises(ValueError) as cm:
            usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        self.assertIn("无法核实", str(cm.exception))
        self.assertIn("人工核对", str(cm.exception))
        # 同一 UUID 只改大小写：规范化稳定标识相同 -> 仍识别为同盘候选并允许恢复
        up_info = dict(self.info); up_info["uuid"] = uuidx.upper()
        up_info["media_id"] = usbdisk.media_identity(up_info)
        self.assertNotEqual(up_info["media_id"], self.info["media_id"])
        raw_up = usbdisk.build_backup_bytes(orig, up_info, self.lba, self.in_sector,
                                            self.sector_off, self.info["node"], layout_sha,
                                            sha(post), sha(payload))
        with open(p_ok, "wb") as f:
            f.write(raw_up)
        got_path, hup, _ = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        self.assertEqual(got_path, p_ok)
        self.assertEqual(hup["identity_key"], usbdisk._norm_uuid(uuidx))
        # 同一 UUID 只改名称：同盘但名称不一致 -> uncertain / 人工核对，绝不 none
        name_info = dict(self.info); name_info["media_name"] = "RenamedUSB"; name_info["model"] = "RenamedUSB"
        name_info["media_id"] = usbdisk.media_identity(name_info)
        raw_name = usbdisk.build_backup_bytes(orig, name_info, self.lba, self.in_sector,
                                              self.sector_off, self.info["node"], layout_sha,
                                              sha(post), sha(payload))
        with open(p_ok, "wb") as f:
            f.write(raw_name)
        u_name = usbdisk.backup_usage(self.info, layout_sha)
        self.assertEqual(u_name["state"], "uncertain")
        self.assertIn("名称", u_name["reason"])
        self.assertIn("人工核对", u_name["reason"])
        with self.assertRaises(ValueError) as cm:
            usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        self.assertIn("名称", str(cm.exception))
        # 同一 UUID 只改块长：几何不一致 -> uncertain / 人工核对，绝不 none
        bps_info = dict(self.info); bps_info["bps"] = 4096; bps_info["sectors"] = self.total // 512
        bps_info["media_id"] = usbdisk.media_identity(bps_info)
        data4k = bytes(4096)
        post4k = bytearray(data4k); post4k[3072:3584] = payload
        raw_bps = usbdisk.build_backup_bytes(data4k, bps_info, 15, 3072, 15 * 4096,
                                             self.info["node"], layout_sha, sha(post4k), sha(payload))
        with open(p_ok, "wb") as f:
            f.write(raw_bps)
        u_bps = usbdisk.backup_usage(self.info, layout_sha)
        self.assertEqual(u_bps["state"], "uncertain")
        self.assertIn("几何", u_bps["reason"])
        with self.assertRaises(ValueError) as cm:
            usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        self.assertIn("几何", str(cm.exception))

    def test_legacy_v5_home_discovery_and_migration(self):
        olddir = os.path.join(self.td.name, "old_home_backups")
        os.makedirs(olddir)
        layout_sha = image_layout_fp(self.initial, 512)
        orig = self.initial[self.sector_off:self.sector_off + self.bps]
        raw_legacy = make_legacy_v5_bytes(self.info, orig, layout_sha=layout_sha)
        legacy_path = os.path.join(olddir, "legacy.bak")
        with open(legacy_path, "wb") as f:
            f.write(raw_legacy)
        with mock.patch.object(usbdisk, "_legacy_backup_dirs", return_value=[olddir]):
            usage = usbdisk.backup_usage(self.info, layout_sha)
            self.assertEqual(usage["state"], "legacy_v5")
            tok = usage.get("candidate") or ""
            self.assertTrue(tok)
            self.assertIn("旧版 v5", usage["reason"])
            self.assertIn("迁移", usage["reason"])
            mm = dict(self.info); mm["content"] = "FDisk_partition_scheme"
            with mock.patch.object(usbdisk, "validate_target", return_value=mm):
                pre = make_usb.preflight("/dev/rdisk9")
            self.assertTrue(pre["ok"]); self.assertTrue(pre["has_backup"])
            self.assertEqual(pre["backup_state"], "legacy_v5")
            self.assertTrue(pre["needs_overwrite_confirmation"])
            self.assertEqual(pre["backup_candidate"], tok)
            # 默认写入拒绝且不迁移；用错状态确认也拒绝；均不改盘
            with self.assertRaises(usbdisk.BackupConflict) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true", allow_dedicated=True)
            self.assertEqual(cm.exception.state, "legacy_v5")
            self.assertEqual(cm.exception.candidate, tok)
            with self.assertRaises(usbdisk.BackupConflict) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true", allow_dedicated=True,
                                   overwrite_backup=True, overwrite_candidate=tok,
                                   overwrite_state="needs_confirm")
            self.assertIn("已发生变化", str(cm.exception))
            self.assertEqual(os.listdir(self.bdir), [])
            self.assertTrue(os.path.exists(legacy_path))
            # 正确绑定 legacy_v5 才迁移并覆盖：旧 v5 归档 .v5.old，迁移件归档 .old，只留一份新 .bak
            r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true", allow_dedicated=True,
                                   overwrite_backup=True, overwrite_candidate=tok,
                                   overwrite_state="legacy_v5")
            self.assertEqual(r["write_state"], "成功")
            self.assertEqual(self.read_dev()[self.sector_off:self.sector_off + 512],
                             usbdisk.build_payload_sector(b"/bin/true"))
            self.assertTrue(os.path.exists(legacy_path + ".v5.old"))
            self.assertEqual(os.stat(legacy_path + ".v5.old").st_mode & 0o777, 0o600)
            baks = [f for f in os.listdir(self.bdir) if f.endswith(".bak")]
            olds = [f for f in os.listdir(self.bdir) if ".bak.old" in f]
            self.assertEqual(len(baks), 1); self.assertEqual(len(olds), 1)
            with open(os.path.join(self.bdir, olds[0]), "rb") as f:
                mh, _ = usbdisk.parse_backup(f.read())
            self.assertEqual(mh["format"], "trs-bak-6")
            self.assertEqual(mh["identity_key"], usbdisk._norm_uuid(UUID1))
        # 旧 v5 无法证明归属（不同组合标识）-> uncertain/人工核对，不能当其他盘忽略
        self._clear_backups()
        for f in os.listdir(olddir):
            os.remove(os.path.join(olddir, f))
        other = dict(self.info); other["uuid"] = UUID2; other["media_id"] = usbdisk.media_identity(other)
        with open(legacy_path, "wb") as f:
            f.write(make_legacy_v5_bytes(other, orig, layout_sha=layout_sha))
        with mock.patch.object(usbdisk, "_legacy_backup_dirs", return_value=[olddir]):
            u2 = usbdisk.backup_usage(self.info, layout_sha)
            self.assertEqual(u2["state"], "uncertain")
            self.assertIn("旧版 v5", u2["reason"])
            self.assertIn("人工核对", u2["reason"])
            with self.assertRaises(ValueError) as cm:
                usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
            self.assertIn("人工核对", str(cm.exception))
        # 旧 v5 且布局已变化：默认报 layout_changed；确认后仍先迁移再覆盖，旧 .old 为 v6 可恢复格式
        self._clear_backups()
        for f in os.listdir(olddir):
            os.remove(os.path.join(olddir, f))
        self.initial = self._make_initial(self.total, 512)
        self.write_dev(self.initial)
        old_layout = image_layout_fp(self.initial, 512)
        with open(legacy_path, "wb") as f:
            f.write(make_legacy_v5_bytes(self.info, orig, layout_sha=old_layout))
        changed = bytearray(self.initial)
        struct.pack_into("<I", changed, 446 + 12, 99)
        self.write_dev(bytes(changed))
        self.initial = bytes(changed)
        with mock.patch.object(usbdisk, "_legacy_backup_dirs", return_value=[olddir]):
            with self.assertRaises(usbdisk.BackupConflict) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true", allow_dedicated=True)
            self.assertEqual(cm.exception.state, "layout_changed")
            tok2 = cm.exception.candidate
            r2 = usbdisk.write_tail("/dev/rdisk9", b"/bin/true", allow_dedicated=True,
                                    overwrite_backup=True, overwrite_candidate=tok2,
                                    overwrite_state="layout_changed")
            self.assertEqual(r2["write_state"], "成功")
            self.assertTrue(os.path.exists(legacy_path + ".v5.old"))
            baks = [f for f in os.listdir(self.bdir) if f.endswith(".bak")]
            olds = [f for f in os.listdir(self.bdir) if ".bak.old" in f]
            self.assertEqual(len(baks), 1); self.assertEqual(len(olds), 1)
            with open(os.path.join(self.bdir, olds[0]), "rb") as f:
                oh, _ = usbdisk.parse_backup(f.read())
            self.assertEqual(oh["format"], "trs-bak-6")

    def test_restore_active_backup_failure_preserves_files_and_not_first(self):
        r1 = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        old_path = os.path.join(self.bdir, r1["backup"])
        before = self.read_dev()
        with self.assertRaises(usbdisk.BackupConflict) as cm:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True)
        tok, st = cm.exception.candidate, cm.exception.state
        real_rename = os.rename
        def fail_restore_rename(a, b):
            if str(a).endswith(".bak.old") and str(b).endswith(".bak"):
                raise OSError(5, "simulated restore rename fail")
            return real_rename(a, b)
        with mock.patch.object(usbdisk, "_verify_block", return_value="模拟校验失败"), \
             mock.patch.object(usbdisk.os, "rename", side_effect=fail_restore_rename):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True,
                                   overwrite_backup=True, overwrite_candidate=tok,
                                   overwrite_state=st)
        msg = str(cm.exception)
        self.assertIn("还原原活动备份失败", msg)
        self.assertIn("人工核对", msg)
        self.assertIn(old_path + ".old", msg)
        files = os.listdir(self.bdir)
        self.assertTrue(any(f.endswith(".bak") for f in files))  # 新备份仍保留
        self.assertIn(r1["backup"] + ".old", files)  # 旧归档仍保留，未被当首次制作
        self.assertEqual(self.read_dev(), before)
        # 失败后不能被当成首次制作：默认写入仍识别已有原件并拒绝
        with self.assertRaises(usbdisk.BackupConflict) as cm2:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True)
        self.assertIn("该盘已有原始备份", str(cm2.exception))

    def test_confirmation_token_state_binding_and_double_prompt_contract(self):
        usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        # 布局变化后默认冲突给出 layout_changed 候选；错用旧状态/候选必须再次核对
        changed = bytearray(self.read_dev())
        struct.pack_into("<I", changed, 446 + 12, 99)
        self.write_dev(bytes(changed))
        with self.assertRaises(usbdisk.BackupConflict) as cm:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True)
        tok = cm.exception.candidate
        self.assertEqual(cm.exception.state, "layout_changed")
        self.assertTrue(tok)
        with self.assertRaises(usbdisk.BackupConflict) as cm2:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True,
                               overwrite_backup=True, overwrite_candidate=tok,
                               overwrite_state="needs_confirm")
        self.assertIn("已发生变化", str(cm2.exception))
        self.assertEqual(cm2.exception.state, "layout_changed")
        self.assertEqual(len(os.listdir(self.bdir)), 1)
        # 候选在确认之间被更换：旧 token 必须被拒绝并返回新 token，绝不沿用旧确认
        other_orig = bytearray(self.initial[self.sector_off:self.sector_off + self.bps])
        other_orig[self.in_sector] ^= 0x33
        layout_sha = image_layout_fp(self.read_dev(), 512)
        payload = usbdisk.build_payload_sector(b"/bin/false")
        post_other = bytearray(other_orig); post_other[self.in_sector:self.in_sector + 512] = payload
        raw_other = usbdisk.build_backup_bytes(bytes(other_orig), self.info, self.lba,
                                               self.in_sector, self.sector_off, self.info["node"],
                                               layout_sha, sha(post_other), sha(payload))
        active = [f for f in os.listdir(self.bdir) if f.endswith(".bak")][0]
        with open(os.path.join(self.bdir, active), "wb") as f:
            f.write(raw_other)
        with self.assertRaises(usbdisk.BackupConflict) as cm3:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True,
                               overwrite_backup=True, overwrite_candidate=tok,
                               overwrite_state="layout_changed")
        self.assertIn("已发生变化", str(cm3.exception))
        self.assertEqual(cm3.exception.state, "needs_confirm")
        self.assertNotEqual(cm3.exception.candidate, tok)
        # 用新返回的候选/状态才允许覆盖
        r = usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True,
                               overwrite_backup=True, overwrite_candidate=cm3.exception.candidate,
                               overwrite_state=cm3.exception.state)
        self.assertEqual(r["write_state"], "成功")
        # Swift/C# 确认绑定与二次弹窗契约
        for path, tokens in (
            (os.path.join(ROOT, "mac/app/RootSSH/main.swift"),
             ("--overwrite-candidate", "--overwrite-state", "backup_candidate",
              "backup_state", "layout_changed", "legacy_v5",
              "确认后备份候选或磁盘状态已发生变化", "确认覆盖原始备份")),
            (os.path.join(ROOT, "mac/app/RootSSH/DiskWriter.swift"),
             ("backupCandidateToken", "stateConfirmed", "backup_candidate",
              "overwriteCandidate", "overwriteState",
              "确认绑定的备份候选或磁盘状态已发生变化")),
        ):
            with open(path, encoding="utf-8") as f:
                src = f.read()
            for t in tokens:
                self.assertIn(t, src, (path, t))
        with open(os.path.join(ROOT, "mac/app/RootSSH/main.swift"), encoding="utf-8") as f:
            main_src = f.read()
        self.assertNotIn("if pre.hasBackup", main_src)
        self.assertIn("confirmCount", main_src)
        with open(os.path.join(ROOT, "win", "PageHome.cs"), encoding="utf-8") as f:
            page_src = f.read()
        self.assertIn("confirmCount", page_src)
        self.assertIn("overwriteCandidate", page_src)
        self.assertIn("overwriteState", page_src)

    def test_preflight_contract(self):
        info = self.info
        none_usage = dict(state='none', reason='', backups=[])
        need_usage = dict(state='needs_confirm',
                          reason='该盘已有原始备份，请先恢复或确认用途；覆盖原始备份需显式 --overwrite-backup / 界面明确确认（未修改原盘）',
                          backups=[], candidate='a' * 64)
        layout_usage = dict(state='layout_changed',
                            reason='该盘已有原始备份，但当前磁盘布局与备份时不一致，需要人工核对',
                            backups=[])
        for content in ("FDisk_partition_scheme", "fdisk_partition_scheme",
                        "MBR_partition_scheme", "mbr_partition_scheme"):
            mm = dict(info); mm["content"] = content
            with mock.patch.object(usbdisk, "validate_target", return_value=mm), \
                 mock.patch.object(usbdisk, "backup_usage", return_value=none_usage):
                res = make_usb.preflight("/dev/rdisk9")
            self.assertTrue(res["ok"], (content, res))
            self.assertFalse(res["forbidden"])
            self.assertEqual(res["state"], "confirm")
            self.assertFalse(res["has_backup"])
            self.assertEqual(res["backup_state"], "none")
            self.assertFalse(res["needs_overwrite_confirmation"])
        for content in ("", "Apple_partition_scheme", "GUID_partition_scheme",
                        "unknown_scheme"):
            mm = dict(info); mm["content"] = content
            with mock.patch.object(usbdisk, "validate_target", return_value=mm), \
                 mock.patch.object(usbdisk, "backup_usage", return_value=none_usage):
                res = make_usb.preflight("/dev/rdisk9")
            self.assertFalse(res["ok"], content)
            self.assertTrue(res["forbidden"], content)
            self.assertIn("不支持的布局", res["reason"])
        # validate_target 失败/异常 -> 结构化阻止 JSON
        with mock.patch.object(usbdisk, "validate_target", side_effect=IOError("禁止设备")):
            res = make_usb.preflight("/dev/rdisk9")
        self.assertFalse(res["ok"]); self.assertTrue(res["forbidden"])
        self.assertIn("禁止设备", res["reason"])
        # 需要确认：明确结构化字段，UI 二次确认覆盖
        mm = dict(info); mm["content"] = "FDisk_partition_scheme"
        with mock.patch.object(usbdisk, "validate_target", return_value=mm), \
             mock.patch.object(usbdisk, "backup_usage", return_value=need_usage):
            res = make_usb.preflight("/dev/rdisk9")
        self.assertTrue(res["ok"]); self.assertTrue(res["has_backup"])
        self.assertEqual(res["backup_state"], "needs_confirm")
        self.assertEqual(res["backup_candidate"], "a" * 64)
        self.assertTrue(res["needs_overwrite_confirmation"])
        # 普通预检不读原始盘面，不会直接得到 layout_changed（由实际写入身份在锁内检测并再次核对）
        with mock.patch.object(usbdisk, "validate_target", return_value=mm), \
             mock.patch.object(usbdisk, "backup_usage",
                               return_value=dict(state='needs_elevated_check',
                                                 reason='仅属主可读', backups=[])):
            res = make_usb.preflight("/dev/rdisk9")
        self.assertTrue(res["ok"]); self.assertEqual(res["backup_state"], "needs_elevated_check")
        self.assertFalse(res["has_backup"]); self.assertFalse(res["needs_overwrite_confirmation"])
        # 目录/候选无法核实：阻止并返回可区分状态与人工核对提示，绝不抛异常无 JSON
        for st in ("dir_error", "uncertain", "ambiguous"):
            bad_usage = dict(state=st, reason='无法核实/多份，请人工核对', backups=[])
            with mock.patch.object(usbdisk, "validate_target", return_value=mm), \
                 mock.patch.object(usbdisk, "backup_usage", return_value=bad_usage):
                res = make_usb.preflight("/dev/rdisk9")
            self.assertFalse(res["ok"], st)
            self.assertTrue(res["forbidden"], st)
            self.assertEqual(res["backup_state"], st)
            self.assertIn("人工核对", res["reason"])
        # 目录枚举抛异常（普通用户无权读取等）也必须返回 JSON 结果
        with mock.patch.object(usbdisk, "validate_target", return_value=mm), \
             mock.patch.object(usbdisk, "backup_usage",
                               side_effect=PermissionError("无法枚举备份目录：denied")):
            res = make_usb.preflight("/dev/rdisk9")
        self.assertFalse(res["ok"]); self.assertTrue(res["forbidden"])
        self.assertEqual(res["backup_state"], "dir_error")
        self.assertIn("无法枚举备份目录", res["reason"])
        # 共享系统级备份目录（不依赖 HOME），预检与提权操作使用同一位置
        self.assertTrue(usbdisk.BACKUP_DIR.startswith('/Library/Application Support/'))
        # Swift 预检契约与跨身份冲突重试：必须检查退出码，ok/forbidden 缺失均阻止，
        # needs_overwrite_confirmation 由实际操作身份返回后 UI 再次明确确认
        with open(os.path.join(ROOT, "mac/app/RootSSH/main.swift"), encoding="utf-8") as f:
            main_src = f.read()
        self.assertIn("if rc != 0 || forbiddenV || !okV", main_src)
        self.assertIn("guard let j = p.json", main_src)
        self.assertIn("strictBool(j, \"forbidden\")", main_src)
        self.assertIn("预检结果缺少严格布尔字段", main_src)
        self.assertIn("has_backup", main_src)
        self.assertIn("needs_overwrite_confirmation", main_src)
        self.assertIn("--overwrite-backup", main_src)
        self.assertIn("确认覆盖原始备份", main_src)
        self.assertIn("本次操作前状态", main_src)
        self.assertIn(".old", main_src)
        with open(os.path.join(ROOT, "mac/app/RootSSH/DiskWriter.swift"), encoding="utf-8") as f:
            dw_src = f.read()
        for token in ("peers.isEmpty", "peerKeys.contains(selfKey)", "normUUID(pi.uuid)",
                      "normUUID(cur.uuid)", "磁盘布局与本次操作前不一致",
                      "当前盘面内容与本次操作结果不一致",
                      "scanBackupUsage", "backup_state", "needs_overwrite_confirmation",
                      "finalizeRollbackState", "restoreActiveBackupAfterRollback",
                      "/Library/Application Support/TeslaRootSSH/backups",
                      "TESLA_ROOTSSH_BACKUP_DIR"):
            self.assertIn(token, dw_src, token)
        self.assertNotIn('if pi.id == cur.id', dw_src)
        self.assertIn("legacyBackupDirs", dw_src)
        self.assertNotIn("let d = NSHomeDirectory()", dw_src)

    def test_alias_and_empty_peer_enumeration(self):
        alias_info = dict(self.info)
        alias_info["node"] = "/dev/rdisk9"
        alias_info["raw"] = self.dev_path
        # /dev/disk9 与 /dev/rdisk9 为同一盘别名，必须跳过自身
        with mock.patch.object(usbdisk, "_external_physical_nodes", return_value=["/dev/disk9"]):
            got = usbdisk.validate_target("/dev/rdisk9", alias_info)
        self.assertEqual(got["node"], "/dev/rdisk9")
        # 空列表 / 目标不在枚举结果中 -> 拒绝
        with mock.patch.object(usbdisk, "_external_physical_nodes", return_value=[]):
            with self.assertRaises(IOError) as cm:
                usbdisk.validate_target("/dev/rdisk9", alias_info)
            self.assertIn("枚举结果为空", str(cm.exception))
        with mock.patch.object(usbdisk, "_external_physical_nodes", return_value=["/dev/disk8"]):
            with self.assertRaises(IOError) as cm:
                usbdisk.validate_target("/dev/rdisk9", alias_info)
            self.assertIn("不在外接物理盘枚举结果中", str(cm.exception))
        # 真正另一块盘同介质标识 -> 重复拒绝
        with mock.patch.object(usbdisk, "_external_physical_nodes",
                               return_value=["/dev/disk9", "/dev/disk8"]):
            with self.assertRaises(IOError) as cm:
                usbdisk.validate_target("/dev/rdisk9", alias_info)
            self.assertIn("相同 UUID", str(cm.exception))
        # 同 UUID 不同名称/大小写/连字符也必须判重（不得按含名称的组合摘要）
        other = dict(alias_info)
        other.update(node="/dev/disk8", raw="/dev/disk8", media_name="OtherName",
                     model="OtherName", uuid=UUID1.upper())
        other["media_id"] = usbdisk.media_identity(other)
        self.assertNotEqual(other["media_id"], alias_info["media_id"])
        with mock.patch.object(usbdisk, "_external_physical_nodes",
                               return_value=["/dev/disk9", "/dev/disk8"]), \
             mock.patch.object(usbdisk, "disk_info",
                               side_effect=lambda dev: other if "disk8" in dev else alias_info):
            with self.assertRaises(IOError) as cm:
                usbdisk.validate_target("/dev/rdisk9", alias_info)
            self.assertIn("相同 UUID", str(cm.exception))

    def test_unmount_final_identity_after_volume_queries(self):
        events = []
        def assoc(diskname):
            events.append("query")
            return []
        with mock.patch.object(usbdisk, "_associated_volumes", side_effect=assoc), \
             mock.patch.object(usbdisk, "_same_device", side_effect=lambda d, i: (events.append("identity") or (False, "介质标识已变化"))), \
             mock.patch.object(usbdisk._sp, "run") as run:
            um = _REAL_UNMOUNT("/dev/rdisk9", self.info)
            self.assertFalse(um["ok"])
            self.assertIn("最终身份", um["msg"])
            run.assert_not_called()
        self.assertEqual(events[:2], ["query", "identity"])
        with mock.patch.object(usbdisk, "_associated_volumes", side_effect=assoc), \
             mock.patch.object(usbdisk, "_same_device", side_effect=lambda d, i: (events.append("identity") or (True, ""))), \
             mock.patch.object(usbdisk._sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")) as run:
            um = _REAL_UNMOUNT("/dev/rdisk9", self.info)
            self.assertTrue(um["ok"])
            self.assertTrue(any("unmountDisk" in " ".join(call.args[0]) for call in run.call_args_list))

    def test_save_publish_and_archive_fault_injection(self):
        # save_backup 发布前（os.link）失败 -> 中止且不留 tmp/最终文件
        with mock.patch.object(usbdisk.os, "link", side_effect=OSError(5, "link fail")):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        self.assertIn("未修改原盘", str(cm.exception))
        self.assertEqual(self.read_dev(), self.initial)
        self.assertEqual(os.listdir(self.bdir), [])
        # 覆盖时归档旧备份失败：删除刚发布的新备份、保留旧原件、不修改盘
        r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        before_disk = self.read_dev()
        old_baks = sorted(f for f in os.listdir(self.bdir) if f.endswith(".bak"))
        self.assertEqual(old_baks, [r["backup"]])
        with mock.patch.object(usbdisk.os, "rename", side_effect=OSError(5, "rename fail")):
            with self.assertRaises(IOError) as cm:
                self._write_overwrite(b"/bin/false")
        msg = str(cm.exception)
        self.assertIn("归档旧原始备份失败", msg)
        self.assertIn("未修改原盘", msg)
        self.assertEqual(self.read_dev(), before_disk)
        leftovers = os.listdir(self.bdir)
        self.assertFalse(any(".tmp" in f for f in leftovers))
        self.assertEqual(sorted(f for f in leftovers if f.endswith(".bak")), old_baks)
        self.assertEqual([f for f in leftovers if ".old" in f], [])

    def test_restore_prewrite_external_change_aborts(self):
        usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        _, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        before = self.read_dev()
        mutated = bytearray(before)
        mutated[self.sector_off + 10] ^= 0x5A
        def unmount_then_mutate():
            self.write_dev(bytes(mutated))
        self.unmount_hook = unmount_then_mutate
        with self.assertRaises(usbdisk.IdentityMismatch) as cm:
            usbdisk.restore_sector("/dev/rdisk9", header, data)
        self.assertIn("卸载后目标扇区内容与卸载前不一致", str(cm.exception))
        self.assertEqual(self.read_dev(), bytes(mutated))
        self.unmount_hook = None

    def test_make_usb_make_tail_success_and_overwrite_json(self):
        res = make_usb.make_tail("/dev/rdisk9", "127.0.0.1", True)
        self.assertTrue(res["ok"], res)
        self.assertNotIn("kind", res)
        self.assertFalse(res["overwritten"])
        self.assertEqual(res["write_state"], "成功")
        before = self.read_dev()
        # 同盘已有原始备份：默认失败 JSON 且不改盘
        res2 = make_usb.make_tail("/dev/rdisk9", "127.0.0.1", True, allow_dedicated=True)
        self.assertFalse(res2["ok"])
        self.assertIn("该盘已有原始备份", res2["msg"])
        self.assertEqual(self.read_dev(), before)
        # 显式 overwrite_backup 必须绑定候选/状态（先取得当时返回的 token/state 再确认）
        res3 = make_usb.make_tail("/dev/rdisk9", "127.0.0.1", True, allow_dedicated=True,
                                  overwrite_backup=True)
        self.assertFalse(res3["ok"])
        self.assertTrue(res3["needs_overwrite_confirmation"])
        self.assertIn("backup_candidate", res3)
        res4 = make_usb.make_tail("/dev/rdisk9", "127.0.0.1", True, allow_dedicated=True,
                                  overwrite_backup=True,
                                  overwrite_candidate=res3["backup_candidate"],
                                  overwrite_state=res3["backup_state"])
        self.assertTrue(res4["ok"], res4)
        self.assertTrue(res4["overwritten"])
        self.assertEqual(len([f for f in os.listdir(self.bdir) if f.endswith(".bak")]), 1)
        self.assertEqual(len([f for f in os.listdir(self.bdir) if ".bak.old" in f]), 1)

    def test_make_usb_restore_paths_cli_and_failure_json(self):
        usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        res0 = make_usb.restore("/dev/rdisk9", confirmed=False)
        self.assertFalse(res0["ok"])
        res = make_usb.restore("/dev/rdisk9", confirmed=True)
        self.assertTrue(res["ok"], res)
        self.assertEqual(self.read_dev(), self.initial)
        self._write_overwrite(b"/bin/true")
        path, header, data = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        res2 = make_usb.restore("/dev/rdisk9", bak=path, confirmed=True)
        self.assertTrue(res2["ok"], res2)
        with open(path, "rb") as f:
            old = b"TRSBAK2\n" + json.dumps(header).encode() + b"\n" + data
        old_path = os.path.join(self.bdir, "old_v2.bak")
        with open(old_path, "wb") as f:
            f.write(old)
        res3 = make_usb.restore("/dev/rdisk9", bak=old_path, confirmed=True)
        self.assertFalse(res3["ok"]); self.assertIn("旧版", res3["msg"])
        self.assertFalse(res3["identity_mismatch"])
        # 无备份明确失败 JSON
        emptydir = os.path.join(self.td.name, "empty2"); os.makedirs(emptydir)
        with mock.patch.object(usbdisk, "backup_root", return_value=emptydir):
            res4 = make_usb.restore("/dev/rdisk9", confirmed=True)
        self.assertFalse(res4["ok"]); self.assertIn("没有找到", res4["msg"])
        self.assertFalse(res4["identity_mismatch"])
        cp = subprocess.run([sys.executable, "make_usb.py", "--restore", "/dev/rdisk12s3"],
                            cwd=os.path.join(ROOT, "mac"), capture_output=True, text=True)
        self.assertEqual(cp.returncode, 1, cp.stderr)
        j = json.loads(cp.stdout.strip().splitlines()[-1]); self.assertFalse(j["ok"])
        cp2 = subprocess.run([sys.executable, "make_usb.py", "--device", "/dev/rdisk12s3",
                              "--ips", "127.0.0.1", "--yes"],
                             cwd=os.path.join(ROOT, "mac"), capture_output=True, text=True)
        self.assertEqual(cp2.returncode, 1, cp2.stderr)
        j2 = json.loads(cp2.stdout.strip().splitlines()[-1]); self.assertFalse(j2["ok"])
        for flag in ("--inspect", "--diag"):
            cp3 = subprocess.run([sys.executable, "make_usb.py", flag, "/dev/rdisk12s3"],
                                 cwd=os.path.join(ROOT, "mac"), capture_output=True, text=True)
            self.assertEqual(cp3.returncode, 1, cp3.stderr)
            j3 = json.loads(cp3.stdout.strip().splitlines()[-1]); self.assertFalse(j3["ok"])
        cp4 = subprocess.run([sys.executable, "usbdisk.py", "--device", "/dev/invalid", "--yes"],
                             cwd=os.path.join(ROOT, "mac"), capture_output=True, text=True)
        self.assertNotEqual(cp4.returncode, 0); self.assertIn("已停用", cp4.stderr + cp4.stdout)
        # --preflight JSON 契约：未知设备失败且明确 forbidden=true
        cp5 = subprocess.run([sys.executable, "make_usb.py", "--preflight", "/dev/rdisk12s3"],
                             cwd=os.path.join(ROOT, "mac"), capture_output=True, text=True)
        self.assertEqual(cp5.returncode, 1, cp5.stderr)
        j5 = json.loads(cp5.stdout.strip().splitlines()[-1])
        self.assertFalse(j5["ok"]); self.assertTrue(j5["forbidden"])
        self.assertIn("has_backup", j5)
        # --overwrite-backup 参数被 CLI 接受（设备不存在时仍输出失败 JSON 而非参数错误）
        cp6 = subprocess.run([sys.executable, "make_usb.py", "--device", "/dev/rdisk12s3",
                              "--ips", "127.0.0.1", "--yes", "--force-dedicated",
                              "--overwrite-backup", "--overwrite-candidate", "x",
                              "--overwrite-state", "needs_confirm"],
                             cwd=os.path.join(ROOT, "mac"), capture_output=True, text=True)
        self.assertEqual(cp6.returncode, 1, cp6.stderr)
        j6 = json.loads(cp6.stdout.strip().splitlines()[-1]); self.assertFalse(j6["ok"])

    @unittest.skipUnless(sys.platform == "darwin" and shutil.which("swiftc"), "需要 macOS + swiftc")
    def test_swift_native_v5_layout_gpt_and_result_parser(self):
        td = tempfile.mkdtemp(prefix="dwtest")
        try:
            disk_path = os.path.join(td, "mbr.img")
            mbr_img = make_valid_mbr(65536, 512) + b"\x00" * (65536 - 512)
            with open(disk_path, "wb") as f:
                f.write(mbr_img)
            gpt_path = os.path.join(td, "gpt.img")
            gpt_img = make_gpt_disk(65536, 512)
            with open(gpt_path, "wb") as f:
                f.write(gpt_img)
            bad_gpt_path = os.path.join(td, "bad_gpt.img")
            bad_gpt = bytearray(gpt_img)
            bad_gpt[446 + 4] = 0x0C  # 保护分区类型损坏但主备 GPT 头完整
            with open(bad_gpt_path, "wb") as f:
                f.write(bad_gpt)
            olddir = os.path.join(td, "old_home_backups")
            os.makedirs(olddir)
            legacy_info = dict(media_id="e" * 64, media_name="LegacyUSB",
                               total_bytes=65536, bps=512, node="/dev/disk9")
            legacy_src = os.path.join(td, "legacy_source.bak")
            with open(legacy_src, "wb") as f:
                f.write(make_legacy_v5_bytes(legacy_info, b"\x00" * 512,
                                             layout_sha="b" * 64))
            harness = os.path.join(td, "main.swift")
            with open(harness, "w", encoding="utf-8") as f:
                f.write(r'''
import Foundation
if let fp = DiskWriter.layoutFingerprint(dev: CommandLine.arguments[1], total: 65536, bps: 512) {
    print("MBR_FP=\(fp)")
}
if let fp = DiskWriter.layoutFingerprint(dev: CommandLine.arguments[2], total: 65536, bps: 512) {
    print("GPT_FP=\(fp)")
}
print("BAD_GPT_NIL=\(DiskWriter.layoutFingerprint(dev: CommandLine.arguments[3], total: 65536, bps: 512) == nil)")
let lay = DiskWriter.LayoutAnalysis(valid: true, error: "", fingerprint: "x",
    ranges: [DiskWriter.LayoutRange(start: 0, end: 1000, meta: false, desc: "MBR 分区")])
let st = DiskWriter.targetState(lay, targetBlock: [], bps: 512, targetOff: 0, targetLen: 512)
print("SHORT=\(st.state)|\(st.reason.contains("读目标扇区失败"))")
var mb = [UInt8](repeating: 0, count: 512)
mb[446 + 4] = 0x0C
mb[446 + 8] = 1
mb[446 + 12] = 100
mb[510] = 0x55; mb[511] = 0xAA
let layFP = DiskWriter.analyzeLayout(block0: mb, readBlock: { n in
    return n == 1 ? [UInt8](repeating: 0, count: 504) : [UInt8](repeating: 0, count: 512)
}, totalBytes: 65536, bps: 512)
print("GPT_PROBE_P=\(layFP.valid)|\(layFP.error.contains("GPT 主头探测块读取失败"))")
let layFB = DiskWriter.analyzeLayout(block0: mb, readBlock: { n in
    return n == 127 ? nil : [UInt8](repeating: 0, count: 512)
}, totalBytes: 65536, bps: 512)
print("GPT_PROBE_B=\(layFB.valid)|\(layFB.error.contains("GPT 备份头探测块读取失败"))")
print("NORM=\(DiskWriter.normUUID("11111111-2222-3333-4444-555555555555") == DiskWriter.normUUID("11111111-2222-3333-4444-555555555555".uppercased()))|\(DiskWriter.diskKey("/dev/rdisk9") == DiskWriter.diskKey("/dev/disk9"))")
let data = [UInt8](repeating: 0x5A, count: 512)
if let b = DiskWriter.buildBackupBytes(data: data, dev: "/dev/disk9",
    identityKey: String(repeating: "1", count: 32),
    mediaId: String(repeating: "a", count: 64), mediaName: "TestUSB", idSource: "uuid",
    total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512,
    layoutSha: String(repeating: "b", count: 64), postSha: String(repeating: "c", count: 64),
    payloadSha: String(repeating: "d", count: 64),
    created: "2026-01-01T00:00:00", createdEpoch: 1767225600) {
    try! b.write(to: URL(fileURLWithPath: CommandLine.arguments[1] + ".bak"))
    print("WROTE=\(b.count)")
}
let bdir = CommandLine.arguments[4]
let mid = String(repeating: "a", count: 64)
let lsha = String(repeating: "b", count: 64)
let post = String(repeating: "c", count: 64)
let pay = String(repeating: "d", count: 64)
let ikey = String(repeating: "1", count: 32)
let u0 = DiskWriter.scanBackupUsage(mediaId: mid, identityKey: ikey, mediaName: "TestUSB",
    total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512, layoutSha: lsha)
print("SU0=\(u0.state)")
let s1 = DiskWriter.saveBackupVerified(data: [UInt8](repeating: 0x33, count: 512),
    dev: "/dev/disk9", identityKey: ikey, mediaId: mid, mediaName: "TestUSB", idSource: "uuid",
    total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512,
    layoutSha: lsha, postSha: post, payloadSha: pay)
print("SS1=\(s1.err.isEmpty)|\(s1.path.isEmpty ? "" : (s1.path as NSString).lastPathComponent)")
let u1 = DiskWriter.scanBackupUsage(mediaId: mid, identityKey: ikey, mediaName: "TestUSB",
    total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512, layoutSha: lsha)
print("SU1=\(u1.state)|\(u1.paths.count)")
let s2 = DiskWriter.saveBackupVerified(data: [UInt8](repeating: 0x44, count: 512),
    dev: "/dev/disk9", identityKey: ikey, mediaId: mid, mediaName: "TestUSB", idSource: "uuid",
    total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512,
    layoutSha: lsha, postSha: post, payloadSha: pay)
let u2 = DiskWriter.scanBackupUsage(mediaId: mid, identityKey: ikey, mediaName: "TestUSB",
    total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512, layoutSha: lsha)
print("SU2=\(u2.state)|\(u2.paths.count)")
let ar = DiskWriter.archiveBackupOld(s1.path)
let u3 = DiskWriter.scanBackupUsage(mediaId: mid, identityKey: ikey, mediaName: "TestUSB",
    total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512, layoutSha: lsha)
print("SU3=\(ar.err.isEmpty)|\(u3.state)|\(u3.paths.count)|\(FileManager.default.fileExists(atPath: s1.path + ".old"))")
let u4 = DiskWriter.scanBackupUsage(mediaId: mid, identityKey: ikey, mediaName: "TestUSB",
    total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512,
    layoutSha: String(repeating: "e", count: 64))
print("SU4=\(u4.state)")
FileManager.default.createFile(atPath: bdir + "/bad.bak", contents: Data("garbage".utf8))
let u5 = DiskWriter.scanBackupUsage(mediaId: mid, identityKey: ikey, mediaName: "TestUSB",
    total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512, layoutSha: lsha)
print("SU5=\(u5.state)|\(u5.reason.contains("人工核对"))")
try? FileManager.default.removeItem(atPath: bdir + "/bad.bak")
let rr1 = DiskWriter.restoreActiveBackupAfterRollback(prevPath: s1.path,
    archivedPath: ar.path, newPath: s2.path)
print("SR1=\(rr1.ok)|\(FileManager.default.fileExists(atPath: s1.path))|\(!FileManager.default.fileExists(atPath: s2.path))|\(!FileManager.default.fileExists(atPath: ar.path))")
chmod(s1.path, 0o000)
let u6 = DiskWriter.scanBackupUsage(mediaId: mid, identityKey: ikey, mediaName: "TestUSB",
    total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512, layoutSha: lsha)
print("SU6=\(u6.state)|\(u6.reason.contains("人工核对"))")
chmod(s1.path, 0o600)
chmod(bdir, 0o000)
let u7 = DiskWriter.scanBackupUsage(mediaId: mid, identityKey: ikey, mediaName: "TestUSB",
    total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512, layoutSha: lsha)
chmod(bdir, 0o700)
print("SU7=\(u7.state)|\(u7.reason.contains("人工核对"))")
print("SC=\(DiskWriter.stateConfirmed("legacy_v5", "needs_confirm"))|\(DiskWriter.stateConfirmed("needs_confirm", "layout_changed"))|\(DiskWriter.stateConfirmed(nil, "needs_confirm"))")
let failPrev = bdir + "/fail_prev.tmp"
let failOld = bdir + "/fail_old.tmp"
let failNew = bdir + "/fail_new.tmp"
FileManager.default.createFile(atPath: failPrev, contents: Data())
FileManager.default.createFile(atPath: failOld, contents: Data())
FileManager.default.createFile(atPath: failNew, contents: Data())
let fr = DiskWriter.restoreActiveBackupAfterRollback(prevPath: failPrev, archivedPath: failOld, newPath: failNew)
let failKept = FileManager.default.fileExists(atPath: failPrev)
    && FileManager.default.fileExists(atPath: failOld)
    && FileManager.default.fileExists(atPath: failNew)
print("FR=\(fr.ok)|\(failKept)")
try? FileManager.default.removeItem(atPath: failPrev)
try? FileManager.default.removeItem(atPath: failOld)
try? FileManager.default.removeItem(atPath: failNew)
let olddir = CommandLine.arguments[5]
try? FileManager.default.copyItem(atPath: CommandLine.arguments[6], toPath: olddir + "/legacy.bak")
let lmid = String(repeating: "e", count: 64)
let lkey = String(repeating: "2", count: 32)
let lu0 = DiskWriter.scanBackupUsage(mediaId: lmid, identityKey: lkey, mediaName: "LegacyUSB",
    total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512, layoutSha: lsha, migrate: false)
print("LU0=\(lu0.state)|\(lu0.candidate.count)")
let lu1 = DiskWriter.scanBackupUsage(mediaId: lmid, identityKey: lkey, mediaName: "LegacyUSB",
    total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512, layoutSha: lsha, migrate: true)
print("LU1=\(lu1.state)|\(lu1.paths.count)|\(lu0.candidate == lu1.candidate)")
print("LOLD=\(FileManager.default.fileExists(atPath: olddir + "/legacy.bak"))|\(FileManager.default.fileExists(atPath: olddir + "/legacy.bak.v5.old"))")
if let lp = lu1.paths.first { try? FileManager.default.removeItem(atPath: lp) }
let p1 = ResultParser.parse("{\"ok\":true,\"write_state\":\"成功\",\"verify_state\":\"一致\"}\r__EXIT=1\r")
print("P1=\(p1.markerCount)|\(p1.exitCode ?? -9)|\(p1.json != nil)")
let p2 = ResultParser.parse("{\"ok\":true}\n__EXIT=1\n__EXIT=0\n")
print("P2=\(p2.markerCount)")
let p3 = ResultParser.parse("garbage\n")
print("P3=\(p3.markerCount)|\(p3.json != nil)")
let sj: [String: Any] = ["b": true, "s": "1", "n": 1]
print("STRICT=\(ResultParser.strictBool(sj, "b") ?? false)|\(ResultParser.strictBool(sj, "n") == nil)|\(ResultParser.strictBool(sj, "s") == nil)")
''')
            exe = os.path.join(td, "probe")
            bdir = os.path.join(td, "native_backups")
            os.makedirs(bdir)
            cp = subprocess.run(["swiftc", "-swift-version", "5",
                                 os.path.join(ROOT, "mac/app/RootSSH/DiskWriter.swift"),
                                 harness, "-o", exe], capture_output=True, text=True)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            env = dict(os.environ)
            env["TESLA_ROOTSSH_BACKUP_DIR"] = bdir
            env["TESLA_ROOTSSH_LEGACY_BACKUP_DIRS"] = olddir
            run = subprocess.run([exe, disk_path, gpt_path, bad_gpt_path, bdir, olddir, legacy_src],
                                 capture_output=True, text=True, env=env)
            self.assertEqual(run.returncode, 0, run.stderr)
            out = run.stdout.splitlines()
            vals = dict(x.split("=", 1) for x in out if "=" in x and not x.startswith("P"))
            self.assertEqual(vals["MBR_FP"], image_layout_fp(mbr_img, 512))
            self.assertEqual(vals["GPT_FP"], image_layout_fp(gpt_img, 512))
            with open(disk_path + ".bak", "rb") as f:
                raw = f.read()
            h, d = usbdisk.parse_backup(raw)
            self.assertEqual(h["format"], "trs-bak-6")
            self.assertIn("identity_key", h); self.assertIn("header_sha256", h)
            for removed in ("status", "record_id", "chain_id", "prev_record_id", "prev_sha256", "kind"):
                self.assertNotIn(removed, h)
            self.assertEqual(len(d), 512)
            self.assertTrue(usbdisk._validate_backup_record(h, d))
            self.assertIn("P1=1|1|true", out)
            self.assertIn("P2=2", out)
            self.assertIn("P3=0|false", out)
            self.assertIn("STRICT=true|true|true", out)
            self.assertIn("BAD_GPT_NIL=true", out)
            self.assertIn("SHORT=forbidden|true", out)
            self.assertIn("GPT_PROBE_P=false|true", out)
            self.assertIn("GPT_PROBE_B=false|true", out)
            self.assertIn("NORM=true|true", out)
            self.assertIn("SU0=none", out)
            self.assertTrue(any(x.startswith("SS1=true|") for x in out))
            self.assertIn("SU1=needs_confirm|1", out)
            self.assertIn("SU2=ambiguous|0", out)
            self.assertIn("SU3=true|needs_confirm|1|true", out)
            self.assertIn("SU4=layout_changed", out)
            self.assertIn("SU5=uncertain|true", out)
            self.assertIn("SR1=true|true|true|true", out)
            self.assertIn("SU6=uncertain|true", out)
            self.assertIn("SU7=dir_error|true", out)
            self.assertIn("SC=true|false|false", out)
            self.assertIn("FR=false|true", out)
            self.assertTrue(any(x.startswith("LU0=legacy_v5|") and not x.endswith("|0") for x in out))
            self.assertIn("LU1=needs_confirm|1|true", out)
            self.assertIn("LOLD=false|true", out)
            self.assertEqual(os.stat(bdir).st_mode & 0o777, 0o700)
            self.assertTrue(os.path.exists(os.path.join(olddir, "legacy.bak.v5.old")))
            # Swift 原生保存文件权限 0644，普通用户预检与提权操作可读同一路径
            natives = [f for f in os.listdir(bdir) if f.endswith(".bak")]
            self.assertEqual(len(natives), 1)
            self.assertEqual(os.stat(os.path.join(bdir, natives[0])).st_mode & 0o777, 0o600)
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_csharp_source_contract_static(self):
        with open(os.path.join(ROOT, "win", "UsbDisk.cs"), encoding="utf-8") as f:
            src = f.read()
        for token in ("TRSBAK6", "trs-bak-6", "TRSBAK5", "trs-bak-5", "identity_key",
                      "header_sha256", "HeaderIntegrity", "TryParseLegacyV5Backup",
                      "TryMigrateLegacyV5", "BackupCheckState.LegacyV5", "created_epoch",
                      "layout_sha256", "post_sha256", "payload_sha256", "Crc32",
                      "CheckPreflight", "PreflightState", "IsValidSerial", "DuplicateSerial",
                      "IOCTL_STORAGE_QUERY_PROPERTY", "IsBoot", "IsSystem", "PreflightState.Occupied",
                      "已写回但无法验证",
                      "AnalyzeHandleLayout", "CreateDiskRw",
                      "GPT 主头探测块读取失败", "GPT 备份头探测块读取失败",
                      "该盘已有原始备份", "该盘存在多份原始备份", "overwriteBackup", "ArchiveBackupOld",
                      "CheckExistingBackup", "BackupCheckState",
                      "ScanBackups", "TryScanBackupFiles", "FinalizeRollbackState",
                      "RestoreActiveBackupAfterRollback",
                      "备份目录存在无法核实或损坏的候选",
                      "该盘已有原始备份，但当前磁盘布局与备份时不一致",
                      "当前盘面内容与本次操作结果不一致，可能已被外部修改",
                      "无法自动确定备份", "请人工核对",
                      "out bool exclusive, out int err",
                      "NormSerial", "DuplicateSerial", "IsValidSerial",
                      "BackupCandidateToken", "StateConfirmed", "overwriteCandidate",
                      "overwriteState", "BackupCandidate", "LegacyV5",
                      "LayoutTargetMetaOverlap"):
            self.assertIn(token, src, token)
        for removed in ("prepared", "record_id", "chain_id",
                        "prev_record_id", "prev_sha256", "TryResolvePrevRecord",
                        "AllowedPostStates", "ConfirmBackup", "ClassifySectorKind",
                        "VerifyBlockRead", "IsActive", "请用显式备份文件明确指定"):
            self.assertNotIn(removed, src, removed)
        self.assertNotIn("return 512;", src)
        # CS1737：AnalyzeHandleLayout 的必填 out 参数必须在所有可选参数之前
        idx = src.index("private static LayoutAnalysis? AnalyzeHandleLayout(")
        sig = src[idx:src.index(")", idx)]
        self.assertLess(sig.index("out string err"), sig.index("="), sig)
        self.assertIn("out string err", sig)
        # GPT 探测在读失败时先返回 Bad，不再把 nil 当无签名
        self.assertIn("if (ph == null || ph.Length != bs)", src)
        self.assertIn("if (bh0 == null || bh0.Length != bs)", src)
        # 通读全部方法签名：可选参数之后不得再出现必填参数（防 CS1737 同类问题）
        import re as _re
        for m in _re.finditer(r'(?:private|public|internal)\s+(?:static\s+)?[\w<>?,\s\[\]\(\)]+?\s+(\w+)\s*\(([^)]*)\)\s*(?:\{|=>)', src):
            name, params = m.group(1), m.group(2)
            if not params.strip():
                continue
            depth = 0; parts = []; cur = ""
            for ch in params:
                if ch in "<([":
                    depth += 1
                elif ch in ">)]":
                    depth -= 1
                if ch == "," and depth == 0:
                    parts.append(cur); cur = ""
                else:
                    cur += ch
            if cur.strip():
                parts.append(cur)
            seen_default = False
            for p in parts:
                if "=" in p:
                    seen_default = True
                elif seen_default:
                    self.fail("可选参数后出现必填参数: %s(%s)" % (name, p.strip()))
        # 三个 AnalyzeHandleLayout 调用点都必须先传 out err 再传可选实参
        call_count = src.count("AnalyzeHandleLayout(h, bs, hi.Len, out")
        self.assertGreaterEqual(call_count, 2)
        self.assertNotIn("overrideData = null,\n                                                       out string err", src)
        # 独占打开仅共享冲突回退
        self.assertIn("if (err != 32 && err != 33) return new IntPtr(-1);", src)
        # 写入顺序（限定在 Write 函数内）：按盘扫描占用 -> 保存新备份 -> 最终复检 -> 归档旧件 -> 写盘
        i_write_fn = src.index("public static OpResult Write(")
        i_restore_fn = src.index("public static OpResult Restore(")
        i_usage = src.index("var bstate = CheckBackupUsage(bdir", i_write_fn)
        i_save = src.index("bname = SaveBackupVerified(backupBytes", i_usage)
        i_pre = src.index("// 写入前再次核对句柄身份、布局与目标块未被外部修改（此时尚未归档旧件）", i_save)
        i_arch = src.index("string aerr = ArchiveBackupOld(existingPath", i_pre)
        i_write = src.index("buf = (byte[])expectedPost.Clone()", i_arch)
        self.assertLess(i_usage, i_save)
        self.assertLess(i_save, i_pre)
        self.assertLess(i_pre, i_arch)
        self.assertLess(i_arch, i_write)
        self.assertLess(i_write, i_restore_fn)
        # 覆盖确认绑定候选/状态；迁移发生在确认后
        self.assertIn("StateConfirmed(overwriteState, bstate)", src)
        self.assertIn("BackupCandidateToken", src)
        # 回退成功/未知都经 FinalizeRollbackState 结构化处理活动备份
        self.assertGreaterEqual(src.count("FinalizeRollbackState(rb0"), 3)
        self.assertIn("FinalizeRollbackState(rb0.code, rb0.msg", src)
        self.assertNotIn("StartsWith(\"成功\"", src)
        # 恢复（限定 Restore 内）先完整扫描唯一候选/迁移旧 v5，再做布局/摘要校验
        i_scan = src.index("var scan = ScanBackups(bdir, hi, di2.Model)", i_restore_fn)
        i_migrate = src.index("TryMigrateLegacyV5(scan.LegacySame[0]", i_scan)
        i_vbd = src.index("ValidateBackupForDisk(best", i_migrate)
        i_lay = src.index("AnalyzeHandleLayout(h, bs, hi.Len, out _", i_vbd)
        self.assertLess(i_scan, i_migrate)
        self.assertLess(i_migrate, i_vbd)
        self.assertLess(i_vbd, i_lay)
        # 活动备份还原顺序：先无覆盖恢复旧件并验证，再删除新备份
        i_restore = src.index("private static (bool ok, string note) RestoreActiveBackupAfterRollback(")
        i_move_old = src.index("File.Move(archivedPath, prevPath)", i_restore)
        i_del_new = src.index("string rem = DeleteBackupFile(newPath)", i_restore)
        self.assertLess(i_move_old, i_del_new)
        self.assertIn("无法自动确定备份", src)
        self.assertNotIn("catch { return Array.Empty<string>(); }", src)
        with open(os.path.join(ROOT, "win", "PageHome.cs"), encoding="utf-8") as f:
            page = f.read()
        for token in ("CheckExistingBackup", "NeedsOverwriteConfirmation",
                      "overwriteCandidate", "overwriteState", "confirmCount",
                      "BackupCandidate", "LayoutChanged", "LegacyV5",
                      "该盘已有原始备份", "本次操作前状态",
                      ".old（不参与自动恢复；若前次尚未恢复",
                      "v6 原始扇区备份", "旧版 v2/v3/v4/v5"):
            self.assertIn(token, page, token)
        self.assertNotIn("overwriteBackup: true", page)
        for removed in ("confirmed v4", "记录链", "快照", "断链"):
            self.assertNotIn(removed, page, removed)


if __name__ == "__main__":
    unittest.main()
