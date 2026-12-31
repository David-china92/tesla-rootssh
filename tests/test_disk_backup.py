#!/usr/bin/env python3
"""Offline tests for v6 single original backup, strict identity/layout, lock preflight,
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
    """上一版 trs-bak-5 原始备份（无 identity_key/header_sha256，仅用于旧版不兼容/列出路径测试）。"""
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
    def test_roundtrip_v6_fields_no_chain_or_status(self):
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

    def test_non_ascii_fixed_header_and_candidate_vector(self):
        data = bytes([0x5A] * 512)
        h = {
            "format": "trs-bak-6", "identity_key": "1" * 32,
            "media_id": "a" * 64, "media_name": "Tesla专用U盘",
            "id_source": "uuid", "total_bytes": 65536, "bps": 512,
            "lba": 126, "in_sector": 0, "sector_offset": 64512,
            "created": "2026-01-01T00:00:00", "created_epoch": 1767225600,
            "sha256": sha(data), "data_len": 512, "device": "/dev/disk9",
            "layout_sha256": "b" * 64, "post_sha256": "c" * 64,
            "payload_sha256": "d" * 64,
        }
        self.assertEqual(usbdisk._header_integrity(h),
                         "d9a1db473d58916cee596d969ef9e30888b3e6d5c0d7480da858389e46f12cad")
        self.assertEqual(usbdisk._backup_candidate_token(h),
                         "8eb91c1dcd62ec352c04f23dc6916dd40432d78b844c7b8a750928beec723044")
        # C# 静态核对同算法使用 UTF-8 字节数（非字符数）
        with open(os.path.join(ROOT, "win", "UsbDisk.cs"), encoding="utf-8") as f:
            src = f.read()
        for fn in ("private static string HeaderIntegrity(", "private static string BackupCandidateToken("):
            j = src.index(fn)
            body = src[j:src.index("\n    }", j)]
            self.assertIn("Encoding.UTF8.GetByteCount(v)", body)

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
        with mock.patch.object(usbdisk, "backup_root", return_value=bdir):
            with self.assertRaises(ValueError) as cm:
                usbdisk.find_backup_for_disk(dev_path, info)
            self.assertIn("没有找到", str(cm.exception))
            put("legacy.bak", make_legacy_v5_bytes(info, orig_a, layout_sha=layout_sha,
                                                   payload=payload))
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

    def test_shared_v6_sample(self):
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
        # 旧版 v5/裸备份一律不兼容，拒绝并提示用原盘重新制作（不迁移）
        legacy = make_legacy_v5_bytes(info, data)
        with self.assertRaises(ValueError) as cm:
            usbdisk.parse_backup(legacy)
        self.assertIn("旧版备份不兼容", str(cm.exception))
        self.assertIn("请保留旧件并人工核对", str(cm.exception))
        self.assertIn("无法找回历史内容", str(cm.exception))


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
                                      overwrite_state=e.state, overwrite_layout=e.layout_sha, **kw)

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
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                raise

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
        self.assertIn("已还原并校验原活动备份", msg)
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
        # 只读但 UUID 有效且不同的外接盘是“已知只读同伴”，不应让其他可写盘消失
        ro = dict(self._info(make_info(uuid=UUID2, name="ReadOnlyPeer")))
        ro.update(node="/dev/disk8", raw="/dev/rdisk8", readonly_media=True,
                  writable_media=False)
        ro["media_id"] = usbdisk.media_identity(ro)
        with mock.patch.object(usbdisk, "_external_physical_nodes",
                               return_value=["/dev/disk9", "/dev/disk8"]), \
             mock.patch.object(usbdisk, "disk_info",
                               side_effect=lambda dev: ro if "disk8" in dev else a):
            res = make_usb.list_disks()
        by = {it["device"]: it for it in res}
        self.assertFalse(by["/dev/disk8"]["eligible"])
        self.assertIn("只读", by["/dev/disk8"]["reason"])
        self.assertTrue(by["/dev/disk9"]["eligible"], by["/dev/disk9"])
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
        # 非权限 OSError（如 EIO/非目录）不能被当成需提权，必须返回 dir_error 并中止
        def eio_listdir(p):
            if os.path.abspath(str(p)) == os.path.abspath(self.bdir):
                raise OSError(5, "input/output error", self.bdir)
            return real_listdir(p)
        with mock.patch.object(usbdisk, "validate_target", return_value=mm), \
             mock.patch.object(usbdisk.os, "listdir", side_effect=eio_listdir):
            res = make_usb.preflight("/dev/rdisk9")
        self.assertFalse(res["ok"]); self.assertTrue(res["forbidden"])
        self.assertEqual(res["backup_state"], "dir_error")
        self.assertIn("人工核对", res["reason"])
        # GPT/不支持布局即使备份目录 PermissionError 也先按布局禁止
        bad_lay = dict(self.info); bad_lay["content"] = "GUID_partition_scheme"
        with mock.patch.object(usbdisk, "validate_target", return_value=bad_lay), \
             mock.patch.object(usbdisk.os, "listdir", side_effect=bad_listdir):
            res = make_usb.preflight("/dev/rdisk9")
        self.assertFalse(res["ok"]); self.assertTrue(res["forbidden"])
        self.assertIn("不支持的布局", res["reason"])
        # 提权端独立收紧已有目录(0700)/文件(0600)，包括旧权限与归档文件；失败列出对象
        os.chmod(self.bdir, 0o755)
        active = os.path.join(self.bdir, r["backup"])
        os.chmod(active, 0o644)
        with open(active, "rb") as f:
            active_bytes = f.read()
        arch = active + ".old"
        with open(arch, "wb") as f:
            f.write(active_bytes)  # 本工具 v6 归档
        os.chmod(arch, 0o644)
        notes = os.path.join(self.bdir, "notes.txt")
        with open(notes, "wb") as f:
            f.write(b"notes")
        os.chmod(notes, 0o644)
        old_v5 = os.path.join(self.bdir, "old_v5.bak")
        with open(old_v5, "wb") as f:
            f.write(make_legacy_v5_bytes(self.info, self.initial[self.sector_off:self.sector_off + 512]))
        os.chmod(old_v5, 0o644)
        sub = os.path.join(self.bdir, "unrelated_subdir")
        os.makedirs(sub)
        with self.assertRaises(usbdisk.BackupConflict):
            usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True)
        self.assertEqual(os.stat(self.bdir).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(active).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(arch).st_mode & 0o777, 0o600)
        # 无关文件/子目录与仅保留路径的旧版文件不被改权限，也不阻止操作
        self.assertEqual(os.stat(notes).st_mode & 0o777, 0o644)
        self.assertEqual(os.stat(old_v5).st_mode & 0o777, 0o644)
        self.assertTrue(os.path.isdir(sub))
        real_chmod = os.chmod
        def fail_chmod(p, mode, *a, **kw):
            if os.path.abspath(str(p)) == os.path.abspath(active):
                raise PermissionError(13, "denied", active)
            return real_chmod(p, mode, *a, **kw)
        with mock.patch.object(usbdisk.os, "chmod", side_effect=fail_chmod):
            with self.assertRaises(IOError) as cm:
                usbdisk._tighten_backup_permissions()
        self.assertIn(active, str(cm.exception))
        self.assertIn("无法收紧", str(cm.exception))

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

    def test_old_version_backup_rejected_listed_and_untouched(self):
        layout_sha = image_layout_fp(self.initial, 512)
        orig = self.initial[self.sector_off:self.sector_off + self.bps]
        old_v5 = make_legacy_v5_bytes(self.info, orig, layout_sha=layout_sha)
        p_old = os.path.join(self.bdir, "old_v5.bak")
        p_bare = os.path.join(self.bdir, "bare.bak")
        with open(p_old, "wb") as f:
            f.write(old_v5)
        with open(p_bare, "wb") as f:
            f.write(b"\x00" * 512)
        # 旧版/裸 .bak 不算候选、不计已有备份，但列出路径并提示重新制作
        usage = usbdisk.backup_usage(self.info, layout_sha)
        self.assertEqual(usage["state"], "none")
        self.assertEqual(sorted(usage["legacy_files"]), sorted([p_old, p_bare]))
        self.assertIn("旧版备份不兼容", usage["reason"]); self.assertIn("请人工核对", usage["reason"]); self.assertIn("无法找回历史内容", usage["reason"])
        self.assertIn(p_old, usage["reason"]); self.assertIn(p_bare, usage["reason"])
        mm = dict(self.info); mm["content"] = "FDisk_partition_scheme"
        with mock.patch.object(usbdisk, "validate_target", return_value=mm):
            pre = make_usb.preflight("/dev/rdisk9")
        self.assertTrue(pre["ok"])
        self.assertFalse(pre["has_backup"])
        self.assertEqual(pre["backup_state"], "none")
        self.assertIn(p_old, pre["legacy_backup_files"])
        self.assertIn("旧版备份不兼容", pre["reason"])
        with self.assertRaises(ValueError) as cm:
            usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        msg = str(cm.exception)
        self.assertIn("旧版备份不兼容", msg); self.assertIn("请人工核对", msg); self.assertIn("无法找回历史内容", msg)
        self.assertIn(p_old, msg); self.assertIn(p_bare, msg)
        res = make_usb.restore("/dev/rdisk9", confirmed=True)
        self.assertFalse(res["ok"])
        self.assertIn("旧版备份不兼容", res["msg"]); self.assertIn(p_old, res["msg"])
        with self.assertRaises(ValueError) as cm:
            usbdisk.restore_auto("/dev/rdisk9", bak_path=p_old)
        self.assertIn("旧版备份不兼容", str(cm.exception)); self.assertIn(p_old, str(cm.exception))
        # 制作新备份视为首次（旧文件不计已有备份），CLI 包装透传旧文件列表/布局/归档路径，
        # 且绝不删除/改写旧文件
        r = make_usb.make_tail("/dev/rdisk9", "127.0.0.1", True)
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["write_state"], "成功")
        self.assertEqual(sorted(r["legacy_backup_files"]), sorted([p_old, p_bare]))
        self.assertTrue(r["backup_layout_sha256"])
        self.assertEqual(r["backup_layout_sha256"], r["layout_sha256"])
        self.assertEqual(r["archive_old"], "")
        with open(p_old, "rb") as f:
            self.assertEqual(f.read(), old_v5)
        with open(p_bare, "rb") as f:
            self.assertEqual(f.read(), b"\x00" * 512)
        self.assertEqual(len([f for f in os.listdir(self.bdir) if f.endswith(".bak")]), 3)
        # 存在唯一合格 v6 与旧件共存时：自动恢复使用 v6（旧件不参与候选）
        pth, hh, dd = usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        self.assertTrue(pth.endswith(".bak"))
        self.assertNotEqual(pth, p_old); self.assertNotEqual(pth, p_bare)
        self.assertEqual(hh["format"], "trs-bak-6")
        rr = usbdisk.restore_sector("/dev/rdisk9", hh, dd)
        self.assertEqual(rr["write_state"], "成功")
        self.assertEqual(self.read_dev(), self.initial)
        res_co = make_usb.restore("/dev/rdisk9", confirmed=True)
        self.assertTrue(res_co["ok"], res_co)
        self.assertEqual(sorted(res_co["legacy_backup_files"]), sorted([p_old, p_bare]))
        self.assertIn("另发现旧版文件", res_co["msg"])

    def test_restore_active_backup_failure_preserves_files_and_not_first(self):
        r1 = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        old_path = os.path.join(self.bdir, r1["backup"])
        before = self.read_dev()
        with self.assertRaises(usbdisk.BackupConflict) as cm:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True)
        tok, st, lay = cm.exception.candidate, cm.exception.state, cm.exception.layout_sha
        real_rename = usbdisk._rename_noreplace
        restore_calls = {"n": 0}
        def fail_restore_rename(a, b):
            if str(a).endswith(".bak.old") and str(b).endswith(".bak"):
                restore_calls["n"] += 1
                raise FileExistsError(17, "simulated no-overwrite restore fail")
            return real_rename(a, b)
        with mock.patch.object(usbdisk, "_verify_block", return_value="模拟校验失败"), \
             mock.patch.object(usbdisk, "_rename_noreplace", side_effect=fail_restore_rename):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True,
                                   overwrite_backup=True, overwrite_candidate=tok,
                                   overwrite_state=st, overwrite_layout=lay)
        self.assertGreaterEqual(restore_calls["n"], 1)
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

    def test_restore_old_backup_content_truncated_or_racing_keeps_new(self):
        r1 = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        old_path = os.path.join(self.bdir, r1["backup"])
        before = self.read_dev()
        with self.assertRaises(usbdisk.BackupConflict) as cm:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True)
        tok, st, lay = cm.exception.candidate, cm.exception.state, cm.exception.layout_sha
        real_archive = usbdisk._archive_backup_old
        def verify_truncates_old(dev, info, path, off, bps, expected):
            olds = [f for f in os.listdir(self.bdir) if ".bak.old" in f]
            if olds:
                with open(os.path.join(self.bdir, olds[0]), "r+b") as f:
                    f.truncate(10)
            return "模拟校验失败"
        with mock.patch.object(usbdisk, "_verify_block", side_effect=verify_truncates_old):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True,
                                   overwrite_backup=True, overwrite_candidate=tok,
                                   overwrite_state=st, overwrite_layout=lay)
        msg = str(cm.exception)
        self.assertIn("还原原活动备份内容校验失败", msg)
        self.assertIn("不会删除本次新备份", msg)
        self.assertIn("人工核对", msg)
        # 还原方向原子移动后复核发现归档已被截断：不盲删活动路径或新备份，保留截断旧件与新备份
        files = os.listdir(self.bdir)
        self.assertTrue(any(f.endswith(".bak") for f in files))
        self.assertIn(r1["backup"], files)  # 截断旧件已被原子移回活动路径，未被误删
        self.assertEqual(os.path.getsize(old_path), 10)
        self.assertEqual(self.read_dev(), before)
        # 截断旧件被保留在活动路径且新备份仍在：下次扫描归 uncertain 并阻断默认写入，不会当首次制作
        with self.assertRaises(IOError) as cm_next:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True)
        self.assertIn("人工核对", str(cm_next.exception))
        # 无覆盖还原：归档后出现同名原路径文件时 link 必须失败（不得替换），保留全部文件
        self._clear_backups()
        self.write_dev(self.initial)
        r1b = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        old2 = os.path.join(self.bdir, r1b["backup"])
        before2 = self.read_dev()
        with self.assertRaises(usbdisk.BackupConflict) as cmb:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True)
        t2, s2, l2 = cmb.exception.candidate, cmb.exception.state, cmb.exception.layout_sha
        def archive_then_race(path):
            ap = real_archive(path)
            with open(path, "wb") as f:
                f.write(b"racing-file")
            return ap
        with mock.patch.object(usbdisk, "_archive_backup_old", side_effect=archive_then_race), \
             mock.patch.object(usbdisk, "_verify_block", return_value="模拟校验失败"):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True,
                                   overwrite_backup=True, overwrite_candidate=t2,
                                   overwrite_state=s2, overwrite_layout=l2)
        msg2 = str(cm.exception)
        self.assertIn("还原原活动备份失败", msg2)
        self.assertIn("拒绝覆盖", msg2)
        self.assertIn(old2, msg2)
        self.assertEqual(self.read_dev(), before2)
        self.assertTrue(any(f.endswith(".bak") for f in os.listdir(self.bdir)))
        self.assertIn(r1b["backup"] + ".old", os.listdir(self.bdir))
        with open(old2, "rb") as f:
            self.assertEqual(f.read(), b"racing-file")

    def test_corrupt_v6_and_garbage_not_legacy_candidates(self):
        layout_sha = image_layout_fp(self.initial, 512)
        orig = self.initial[self.sector_off:self.sector_off + self.bps]
        payload = usbdisk.build_payload_sector(b"/bin/true")
        post = bytearray(orig); post[self.in_sector:self.in_sector + 512] = payload
        raw_a = usbdisk.build_backup_bytes(orig, self.info, self.lba, self.in_sector,
                                           self.sector_off, self.info["node"], layout_sha,
                                           sha(post), sha(payload))
        raw_b = usbdisk.build_backup_bytes(orig, self.info, self.lba, self.in_sector,
                                           self.sector_off, self.info["node"], layout_sha,
                                           sha(post), sha(payload),
                                           created="2026-01-02T00:00:00", created_epoch=200)
        pa = os.path.join(self.bdir, "a.bak")
        pb = os.path.join(self.bdir, "b.bak")
        with open(pa, "wb") as f:
            f.write(raw_a)
        # 把 B 首字节改坏（不是可识别 v2-v5 魔数、长度也不是整块）：必须 uncertain 并阻止选 A
        with open(pb, "wb") as f:
            f.write(b"X" + raw_b[1:])
        with self.assertRaises(ValueError) as cm:
            usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        self.assertIn("无法核实/损坏的候选", str(cm.exception))
        self.assertIn("人工核对", str(cm.exception))
        os.remove(pa)
        # 只剩坏件也不是 none
        usage = usbdisk.backup_usage(self.info, layout_sha)
        self.assertEqual(usage["state"], "uncertain")
        self.assertEqual(usage["legacy_files"], [])
        with self.assertRaises(ValueError) as cm:
            usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        self.assertIn("无法核实/损坏的候选", str(cm.exception))
        os.remove(pb)
        # 任意垃圾短字节不是裸件：uncertain，写入也阻止
        pg = os.path.join(self.bdir, "garbage.bak")
        with open(pg, "wb") as f:
            f.write(b"garbage-bytes")
        usage = usbdisk.backup_usage(self.info, layout_sha)
        self.assertEqual(usage["state"], "uncertain")
        self.assertEqual(usage["legacy_files"], [])
        with self.assertRaises(IOError) as cm:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        self.assertIn("人工核对", str(cm.exception))
        # 只有 TRSBAK6 换行（魔数残缺）也不是旧件，必须 uncertain
        with open(pg, "wb") as f:
            f.write(b"TRSBAK6\n")
        self.assertEqual(usbdisk.backup_usage(self.info, layout_sha)["state"], "uncertain")
        # 符合历史整块长度的无 TRSBAK 痕迹裸块才归旧件（不参与候选）
        with open(pg, "wb") as f:
            f.write(b"\x00" * 512)
        usage = usbdisk.backup_usage(self.info, layout_sha)
        self.assertEqual(usage["state"], "none")
        self.assertEqual(usage["legacy_files"], [pg])

    def test_legacy_magic_format_mismatch_incomplete_and_structured_truncation_uncertain(self):
        layout_sha = image_layout_fp(self.initial, 512)
        orig = self.initial[self.sector_off:self.sector_off + self.bps]
        payload = usbdisk.build_payload_sector(b"/bin/true")
        post = bytearray(orig); post[self.in_sector:self.in_sector + 512] = payload
        raw_a = usbdisk.build_backup_bytes(orig, self.info, self.lba, self.in_sector,
                                           self.sector_off, self.info["node"], layout_sha,
                                           sha(post), sha(payload),
                                           created="2026-01-01T00:00:00", created_epoch=100)
        raw_b = bytearray(usbdisk.build_backup_bytes(
            orig, self.info, self.lba, self.in_sector, self.sector_off, self.info["node"],
            layout_sha, sha(post), sha(payload),
            created="2026-01-02T00:00:00", created_epoch=200))
        # 同盘原件 B 的魔数从 TRSBAK6 改为 TRSBAK4（头里仍是 trs-bak-6）：矛盾必须 uncertain，
        # 不能当旧件跳过，也不能与 A 并存时自动选 A
        self.assertEqual(raw_b[:7], b"TRSBAK6")
        raw_b[:7] = b"TRSBAK4"
        pa = os.path.join(self.bdir, "a.bak")
        pb = os.path.join(self.bdir, "b.bak")
        with open(pa, "wb") as f:
            f.write(raw_a)
        with open(pb, "wb") as f:
            f.write(bytes(raw_b))
        usage = usbdisk.backup_usage(self.info, layout_sha)
        self.assertEqual(usage["state"], "uncertain")
        self.assertEqual(usage["legacy_files"], [])
        self.assertIn("人工核对", usage["reason"])
        with self.assertRaises(ValueError) as cm:
            usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
        self.assertIn("无法核实/损坏", str(cm.exception))
        self.assertIn("人工核对", str(cm.exception))
        before = self.read_dev()
        with self.assertRaises(IOError) as cm:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        self.assertIn("人工核对", str(cm.exception))
        self.assertEqual(self.read_dev(), before)
        os.remove(pa)
        # 只剩矛盾 B 也必须是 uncertain，绝不是 none
        usage = usbdisk.backup_usage(self.info, layout_sha)
        self.assertEqual(usage["state"], "uncertain")
        self.assertEqual(usage["legacy_files"], [])
        os.remove(pb)
        # 仅剩 TRSBAK5 换行：结构不完整 -> uncertain
        pbad = os.path.join(self.bdir, "bad_old.bak")
        with open(pbad, "wb") as f:
            f.write(b"TRSBAK5\n")
        usage = usbdisk.backup_usage(self.info, layout_sha)
        self.assertEqual(usage["state"], "uncertain")
        self.assertEqual(usage["legacy_files"], [])
        # 首字节损坏且截成 1024 字节的 v6：长度是 2 的幂但含明确结构化备份痕迹，不得判裸件
        trunc = (b"X" + raw_a[1:])[:1024]
        self.assertEqual(len(trunc), 1024)
        with open(pbad, "wb") as f:
            f.write(trunc)
        self.assertFalse(usbdisk._is_legacy_or_bare_backup(trunc))
        usage = usbdisk.backup_usage(self.info, layout_sha)
        self.assertEqual(usage["state"], "uncertain")
        self.assertEqual(usage["legacy_files"], [])
        # 旧魔数与 format 相符但残缺（无 data_len/数据长度不符）-> uncertain
        incomplete = (b"TRSBAK5\n"
                      + json.dumps({"format": "trs-bak-5"}).encode("utf-8")
                      + b"\n" + b"\x00" * 512)
        with open(pbad, "wb") as f:
            f.write(incomplete)
        self.assertEqual(usbdisk.backup_usage(self.info, layout_sha)["state"], "uncertain")
        # 完整且魔数/格式/摘要一致的旧 v5 仍归旧件（只列路径，不参与候选）
        valid_legacy = make_legacy_v5_bytes(self.info, orig, layout_sha=layout_sha, payload=payload)
        with open(pbad, "wb") as f:
            f.write(valid_legacy)
        usage = usbdisk.backup_usage(self.info, layout_sha)
        self.assertEqual(usage["state"], "none")
        self.assertEqual(usage["legacy_files"], [pbad])
        self.assertIn("旧版备份不兼容", usage["reason"])

    def test_legacy_per_version_fields_geometry_digest_and_extremes_uncertain(self):
        layout_sha = image_layout_fp(self.initial, 512)
        orig = self.initial[self.sector_off:self.sector_off + self.bps]
        payload = usbdisk.build_payload_sector(b"/bin/true")
        post = bytearray(orig); post[self.in_sector:self.in_sector + 512] = payload
        raw_a = usbdisk.build_backup_bytes(orig, self.info, self.lba, self.in_sector,
                                           self.sector_off, self.info["node"], layout_sha,
                                           sha(post), sha(payload),
                                           created="2026-01-01T00:00:00", created_epoch=100)
        legacy = make_legacy_v5_bytes(self.info, orig, layout_sha=layout_sha, payload=payload)
        rest = legacy[len(b"TRSBAK5\n"):]
        nl = rest.find(b"\n")
        base = json.loads(rest[:nl].decode("utf-8"))
        legacy_data = rest[nl + 1:]

        def legacy_raw(hdr, data=legacy_data, magic=b"TRSBAK5\n"):
            return magic + json.dumps(hdr, ensure_ascii=False, sort_keys=True).encode("utf-8") + b"\n" + bytes(data)

        pa = os.path.join(self.bdir, "a.bak")
        pb = os.path.join(self.bdir, "b.bak")
        cases = []
        # 样例 a：v5 去掉 id_source/时间/设备/布局等字段
        h = dict(base)
        for k in ("id_source", "created", "created_epoch", "device",
                  "layout_sha256", "post_sha256", "payload_sha256"):
            h.pop(k, None)
        cases.append(("v5_missing_fields", legacy_raw(h)))
        # 逐字段缺失（每个必填字段单独去掉）
        for k in ("media_id", "media_name", "id_source", "created", "created_epoch", "sha256",
                  "device", "total_bytes", "bps", "lba", "in_sector", "sector_offset",
                  "data_len", "layout_sha256", "post_sha256", "payload_sha256"):
            h = dict(base); h.pop(k, None)
            cases.append(("missing_" + k, legacy_raw(h)))
        # 样例 b：容量改 10 字节但数据仍 512
        h = dict(base); h["total_bytes"] = 10
        cases.append(("total_10", legacy_raw(h)))
        # 几何相互不一致
        for k, v in (("total_bytes", base["total_bytes"] + base["bps"]),
                     ("lba", base["lba"] + 1),
                     ("sector_offset", base["sector_offset"] + base["bps"]),
                     ("in_sector", base["in_sector"] + 512),
                     ("data_len", base["bps"] * 2),
                     ("bps", 4096)):
            h = dict(base); h[k] = v
            cases.append(("geom_" + k, legacy_raw(h)))
        # 样例 c：v6 魔数和 format 改成 v5 但保留 identity_key/header_sha256
        h = dict(base); h["identity_key"] = "1" * 32
        h["header_sha256"] = "2" * 64
        cases.append(("v6_fields_conflict", legacy_raw(h)))
        # 摘要错误（头 sha 与数据不符；数据被篡改）
        h = dict(base); h["sha256"] = "0" * 64
        cases.append(("bad_digest", legacy_raw(h)))
        cases.append(("tampered_data", legacy_raw(base, data=b"\x99" + legacy_data[1:])))
        # 极值/负数避免溢出与越界，不得被当作旧件
        for k, v in (("in_sector", 2 ** 63 - 1), ("total_bytes", 2 ** 64),
                     ("lba", -1), ("bps", 0), ("data_len", -1),
                     ("sector_offset", 2 ** 63 - 1)):
            h = dict(base); h[k] = v
            cases.append(("extreme_" + k, legacy_raw(h)))
        self.assertTrue(usbdisk._is_legacy_or_bare_backup(legacy))
        for name, raw in cases:
            self.assertFalse(usbdisk._is_legacy_or_bare_backup(raw), name)
            with open(pb, "wb") as f:
                f.write(raw)
            usage = usbdisk.backup_usage(self.info, layout_sha)
            self.assertEqual(usage["state"], "uncertain", name)
            self.assertEqual(usage["legacy_files"], [], name)
            self.assertIn("人工核对", usage["reason"], name)
            # 与同盘有效 A 并存时不得自动选中 A：三样例单独/并存均阻止
            if name in ("v5_missing_fields", "total_10", "v6_fields_conflict",
                        "bad_digest", "extreme_in_sector"):
                with open(pa, "wb") as f:
                    f.write(raw_a)
                with self.assertRaises(ValueError) as cm:
                    usbdisk.find_backup_for_disk("/dev/rdisk9", self.info)
                self.assertIn("无法核实/损坏", str(cm.exception), name)
                os.remove(pa)
            os.remove(pb)
        # v2/v3/v4 魔数与头格式不匹配、或含 v6 字段也一律 uncertain
        for magic, fmt in ((b"TRSBAK2\n", "trs-bak-2"), (b"TRSBAK3\n", "trs-bak-3"),
                           (b"TRSBAK4\n", "trs-bak-4")):
            h = dict(base); h["format"] = fmt
            raw = legacy_raw(h, magic=magic)
            self.assertFalse(usbdisk._is_legacy_or_bare_backup(raw), fmt)
            with open(pb, "wb") as f:
                f.write(raw)
            self.assertEqual(usbdisk.backup_usage(self.info, layout_sha)["state"], "uncertain", fmt)
            os.remove(pb)

    def test_restore_active_backup_atomic_races_preserve_files_and_new(self):
        work = os.path.join(self.td.name, "rollback_race")
        os.makedirs(work)
        prev = os.path.join(work, "active.bak")
        arch = os.path.join(work, "active.bak.old")
        new = os.path.join(work, "new.bak")
        A = b"A" * 512
        B = b"B" * 512
        N = b"N" * 512

        def setup(prev_exists=True, arch_exists=True, new_exists=True):
            for p in (prev, arch, new):
                if os.path.exists(p):
                    os.remove(p)
            if prev_exists:
                with open(prev, "wb") as f: f.write(B if prev_exists != "A" else A)
            if arch_exists:
                with open(arch, "wb") as f: f.write(A)
            if new_exists:
                with open(new, "wb") as f: f.write(N)

        # 目标活动路径已存在：原子无覆盖移动失败，拒绝覆盖现有文件并保留归档与新件
        setup(prev_exists=True)
        ok, note = usbdisk._restore_active_backup_after_rollback(prev, arch, new, A)
        self.assertFalse(ok)
        self.assertIn("拒绝覆盖", note); self.assertIn("人工核对", note)
        with open(prev, "rb") as f: self.assertEqual(f.read(), B)
        with open(arch, "rb") as f: self.assertEqual(f.read(), A)
        self.assertTrue(os.path.exists(new))

        # 原子移动后同步程序把活动路径替换为 B：回读不符不得删除 B 或新件
        setup(prev_exists=False)
        real_rename = usbdisk._rename_noreplace
        def rename_then_replace(src, dst):
            real_rename(src, dst)
            with open(dst, "wb") as f:
                f.write(B)
        with mock.patch.object(usbdisk, "_rename_noreplace", side_effect=rename_then_replace):
            ok, note = usbdisk._restore_active_backup_after_rollback(prev, arch, new, A)
        self.assertFalse(ok)
        self.assertIn("还原原活动备份内容校验失败", note)
        self.assertIn("不会删除本次新备份", note)
        with open(prev, "rb") as f: self.assertEqual(f.read(), B)
        with open(new, "rb") as f: self.assertEqual(f.read(), N)

        # 原子移动后活动路径消失：读取失败保留新件并报告路径
        setup(prev_exists=False)
        def rename_then_remove(src, dst):
            real_rename(src, dst)
            os.remove(dst)
        with mock.patch.object(usbdisk, "_rename_noreplace", side_effect=rename_then_remove):
            ok, note = usbdisk._restore_active_backup_after_rollback(prev, arch, new, A)
        self.assertFalse(ok)
        self.assertIn("还原原活动备份内容校验失败", note)
        self.assertIn("不会删除本次新备份", note)
        self.assertFalse(os.path.exists(prev))
        with open(new, "rb") as f: self.assertEqual(f.read(), N)

        # 读到原文后活动路径消失（首次复核后）：第二次复核发现，保留新件、不删任何路径
        setup(prev_exists=False)
        real_verify = usbdisk._verify_restored_prev
        verify_calls = {"n": 0}
        def verify_then_remove(path, expected):
            res = real_verify(path, expected)
            verify_calls["n"] += 1
            if verify_calls["n"] == 1:
                os.remove(path)
            return res
        with mock.patch.object(usbdisk, "_verify_restored_prev", side_effect=verify_then_remove):
            ok, note = usbdisk._restore_active_backup_after_rollback(prev, arch, new, A)
        self.assertFalse(ok)
        self.assertIn("复核失败", note)
        self.assertIn("不会删除本次新备份", note)
        self.assertFalse(os.path.exists(prev))
        with open(new, "rb") as f: self.assertEqual(f.read(), N)

        # 删除新件后活动路径才消失：不得谎报成功，使用已捕获字节恢复本次新备份并报告失败
        setup(prev_exists=False)
        real_remove = usbdisk._remove_new_backup
        def remove_new_then_prev(path):
            res = real_remove(path)
            if os.path.exists(prev):
                os.remove(prev)
            return res
        with mock.patch.object(usbdisk, "_remove_new_backup", side_effect=remove_new_then_prev):
            ok, note = usbdisk._restore_active_backup_after_rollback(prev, arch, new, A)
        self.assertFalse(ok)
        self.assertIn("活动路径消失或被替换", note)
        self.assertIn("已恢复本次新备份", note)
        self.assertFalse(os.path.exists(prev))
        with open(new, "rb") as f: self.assertEqual(f.read(), N)

        # 正常路径：活动路径无冲突且内容校验通过才删除新件
        setup(prev_exists=False)
        ok, note = usbdisk._restore_active_backup_after_rollback(prev, arch, new, A)
        self.assertTrue(ok, note)
        with open(prev, "rb") as f: self.assertEqual(f.read(), A)
        self.assertFalse(os.path.exists(arch)); self.assertFalse(os.path.exists(new))

    def test_archive_atomic_move_failure_preserves_new_when_original_unconfirmed(self):
        r1 = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        old_path = os.path.join(self.bdir, r1["backup"])
        with self.assertRaises(usbdisk.BackupConflict) as cm:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True)
        tok, st, lay = cm.exception.candidate, cm.exception.state, cm.exception.layout_sha
        before = self.read_dev()
        # 原子移动失败且原路径已消失：无法确认原件仍在，必须保留本次可用新备份并报告路径
        def fail_and_remove(src, dst):
            os.remove(src)
            raise OSError(5, "simulated atomic rename failure")
        with mock.patch.object(usbdisk, "_rename_noreplace", side_effect=fail_and_remove):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True,
                                   overwrite_backup=True, overwrite_candidate=tok,
                                   overwrite_state=st, overwrite_layout=lay)
        msg = str(cm.exception)
        self.assertIn("归档旧原始备份失败", msg)
        self.assertIn("无法确认原备份仍在", msg)
        self.assertIn("已保留本次可用新备份", msg)
        self.assertIn(old_path, msg)
        self.assertIn("人工核对", msg)
        self.assertFalse(os.path.exists(old_path))
        baks = [os.path.join(self.bdir, f) for f in os.listdir(self.bdir) if f.endswith(".bak")]
        self.assertEqual(len(baks), 1)
        self.assertNotEqual(baks[0], old_path)
        with open(baks[0], "rb") as f:
            usbdisk.parse_backup(f.read())
        self.assertEqual(self.read_dev(), before)
        # 归档使用同目录原子移动，不再 link 后 unlink（过程不得调用 os.unlink 删除原路径）
        isolated = os.path.join(self.td.name, "atomic_src.bak")
        with open(isolated, "wb") as f:
            f.write(b"atomic-content")
        os.chmod(isolated, 0o600)
        with mock.patch.object(usbdisk.os, "unlink",
                               side_effect=AssertionError("archive must not unlink source")):
            archived = usbdisk._archive_backup_old(isolated)
        self.assertEqual(archived, isolated + ".old")
        self.assertFalse(os.path.exists(isolated))
        with open(archived, "rb") as f:
            self.assertEqual(f.read(), b"atomic-content")

    def test_restore_auto_final_scan_rejects_changed_candidates_uncertain_or_error(self):
        r1 = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        a_path = os.path.join(self.bdir, r1["backup"])
        before = self.read_dev()
        real_scan = usbdisk._scan_backup_records
        calls = {"n": 0}
        def scan_then_add_candidate(info):
            calls["n"] += 1
            res = real_scan(info)
            if calls["n"] == 1:
                b_path = os.path.join(self.bdir, "b_new.bak")
                shutil.copyfile(a_path, b_path)
                os.chmod(b_path, 0o600)
            return res
        with mock.patch.object(usbdisk, "_scan_backup_records",
                               side_effect=scan_then_add_candidate):
            with self.assertRaises(ValueError) as cm:
                usbdisk.restore_auto("/dev/rdisk9")
        msg = str(cm.exception)
        self.assertIn("恢复前复核", msg)
        self.assertIn("数量已变化", msg)
        self.assertIn("已停止恢复", msg)
        self.assertIn("人工核对", msg)
        self.assertGreaterEqual(calls["n"], 2)
        self.assertEqual(self.read_dev(), before)
        # 显式指定备份仍独立校验并可恢复（即使目录内出现第二份候选）
        rr = usbdisk.restore_auto("/dev/rdisk9", bak_path=a_path)
        self.assertEqual(rr["write_state"], "成功")
        self.assertEqual(self.read_dev(), self.initial)
        # 二次扫描出现不确定项 -> 停止恢复，不调用写盘
        self.write_dev(self.initial); self._clear_backups()
        usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        before2 = self.read_dev()
        calls2 = {"n": 0}
        def scan_then_corrupt(info):
            calls2["n"] += 1
            res = real_scan(info)
            if calls2["n"] == 1:
                with open(os.path.join(self.bdir, "garbage.bak"), "wb") as f:
                    f.write(b"garbage-bytes")
            return res
        with mock.patch.object(usbdisk, "_scan_backup_records",
                               side_effect=scan_then_corrupt):
            with self.assertRaises(ValueError) as cm:
                usbdisk.restore_auto("/dev/rdisk9")
        msg2 = str(cm.exception)
        self.assertIn("恢复前复核", msg2)
        self.assertIn("无法核实/损坏", msg2)
        self.assertIn("已停止恢复", msg2)
        self.assertEqual(self.read_dev(), before2)
        os.remove(os.path.join(self.bdir, "garbage.bak"))
        # 二次扫描目录错误 -> 停止恢复
        calls3 = {"n": 0}
        def scan_error_second(info):
            calls3["n"] += 1
            if calls3["n"] == 1:
                return real_scan(info)
            return dict(scan_error="模拟目录读取失败", scan_denied=False, files=[],
                        same=[], legacy_files=[], uncertain=[], other=0)
        with mock.patch.object(usbdisk, "_scan_backup_records",
                               side_effect=scan_error_second):
            with self.assertRaises(ValueError) as cm:
                usbdisk.restore_auto("/dev/rdisk9")
        msg3 = str(cm.exception)
        self.assertIn("恢复前复核备份目录失败", msg3)
        self.assertIn("模拟目录读取失败", msg3)
        self.assertIn("已停止恢复", msg3)
        self.assertEqual(self.read_dev(), before2)
        # 最终扫描同路径被换件（数量仍 1）：必须发现头/数据与首次选定不一致并停止
        os.remove(os.path.join(self.bdir, "garbage.bak")) if os.path.exists(
            os.path.join(self.bdir, "garbage.bak")) else None
        self._clear_backups()
        self.write_dev(self.initial)
        r3 = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        a3 = os.path.join(self.bdir, r3["backup"])
        before3 = self.read_dev()
        payload3 = usbdisk.build_payload_sector(b"/bin/true")
        orig3 = self.initial[self.sector_off:self.sector_off + self.bps]
        post3 = bytearray(orig3); post3[self.in_sector:self.in_sector + 512] = payload3
        raw_other = usbdisk.build_backup_bytes(
            orig3, self.info, self.lba, self.in_sector, self.sector_off, self.info["node"],
            image_layout_fp(self.initial, 512), sha(post3), sha(payload3),
            created="2026-02-01T00:00:00", created_epoch=900)
        calls4 = {"n": 0}
        def scan_then_swap_same_path(info):
            calls4["n"] += 1
            res = real_scan(info)
            if calls4["n"] == 1:
                with open(a3, "wb") as f:
                    f.write(raw_other)
                os.chmod(a3, 0o600)
            return res
        with mock.patch.object(usbdisk, "_scan_backup_records",
                               side_effect=scan_then_swap_same_path):
            with self.assertRaises(ValueError) as cm:
                usbdisk.restore_auto("/dev/rdisk9")
        msg4 = str(cm.exception)
        self.assertIn("恢复前复核", msg4)
        self.assertIn("与首次扫描不一致", msg4)
        self.assertIn("已停止恢复", msg4)
        self.assertEqual(self.read_dev(), before3)

    def test_scan_then_archive_change_checks(self):
        usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        old_path = os.path.join(self.bdir, [f for f in os.listdir(self.bdir) if f.endswith(".bak")][0])
        before = self.read_dev()
        with self.assertRaises(usbdisk.BackupConflict) as cm:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True)
        tok, st, lay = cm.exception.candidate, cm.exception.state, cm.exception.layout_sha
        # 扫描后、归档前替换旧件内容 -> 预归档核对发现并停止，不写盘、删除本次新件
        real_save = usbdisk.save_backup
        def save_then_mutate(*a, **kw):
            res = real_save(*a, **kw)
            with open(old_path, "r+b") as f:
                f.truncate(3)
            return res
        with mock.patch.object(usbdisk, "save_backup", side_effect=save_then_mutate):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True,
                                   overwrite_backup=True, overwrite_candidate=tok,
                                   overwrite_state=st, overwrite_layout=lay)
        msg = str(cm.exception)
        self.assertIn("原活动备份在扫描后发生变化", msg)
        self.assertIn(old_path, msg)
        self.assertIn("新备份", msg)
        self.assertIn("人工核对", msg)
        self.assertEqual(self.read_dev(), before)
        baks_after = sorted(f for f in os.listdir(self.bdir) if f.endswith(".bak"))
        self.assertEqual(len(baks_after), 2)  # 当前文件（已被外部截断）+ 本次可用新备份均保留
        self.assertIn(os.path.basename(old_path), baks_after)
        # 归档后落盘前替换归档内容 -> 核对失败停止，保留归档旧件与本次可用新备份并报告路径
        self._clear_backups()
        self.write_dev(self.initial)
        r1 = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        old2 = os.path.join(self.bdir, r1["backup"])
        before2 = self.read_dev()
        with self.assertRaises(usbdisk.BackupConflict) as cm2:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True)
        t2, s2, l2 = cm2.exception.candidate, cm2.exception.state, cm2.exception.layout_sha
        real_archive = usbdisk._archive_backup_old
        def archive_then_truncate(path):
            ap = real_archive(path)
            with open(ap, "r+b") as f:
                f.truncate(3)
            return ap
        with mock.patch.object(usbdisk, "_archive_backup_old", side_effect=archive_then_truncate):
            with self.assertRaises(IOError) as cm:
                usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True,
                                   overwrite_backup=True, overwrite_candidate=t2,
                                   overwrite_state=s2, overwrite_layout=l2)
        msg2 = str(cm.exception)
        self.assertIn("旧备份归档后内容校验失败", msg2)
        self.assertIn(old2 + ".old", msg2)
        self.assertIn("新备份", msg2)
        self.assertIn("人工核对", msg2)
        self.assertEqual(self.read_dev(), before2)
        files = os.listdir(self.bdir)
        self.assertIn(r1["backup"] + ".old", files)
        self.assertTrue(any(f.endswith(".bak") for f in files))
        self.assertNotEqual(usbdisk.backup_usage(self.info, l2)["state"], "none")

    def test_archive_atomic_no_overwrite_existing_old(self):
        r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        active = os.path.join(self.bdir, r["backup"])
        with open(active, "rb") as f:
            orig = f.read()
        sentinel = active + ".old"
        with open(sentinel, "wb") as f:
            f.write(b"existing-sentinel")
        archived = usbdisk._archive_backup_old(active)
        self.assertEqual(archived, active + ".old.1")
        self.assertFalse(os.path.exists(active))
        with open(sentinel, "rb") as f:
            self.assertEqual(f.read(), b"existing-sentinel")
        with open(archived, "rb") as f:
            self.assertEqual(f.read(), orig)

    def test_confirmation_token_state_binding_and_double_prompt_contract(self):
        usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        # 布局 A -> B：默认冲突绑定当时候选、状态与实测布局 B
        l1 = bytearray(self.read_dev()); struct.pack_into("<I", l1, 446 + 12, 99)
        self.write_dev(bytes(l1))
        with self.assertRaises(usbdisk.BackupConflict) as cm:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True)
        tok = cm.exception.candidate
        self.assertEqual(cm.exception.state, "layout_changed")
        layout_b = cm.exception.layout_sha
        self.assertTrue(tok and layout_b)
        # 形态/状态或布局不匹配都不能沿用旧确认
        with self.assertRaises(usbdisk.BackupConflict) as cm2:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True,
                               overwrite_backup=True, overwrite_candidate=tok,
                               overwrite_state="needs_confirm", overwrite_layout=layout_b)
        self.assertIn("已发生变化", str(cm2.exception))
        with self.assertRaises(usbdisk.BackupConflict) as cm2b:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True,
                               overwrite_backup=True, overwrite_candidate=tok,
                               overwrite_state="layout_changed", overwrite_layout="0" * 64)
        self.assertIn("已发生变化", str(cm2b.exception))
        self.assertEqual(len(os.listdir(self.bdir)), 1)
        # 布局 B -> C（B/C 都是 layout_changed）：旧确认的 layout_sha 必须失效并返回新布局
        l2 = bytearray(self.read_dev()); struct.pack_into("<I", l2, 446 + 12, 98)
        self.write_dev(bytes(l2))
        with self.assertRaises(usbdisk.BackupConflict) as cm3:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True,
                               overwrite_backup=True, overwrite_candidate=tok,
                               overwrite_state="layout_changed", overwrite_layout=layout_b)
        self.assertIn("已发生变化", str(cm3.exception))
        self.assertEqual(cm3.exception.state, "layout_changed")
        self.assertEqual(cm3.exception.candidate, tok)
        self.assertNotEqual(cm3.exception.layout_sha, layout_b)
        self.assertEqual(len(os.listdir(self.bdir)), 1)
        r = usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True,
                               overwrite_backup=True, overwrite_candidate=cm3.exception.candidate,
                               overwrite_state="layout_changed",
                               overwrite_layout=cm3.exception.layout_sha)
        self.assertEqual(r["write_state"], "成功")
        # 确认后候选消失：重试不得落入首次操作，必须停止且不写盘
        before = self.read_dev()
        with self.assertRaises(usbdisk.BackupConflict) as cm4:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/true", allow_dedicated=True)
        tok4, st4, lay4 = cm4.exception.candidate, cm4.exception.state, cm4.exception.layout_sha
        active = [f for f in os.listdir(self.bdir) if f.endswith(".bak")][0]
        os.remove(os.path.join(self.bdir, active))
        with self.assertRaises(usbdisk.BackupConflict) as cm5:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/true", allow_dedicated=True,
                               overwrite_backup=True, overwrite_candidate=tok4,
                               overwrite_state=st4, overwrite_layout=lay4)
        self.assertEqual(cm5.exception.state, "candidate_missing")
        self.assertIn("候选已消失", str(cm5.exception))
        self.assertEqual(self.read_dev(), before)
        self.assertEqual([f for f in os.listdir(self.bdir) if f.endswith(".bak")], [])
        # 正常重新制作新备份后，确认之间候选被更换：旧 token 失效并返回新 token
        rnew = usbdisk.write_tail("/dev/rdisk9", b"/bin/false", allow_dedicated=True)
        self.assertEqual(rnew["write_state"], "成功")
        with self.assertRaises(usbdisk.BackupConflict) as cm6:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/true", allow_dedicated=True)
        tok6, st6, lay6 = cm6.exception.candidate, cm6.exception.state, cm6.exception.layout_sha
        other_orig = bytearray(self.initial[self.sector_off:self.sector_off + self.bps])
        other_orig[self.in_sector] ^= 0x33
        layout_cur = image_layout_fp(self.read_dev(), 512)
        payload = usbdisk.build_payload_sector(b"/bin/true")
        post_other = bytearray(other_orig); post_other[self.in_sector:self.in_sector + 512] = payload
        raw_other = usbdisk.build_backup_bytes(bytes(other_orig), self.info, self.lba,
                                               self.in_sector, self.sector_off, self.info["node"],
                                               layout_cur, sha(post_other), sha(payload))
        active = [f for f in os.listdir(self.bdir) if f.endswith(".bak")][0]
        with open(os.path.join(self.bdir, active), "wb") as f:
            f.write(raw_other)
        with self.assertRaises(usbdisk.BackupConflict) as cm7:
            usbdisk.write_tail("/dev/rdisk9", b"/bin/true", allow_dedicated=True,
                               overwrite_backup=True, overwrite_candidate=tok6,
                               overwrite_state=st6, overwrite_layout=lay6)
        self.assertIn("已发生变化", str(cm7.exception))
        self.assertNotEqual(cm7.exception.candidate, tok6)
        r7 = usbdisk.write_tail("/dev/rdisk9", b"/bin/true", allow_dedicated=True,
                                overwrite_backup=True, overwrite_candidate=cm7.exception.candidate,
                                overwrite_state=cm7.exception.state,
                                overwrite_layout=cm7.exception.layout_sha)
        self.assertEqual(r7["write_state"], "成功")
        # Swift/C# 确认绑定（含 layout）与二次弹窗契约
        for path, tokens in (
            (os.path.join(ROOT, "mac/app/RootSSH/main.swift"),
             ("--overwrite-candidate", "--overwrite-state", "--overwrite-layout",
              "backup_candidate", "backup_layout_sha256", "backup_state",
              "layout_changed", "确认后备份候选、状态或磁盘布局已发生变化",
              "确认覆盖原始备份")),
            (os.path.join(ROOT, "mac/app/RootSSH/DiskWriter.swift"),
             ("backupCandidateToken", "backup_layout_sha256", "backup_candidate",
              "overwriteCandidate", "overwriteState", "overwriteLayout",
              "确认绑定的备份候选、状态或磁盘布局已发生变化",
              "tightenBackupPermissions", "legacyBackupFiles",
              "legacyBackupValid", "legacyHeaderValid", "legacyGeometryValid",
              "renamex_np", "RENAME_EXCL", "verifyRestoredPrev",
              "还原原活动备份复核失败", "拒绝覆盖",
              "原子移动归档失败", "无法确认原备份仍在", "已保留本次可用新备份")),
        ):
            with open(path, encoding="utf-8") as f:
                src = f.read()
            for t in tokens:
                self.assertIn(t, src, (path, t))
        with open(os.path.join(ROOT, "mac/app/RootSSH/main.swift"), encoding="utf-8") as f:
            main_src = f.read()
        self.assertNotIn("if pre.hasBackup", main_src)
        self.assertIn("confirmCount", main_src)
        self.assertIn("confirmCount >= 8", main_src)
        with open(os.path.join(ROOT, "win", "PageHome.cs"), encoding="utf-8") as f:
            page_src = f.read()
        for t in ("confirmCount", "confirmCount >= 8", "overwriteCandidate", "overwriteState",
                  "overwriteLayout", "BackupLayoutSha256", "操作未完成", "盘面可能已变更"):
            self.assertIn(t, page_src, t)

    def test_preflight_contract(self):
        info = self.info
        none_usage = dict(state='none', reason='', backups=[])
        need_usage = dict(state='needs_confirm',
                          reason='该盘已有原始备份，请先恢复或确认用途；覆盖原始备份需显式 --overwrite-backup / 界面明确确认（未修改原盘）',
                          backups=[], candidate='a' * 64)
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
        # 布局检查先于备份目录权限：即使目录无权列出，GPT/空 Content 也必须先被禁止
        with mock.patch.object(usbdisk, "validate_target",
                               return_value=dict(info, content="GUID_partition_scheme")), \
             mock.patch.object(usbdisk, "backup_usage", side_effect=AssertionError("不应检查备份目录")):
            res = make_usb.preflight("/dev/rdisk9")
        self.assertFalse(res["ok"]); self.assertTrue(res["forbidden"])
        self.assertIn("不支持的布局", res["reason"])
        self.assertNotIn("needs_elevated_check", str(res))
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
        self.assertNotIn("legacyBackupDirs", dw_src)
        self.assertNotIn("migrateLegacyFile", dw_src)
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
        with mock.patch.object(usbdisk, "_rename_noreplace",
                               side_effect=OSError(5, "archive rename fail")):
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
        self.assertIn("backup_layout_sha256", res3)
        self.assertEqual(res3["backup_layout_sha256"], res3["layout_sha256"])
        res4 = make_usb.make_tail("/dev/rdisk9", "127.0.0.1", True, allow_dedicated=True,
                                  overwrite_backup=True,
                                  overwrite_candidate=res3["backup_candidate"],
                                  overwrite_state=res3["backup_state"],
                                  overwrite_layout=res3["backup_layout_sha256"])
        self.assertTrue(res4["ok"], res4)
        self.assertTrue(res4["overwritten"])
        self.assertEqual(res4["backup_layout_sha256"], res4["layout_sha256"])
        self.assertTrue(res4["archive_old"])
        self.assertIn("legacy_backup_files", res4)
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

    def test_no_name_with_uuid_media_name_separated_and_node_change_restore(self):
        # 无 MediaName 但有可靠 UUID：media_name 留空（显示 model 仍可回退 diskN）
        self.info["media_name"] = ""
        self.info["model"] = "disk9"
        self.info["media_id"] = usbdisk.media_identity(self.info)
        r = usbdisk.write_tail("/dev/rdisk9", b"/bin/true")
        backup_path = os.path.join(self.bdir, r["backup"])
        with open(backup_path, "rb") as f:
            header, _data = usbdisk.parse_backup(f.read())
        self.assertEqual(header["media_name"], "")
        self.assertEqual(header["identity_key"], usbdisk._norm_uuid(self.info["uuid"]))
        # 模拟节点/显示名变化（disk9 -> disk8）；真实 media_name 仍缺失，强 UUID/几何未变 -> 可自动恢复
        self.info["model"] = "disk8"
        self.info["media_id"] = usbdisk.media_identity(self.info)
        res = usbdisk.restore_auto("/dev/rdisk9")
        self.assertEqual(res["write_state"], "成功")
        self.assertEqual(self.read_dev(), self.initial)
        # 有名称时仍按名称核对（重命名 -> uncertain）
        named = dict(self.info); named["media_name"] = "NamedUSB"; named["model"] = "disk8"
        named["media_id"] = usbdisk.media_identity(named)
        layout_sha = image_layout_fp(self.initial, 512)
        orig = self.initial[self.sector_off:self.sector_off + self.bps]
        payload = usbdisk.build_payload_sector(b"/bin/true")
        post = bytearray(orig); post[self.in_sector:self.in_sector + 512] = payload
        raw_named = usbdisk.build_backup_bytes(orig, named, self.lba, self.in_sector,
                                                self.sector_off, self.info["node"], layout_sha,
                                                sha(post), sha(payload))
        nh, nd = usbdisk.parse_backup(raw_named)
        self.assertEqual(usbdisk._classify_backup_record(named, nh, nd)[0], "same")
        renamed = dict(named); renamed["media_name"] = "OtherUSB"; renamed["model"] = "OtherUSB"
        renamed["media_id"] = usbdisk.media_identity(renamed)
        self.assertEqual(usbdisk._classify_backup_record(renamed, nh, nd)[0], "uncertain")
        with self.assertRaises(ValueError):
            usbdisk.validate_backup_for_disk(nh, nd, renamed, self.lba, self.in_sector,
                                             self.sector_off)

    @unittest.skipUnless(sys.platform == "darwin" and shutil.which("swiftc"), "需要 macOS + swiftc")
    def test_swift_native_v6_layout_gpt_and_result_parser(self):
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
if let bu = DiskWriter.buildBackupBytes(data: data, dev: "/dev/disk9",
    identityKey: String(repeating: "1", count: 32),
    mediaId: String(repeating: "a", count: 64), mediaName: "Tesla专用U盘", idSource: "uuid",
    total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512,
    layoutSha: String(repeating: "b", count: 64), postSha: String(repeating: "c", count: 64),
    payloadSha: String(repeating: "d", count: 64),
    created: "2026-01-01T00:00:00", createdEpoch: 1767225600) {
    try! bu.write(to: URL(fileURLWithPath: CommandLine.arguments[1] + ".unicode.bak"))
    print("WROTEU=\(bu.count)")
}
let uhd: [String: Any] = [
    "media_id": String(repeating: "a", count: 64), "media_name": "Tesla专用U盘",
    "total_bytes": 65536, "bps": 512, "lba": 126, "in_sector": 0,
    "sector_offset": 64512, "created": "2026-01-01T00:00:00",
    "created_epoch": 1767225600, "device": "/dev/disk9",
    "layout_sha256": String(repeating: "b", count: 64),
    "post_sha256": String(repeating: "c", count: 64),
    "payload_sha256": String(repeating: "d", count: 64),
    "sha256": DiskWriter.sha256Hex(Data([UInt8](repeating: 0x5A, count: 512)))
]
print("UTOK=\(DiskWriter.backupCandidateToken(uhd))")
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
let s1Data = try? Data(contentsOf: URL(fileURLWithPath: s1.path))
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
let sentinel = Data("sentinel-old".utf8)
FileManager.default.createFile(atPath: s1.path + ".old", contents: sentinel)
let ar = DiskWriter.archiveBackupOld(s1.path)
let sentinelData = try? Data(contentsOf: URL(fileURLWithPath: s1.path + ".old"))
print("ARS=\(ar.err.isEmpty)|\(ar.path.hasSuffix(".old.1"))|\(sentinelData == sentinel)|\(!FileManager.default.fileExists(atPath: s1.path))")
let u3 = DiskWriter.scanBackupUsage(mediaId: mid, identityKey: ikey, mediaName: "TestUSB",
    total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512, layoutSha: lsha)
print("SU3=\(ar.err.isEmpty)|\(u3.state)|\(u3.paths.count)|\(FileManager.default.fileExists(atPath: ar.path))")
let u4 = DiskWriter.scanBackupUsage(mediaId: mid, identityKey: ikey, mediaName: "TestUSB",
    total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512,
    layoutSha: String(repeating: "e", count: 64))
print("SU4=\(u4.state)")
FileManager.default.createFile(atPath: bdir + "/bad_v6.bak", contents: Data("TRSBAK6\ngarbage".utf8))
let u5 = DiskWriter.scanBackupUsage(mediaId: mid, identityKey: ikey, mediaName: "TestUSB",
    total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512, layoutSha: lsha)
print("SU5=\(u5.state)|\(u5.reason.contains("人工核对"))")
try? FileManager.default.removeItem(atPath: bdir + "/bad_v6.bak")
let legacyData = Data(repeating: 0x11, count: 512)
let legacyHeader = "{\"format\":\"trs-bak-5\",\"media_id\":\"legacy-x\",\"media_name\":\"Legacy\",\"id_source\":\"uuid\",\"created\":\"2026-01-01T00:00:00\",\"created_epoch\":100,\"sha256\":\"\(DiskWriter.sha256Hex(legacyData))\",\"bps\":512,\"data_len\":512,\"total_bytes\":65536,\"lba\":126,\"in_sector\":0,\"sector_offset\":64512,\"device\":\"/dev/disk9\",\"layout_sha256\":\"\(lsha)\",\"post_sha256\":\"\(post)\",\"payload_sha256\":\"\(pay)\"}"
var legacyRaw = Data("TRSBAK5\n".utf8)
legacyRaw.append(Data(legacyHeader.utf8)); legacyRaw.append(0x0A); legacyRaw.append(legacyData)
let oldBak = bdir + "/old.bak"
try? legacyRaw.write(to: URL(fileURLWithPath: oldBak))
let uold = DiskWriter.scanBackupUsage(mediaId: mid, identityKey: ikey, mediaName: "TestUSB",
    total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512, layoutSha: lsha)
print("SUOLD=\(uold.state)|\(uold.legacyFiles.count)|\(FileManager.default.fileExists(atPath: oldBak))")
try? FileManager.default.removeItem(atPath: oldBak)
var mismatchRaw = legacyRaw
mismatchRaw.replaceSubrange(0..<7, with: Data("TRSBAK4".utf8))
let onlyMagicRaw = Data("TRSBAK5\n".utf8)
let bareRaw = Data(repeating: 0, count: 512)
var truncRaw = Data([0x58])
if let raw2 = try? Data(contentsOf: URL(fileURLWithPath: s2.path)) {
    truncRaw.append(Data(raw2.dropFirst()))
    truncRaw = Data(truncRaw.prefix(1024))
}
print("LEG=\(DiskWriter.isLegacyOrBareBackup(legacyRaw))|\(!DiskWriter.isLegacyOrBareBackup(mismatchRaw))|\(!DiskWriter.isLegacyOrBareBackup(onlyMagicRaw))|\(!DiskWriter.isLegacyOrBareBackup(truncRaw))|\(DiskWriter.isLegacyOrBareBackup(bareRaw))")
let lhObj = try? JSONSerialization.jsonObject(with: Data(legacyHeader.utf8))
if let lh = lhObj as? [String: Any] {
    var miss = lh
    for k in ["id_source", "created", "created_epoch", "device",
              "layout_sha256", "post_sha256", "payload_sha256"] { miss.removeValue(forKey: k) }
    var badGeo = lh; badGeo["total_bytes"] = 10
    var conflict = lh
    conflict["identity_key"] = String(repeating: "1", count: 32)
    conflict["header_sha256"] = String(repeating: "2", count: 64)
    var extreme = lh; extreme["in_sector"] = Int.max
    var badDigest = lh; badDigest["sha256"] = String(repeating: "0", count: 64)
    func makeLegacy(_ h: [String: Any], magic: String = "TRSBAK5\n", data: Data = legacyData) -> Data {
        let hb = (try? JSONSerialization.data(withJSONObject: h, options: [.sortedKeys])) ?? Data()
        var out = Data(magic.utf8); out.append(hb); out.append(0x0A); out.append(data); return out
    }
    print("LEGINV=\(!DiskWriter.isLegacyOrBareBackup(makeLegacy(miss)))|\(!DiskWriter.isLegacyOrBareBackup(makeLegacy(badGeo)))|\(!DiskWriter.isLegacyOrBareBackup(makeLegacy(conflict)))|\(!DiskWriter.isLegacyOrBareBackup(makeLegacy(extreme)))|\(!DiskWriter.isLegacyOrBareBackup(makeLegacy(badDigest)))")
}
let badLegacyBak = bdir + "/bad_legacy.bak"
try? mismatchRaw.write(to: URL(fileURLWithPath: badLegacyBak))
let ubadleg = DiskWriter.scanBackupUsage(mediaId: mid, identityKey: ikey, mediaName: "TestUSB",
    total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512, layoutSha: lsha)
print("SULEGBAD=\(ubadleg.state)|\(ubadleg.legacyFiles.count)|\(ubadleg.reason.contains("人工核对"))")
try? FileManager.default.removeItem(atPath: badLegacyBak)
let missArch = DiskWriter.archiveBackupOld(bdir + "/no_such_source.bak")
print("ARMISS=\(!missArch.err.isEmpty)|\(!FileManager.default.fileExists(atPath: bdir + "/no_such_source.bak.old"))")
let rr1 = DiskWriter.restoreActiveBackupAfterRollback(prevPath: s1.path,
    archivedPath: ar.path, newPath: s2.path, prevData: s1Data)
print("SR1=\(rr1.ok)|\(FileManager.default.fileExists(atPath: s1.path))|\(!FileManager.default.fileExists(atPath: s2.path))|\(!FileManager.default.fileExists(atPath: ar.path))")
let rcOld = bdir + "/race_old.tmp"
let rcPrev = bdir + "/race_prev.tmp"
let rcNew = bdir + "/race_new.tmp"
let rcA = Data("old-A".utf8)
let rcB = Data("cur-B".utf8)
let rcN = Data("new-N".utf8)
try? rcA.write(to: URL(fileURLWithPath: rcOld))
try? rcB.write(to: URL(fileURLWithPath: rcPrev))
try? rcN.write(to: URL(fileURLWithPath: rcNew))
let rc = DiskWriter.restoreActiveBackupAfterRollback(prevPath: rcPrev, archivedPath: rcOld,
    newPath: rcNew, prevData: rcA)
let rcKept = (try? Data(contentsOf: URL(fileURLWithPath: rcOld))) == rcA
    && (try? Data(contentsOf: URL(fileURLWithPath: rcPrev))) == rcB
    && (try? Data(contentsOf: URL(fileURLWithPath: rcNew))) == rcN
print("SRCONFLICT=\(!rc.ok)|\(rc.note.contains("拒绝覆盖"))|\(rcKept)")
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
chmod(bdir, 0o755); chmod(s1.path, 0o644)
let te = DiskWriter.tightenBackupPermissions()
var stDir = stat(); var stFile = stat()
_ = stat(bdir, &stDir); _ = stat(s1.path, &stFile)
print("TIGHT=\(te.isEmpty)|\((stDir.st_mode & 0o777) == 0o700)|\((stFile.st_mode & 0o777) == 0o600)")
print("SC=\(DiskWriter.stateConfirmed("needs_confirm", "needs_confirm"))|\(DiskWriter.stateConfirmed("needs_confirm", "layout_changed"))|\(DiskWriter.stateConfirmed(nil, "needs_confirm"))")
let failPrev = bdir + "/fail_prev.tmp"
let failOld = bdir + "/fail_old.tmp"
let failNew = bdir + "/fail_new.tmp"
FileManager.default.createFile(atPath: failPrev, contents: Data())
FileManager.default.createFile(atPath: failOld, contents: Data())
FileManager.default.createFile(atPath: failNew, contents: Data())
let fr = DiskWriter.restoreActiveBackupAfterRollback(prevPath: failPrev, archivedPath: failOld, newPath: failNew, prevData: Data())
let failKept = FileManager.default.fileExists(atPath: failPrev)
    && FileManager.default.fileExists(atPath: failOld)
    && FileManager.default.fileExists(atPath: failNew)
print("FR=\(fr.ok)|\(failKept)")
let holdS1 = bdir + "/.hold_s1"
if FileManager.default.fileExists(atPath: s1.path) {
    try? FileManager.default.moveItem(atPath: s1.path, toPath: holdS1)
}
let cleanBdir = (try? FileManager.default.contentsOfDirectory(atPath: bdir)) ?? []
for f in cleanBdir where f.hasSuffix(".bak") {
    try? FileManager.default.removeItem(atPath: bdir + "/" + f)
}
let nnKey = String(repeating: "1", count: 32)
if let nn = DiskWriter.buildBackupBytes(data: [UInt8](repeating: 0x5A, count: 512),
    dev: "/dev/disk9", identityKey: nnKey, mediaId: mid, mediaName: "", idSource: "uuid",
    total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512,
    layoutSha: lsha, postSha: post, payloadSha: pay,
    created: "2026-01-01T00:00:00", createdEpoch: 1767225600) {
    try? nn.write(to: URL(fileURLWithPath: CommandLine.arguments[1] + ".noname.bak"))
    let nb = bdir + "/swift_noname.bak"
    try? nn.write(to: URL(fileURLWithPath: nb))
    let un = DiskWriter.scanBackupUsage(mediaId: mid, identityKey: nnKey, mediaName: "",
        total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512, layoutSha: lsha)
    print("SWIFTNONAME=\(un.state)|\(un.paths.count)")
    try? FileManager.default.removeItem(atPath: nb)
}
if let pyData = try? Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[5])) {
    let pb = bdir + "/py_noname.bak"
    try? pyData.write(to: URL(fileURLWithPath: pb))
    let up = DiskWriter.scanBackupUsage(mediaId: mid, identityKey: nnKey, mediaName: "",
        total: 65536, bps: 512, lba: 126, inSector: 0, sectorOff: 64512, layoutSha: lsha)
    print("PYNONAME=\(up.state)|\(up.paths.count)")
    try? FileManager.default.removeItem(atPath: pb)
}
if FileManager.default.fileExists(atPath: holdS1) {
    try? FileManager.default.moveItem(atPath: holdS1, toPath: s1.path)
    chmod(s1.path, 0o600)
}
try? FileManager.default.removeItem(atPath: failPrev)
try? FileManager.default.removeItem(atPath: failOld)
try? FileManager.default.removeItem(atPath: failNew)
let p1 = ResultParser.parse("{\"ok\":true,\"write_state\":\"成功\",\"verify_state\":\"一致\"}\r__EXIT=1\r")
print("P1=\(p1.markerCount)|\(p1.exitCode ?? -9)|\(p1.json != nil)")
let p2 = ResultParser.parse("{\"ok\":true}\n__EXIT=1\n__EXIT=0\n")
print("P2=\(p2.markerCount)")
let p3 = ResultParser.parse("garbage\n")
print("P3=\(p3.markerCount)|\(p3.json != nil)")
let sj: [String: Any] = ["b": true, "s": "1", "n": 1]
print("STRICT=\(ResultParser.strictBool(sj, "b") ?? false)|\(ResultParser.strictBool(sj, "n") == nil)|\(ResultParser.strictBool(sj, "s") == nil)")
let weirdFiles = ["a|b\tc\rd\"e\\f.bak"]
let enc = DiskWriter.encodeJSON(["legacy_backup_files": weirdFiles, "ok": true])
let encData = enc.data(using: .utf8) ?? Data()
let encObj = (try? JSONSerialization.jsonObject(with: encData)) as? [String: Any]
let encArr = encObj?["legacy_backup_files"] as? [String]
print("JSONENC=\(encArr == weirdFiles)|\((encObj?["ok"] as? Bool) == true)|\(enc.contains("\\t"))")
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
            py_noname_path = os.path.join(td, "py_noname.bak")
            nn_uuid = "11111111-1111-1111-1111-111111111111"
            py_nn_info = make_info(total_bytes=65536, bps=512, name="", uuid=nn_uuid)
            py_nn_info["media_name"] = ""; py_nn_info["model"] = "disk9"
            py_nn_info["media_id"] = usbdisk.media_identity(py_nn_info)
            py_nn_raw = usbdisk.build_backup_bytes(
                bytes([0x5A]) * 512, py_nn_info, 126, 0, 64512, "/dev/disk9",
                "b" * 64, "c" * 64, "d" * 64,
                created="2026-01-01T00:00:00", created_epoch=1767225600)
            with open(py_noname_path, "wb") as f:
                f.write(py_nn_raw)
            run = subprocess.run([exe, disk_path, gpt_path, bad_gpt_path, bdir, py_noname_path],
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
            self.assertIn("ARS=true|true|true|true", out)
            self.assertIn("SU3=true|needs_confirm|1|true", out)
            self.assertIn("JSONENC=true|true|true", out)
            self.assertIn("SU4=layout_changed", out)
            self.assertIn("SU5=uncertain|true", out)
            self.assertIn("SR1=true|true|true|true", out)
            self.assertIn("SU6=uncertain|true", out)
            self.assertIn("SU7=dir_error|true", out)
            self.assertIn("SUOLD=needs_confirm|1|true", out)
            self.assertIn("LEG=true|true|true|true|true", out)
            self.assertIn("LEGINV=true|true|true|true|true", out)
            self.assertIn("SRCONFLICT=true|true|true", out)
            self.assertIn("SWIFTNONAME=needs_confirm|1", out)
            self.assertIn("PYNONAME=needs_confirm|1", out)
            # Python 验证 Swift 产出的无名称+UUID v6 备份可恢复（双向兼容）
            with open(disk_path + ".noname.bak", "rb") as f:
                sh, sd = usbdisk.parse_backup(f.read())
            self.assertEqual(sh["media_name"], "")
            nn_info = make_info(total_bytes=65536, bps=512, name="", uuid=nn_uuid)
            nn_info["media_name"] = ""; nn_info["model"] = "disk8"
            nn_info["media_id"] = usbdisk.media_identity(nn_info)
            sector_off, in_sector, lba = usbdisk._payload_offset(65536, 512)
            self.assertTrue(usbdisk.validate_backup_for_disk(sh, sd, nn_info, lba, in_sector,
                                                             sector_off))
            self.assertEqual(usbdisk._classify_backup_record(nn_info, sh, sd)[0], "same")
            self.assertIn("SULEGBAD=uncertain|0|true", out)
            self.assertIn("ARMISS=true|true", out)
            self.assertIn("TIGHT=true|true|true", out)
            self.assertIn("SC=true|false|false", out)
            self.assertIn("FR=false|true", out)
            self.assertEqual(os.stat(bdir).st_mode & 0o777, 0o700)
            # 非 ASCII 头部完整性/候选标识固定向量与 Python 对齐
            unicode_path = disk_path + ".unicode.bak"
            with open(unicode_path, "rb") as f:
                uh, ud = usbdisk.parse_backup(f.read())
            self.assertEqual(uh["media_name"], "Tesla专用U盘")
            self.assertEqual(ud, bytes([0x5A]) * 512)
            self.assertEqual(uh["header_sha256"],
                             "d9a1db473d58916cee596d969ef9e30888b3e6d5c0d7480da858389e46f12cad")
            self.assertEqual(uh["header_sha256"], usbdisk._header_integrity(uh))
            expected_tok = usbdisk._backup_candidate_token({
                "media_id": "a" * 64, "media_name": "Tesla专用U盘",
                "total_bytes": 65536, "bps": 512, "lba": 126, "in_sector": 0,
                "sector_offset": 64512, "created": "2026-01-01T00:00:00",
                "created_epoch": 1767225600, "device": "/dev/disk9",
                "layout_sha256": "b" * 64, "post_sha256": "c" * 64,
                "payload_sha256": "d" * 64, "sha256": sha(bytes([0x5A] * 512)),
            })
            self.assertEqual(expected_tok,
                             "8eb91c1dcd62ec352c04f23dc6916dd40432d78b844c7b8a750928beec723044")
            self.assertIn("UTOK=" + expected_tok, out)
            self.assertTrue(any(x.startswith("WROTEU=") for x in out))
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
                      "header_sha256", "HeaderIntegrity", "LegacyFiles",
                      "LegacyBackupFiles", "created_epoch",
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
                      "overwriteState", "overwriteLayout", "BackupCandidate",
                      "BackupLayoutSha256",
                      "旧版备份不兼容", "请保留旧件并人工核对", "无法找回历史内容",
                      "确认绑定的备份候选、状态或磁盘布局已发生变化",
                      "确认绑定的备份候选已消失",
                      "已还原并校验原活动备份",
                      "原活动备份在扫描后发生变化", "旧备份归档后内容校验失败",
                      "IsLegacyOrBareBackup", "LegacyBackupValid", "LegacyHeaderValid",
                      "MediaNameMatches", "NormMediaName",
                      "LegacyGeometryValid", "ContainsAscii", "VerifyRestoredPrev",
                      "还原原活动备份复核失败", "拒绝覆盖",
                      "File.Move(path, cand)", "catch (IOException) when (File.Exists(cand))",
                      "归档旧原始备份失败，且无法确认原备份仍在",
                      "已保留本次可用新备份",
                      "LayoutTargetMetaOverlap"):
            self.assertIn(token, src, token)
        self.assertNotIn("legacyV5", src)
        self.assertNotIn("legacyv5", src.lower())
        for removed in ("TryResolvePrevRecord",
                        "AllowedPostStates", "ConfirmBackup", "ClassifySectorKind",
                        "TryParseLegacyV5Backup", "TryMigrateLegacyV5", "LegacySame",
                        "LegacyV5", "migrateLegacy",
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
        # 非 ASCII 头部/候选完整性必须按 UTF-8 字节数（不是字符数）计算
        for fn in ("private static string HeaderIntegrity(", "private static string BackupCandidateToken("):
            j = src.index(fn)
            body = src[j:src.index("\n    }", j)]
            self.assertIn("Encoding.UTF8.GetByteCount(v)", body, fn)
            self.assertNotIn("v.Length", body, fn)
        # 写入顺序（限定在 Write 函数内）：按盘扫描占用 -> 保存新备份 -> 最终复检 -> 归档旧件 -> 写盘
        i_write_fn = src.index("public static OpResult Write(")
        i_restore_fn = src.index("public static OpResult Restore(")
        i_usage = src.index("var bstate = CheckBackupUsage(bdir", i_write_fn)
        i_save = src.index("bname = SaveBackupVerified(backupBytes", i_usage)
        i_pre = src.index("// 写入前再次核对句柄身份、布局与目标块未被外部修改（此时尚未归档旧件）", i_save)
        i_prev = src.index("prevBackupBytes = candidates[0].m.Raw", i_pre)
        i_arch = src.index("string aerr = ArchiveBackupOld(existingPath", i_prev)
        i_write = src.index("buf = (byte[])expectedPost.Clone()", i_arch)
        self.assertLess(i_usage, i_save)
        self.assertLess(i_save, i_pre)
        self.assertLess(i_pre, i_prev)
        self.assertLess(i_prev, i_arch)
        self.assertLess(i_arch, i_write)
        self.assertLess(i_write, i_restore_fn)
        # 覆盖确认绑定候选/状态/实测布局；候选消失停止
        self.assertIn("StateConfirmed(overwriteState, bstate)", src)
        self.assertIn("string.Equals(overwriteLayout, layoutSha", src)
        self.assertIn("确认绑定的备份候选已消失", src)
        self.assertIn("BackupCandidateToken", src)
        # 回退成功/未知都经 FinalizeRollbackState 结构化处理活动备份
        self.assertGreaterEqual(src.count("FinalizeRollbackState(rb0"), 3)
        self.assertIn("FinalizeRollbackState(rb0.code, rb0.msg", src)
        self.assertNotIn("StartsWith(\"成功\"", src)
        # 恢复（限定 Restore 内）：先完整扫描唯一 v6 候选，旧文件仅列路径；再做布局/摘要校验
        i_scan = src.index("var scan = ScanBackups(bdir, hi, di2.Model)", i_restore_fn)
        i_legacy = src.index("if (scan.LegacyFiles.Count > 0)", i_scan)
        i_vbd = src.index("ValidateBackupForDisk(best", i_legacy)
        i_lay = src.index("AnalyzeHandleLayout(h, bs, hi.Len, out _", i_vbd)
        self.assertLess(i_scan, i_legacy)
        self.assertLess(i_legacy, i_vbd)
        self.assertLess(i_vbd, i_lay)
        # 活动备份还原顺序：先无覆盖原子移动恢复旧件，再复核内容，确认完整后才删除新备份
        i_restore = src.index("private static (bool ok, string note) RestoreActiveBackupAfterRollback(")
        i_move_old = src.index("File.Move(archivedPath, prevPath)", i_restore)
        i_verify1 = src.index("VerifyRestoredPrev(prevPath, prevBytes, out string why1)", i_move_old)
        i_verify2 = src.index("VerifyRestoredPrev(prevPath, prevBytes, out string why2)", i_verify1)
        i_del_new = src.index("string rem = DeleteBackupFile(newPath)", i_verify2)
        self.assertLess(i_move_old, i_verify1)
        self.assertLess(i_verify1, i_verify2)
        self.assertLess(i_verify2, i_del_new)
        self.assertNotIn("File.Move(prevPath, archivedPath)", src)
        self.assertIn("无法自动确定备份", src)
        self.assertNotIn("catch { return Array.Empty<string>(); }", src)
        with open(os.path.join(ROOT, "win", "PageHome.cs"), encoding="utf-8") as f:
            page = f.read()
        for token in ("CheckExistingBackup", "NeedsOverwriteConfirmation",
                      "overwriteCandidate", "overwriteState", "overwriteLayout",
                      "confirmCount", "BackupCandidate", "BackupLayoutSha256",
                      "LayoutChanged", "确认后备份候选、状态或磁盘布局已发生变化",
                      "操作未完成", "盘面可能已变更", "写入={r.WriteState}；验证={r.VerifyState}；回退={r.RollbackState}",
                      "该盘已有原始备份", "本次操作前状态",
                      ".old（不参与自动恢复；若前次尚未恢复",
                      "当前版本（v6）原始扇区备份", "旧版 v2/v3/v4/v5"):
            self.assertIn(token, page, token)
        self.assertNotIn("LegacyV5", page)
        self.assertNotIn("overwriteBackup: true", page)
        for removed in ("confirmed v4", "记录链", "快照", "断链"):
            self.assertNotIn(removed, page, removed)


if __name__ == "__main__":
    unittest.main()
