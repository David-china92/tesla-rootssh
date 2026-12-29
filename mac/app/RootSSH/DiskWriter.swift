import Foundation
import CryptoKit
import Darwin

// MARK: - 原生写盘（不经 python 子进程）
//
// 为什么必须在 App 二进制里做：
// TCC 的授权归属是「真正发起 open() 的那个进程」。日志实测显示，经 python 子进程
// 写 /dev/rdiskN 时 tccd 记录的 responsible_path 是 python3.13 而不是 RootSSH.app，
// 于是用户在「完全磁盘访问」里给 RootSSH.app 勾选再多也不生效——那条路径压根不在
// RootSSH.app 的授权名下。把 open/write 搬进本进程后归属即 RootSSH.app，
// 用户已有的 FDA 授权直接生效。
//
// 落点算法与 usbdisk.py 的 _payload_offset 一致：
//   off = (total / 512 - 2) * 512;  sectorOff = off / bps * bps
// 即「总 512B 扇区数 - 2」，再按设备真实扇区大小对齐（4Kn 盘同样正确）。
//
// 备份格式与 usbdisk.py / UsbDisk.cs 对齐（TRSBAK2 头 + JSON 头 + 整块原扇区），
// 带稳定介质标识、容量、块长、位置、时间、布局/写后/载荷校验值；只有持久化并校验
// 通过才改原盘。不保证保留盘上原有文件：无法证明目标扇区空闲时默认拒绝，仅明确
// 确认专用盘才继续。写盘/验证/回退前核对原设备身份与几何，回退无法确认时禁止回写。

enum DiskWriter {

    static let sig = Array("Intel Raid ISM Cfg Sig. ".utf8)
    static let backupMagic = "TRSBAK2\n"
    static let backupFormat = "trs-bak-2"

    // DKIOCGETBLOCKSIZE  = _IOR('d', 24, uint32_t)
    // DKIOCGETBLOCKCOUNT = _IOR('d', 25, uint64_t)
    static let IOC_BLOCKSIZE: UInt = 0x4004_6418
    static let IOC_BLOCKCOUNT: UInt = 0x4008_6419

    /// 构造 512 字节载荷扇区（与 usbdisk.build_payload_sector 等价）
    static func buildPayload(_ cmd: String) -> [UInt8]? {
        var b = sig
        b.append(0x0A)
        b.append(contentsOf: Array("E:REMOVE_CMD=".utf8))
        b.append(contentsOf: Array(cmd.utf8))
        b.append(0x0A)
        guard b.count <= 512 else { return nil }
        b.append(contentsOf: [UInt8](repeating: 0, count: 512 - b.count))
        return b
    }

    /// 设备总字节数与逻辑扇区大小，走 ioctl 而非 WMI/diskutil 猜测
    static func geometry(_ dev: String) -> (total: Int, bps: Int)? {
        let fd = open(dev, O_RDONLY)
        guard fd >= 0 else { return nil }
        defer { close(fd) }

        var bps: UInt32 = 0
        guard ioctl(fd, IOC_BLOCKSIZE, &bps) == 0, bps > 0 else { return nil }
        var count: UInt64 = 0
        guard ioctl(fd, IOC_BLOCKCOUNT, &count) == 0, count > 0 else { return nil }
        return (Int(count) * Int(bps), Int(bps))
    }

    /// 载荷落点（扇区字节偏移、扇区内偏移、LBA）
    static func payloadOffset(total: Int, bps: Int) -> (off: Int, inSector: Int, lba: Int) {
        let o = (total / 512 - 2) * 512
        let sectorOff = o / bps * bps
        return (sectorOff, o - sectorOff, sectorOff / bps)
    }

    /// 两条设备路径都试。raw(/dev/rdiskN) 与 buffered(/dev/diskN) 是独立的打开路径，
    /// 某些 USB 桥接芯片 / 虚拟盘只允许其中一条可写。
    struct Opened { var fd: Int32?; var path: String; var errs: [String] }

    static func openRW(_ dev: String) -> Opened {
        let base = dev.replacingOccurrences(of: "/dev/rdisk", with: "/dev/disk")
        let raw = dev.hasPrefix("/dev/rdisk") ? dev
                  : dev.replacingOccurrences(of: "/dev/disk", with: "/dev/rdisk")
        var errs: [String] = []
        for p in (raw == base ? [base] : [raw, base]) {
            let fd = open(p, O_RDWR)
            if fd >= 0 { return Opened(fd: fd, path: p, errs: errs) }
            errs.append("\(p) -> \(String(cString: strerror(errno)))(\(errno))")
        }
        return Opened(fd: nil, path: "", errs: errs)
    }

    static func plistBool(_ pl: [String: Any], _ k: String) -> Bool? {
        if let b = pl[k] as? Bool { return b }
        if let n = pl[k] as? NSNumber { return n.boolValue }
        return nil
    }

    static func diskutilPlist(_ dev: String) -> [String: Any]? {
        let base = dev.replacingOccurrences(of: "/dev/rdisk", with: "/dev/disk")
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/sbin/diskutil")
        p.arguments = ["info", "-plist", base]
        let pipe = Pipe(); p.standardOutput = pipe; p.standardError = pipe
        do { try p.run() } catch { return nil }
        p.waitUntilExit()
        let d = pipe.fileHandleForReading.readDataToEndOfFile()
        guard let obj = try? PropertyListSerialization.propertyList(from: d, options: [], format: nil),
              let dict = obj as? [String: Any] else { return nil }
        return dict
    }

    /// 写入目标复核：整盘设备名、拒绝内置/系统盘、分区设备、只读/未知目标、异常介质
    static func validateTarget(_ dev: String, total: Int, bps: Int) -> String {
        if dev.range(of: "^/dev/(r?disk[0-9]+)$", options: .regularExpression) == nil {
            return "只支持整盘设备名（/dev/rdiskN 或 /dev/diskN），拒绝分区/非法设备名：\(dev)"
        }
        guard let pl = diskutilPlist(dev) else {
            return "无法读取设备信息（diskutil info 失败）：\(dev)"
        }
        if plistBool(pl, "Internal") == true || plistBool(pl, "OSInternalMedia") == true {
            return "拒绝操作内置/系统盘：\(dev)。请选择外接 U 盘。"
        }
        if let whole = plistBool(pl, "WholeDisk"), !whole {
            return "拒绝操作分区设备：\(dev)。请选择整盘设备（/dev/rdiskN 或 /dev/diskN）。"
        }
        if bps < 512 || bps > 65536 || (bps & (bps - 1)) != 0 {
            return "不支持的介质块长（\(bps) 字节），已拒绝操作：\(dev)"
        }
        if total < 4 * 512 {
            return "磁盘容量过小，无法定位末尾扇区：\(dev)"
        }
        let writable = plistBool(pl, "WritableMedia")
        let readonly = plistBool(pl, "ReadOnlyMedia") ?? false
        if readonly || writable == false {
            return "该盘被系统标记为只读（WritableMedia=\(String(describing: writable))）。"
                + "常见于 SD 卡物理写保护开关打开、或读卡器锁死，换一个 U 盘即可"
        }
        if writable != true {
            return "无法确认该盘可写（diskutil 未返回 WritableMedia=True），已拒绝操作：\(dev)"
        }
        return ""
    }

    /// 稳定介质标识：与 usbdisk.media_identity 完全同一套 canonical 字符串
    static func mediaIdentity(_ dev: String) -> (id: String, name: String, uuid: String, source: String)? {
        guard let pl = diskutilPlist(dev) else { return nil }
        var name = ""
        if let v = pl["MediaName"] as? String,
           !v.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            name = v.trimmingCharacters(in: .whitespacesAndNewlines)
        } else if let v = pl["IORegistryEntryName"] as? String {
            name = v.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        var uuid = ""
        for k in ["DiskUUID", "VolumeUUID", "MediaUUID"] {
            if let v = pl[k] as? String {
                let t = v.trimmingCharacters(in: .whitespacesAndNewlines)
                if !t.isEmpty { uuid = t; break }
            }
        }
        let total = (pl["TotalSize"] as? NSNumber)?.int64Value
            ?? (pl["Size"] as? NSNumber)?.int64Value ?? 0
        let bps = (pl["DeviceBlockSize"] as? NSNumber)?.int64Value ?? 512
        if total <= 0 || bps <= 0 || (uuid.isEmpty && name.isEmpty) { return nil }
        let canon = "mac|uuid=\(uuid)|name=\(name)|total=\(total)|bps=\(bps)"
        let id = sha256Hex(Data(canon.utf8))
        return (id, name, uuid, uuid.isEmpty ? "attributes" : "uuid")
    }

    /// 本 App 的签名身份。ad-hoc 签名的 TCC 授权按 CDHash 校验，
    /// 每次重新构建 CDHash 都会变，旧授权就匹配不上了——这是
    /// 「已在完全磁盘访问里勾选却仍被拒」最常见的原因。
    static func signatureInfo() -> (cdhash: String, adhoc: Bool, id: String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        p.arguments = ["-dv", "--verbose=4", Bundle.main.bundlePath]
        let pipe = Pipe(); p.standardOutput = pipe; p.standardError = pipe
        do { try p.run() } catch { return ("", true, "") }
        p.waitUntilExit()
        let d = pipe.fileHandleForReading.readDataToEndOfFile()
        let s = String(data: d, encoding: .utf8) ?? ""
        var cd = "", adhoc = false, id = ""
        for line in s.split(separator: "\n") {
            if line.hasPrefix("CDHash=") { cd = String(line.dropFirst(7)) }
            if line.contains("Signature=adhoc") { adhoc = true }
            if line.hasPrefix("Identifier=") { id = String(line.dropFirst(11)) }
        }
        return (cd, adhoc, id)
    }

    static func backupDir() -> String {
        let d = NSHomeDirectory() + "/Library/Application Support/TeslaRootSSH/backups"
        try? FileManager.default.createDirectory(atPath: d, withIntermediateDirectories: true)
        return d
    }

    static func stamp() -> String {
        let f = DateFormatter(); f.dateFormat = "yyyyMMdd_HHmmss"
        return f.string(from: Date())
    }

    static func isoStamp() -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd'T'HH:mm:ss"
        return f.string(from: Date())
    }

    static func esc(_ s: String) -> String {
        var o = ""
        for c in s.unicodeScalars {
            switch c {
            case "\"": o += "\\\""
            case "\\": o += "\\\\"
            case "\n": o += "\\n"
            default: o.append(Character(c))
            }
        }
        return o
    }

    static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - 同盘互斥 / 设备身份核对 / 卸载核对

    static func acquireLock(_ mediaId: String) -> (fd: Int32, err: String) {
        let path = backupDir() + "/.lock_\(mediaId).lock"
        let fd = open(path, O_CREAT | O_RDWR, 0o600)
        if fd < 0 {
            return (-1, "无法创建锁文件：\(String(cString: strerror(errno)))(\(errno))")
        }
        if flock(fd, LOCK_EX | LOCK_NB) != 0 {
            close(fd)
            return (-1, "该盘正在被另一个写盘/备份/恢复操作占用，请稍后重试")
        }
        return (fd, "")
    }

    static func releaseLock(_ fd: Int32) {
        if fd >= 0 {
            flock(fd, LOCK_UN)
            close(fd)
        }
    }

    /// 核对设备仍是原设备（介质标识/容量/块长/目标 LBA 一致），返回空串表示一致
    static func confirmDevice(dev: String, expectedId: String, expectedTotal: Int,
                              expectedBps: Int, expectedLba: Int) -> String {
        guard let g = geometry(dev) else { return "无法读取设备几何信息" }
        guard let ident = mediaIdentity(dev) else { return "无法读取介质标识" }
        if ident.id != expectedId { return "介质标识已变化" }
        if g.total != expectedTotal { return "容量已变化" }
        if g.bps != expectedBps { return "块长已变化" }
        let curLba = payloadOffset(total: g.total, bps: g.bps).lba
        if curLba != expectedLba { return "目标 LBA 已变化" }
        let terr = validateTarget(dev, total: g.total, bps: g.bps)
        if !terr.isEmpty { return terr }
        return ""
    }

    static func mountedVolumes(_ diskname: String) -> [String] {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/sbin/mount")
        let pipe = Pipe(); p.standardOutput = pipe; p.standardError = pipe
        do { try p.run() } catch { return [] }
        p.waitUntilExit()
        let out = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        var vols: [String] = []
        let prefix = "/dev/" + diskname + "s"
        for line in out.split(separator: "\n") {
            let s = String(line)
            if !s.hasPrefix("/dev/") { continue }
            let node = s.split(separator: " ").first.map(String.init) ?? ""
            if node.hasPrefix(prefix) { vols.append(node) }
        }
        return vols
    }

    /// 卸载整盘所有卷并核对命令退出码与关联卷挂载状态；失败返回原因，成功返回空串
    static func unmountAndCheck(_ dev: String) -> String {
        let base = dev.replacingOccurrences(of: "/dev/rdisk", with: "/dev/disk")
        let diskname = base.replacingOccurrences(of: "/dev/", with: "")
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/sbin/diskutil")
        p.arguments = ["unmountDisk", "force", base]
        let pipe = Pipe(); p.standardOutput = pipe; p.standardError = pipe
        do { try p.run() } catch { return "调用 diskutil 失败" }
        p.waitUntilExit()
        let out = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let after = mountedVolumes(diskname)
        if p.terminationStatus != 0 || !after.isEmpty {
            return "卸载卷失败（rc=\(p.terminationStatus)，仍有卷挂载："
                + (after.isEmpty ? "无" : after.joined(separator: ", "))
                + "；\(out.prefix(200))）"
        }
        return ""
    }

    // MARK: - 布局指纹 / 空闲判定（与 usbdisk.py 对齐）

    static func le32(_ b: [UInt8], _ o: Int) -> Int {
        return Int(UInt32(b[o]) | (UInt32(b[o + 1]) << 8)
                   | (UInt32(b[o + 2]) << 16) | (UInt32(b[o + 3]) << 24))
    }

    static func le64(_ b: [UInt8], _ o: Int) -> Int {
        var v: UInt64 = 0
        for i in 0..<8 { v |= UInt64(b[o + i]) << UInt64(8 * i) }
        return Int(truncatingIfNeeded: v)
    }

    static func isZero(_ b: [UInt8], _ start: Int, _ len: Int) -> Bool {
        if start < 0 || start + len > b.count { return false }
        for i in start..<(start + len) where b[i] != 0 { return false }
        return true
    }

    static func mbrEntries(_ block0: [UInt8]) -> [(Int, Int, Int)] {
        var entries: [(Int, Int, Int)] = []
        for i in 0..<4 {
            let off = 446 + i * 16
            if off + 16 > block0.count { break }
            let ptype = Int(block0[off + 4])
            let start = le32(block0, off + 8)
            let count = le32(block0, off + 12)
            if ptype != 0 && count > 0 { entries.append((ptype, start, count)) }
        }
        return entries
    }

    static func layoutFingerprintFromBlocks(block0: [UInt8], readBlock: (Int) -> [UInt8]?,
                                            totalBytes: Int, bps: Int) -> String? {
        guard block0.count == bps else { return nil }
        var blocks: [[UInt8]] = [block0]
        let entries = mbrEntries(block0)
        if entries.contains(where: { $0.0 == 0xEE }) {
            let totalBlocks = totalBytes / bps
            guard let hdr = readBlock(1), hdr.count == bps,
                  String(bytes: hdr[0..<8], encoding: .ascii) == "EFI PART" else { return nil }
            let partLba = le64(hdr, 72)
            let num = le32(hdr, 80)
            let esz = le32(hdr, 84)
            if esz < 128 || num == 0 || num > 4096 { return nil }
            let entBlocks = (num * esz + bps - 1) / bps
            if partLba < 2 || partLba + entBlocks > totalBlocks { return nil }
            if totalBlocks - 1 - entBlocks < 0 { return nil }
            blocks.append(hdr)
            for k in 0..<entBlocks {
                guard let blk = readBlock(partLba + k), blk.count == bps else { return nil }
                blocks.append(blk)
            }
            guard let bakHdr = readBlock(totalBlocks - 1), bakHdr.count == bps else { return nil }
            blocks.append(bakHdr)
            for k in 0..<entBlocks {
                guard let blk = readBlock(totalBlocks - 1 - entBlocks + k), blk.count == bps else { return nil }
                blocks.append(blk)
            }
        }
        var hasher = SHA256()
        for b in blocks { hasher.update(data: Data(b)) }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    static func openDiskRead(_ dev: String) -> Int32 {
        let base = dev.replacingOccurrences(of: "/dev/rdisk", with: "/dev/disk")
        let raw = dev.hasPrefix("/dev/rdisk") ? dev
                  : dev.replacingOccurrences(of: "/dev/disk", with: "/dev/rdisk")
        for p in (raw == base ? [base] : [raw, base]) {
            let fd = open(p, O_RDONLY)
            if fd >= 0 { return fd }
        }
        return -1
    }

    static func layoutFingerprint(dev: String, total: Int, bps: Int) -> String? {
        let fd = openDiskRead(dev)
        if fd < 0 { return nil }
        defer { close(fd) }
        func readBlock(_ n: Int) -> [UInt8]? {
            var buf = [UInt8](repeating: 0, count: bps)
            let got = pread(fd, &buf, bps, off_t(n) * off_t(bps))
            return got == bps ? buf : nil
        }
        guard let block0 = readBlock(0) else { return nil }
        return layoutFingerprintFromBlocks(block0: block0, readBlock: readBlock,
                                           totalBytes: total, bps: bps)
    }

    static func targetRegionStatus(block0: [UInt8], readBlock: (Int) -> [UInt8],
                                   totalBytes: Int, bps: Int,
                                   targetOff: Int, targetLen: Int) -> (Bool, String) {
        if block0.isEmpty || block0.count != bps { return (false, "读不到首块") }
        let totalBlocks = bps > 0 ? totalBytes / bps : 0
        let total512 = totalBytes / 512
        let tStart = targetOff, tEnd = targetOff + targetLen
        func overlap(_ a: Int, _ b: Int) -> Bool { a < tEnd && tStart < b }
        if block0.count < 512 || block0[510] != 0x55 || block0[511] != 0xAA {
            if isZero(block0, 0, block0.count) {
                return (false, "首块全零且无有效分区表（布局未知），无法证明目标扇区空闲")
            }
            return (false, "首块无有效分区表但含数据（可能是无分区文件系统），无法证明目标扇区空闲")
        }
        let entries = mbrEntries(block0)
        if entries.isEmpty {
            return (false, "首块无有效分区表项（空/无效 MBR，布局未知），无法证明目标扇区空闲")
        }
        for (ptype, start, count) in entries {
            if start == 0 || (ptype != 0xEE && start + count > total512 + 1) {
                return (false, "MBR 分区表项参数无效（起始扇区 \(start)，扇区数 \(count)），无法证明目标扇区空闲")
            }
        }
        for (ptype, start, count) in entries {
            if ptype == 0xEE {
                let hdr = readBlock(1)
                if hdr.count < 92 || String(bytes: hdr[0..<8], encoding: .ascii) != "EFI PART" {
                    return (false, "检测到 GPT 保护分区但读不到有效 GPT 头，无法证明目标扇区空闲")
                }
                let partLba = le64(hdr, 72)
                let num = le32(hdr, 80)
                let esz = le32(hdr, 84)
                if esz < 128 || num == 0 || num > 4096 {
                    return (false, "GPT 分区表参数异常，无法证明目标扇区空闲")
                }
                let entBlocks = (num * esz + bps - 1) / bps
                if partLba < 2 || partLba + entBlocks > totalBlocks {
                    return (false, "GPT 分区项区域越界，无法证明目标扇区空闲")
                }
                if overlap(partLba * bps, (partLba + entBlocks) * bps) {
                    return (false, "目标扇区落在主 GPT 分区项区域内")
                }
                let bakStart = (totalBlocks - 1 - entBlocks) * bps
                let bakEnd = totalBlocks * bps
                if bakStart < 0 || overlap(bakStart, bakEnd) {
                    return (false, "目标扇区落在备份 GPT 分区表/头区域内")
                }
                var raw: [UInt8] = []
                for k in 0..<entBlocks {
                    let blk = readBlock(partLba + k)
                    if blk.count != bps {
                        return (false, "读 GPT 分区项失败，无法证明目标扇区空闲")
                    }
                    raw.append(contentsOf: blk)
                }
                for i in 0..<num {
                    let eo = i * esz
                    if eo + 48 > raw.count { break }
                    if isZero(raw, eo, 16) { continue }
                    let s = le64(raw, eo + 32)
                    let en = le64(raw, eo + 40)
                    if s <= en && overlap(s * bps, (en + 1) * bps) {
                        return (false, "目标扇区落在 GPT 分区 #\(i + 1) 内")
                    }
                }
            } else {
                for unit in [512, bps] {
                    if overlap(start * unit, (start + count) * unit) {
                        return (false, "目标扇区落在 MBR 分区内（起始扇区 \(start)，扇区数 \(count)）")
                    }
                }
            }
        }
        let targetBlockIdx = targetOff / bps
        let tb = readBlock(targetBlockIdx)
        if tb.count != bps {
            return (false, "读目标扇区失败，无法证明目标扇区空闲")
        }
        if !isZero(tb, 0, bps) {
            return (false, "目标扇区已有数据，无法证明目标扇区空闲")
        }
        return (true, "目标扇区位于所有分区/分区表元数据之外且当前为空")
    }

    static func checkTargetIdle(dev: String, total: Int, bps: Int, sectorOff: Int) -> (idle: Bool, reason: String) {
        let fd = openDiskRead(dev)
        if fd < 0 {
            return (false, "无法只读打开设备检查分区表（\(String(cString: strerror(errno)))(\(errno))）")
        }
        defer { close(fd) }
        func readBlock(_ n: Int) -> [UInt8] {
            var buf = [UInt8](repeating: 0, count: bps)
            let got = pread(fd, &buf, bps, off_t(n) * off_t(bps))
            return got == bps ? buf : []
        }
        let block0 = readBlock(0)
        return targetRegionStatus(block0: block0, readBlock: readBlock,
                                  totalBytes: total, bps: bps,
                                  targetOff: sectorOff, targetLen: bps)
    }

    // MARK: - 备份格式 v2（与 usbdisk.py / UsbDisk.cs 对齐）

    static func classifyKind(_ sectorPayload: [UInt8]) -> String {
        if sectorPayload.starts(with: sig) { return "snapshot" }
        if Data(sectorPayload).range(of: Data("E:REMOVE_CMD=".utf8)) != nil { return "snapshot" }
        return "original"
    }

    static func buildBackupBytes(kind: String, data: [UInt8], dev: String,
                                 mediaId: String, mediaName: String, idSource: String,
                                 total: Int, bps: Int, lba: Int, inSector: Int,
                                 sectorOff: Int, layoutSha: String, postSha: String,
                                 payloadSha: String) -> Data? {
        let header: [String: Any] = [
            "format": backupFormat,
            "kind": kind,
            "media_id": mediaId,
            "media_name": mediaName,
            "id_source": idSource,
            "total_bytes": total,
            "bps": bps,
            "lba": lba,
            "in_sector": inSector,
            "sector_offset": sectorOff,
            "created": isoStamp(),
            "sha256": sha256Hex(Data(data)),
            "data_len": data.count,
            "device": dev,
            "layout_sha256": layoutSha,
            "post_sha256": postSha,
            "payload_sha256": payloadSha
        ]
        guard let hb = try? JSONSerialization.data(withJSONObject: header, options: [.sortedKeys]) else {
            return nil
        }
        var out = Data(backupMagic.utf8)
        out.append(hb)
        out.append(0x0A)
        out.append(contentsOf: data)
        return out
    }

    /// 备份写入磁盘并完整回读校验；独占临时文件、fsync/close 检查、发布禁止覆盖、只清理本次文件。
    /// 失败返回 err（调用方必须中止，不得修改原盘）。
    static func saveBackupVerified(kind: String, data: [UInt8], dev: String,
                                   mediaId: String, mediaName: String, idSource: String,
                                   total: Int, bps: Int, lba: Int, inSector: Int,
                                   sectorOff: Int, layoutSha: String, postSha: String,
                                   payloadSha: String) -> (name: String, err: String) {
        guard let bytes = buildBackupBytes(kind: kind, data: data, dev: dev,
                                           mediaId: mediaId, mediaName: mediaName,
                                           idSource: idSource, total: total, bps: bps,
                                           lba: lba, inSector: inSector, sectorOff: sectorOff,
                                           layoutSha: layoutSha, postSha: postSha,
                                           payloadSha: payloadSha) else {
            return ("", "生成备份内容失败")
        }
        let dir = backupDir()
        let tag = dev.split(separator: "/").last.map(String.init) ?? "disk"
        let base = "\(tag)_LBA\(lba)_\(stamp())"
        var tmp = ""
        var tfd: Int32 = -1
        for attempt in 0..<10000 {
            let cand = dir + "/." + base + ".\(getpid()).\(attempt).tmp"
            let fd = open(cand, O_CREAT | O_EXCL | O_WRONLY, 0o600)
            if fd >= 0 { tfd = fd; tmp = cand; break }
            if errno != EEXIST {
                return ("", "无法创建临时备份文件：\(String(cString: strerror(errno)))(\(errno))")
            }
        }
        if tfd < 0 { return ("", "无法创建不重名的临时备份文件") }
        var createdFinal = ""
        do {
            var off = 0
            try bytes.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
                guard let basePtr = raw.bindMemory(to: UInt8.self).baseAddress else {
                    throw NSError(domain: "DiskWriter", code: 10,
                                  userInfo: [NSLocalizedDescriptionKey: "备份缓冲区为空"])
                }
                while off < bytes.count {
                    let n = write(tfd, basePtr + off, bytes.count - off)
                    if n < 0 {
                        if errno == EINTR { continue }
                        throw NSError(domain: "DiskWriter", code: 11,
                                      userInfo: [NSLocalizedDescriptionKey:
                                        "写临时备份失败：\(String(cString: strerror(errno)))(\(errno))"])
                    }
                    if n == 0 {
                        throw NSError(domain: "DiskWriter", code: 12,
                                      userInfo: [NSLocalizedDescriptionKey: "写临时备份返回 0 字节"])
                    }
                    off += n
                }
            }
            if fsync(tfd) != 0 {
                let e = errno
                throw NSError(domain: "DiskWriter", code: 13,
                              userInfo: [NSLocalizedDescriptionKey:
                                "备份同步失败（fsync：\(String(cString: strerror(e)))(\(e))）"])
            }
            if close(tfd) != 0 {
                let e = errno
                tfd = -1
                throw NSError(domain: "DiskWriter", code: 14,
                              userInfo: [NSLocalizedDescriptionKey:
                                "备份关闭失败（\(String(cString: strerror(e)))(\(e))）"])
            }
            tfd = -1
            let rb = try Data(contentsOf: URL(fileURLWithPath: tmp))
            guard rb == bytes else {
                throw NSError(domain: "DiskWriter", code: 1,
                              userInfo: [NSLocalizedDescriptionKey: "备份文件回读不一致"])
            }
            var finalPath = ""
            for n in 0..<10000 {
                let name = base + (n == 0 ? "" : "_\(n)") + ".bak"
                let cand = dir + "/" + name
                if link(tmp, cand) == 0 { finalPath = cand; break }
                if errno != EEXIST {
                    throw NSError(domain: "DiskWriter", code: 15,
                                  userInfo: [NSLocalizedDescriptionKey:
                                    "发布备份失败：\(String(cString: strerror(errno)))(\(errno))"])
                }
            }
            if finalPath.isEmpty {
                throw NSError(domain: "DiskWriter", code: 16,
                              userInfo: [NSLocalizedDescriptionKey: "无法生成不重名的备份文件名"])
            }
            createdFinal = finalPath
            unlink(tmp)
            tmp = ""
            let rb2 = try Data(contentsOf: URL(fileURLWithPath: finalPath))
            guard rb2 == bytes else {
                throw NSError(domain: "DiskWriter", code: 2,
                              userInfo: [NSLocalizedDescriptionKey: "备份文件落盘后校验不一致"])
            }
            return (finalPath.split(separator: "/").last.map(String.init) ?? finalPath, "")
        } catch {
            if tfd >= 0 { close(tfd) }
            if !tmp.isEmpty { unlink(tmp) }
            if !createdFinal.isEmpty { unlink(createdFinal) }
            return ("", error.localizedDescription)
        }
    }

    /// 回退到原扇区并回读验证；回写前必须核对原设备身份和几何，不能确认时禁止回写并报告未执行。
    static func rollbackBlock(dev: String, path: String, off: Int, bps: Int, orig: [UInt8],
                              expectedId: String, expectedTotal: Int, expectedBps: Int,
                              expectedLba: Int) -> String {
        let pre = confirmDevice(dev: dev, expectedId: expectedId, expectedTotal: expectedTotal,
                                expectedBps: expectedBps, expectedLba: expectedLba)
        if !pre.isEmpty { return "未执行（无法确认原设备身份/几何：\(pre)）" }
        let fd = open(path, O_RDWR)
        if fd < 0 {
            return "失败（打开设备被拒：\(String(cString: strerror(errno)))(\(errno))）"
        }
        let post = confirmDevice(dev: dev, expectedId: expectedId, expectedTotal: expectedTotal,
                                 expectedBps: expectedBps, expectedLba: expectedLba)
        if !post.isEmpty {
            close(fd)
            return "未执行（打开后无法确认原设备身份/几何：\(post)）"
        }
        var errMsg = ""
        let n = pwrite(fd, orig, bps, off_t(off))
        if n != bps {
            errMsg = "写入失败（\(String(cString: strerror(errno)))(\(errno))，\(n)/\(bps) 字节）"
        } else if fsync(fd) != 0 {
            errMsg = "同步失败（fsync：\(String(cString: strerror(errno)))(\(errno))）"
        }
        if close(fd) != 0 && errMsg.isEmpty {
            errMsg = "关闭失败（\(String(cString: strerror(errno)))(\(errno))）"
        }
        if !errMsg.isEmpty { return "失败（\(errMsg)）" }
        let rfd = open(path, O_RDONLY)
        if rfd < 0 {
            return "失败（写入后重新打开校验被拒：\(String(cString: strerror(errno)))(\(errno))）"
        }
        var back = [UInt8](repeating: 0, count: bps)
        let rn = pread(rfd, &back, bps, off_t(off))
        let rerr = errno
        close(rfd)
        if rn != bps { return "失败（回读短读 \(rn)/\(bps) 字节）" }
        if back != orig {
            if let bad = (0..<bps).first(where: { back[$0] != orig[$0] }) {
                return "失败（回读第 \(bad) 字节不一致）"
            }
            return "失败（回读不一致）"
        }
        _ = rerr
        return "成功（已写回原扇区并回读一致）"
    }

    static func expectError(dev: String, total: Int, bps: Int, lba: Int, inSector: Int,
                            expectId: String?, expectTotal: Int?, expectBps: Int?,
                            expectLba: Int?, expectInSector: Int?) -> String {
        var diffs: [String] = []
        if let eid = expectId {
            guard let ident = mediaIdentity(dev) else { return "无法读取介质标识" }
            if ident.id != eid { diffs.append("介质标识") }
        }
        if let et = expectTotal, et != total { diffs.append("容量") }
        if let eb = expectBps, eb != bps { diffs.append("块长") }
        if let el = expectLba, el != lba { diffs.append("目标 LBA") }
        if let ei = expectInSector, ei != inSector { diffs.append("块内偏移") }
        if diffs.isEmpty { return "" }
        return "设备身份/几何与确认时不一致（\(diffs.joined(separator: "、")) 已变化：\(dev)），已取消操作（未修改原盘）。"
    }

    /// 写末扇区：目标复核 → 空闲判定 → 同盘锁 → 布局指纹 → 卸载核对 → 身份核对 →
    /// 备份并校验 → 读整块 → 改尾部 512B → 写整块并检查 fsync/close →
    /// 关句柄重开整块回读校验；分开报告写入/验证/回退状态。
    /// 返回一行 JSON（供 osascript 回传给 GUI 解析）
    static func runJSON(dev: String, cmd: String, allowDedicated: Bool,
                        expectId: String? = nil, expectTotal: Int? = nil,
                        expectBps: Int? = nil, expectLba: Int? = nil,
                        expectInSector: Int? = nil) -> String {
        var ok = false, msg = "", lba = 0, backup = "", used = ""
        var kind = "", writeState = "未执行", verifyState = "未执行", rollbackState = "不需要"
        var idle = false, idleReason = ""
        var identityMismatch = false, inSectorV = 0, bpsV = 0

        func done() -> String {
            return "{\"ok\": \(ok), \"msg\": \"\(esc(msg))\", \"lba\": \(lba), "
                 + "\"in_sector\": \(inSectorV), \"bps\": \(bpsV), "
                 + "\"backup\": \"\(esc(backup))\", \"path\": \"\(esc(used))\", "
                 + "\"kind\": \"\(esc(kind))\", \"write_state\": \"\(esc(writeState))\", "
                 + "\"verify_state\": \"\(esc(verifyState))\", \"rollback_state\": \"\(esc(rollbackState))\", "
                 + "\"identity_mismatch\": \(identityMismatch), "
                 + "\"idle\": \(idle), \"idle_reason\": \"\(esc(idleReason))\", "
                 + "\"euid\": \(geteuid()), \"exe\": \"\(esc(Bundle.main.executablePath ?? ""))\"}"
        }

        guard let payload = buildPayload(cmd) else {
            msg = "命令过长：载荷超过 512 字节"; return done()
        }
        if dev.range(of: "^/dev/(r?disk[0-9]+)$", options: .regularExpression) == nil {
            msg = "只支持整盘设备名（/dev/rdiskN 或 /dev/diskN），拒绝分区/非法设备名：\(dev)"
            return done()
        }
        guard let g = geometry(dev) else {
            msg = "读不到设备几何信息（\(dev)）"; return done()
        }
        let (off, inSector, lbaV) = payloadOffset(total: g.total, bps: g.bps)
        lba = lbaV; inSectorV = inSector; bpsV = g.bps

        let terr = validateTarget(dev, total: g.total, bps: g.bps)
        if !terr.isEmpty { msg = terr; return done() }

        let eerr = expectError(dev: dev, total: g.total, bps: g.bps, lba: lba,
                               inSector: inSector, expectId: expectId,
                               expectTotal: expectTotal, expectBps: expectBps,
                               expectLba: expectLba, expectInSector: expectInSector)
        if !eerr.isEmpty { identityMismatch = true; msg = eerr; return done() }

        guard let ident = mediaIdentity(dev) else {
            msg = "无法确定介质标识（diskutil 缺少型号/UUID/容量），已中止写入（未修改原盘）"
            return done()
        }

        let (lockFd, lockErr) = acquireLock(ident.id)
        if !lockErr.isEmpty { msg = lockErr; return done() }
        defer { releaseLock(lockFd) }

        let idleRes = checkTargetIdle(dev: dev, total: g.total, bps: g.bps, sectorOff: off)
        idle = idleRes.idle
        idleReason = idleRes.reason
        if !idle && !allowDedicated {
            msg = "无法证明目标扇区空闲：\(idleRes.reason)。继续可能覆盖文件内容或分区元数据，"
                + "已拒绝写入（未修改原盘）。请改用专用空盘，或在确认这是已备份的专用盘后明确确认。"
            return done()
        }

        guard let layoutSha = layoutFingerprint(dev: dev, total: g.total, bps: g.bps) else {
            msg = "无法读取磁盘分区布局，已中止写入（未修改原盘）；写入=未执行；验证=未执行；回退=不需要"
            return done()
        }

        let umErr = unmountAndCheck(dev)
        if !umErr.isEmpty {
            msg = umErr + "。已停止写入（未修改原盘）"
            return done()
        }

        let op = openRW(dev)
        guard let fd = op.fd else {
            msg = "两条写盘路径都被拒绝：" + op.errs.joined(separator: "；")
            if geteuid() == 0 {
                msg += "｜已是 root 仍被拒，说明 TCC 未覆盖本进程，请在「完全磁盘访问」"
                     + "勾选 RootSSH.app 后彻底退出重开"
            }
            return done()
        }
        let path = op.path
        used = path

        // 打开后再次核对原设备身份与几何（防确认后换盘/编号复用）
        let postOpenErr = confirmDevice(dev: dev, expectedId: ident.id, expectedTotal: g.total,
                                        expectedBps: g.bps, expectedLba: lba)
        if !postOpenErr.isEmpty {
            close(fd)
            identityMismatch = true
            msg = "设备身份/几何与确认时不一致（打开后核对：\(postOpenErr)），已取消操作（未修改原盘）"
            return done()
        }

        // 读原扇区（整块）
        var orig = [UInt8](repeating: 0, count: g.bps)
        let n1 = pread(fd, &orig, g.bps, off_t(off))
        if n1 != g.bps {
            close(fd)
            msg = "读原扇区失败（\(path)，读到 \(n1)/\(g.bps) 字节），未写入；"
                + "写入=未执行；验证=未执行；回退=不需要"
            return done()
        }

        // 计算预期写后状态与载荷校验值，备份持久化并校验通过后才允许修改原盘
        let payloadRegion = Array(orig[inSector..<(inSector + 512)])
        kind = classifyKind(payloadRegion)
        var expectedPost = orig
        for i in 0..<512 { expectedPost[inSector + i] = payload[i] }
        let postSha = sha256Hex(Data(expectedPost))
        let payloadSha = sha256Hex(Data(payload))
        let saved = saveBackupVerified(kind: kind, data: orig, dev: dev,
                                       mediaId: ident.id, mediaName: ident.name,
                                       idSource: ident.source, total: g.total, bps: g.bps,
                                       lba: lba, inSector: inSector, sectorOff: off,
                                       layoutSha: layoutSha, postSha: postSha,
                                       payloadSha: payloadSha)
        if !saved.err.isEmpty {
            close(fd)
            msg = "备份原扇区失败，已中止写入（未修改原盘）：\(saved.err)；"
                + "写入=未执行；验证=未执行；回退=不需要"
            return done()
        }
        backup = saved.name

        // 改尾部 512 字节后整块写回
        var buf = orig
        for i in 0..<512 { buf[inSector + i] = payload[i] }
        let n2 = pwrite(fd, buf, g.bps, off_t(off))
        let werr = errno
        if n2 != g.bps {
            close(fd)
            writeState = "失败（\(String(cString: strerror(werr)))(\(werr))，写入 \(n2)/\(g.bps) 字节）"
            rollbackState = rollbackBlock(dev: dev, path: path, off: off, bps: g.bps,
                                          orig: orig, expectedId: ident.id,
                                          expectedTotal: g.total, expectedBps: g.bps,
                                          expectedLba: lba)
            msg = "写入失败：写入=\(writeState)；验证=未执行；回退=\(rollbackState)"
            return done()
        }
        if fsync(fd) != 0 {
            let e = errno
            close(fd)
            writeState = "失败（同步 fsync：\(String(cString: strerror(e)))(\(e))）"
            rollbackState = rollbackBlock(dev: dev, path: path, off: off, bps: g.bps,
                                          orig: orig, expectedId: ident.id,
                                          expectedTotal: g.total, expectedBps: g.bps,
                                          expectedLba: lba)
            msg = "写入同步失败：写入=\(writeState)；验证=未执行；回退=\(rollbackState)"
            return done()
        }
        if close(fd) != 0 {
            let e = errno
            writeState = "失败（关闭句柄：\(String(cString: strerror(e)))(\(e))）"
            rollbackState = rollbackBlock(dev: dev, path: path, off: off, bps: g.bps,
                                          orig: orig, expectedId: ident.id,
                                          expectedTotal: g.total, expectedBps: g.bps,
                                          expectedLba: lba)
            msg = "写入关闭失败：写入=\(writeState)；验证=未执行；回退=\(rollbackState)"
            return done()
        }
        writeState = "成功"

        // 关句柄重新打开再读，绕开页缓存；先核对原设备身份/几何，短读立即报验证失败
        var verifyErr = confirmDevice(dev: dev, expectedId: ident.id, expectedTotal: g.total,
                                      expectedBps: g.bps, expectedLba: lba)
        if !verifyErr.isEmpty {
            verifyErr = "设备身份/几何已变化：\(verifyErr)"
        } else {
            let rfd = open(path, O_RDONLY)
            if rfd < 0 {
                verifyErr = "重新打开失败：\(String(cString: strerror(errno)))(\(errno))"
            } else {
                var back = [UInt8](repeating: 0, count: g.bps)
                let n3 = pread(rfd, &back, g.bps, off_t(off))
                let rerr = errno
                let closeErr = close(rfd) != 0 ? errno : 0
                if n3 != g.bps {
                    verifyErr = "短读（只读到 \(n3)/\(g.bps) 字节）"
                } else if let bad = (0..<g.bps).first(where: { back[$0] != buf[$0] }) {
                    verifyErr = "第 \(bad) 字节不一致（读出 0x\(String(format: "%02x", back[bad]))"
                        + "，应为 0x\(String(format: "%02x", buf[bad]))）"
                } else if closeErr != 0 {
                    verifyErr = "关闭回读句柄失败：\(String(cString: strerror(closeErr)))(\(closeErr))"
                }
                _ = rerr
            }
        }
        if !verifyErr.isEmpty {
            verifyState = "失败（\(verifyErr)）"
            rollbackState = rollbackBlock(dev: dev, path: path, off: off, bps: g.bps,
                                          orig: orig, expectedId: ident.id,
                                          expectedTotal: g.total, expectedBps: g.bps,
                                          expectedLba: lba)
            msg = "回读校验失败：写入=\(writeState)；验证=\(verifyState)；回退=\(rollbackState)"
            return done()
        }

        verifyState = "一致（整块 \(g.bps) 字节）"
        rollbackState = "不需要"
        ok = true
        let idleText = idle ? "目标扇区位于所有分区/分区表元数据之外且当前为空"
            : "无法证明目标扇区空闲（\(idleReason)），已按专用盘确认继续"
        let weakText = ident.source == "uuid" ? "" : "介质标识强度=attributes（缺少 UUID，自动恢复将被拒绝）。"
        msg = "已写入 LBA \(lba)（逻辑块内偏移 \(inSector) 字节），回读校验一致"
            + "（写入=\(writeState)；验证=\(verifyState)；回退=\(rollbackState)）。"
            + "目标扇区：\(idleText)。备份类型：\(kind)。\(weakText)"
            + "注意：不保证保留盘上原有文件，请仅使用专用盘。"
        return done()
    }
}
