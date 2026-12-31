import Foundation
import CryptoKit
import CoreFoundation
import Darwin
import IOKit

// MARK: - 原生写盘（不经 python 子进程）
//
// 备份格式 v6（TRSBAK6 / trs-bak-6，仅唯一原始备份，无快照链/状态机；旧版本不兼容仅列出路径）与 usbdisk.py / UsbDisk.cs 对齐：
// 强 UUID 稳定标识、头部完整性、容量、块长、位置、布局/写后/载荷摘要与严格时间。
// 只有持久化并校验通过才改原盘；写盘/校验/回退对实际打开句柄核对身份与几何；
// 无法确认或弱身份时禁止回写并报告“回退未执行”。不保证保留盘上原有文件。

enum DiskWriter {

    static let sig = Array("Intel Raid ISM Cfg Sig. ".utf8)
    static let backupMagic = "TRSBAK6\n"
    static let backupFormat = "trs-bak-6"
    static let lockDir = "/tmp/tesla-rootssh-locks"

    // DKIOCGETBLOCKSIZE  = _IOR('d', 24, uint32_t)
    // DKIOCGETBLOCKCOUNT = _IOR('d', 25, uint64_t)
    static let IOC_BLOCKSIZE: UInt = 0x4004_6418
    static let IOC_BLOCKCOUNT: UInt = 0x4008_6419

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

    static func geometryOfFd(_ fd: Int32) -> (total: Int, bps: Int)? {
        var bps: UInt32 = 0
        guard ioctl(fd, IOC_BLOCKSIZE, &bps) == 0, bps > 0 else { return nil }
        var count: UInt64 = 0
        guard ioctl(fd, IOC_BLOCKCOUNT, &count) == 0, count > 0 else { return nil }
        return (Int(count) * Int(bps), Int(bps))
    }

    struct Geometry { var total: Int; var bps: Int; var source: String }

    /// 设备总字节数与逻辑扇区大小。三条路依次试，并带回「为什么读不到」的诊断文本：
    ///   1) open(/dev/diskN | /dev/rdiskN) + DKIOC ioctl —— 两条节点都试
    ///   2) IOKit：直接读 IOMedia 的 Size/BlockSize 属性，不 open 设备节点
    ///   3) diskutil info -plist（TotalSize / DeviceBlockSize）
    static func geometryDiag(_ dev: String) -> (g: Geometry?, err: String) {
        var errs: [String] = []
        let base = dev.replacingOccurrences(of: "/dev/rdisk", with: "/dev/disk")
        let raw = dev.hasPrefix("/dev/rdisk") ? dev
                  : dev.replacingOccurrences(of: "/dev/disk", with: "/dev/rdisk")
        for p in (raw == base ? [base] : [raw, base]) {
            let fd = open(p, O_RDONLY)
            if fd < 0 {
                errs.append("\(p): open \(String(cString: strerror(errno)))(\(errno))")
                continue
            }
            var bps: UInt32 = 0
            let r1 = ioctl(fd, IOC_BLOCKSIZE, &bps)
            let e1 = errno
            var count: UInt64 = 0
            let r2 = ioctl(fd, IOC_BLOCKCOUNT, &count)
            let e2 = errno
            close(fd)
            if r1 == 0, r2 == 0, bps > 0, count > 0 {
                return (Geometry(total: Int(count) * Int(bps), bps: Int(bps), source: "ioctl"), "")
            }
            errs.append("\(p): DKIOC ioctl r1=\(r1)(bps=\(bps),errno=\(e1) \(String(cString: strerror(e1)))) "
                        + "r2=\(r2)(count=\(count),errno=\(e2) \(String(cString: strerror(e2))))")
        }
        if let g = iokitGeometry(dev) {
            return (Geometry(total: g.total, bps: g.bps, source: "iokit"), errs.joined(separator: "；"))
        }
        errs.append("IOKit: 找不到该盘的 IOMedia 属性（设备节点已不在？）")
        if let g = diskutilGeometry(dev) {
            return (Geometry(total: g.total, bps: g.bps, source: "diskutil"), errs.joined(separator: "；"))
        }
        errs.append("diskutil info: 也读不到 TotalSize")
        return (nil, errs.joined(separator: "；"))
    }

    /// 第一次读不到时，仅对已确认是外接整盘的设备尝试卸载卷后再读一次。
    static func geometryWithUnmount(_ dev: String) -> (g: Geometry?, err: String) {
        var gd = geometryDiag(dev)
        if gd.g == nil,
           dev.range(of: "^/dev/r?disk[0-9]+$", options: .regularExpression) != nil,
           let pl = diskutilPlist(dev),
           plistBool(pl, "WholeDisk") == true,
           plistBool(pl, "Internal") != true,
           plistBool(pl, "OSInternalMedia") != true {
            let base = dev.replacingOccurrences(of: "/dev/rdisk", with: "/dev/disk")
            _ = runDiskutil(["unmountDisk", "force", base])
            gd = geometryDiag(dev)
        }
        return gd
    }

    /// 兼容旧签名（只要 total/bps 的调用方）
    static func geometry(_ dev: String) -> (total: Int, bps: Int)? {
        return geometryDiag(dev).g.map { ($0.total, $0.bps) }
    }

    /// IOKit：/dev/disk4 与 /dev/rdisk4 对应同一个 IOMedia 节点（BSD Name）
    static func iokitGeometry(_ dev: String) -> (total: Int, bps: Int)? {
        var name = (dev as NSString).lastPathComponent
        if name.hasPrefix("r") { name = String(name.dropFirst()) }
        guard name.hasPrefix("disk") else { return nil }
        guard let matching = IOBSDNameMatching(kIOMainPortDefault, 0, name) else { return nil }
        let service = IOServiceGetMatchingService(kIOMainPortDefault, matching)
        guard service != 0 else { return nil }
        defer { IOObjectRelease(service) }
        var size: Int64 = 0
        if let p = IORegistryEntryCreateCFProperty(service, "Size" as CFString, kCFAllocatorDefault, 0) {
            size = (p.takeRetainedValue() as? NSNumber)?.int64Value ?? 0
        }
        var bps = 512
        if let p = IORegistryEntryCreateCFProperty(service, "BlockSize" as CFString, kCFAllocatorDefault, 0) {
            bps = (p.takeRetainedValue() as? NSNumber)?.intValue ?? 512
        }
        guard size > 0, bps > 0 else { return nil }
        return (Int(size), bps)
    }

    static func diskutilGeometry(_ dev: String) -> (total: Int, bps: Int)? {
        guard let pl = diskutilPlist(dev) else { return nil }
        let total = (pl["TotalSize"] as? NSNumber)?.int64Value
            ?? (pl["Size"] as? NSNumber)?.int64Value ?? 0
        let bps = (pl["DeviceBlockSize"] as? NSNumber)?.intValue ?? 512
        guard total > 0, bps > 0 else { return nil }
        return (Int(total), bps)
    }

    /// 读不到几何信息时给人看的排查提示
    static func geometryHint(_ dev: String) -> String {
        if !FileManager.default.fileExists(atPath: dev) {
            return "设备节点 \(dev) 不存在：U 盘可能已拔出或重新枚举（盘号变了）——点「刷新 U 盘」重选后再试。"
        }
        return "设备节点存在但读不到容量：确认选的是整盘 U 盘（/dev/diskN）而不是分区或合成 APFS 容器；"
             + "外接盘拔插一次后点「刷新 U 盘」；仍不行看「完全磁盘访问」有没有给 RootSSH.app 授权。"
    }

    static func geometryErrText(_ dev: String, _ err: String) -> String {
        return "读不到设备几何信息（\(dev)）\n\(err)\n\(geometryHint(dev))"
    }

    static func payloadOffset(total: Int, bps: Int) -> (off: Int, inSector: Int, lba: Int) {
        let o = (total / 512 - 2) * 512
        let sectorOff = o / bps * bps
        return (sectorOff, o - sectorOff, sectorOff / bps)
    }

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
        let d = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { return nil }
        guard let obj = try? PropertyListSerialization.propertyList(from: d, options: [], format: nil),
              let dict = obj as? [String: Any] else { return nil }
        return dict
    }

    static func normUUID(_ u: String?) -> String {
        guard let raw = u else { return "" }
        let t = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if !isValidUUID(t) { return "" }
        return t.replacingOccurrences(of: "-", with: "").lowercased()
    }

    static func diskKey(_ node: String) -> String {
        let t = node.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.range(of: "^/dev/r?disk[0-9]+$", options: .regularExpression) != nil {
            return t.replacingOccurrences(of: "/dev/rdisk", with: "/dev/disk")
        }
        return t
    }

    static func isValidUUID(_ u: String) -> Bool {
        let t = u.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.range(of: "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
                   options: .regularExpression) == nil { return false }
        let digits = t.replacingOccurrences(of: "-", with: "").lowercased()
        if digits.allSatisfy({ $0 == "0" }) || digits.allSatisfy({ $0 == "f" }) { return false }
        return true
    }

    static func externalPhysicalDevices() -> [String]? {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/sbin/diskutil")
        p.arguments = ["list", "external", "physical"]
        let pipe = Pipe(); p.standardOutput = pipe; p.standardError = pipe
        do { try p.run() } catch { return nil }
        let d = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        if p.terminationStatus != 0 { return nil }
        let out = String(data: d, encoding: .utf8) ?? ""
        var nodes: [String] = []
        for line in out.split(separator: "\n") {
            let s = String(line)
            if let r = s.range(of: "/dev/disk") {
                let tok = String(s[r.lowerBound...]).split(separator: " ").first.map(String.init) ?? ""
                if !tok.isEmpty && !nodes.contains(tok) { nodes.append(tok) }
            }
        }
        return nodes
    }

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
        // 占位值/重复标识：目标必须在枚举结果中，且按规范化 UUID 确认唯一（名称不同也算重复）
        guard let peers = externalPhysicalDevices() else {
            return "无法枚举外接物理盘以确认介质标识唯一性，已拒绝操作：\(dev)"
        }
        if peers.isEmpty {
            return "外接物理盘枚举结果为空，无法确认目标盘唯一性，已拒绝操作：\(dev)"
        }
        guard let cur = mediaIdentity(dev), cur.source == "uuid", !cur.uuid.isEmpty else {
            return "该盘缺少可靠 UUID 介质标识（占位值或弱标识），已拒绝操作：\(dev)"
        }
        let curUuid = normUUID(cur.uuid)
        if curUuid.isEmpty { return "该盘 UUID 无法规范化，已拒绝操作：\(dev)" }
        let selfKey = diskKey(dev)
        let peerKeys = peers.map { diskKey($0) }
        if !peerKeys.contains(selfKey) {
            return "目标盘 \(dev) 不在外接物理盘枚举结果中（可能是别名/分区或枚举不完整），已拒绝操作"
        }
        for (peer, pk) in zip(peers, peerKeys) {
            if pk == selfKey { continue }
            guard let pi = mediaIdentity(peer), !pi.uuid.isEmpty else {
                return "无法确认其它外接盘 \(peer) 的介质标识/UUID，无法确认唯一性，已拒绝操作"
            }
            if normUUID(pi.uuid) == curUuid {
                return "检测到多个外接物理盘使用相同规范化 UUID（\(dev) 与 \(peer)，可能克隆卷或同读卡器换卡），无法区分物理介质，已拒绝操作"
            }
        }
        return ""
    }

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
                if !t.isEmpty { uuid = isValidUUID(t) ? t : ""; break }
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

    static func signatureInfo() -> (cdhash: String, adhoc: Bool, id: String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        p.arguments = ["-dv", "--verbose=4", Bundle.main.bundlePath]
        let pipe = Pipe(); p.standardOutput = pipe; p.standardError = pipe
        do { try p.run() } catch { return ("", true, "") }
        let d = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        let s = String(data: d, encoding: .utf8) ?? ""
        var cd = "", adhoc = false, id = ""
        for line in s.split(separator: "\n") {
            if line.hasPrefix("CDHash=") { cd = String(line.dropFirst(7)) }
            if line.contains("Signature=adhoc") { adhoc = true }
            if line.hasPrefix("Identifier=") { id = String(line.dropFirst(11)) }
        }
        return (cd, adhoc, id)
    }

    static func backupDir(create: Bool = false) -> String {
        // 仅测试注入；实际使用系统级路径且仅属主可读写（0700 目录 / 0600 文件）
        let d = ProcessInfo.processInfo.environment["TESLA_ROOTSSH_BACKUP_DIR"]
            ?? "/Library/Application Support/TeslaRootSSH/backups"
        if create {
            _ = ensureBackupDir()
        }
        return d
    }

    static func ensureBackupDir() -> (dir: String, err: String) {
        let d = backupDir(create: false)
        let fm = FileManager.default
        do {
            try fm.createDirectory(atPath: d, withIntermediateDirectories: true)
            if chmod(d, 0o700) != 0 {
                return (d, "无法设置备份目录仅属主权限（\(String(cString: strerror(errno)))(\(errno))）：\(d)")
            }
            let attrs = try fm.attributesOfItem(atPath: d)
            let perm = (attrs[.posixPermissions] as? NSNumber)?.intValue ?? 0
            if (perm & 0o077) != 0 {
                return (d, "备份目录权限不是仅属主可读写：\(d)")
            }
            return (d, "")
        } catch {
            return (d, "无法创建/访问备份目录（\(d)）：\(error.localizedDescription)")
        }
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

    static func nowEpoch() -> Int { Int(Date().timeIntervalSince1970) }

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

    static func encodeJSON(_ obj: [String: Any]) -> String {
        guard let d = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys]),
              let s = String(data: d, encoding: .utf8) else { return "{}" }
        return s
    }

    static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - 设备级共享锁 / 身份核对 / 卸载核对

    static func acquireLock(_ mediaId: String) -> (fd: Int32, err: String) {
        mkdir(lockDir, 0o1777)
        chmod(lockDir, 0o1777)
        let path = lockDir + "/.lock_\(mediaId).lock"
        var fd = open(path, O_CREAT | O_RDWR, 0o666)
        chmod(path, 0o666)
        if fd < 0 { fd = open(path, O_CREAT | O_RDONLY, 0o666) }
        if fd < 0 { fd = open(path, O_RDONLY) }
        if fd < 0 {
            return (-1, "无法打开设备级锁文件：\(String(cString: strerror(errno)))(\(errno))")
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

    static func rdevOfPath(_ path: String) -> UInt64? {
        var st = stat()
        if stat(path, &st) != 0 { return nil }
        return UInt64(st.st_rdev)
    }

    static func rdevOfFd(_ fd: Int32) -> UInt64? {
        var st = stat()
        if fstat(fd, &st) != 0 { return nil }
        return UInt64(st.st_rdev)
    }

    /// 核对设备全程强 UUID 身份、容量、块长与目标 LBA；无法确认返回非空原因
    static func confirmDevice(dev: String, expectedId: String, expectedTotal: Int,
                              expectedBps: Int, expectedLba: Int) -> String {
        // 先完成枚举/唯一性校验，再用同一份设备信息与冻结预期逐项比对：
        // 避免校验期间 A 换成同几何 B 后仍卸载 B。
        let terr = validateTarget(dev, total: expectedTotal, bps: expectedBps)
        if !terr.isEmpty { return terr }
        guard let g = geometry(dev) else { return "无法读取设备几何信息" }
        guard let ident = mediaIdentity(dev) else { return "无法读取介质标识" }
        if ident.source != "uuid" { return "介质标识不足（缺少 UUID），无法可靠确认原设备" }
        if ident.id != expectedId { return "介质标识已变化" }
        if g.total != expectedTotal { return "容量已变化" }
        if g.bps != expectedBps { return "块长已变化" }
        let curLba = payloadOffset(total: g.total, bps: g.bps).lba
        if curLba != expectedLba { return "目标 LBA 已变化" }
        return ""
    }

    /// 核对实际打开的句柄：强身份/路径 rdev 一致/句柄 ioctl 几何/目标位置与原盘一致
    static func confirmOpenedFd(dev: String, fd: Int32, expectedId: String,
                                expectedTotal: Int, expectedBps: Int,
                                expectedLba: Int) -> String {
        let base = confirmDevice(dev: dev, expectedId: expectedId, expectedTotal: expectedTotal,
                                 expectedBps: expectedBps, expectedLba: expectedLba)
        if !base.isEmpty { return base }
        guard let fdRdev = rdevOfFd(fd) else { return "无法读取打开句柄的设备号" }
        let raw = dev.replacingOccurrences(of: "/dev/disk", with: "/dev/rdisk")
        let basePath = dev.replacingOccurrences(of: "/dev/rdisk", with: "/dev/disk")
        var pathOk = false
        for p in [raw, basePath, dev] {
            if let r = rdevOfPath(p), r == fdRdev { pathOk = true; break }
        }
        if !pathOk { return "打开句柄与设备路径不一致（可能已换盘）" }
        guard let hg = geometryOfFd(fd) else { return "无法从打开的句柄读取几何信息" }
        if hg.total != expectedTotal || hg.bps != expectedBps {
            return "打开句柄的容量/块长与预期不一致"
        }
        let po = payloadOffset(total: hg.total, bps: hg.bps)
        if po.lba != expectedLba { return "打开句柄的目标位置与预期不一致" }
        return ""
    }

    /// 区分查询失败和确实无挂载；查询任一失败返回 nil（未知）
    static func mountedVolumes(_ diskname: String) -> [String]? {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/sbin/mount")
        let pipe = Pipe(); p.standardOutput = pipe; p.standardError = pipe
        do { try p.run() } catch { return nil }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { return nil }
        let out = String(data: data, encoding: .utf8) ?? ""
        var vols: [String] = []
        let prefix = "/dev/" + diskname + "s"
        for line in out.split(separator: "\n") {
            let s = String(line)
            if !s.hasPrefix("/dev/") { continue }
            let node = s.split(separator: " ").first.map(String.init) ?? ""
            if node == "/dev/" + diskname || node.hasPrefix(prefix) { vols.append(node) }
        }
        return vols
    }

    static func runDiskutil(_ args: [String]) -> (rc: Int32, out: Data)? {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/sbin/diskutil")
        p.arguments = args
        let pipe = Pipe(); p.standardOutput = pipe; p.standardError = pipe
        do { try p.run() } catch { return nil }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, data)
    }

    static func associatedMountedVolumes(_ diskname: String) -> [String]? {
        guard var vols = mountedVolumes(diskname) else { return nil }
        var queue = [diskname]
        var seen = Set<String>()
        while !queue.isEmpty {
            let cur = queue.removeFirst()
            if seen.contains(cur) { continue }
            seen.insert(cur)
            guard let lr = runDiskutil(["list", "-plist", "/dev/" + cur]), lr.rc == 0,
                  let plObj = try? PropertyListSerialization.propertyList(from: lr.out, options: [], format: nil),
                  let pl = plObj as? [String: Any],
                  let all = pl["AllDisks"] as? [String] else { return nil }
            for sub in all {
                guard let ir = runDiskutil(["info", "-plist", "/dev/" + sub]), ir.rc == 0,
                      let iObj = try? PropertyListSerialization.propertyList(from: ir.out, options: [], format: nil),
                      let ip = iObj as? [String: Any] else { return nil }
                let mp = (ip["MountPoint"] as? String) ?? ""
                let mounted = (plistBool(ip, "Mounted") ?? false)
                if !mp.isEmpty || mounted { vols.append("/dev/" + sub) }
                if let ref = ip["APFSContainerReference"] as? String, !ref.isEmpty, !seen.contains(ref) {
                    queue.append(ref)
                }
            }
        }
        return Array(Set(vols)).sorted()
    }

    static func unmountAndCheck(_ dev: String, expectedId: String, expectedTotal: Int,
                                expectedBps: Int, expectedLba: Int) -> String {
        let base = dev.replacingOccurrences(of: "/dev/rdisk", with: "/dev/disk")
        let diskname = base.replacingOccurrences(of: "/dev/", with: "")
        if associatedMountedVolumes(diskname) == nil {
            return "无法核对整盘/关联卷挂载状态（mount 或 diskutil 查询失败）"
        }
        // 关联卷查询之后、卸载命令之前做最终身份/唯一性核对，防编号复用先卸载 B
        let finalCheck = confirmDevice(dev: dev, expectedId: expectedId, expectedTotal: expectedTotal,
                                       expectedBps: expectedBps, expectedLba: expectedLba)
        if !finalCheck.isEmpty {
            return "卸载前最终身份/唯一性核对失败：\(finalCheck)（已停止，未执行卸载）"
        }
        guard let r = runDiskutil(["unmountDisk", "force", base]) else {
            return "调用 diskutil 失败"
        }
        let out = String(data: r.out, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard let after = associatedMountedVolumes(diskname) else {
            return "无法核对卸载后整盘/关联卷挂载状态（mount 或 diskutil 查询失败）"
        }
        if r.rc != 0 || !after.isEmpty {
            return "卸载卷失败（rc=\(r.rc)，仍有卷挂载："
                + (after.isEmpty ? "无" : after.joined(separator: ", "))
                + "；\(out.prefix(200))）"
        }
        return ""
    }

    // MARK: - 布局严格解析 / 指纹 / 空闲判定（与 usbdisk.analyze_layout 对齐）

    static func le16(_ b: [UInt8], _ o: Int) -> Int {
        return Int(b[o]) | (Int(b[o + 1]) << 8)
    }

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

    struct LayoutRange { let start: Int; let end: Int; let meta: Bool; let desc: String }
    struct LayoutAnalysis {
        let valid: Bool
        let error: String
        let fingerprint: String
        let ranges: [LayoutRange]
    }

    static func crc32(_ bytes: [UInt8]) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for b in bytes {
            crc ^= UInt32(b)
            for _ in 0..<8 {
                crc = (crc >> 1) ^ (0xEDB8_8320 & (0 &- (crc & 1)))
            }
        }
        return crc ^ 0xFFFF_FFFF
    }

    static func checkGPTHeader(_ hdr: [UInt8]?, _ bps: Int, _ label: String) -> String {
        guard let hdr = hdr, hdr.count == bps, hdr[0..<8].elementsEqual("EFI PART".utf8) else {
            return "GPT \(label)无效"
        }
        let hsize = le32(hdr, 12)
        if hsize < 92 || hsize > bps { return "GPT \(label)长度无效" }
        var tmp = Array(hdr[0..<hsize])
        for i in 16..<20 { tmp[i] = 0 }
        if crc32(tmp) != UInt32(le32(hdr, 16)) {
            return "GPT \(label) CRC 校验失败"
        }
        return ""
    }

    static func analyzeLayout(block0: [UInt8], readBlock: (Int) -> [UInt8]?,
                              totalBytes: Int, bps: Int) -> LayoutAnalysis {
        func bad(_ e: String) -> LayoutAnalysis { LayoutAnalysis(valid: false, error: e, fingerprint: "", ranges: []) }
        if block0.isEmpty || block0.count != bps { return bad("读不到首块") }
        if bps < 512 || bps > 65536 || (bps & (bps - 1)) != 0 { return bad("块长无效") }
        if totalBytes <= 0 || totalBytes % bps != 0 { return bad("磁盘容量无效") }
        let totalBlocks = totalBytes / bps
        if block0.count < 512 || block0[510] != 0x55 || block0[511] != 0xAA {
            return bad("首块无有效分区表签名")
        }
        var entries: [(Int, Int, Int, Int, Int)] = []
        for i in 0..<4 {
            let off = 446 + i * 16
            let status = Int(block0[off])
            let ptype = Int(block0[off + 4])
            let start = le32(block0, off + 8)
            let count = le32(block0, off + 12)
            if status != 0x00 && status != 0x80 { return bad("MBR 表项状态位无效（0x\(String(format: "%02x", status))）") }
            if ptype == 0 {
                if start != 0 || count != 0 { return bad("MBR 空表项残留非零起始/扇区数") }
                continue
            }
            if start == 0 || count == 0 { return bad("MBR 表项残缺（类型 0x\(String(format: "%02x", ptype))，起始 \(start)，块数 \(count)）") }
            if start >= totalBlocks || count > totalBlocks - start {
                return bad("MBR 分区越界（起始块 \(start)，块数 \(count)，磁盘 \(totalBlocks) 块）")
            }
            let a = start * bps
            let b = (start + count) * bps
            entries.append((ptype, start, count, a, b))
        }
        if entries.isEmpty { return bad("无有效分区表项（空/无效 MBR）") }
        for i in 0..<entries.count {
            for j in (i + 1)..<entries.count {
                if entries[i].3 < entries[j].4 && entries[j].3 < entries[i].4 {
                    return bad("MBR 分区存在交叠")
                }
            }
        }
        let hasGPT = entries.contains(where: { $0.0 == 0xEE })
        if !hasGPT {
            let ph = readBlock(1)
            if ph == nil || ph!.count != bps {
                return bad("GPT 主头探测块读取失败（LBA 1 不足 \(bps) 字节），布局未知/禁止变更")
            }
            let bh = readBlock(totalBlocks - 1)
            if bh == nil || bh!.count != bps {
                return bad("GPT 备份头探测块读取失败（末块不足 \(bps) 字节），布局未知/禁止变更")
            }
            let pEfi = ph![0..<8].elementsEqual("EFI PART".utf8)
            let bEfi = bh![0..<8].elementsEqual("EFI PART".utf8)
            if pEfi || bEfi {
                return bad("检测到 GPT 主/备头但 MBR 保护分区缺失或类型损坏，布局冲突")
            }
        }
        if hasGPT {
            if entries.count != 1 { return bad("GPT 保护分区与其它 MBR 表项矛盾") }
            let (_, start, count, _, _) = entries[0]
            let expectedProt = min(totalBlocks - 1, 0xFFFF_FFFF)
            if start != 1 || count != expectedProt {
                return bad("GPT 保护分区范围异常（起始逻辑块 \(start)，块数 \(count)，应为 1/\(expectedProt)）")
            }
            let hdr = readBlock(1)
            let perr = checkGPTHeader(hdr, bps, "主头")
            if !perr.isEmpty { return bad(perr) }
            let h = hdr!
            let myLba = le64(h, 24), altLba = le64(h, 32)
            let firstUsable = le64(h, 40), lastUsable = le64(h, 48)
            let partLba = le64(h, 72), num = le32(h, 80), esz = le32(h, 84)
            if myLba != 1 || altLba != totalBlocks - 1 { return bad("GPT 主头 LBA 字段矛盾") }
            if num == 0 || num > 4096 || esz < 128 || esz > 1024 || (esz & (esz - 1)) != 0 {
                return bad("GPT 分区项参数无效")
            }
            let entBytes = num * esz
            let entBlocks = (entBytes + bps - 1) / bps
            // 无溢出范围检查：先验证 partLba 合法，再检查剩余块数足够
            if partLba < 2 || partLba > totalBlocks - 1 || entBlocks > (totalBlocks - 1) - partLba {
                return bad("GPT 主分区项区域越界")
            }
            if firstUsable < partLba + entBlocks || firstUsable > lastUsable {
                return bad("GPT 可用区间字段矛盾")
            }
            if lastUsable > totalBlocks - 1 - entBlocks - 1 {
                return bad("GPT 可用区间与备份分区表交叠")
            }
            if isZero(h, 56, 16) { return bad("GPT 磁盘 GUID 为空") }
            var primaryBlocks: [[UInt8]] = []
            var raw: [UInt8] = []
            for k in 0..<entBlocks {
                guard let blk = readBlock(partLba + k), blk.count == bps else {
                    return bad("读 GPT 主分区项失败")
                }
                primaryBlocks.append(blk)
                raw.append(contentsOf: blk)
            }
            if crc32(Array(raw[0..<entBytes])) != UInt32(le32(h, 88)) {
                return bad("GPT 主分区项 CRC 校验失败")
            }
            var pranges: [(Int, Int, String)] = []
            for i in 0..<num {
                let eo = i * esz
                if eo + 128 > raw.count { return bad("GPT 分区项长度不足") }
                if isZero(raw, eo, 16) {
                    if !isZero(raw, eo + 32, 16) { return bad("GPT 空表项残留起始/结束 LBA") }
                    continue
                }
                let s = le64(raw, eo + 32), en = le64(raw, eo + 40)
                if s < 0 || en < 0 || s > en || s < firstUsable || en > lastUsable || en >= totalBlocks {
                    return bad("GPT 分区 #\(i + 1) 范围无效")
                }
                pranges.append((s * bps, (en + 1) * bps, "GPT 分区 #\(i + 1)"))
            }
            for i in 0..<pranges.count {
                for j in (i + 1)..<pranges.count {
                    if pranges[i].0 < pranges[j].1 && pranges[j].0 < pranges[i].1 {
                        return bad("GPT 分区存在交叠")
                    }
                }
            }
            let bakLba = totalBlocks - 1 - entBlocks
            let metaRanges: [(Int, Int, String)] = [
                (partLba * bps, (partLba + entBlocks) * bps, "主 GPT 分区项区域"),
                (bakLba * bps, totalBlocks * bps, "备份 GPT 分区表/头区域")
            ]
            for (ps, pe, _) in pranges {
                for (ms, me, _) in metaRanges {
                    if ps < me && ms < pe { return bad("GPT 分区与分区表元数据交叠") }
                }
            }
            let bakHdr = readBlock(totalBlocks - 1)
            let berr = checkGPTHeader(bakHdr, bps, "备份头")
            if !berr.isEmpty { return bad(berr) }
            let bh = bakHdr!
            let bMy = le64(bh, 24), bAlt = le64(bh, 32)
            let bFirst = le64(bh, 40), bLast = le64(bh, 48)
            let bPart = le64(bh, 72), bNum = le32(bh, 80), bEsz = le32(bh, 84)
            if bMy != totalBlocks - 1 || bAlt != 1 || bPart != bakLba
                || bNum != num || bEsz != esz || bFirst != firstUsable || bLast != lastUsable {
                return bad("GPT 备份头字段与主头矛盾")
            }
            if !h[56..<72].elementsEqual(bh[56..<72]) {
                return bad("GPT 主/备磁盘 GUID 不一致")
            }
            if UInt32(le32(bh, 88)) != UInt32(le32(h, 88)) {
                return bad("GPT 主/备分区项 CRC 不一致")
            }
            var backupBlocks: [[UInt8]] = []
            var backupRaw: [UInt8] = []
            for k in 0..<entBlocks {
                guard let blk = readBlock(bakLba + k), blk.count == bps else {
                    return bad("读 GPT 备份分区项失败")
                }
                backupBlocks.append(blk)
                backupRaw.append(contentsOf: blk)
            }
            if crc32(Array(backupRaw[0..<entBytes])) != UInt32(le32(bh, 88)) {
                return bad("GPT 备份分区项 CRC 校验失败")
            }
            if backupRaw != raw { return bad("GPT 主/备份分区项不一致") }
            var hasher = SHA256()
            for blk in [block0, h] + primaryBlocks + [bh] + backupBlocks {
                hasher.update(data: Data(blk))
            }
            let fp = hasher.finalize().map { String(format: "%02x", $0) }.joined()
            var ranges: [LayoutRange] = []
            for (s, e, d) in pranges { ranges.append(LayoutRange(start: s, end: e, meta: false, desc: d)) }
            for (s, e, d) in metaRanges { ranges.append(LayoutRange(start: s, end: e, meta: true, desc: d)) }
            return LayoutAnalysis(valid: true, error: "", fingerprint: fp, ranges: ranges)
        }
        var ranges: [LayoutRange] = []
        for (_, _, _, a, b) in entries {
            ranges.append(LayoutRange(start: a, end: b, meta: false, desc: "MBR 分区"))
        }
        return LayoutAnalysis(valid: true, error: "",
                              fingerprint: sha256Hex(Data(block0)), ranges: ranges)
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

    static func preadFull(_ fd: Int32, _ n: Int, _ off: Int) -> [UInt8] {
        var out = [UInt8]()
        var pos = off
        while out.count < n {
            var chunk = [UInt8](repeating: 0, count: n - out.count)
            let got = pread(fd, &chunk, n - out.count, off_t(pos))
            if got <= 0 { return [] }
            out.append(contentsOf: chunk[0..<got])
            pos += got
        }
        return out
    }

    static func layoutAnalysisFd(_ fd: Int32, total: Int, bps: Int,
                                 override: (targetOff: Int, inSector: Int, data: [UInt8])? = nil) -> LayoutAnalysis? {
        let targetBlock = override.map { $0.targetOff / bps }
        func readBlock(_ n: Int) -> [UInt8]? {
            let buf = preadFull(fd, bps, n * bps)
            if buf.count != bps { return nil }
            if let ov = override, let tb = targetBlock, n == tb {
                var b = buf
                for i in 0..<512 { b[ov.inSector + i] = ov.data[ov.inSector + i] }
                return b
            }
            return buf
        }
        guard let block0 = readBlock(0) else { return nil }
        return analyzeLayout(block0: block0, readBlock: readBlock, totalBytes: total, bps: bps)
    }

    static func layoutFingerprint(dev: String, total: Int, bps: Int,
                                  override: (targetOff: Int, inSector: Int, data: [UInt8])? = nil) -> String? {
        let fd = openDiskRead(dev)
        if fd < 0 { return nil }
        defer { close(fd) }
        guard let lay = layoutAnalysisFd(fd, total: total, bps: bps, override: override), lay.valid else {
            return nil
        }
        return lay.fingerprint
    }

    static func targetState(_ lay: LayoutAnalysis?, targetBlock: [UInt8], bps: Int,
                            targetOff: Int, targetLen: Int) -> (state: String, reason: String) {
        guard let lay = lay, lay.valid else {
            return ("forbidden", "分区布局无效/未知（\(lay?.error ?? "无法读取布局")），无法证明目标扇区空闲")
        }
        if targetBlock.count != bps {
            return ("forbidden", "读目标扇区失败（整块不足 \(bps) 字节），无法证明目标扇区空闲，已停止")
        }
        let tStart = targetOff, tEnd = targetOff + targetLen
        for r in lay.ranges {
            if r.start < tEnd && tStart < r.end {
                if r.meta {
                    return ("forbidden", "不支持的布局：目标扇区落在 \(r.desc)，写入会破坏 GPT 元数据；请换用 MBR/非 GPT 专用盘")
                }
                return ("occupied", "目标扇区落在 \(r.desc) 内")
            }
        }
        if !isZero(targetBlock, 0, bps) {
            return ("occupied", "目标扇区已有数据")
        }
        return ("idle", "目标扇区位于所有分区/分区表元数据之外且当前为空")
    }

    static func layoutSnapshotFd(_ fd: Int32, total: Int, bps: Int, sectorOff: Int,
                                 override: (targetOff: Int, inSector: Int, data: [UInt8])? = nil)
        -> (lay: LayoutAnalysis?, target: [UInt8]) {
        let lay = layoutAnalysisFd(fd, total: total, bps: bps, override: override)
        let tb = preadFull(fd, bps, sectorOff)
        return (lay, tb)
    }

    static func targetRegionStatus(block0: [UInt8], readBlock: (Int) -> [UInt8]?,
                                   totalBytes: Int, bps: Int,
                                   targetOff: Int, targetLen: Int) -> (Bool, String) {
        let lay = analyzeLayout(block0: block0, readBlock: readBlock, totalBytes: totalBytes, bps: bps)
        if !lay.valid {
            return (false, "分区布局无效/未知（\(lay.error)），无法证明目标扇区空闲")
        }
        let tb = readBlock(targetOff / bps)
        if tb == nil || tb!.count != bps {
            return (false, "读目标扇区失败（整块不足），无法证明目标扇区空闲")
        }
        let tStart = targetOff, tEnd = targetOff + targetLen
        for r in lay.ranges {
            if r.start < tEnd && tStart < r.end {
                return (false, "目标扇区落在 \(r.desc) 内")
            }
        }
        if !isZero(tb!, 0, bps) {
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
        let lay = layoutAnalysisFd(fd, total: total, bps: bps)
        let tb = preadFull(fd, bps, sectorOff)
        let st = targetState(lay, targetBlock: tb, bps: bps, targetOff: sectorOff, targetLen: bps)
        return (st.state == "idle", st.reason)
    }

    // MARK: - 备份格式 v6（仅原始备份，无快照链/状态机；旧版仅列路径）

    static func strVal(_ j: [String: Any], _ k: String) -> String? {
        guard let v = j[k] as? String else { return nil }
        return v
    }

    static func intVal(_ j: [String: Any], _ k: String) -> Int? {
        guard let n = j[k] as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() else { return nil }
        if CFNumberIsFloatType(n) { return nil }
        return n.intValue
    }

    static func isHex(_ s: String, _ n: Int) -> Bool {
        if s.count != n { return false }
        for c in s.lowercased().unicodeScalars {
            let v = c.value
            if !((v >= 48 && v <= 57) || (v >= 97 && v <= 102)) { return false }
        }
        return true
    }

    static func isStrictCreated(_ created: String, _ epoch: Int) -> Bool {
        if epoch <= 0 || epoch > 4_102_444_800 { return false }
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd'T'HH:mm:ss"
        f.isLenient = false
        guard let d = f.date(from: created) else { return false }
        return f.string(from: d) == created
    }

    static let headerKeys = [
        "bps", "created", "created_epoch", "data_len", "device", "format",
        "id_source", "identity_key", "in_sector", "lba", "layout_sha256",
        "media_id", "media_name", "payload_sha256", "post_sha256",
        "sector_offset", "sha256", "total_bytes"
    ]

    static func headerIntegrity(_ j: [String: Any]) -> String? {
        var out = "trs-bak-header-v1\n"
        for k in headerKeys {
            let sv: String
            if let s = strVal(j, k) { sv = s }
            else if let iv = intVal(j, k) { sv = String(iv) }
            else { return nil }
            let b = Array(sv.utf8)
            out += "\(k):\(b.count):\(sv)\n"
        }
        return sha256Hex(Data(out.utf8))
    }

    static func backupCandidateToken(_ j: [String: Any]) -> String {
        let keys = ["media_id", "media_name", "total_bytes", "bps", "lba", "in_sector",
                    "sector_offset", "created", "created_epoch", "device", "layout_sha256",
                    "post_sha256", "payload_sha256", "sha256"]
        var out = "trs-bak-candidate-v1\n"
        for k in keys {
            let sv: String
            if let s = strVal(j, k) { sv = s }
            else if let iv = intVal(j, k) { sv = String(iv) }
            else { sv = "" }
            let b = Array(sv.utf8)
            out += "\(k):\(b.count):\(sv)\n"
        }
        return sha256Hex(Data(out.utf8))
    }

    static func stateConfirmed(_ expected: String?, _ actual: String) -> Bool {
        guard let e = expected, !e.isEmpty else { return false }
        return e == actual
    }

    static func validateRecordJSON(_ j: [String: Any], _ data: [UInt8]) -> Bool {
        let strKeys = ["format", "identity_key", "media_id", "media_name", "id_source", "created",
                       "sha256", "device", "layout_sha256", "post_sha256", "payload_sha256",
                       "header_sha256"]
        for k in strKeys { if strVal(j, k) == nil { return false } }
        let intKeys = ["total_bytes", "bps", "lba", "in_sector", "sector_offset",
                       "data_len", "created_epoch"]
        for k in intKeys { if intVal(j, k) == nil { return false } }
        guard strVal(j, "format") == backupFormat,
              let idKey = strVal(j, "identity_key"), !idKey.isEmpty, idKey.utf8.count <= 256,
              strVal(j, "id_source") == "uuid",
              let mediaId = strVal(j, "media_id"), isHex(mediaId, 64),
              let sha = strVal(j, "sha256"), isHex(sha, 64),
              let layout = strVal(j, "layout_sha256"), isHex(layout, 64),
              let post = strVal(j, "post_sha256"), isHex(post, 64),
              let payload = strVal(j, "payload_sha256"), isHex(payload, 64),
              let hsha = strVal(j, "header_sha256"), isHex(hsha, 64),
              let created = strVal(j, "created"),
              let epoch = intVal(j, "created_epoch"),
              let total = intVal(j, "total_bytes"), total > 0,
              let bps = intVal(j, "bps"), bps >= 512, bps <= 65536, (bps & (bps - 1)) == 0,
              let lba = intVal(j, "lba"), lba >= 0,
              let inS = intVal(j, "in_sector"), inS >= 0, inS + 512 <= bps,
              let so = intVal(j, "sector_offset"), so >= 0,
              let dataLen = intVal(j, "data_len"), dataLen == bps, dataLen == data.count
        else { return false }
        if headerIntegrity(j) != hsha { return false }
        if !isStrictCreated(created, epoch) { return false }
        if sha256Hex(Data(data)) != sha { return false }
        _ = (layout, post, payload)
        return true
    }

    static func buildBackupBytes(data: [UInt8], dev: String,
                                 identityKey: String,
                                 mediaId: String, mediaName: String, idSource: String,
                                 total: Int, bps: Int, lba: Int, inSector: Int,
                                 sectorOff: Int, layoutSha: String, postSha: String,
                                 payloadSha: String,
                                 created: String? = nil, createdEpoch: Int? = nil) -> Data? {
        guard !identityKey.isEmpty else { return nil }
        var header: [String: Any] = [
            "format": backupFormat,
            "identity_key": identityKey,
            "media_id": mediaId,
            "media_name": mediaName,
            "id_source": idSource,
            "total_bytes": total,
            "bps": bps,
            "lba": lba,
            "in_sector": inSector,
            "sector_offset": sectorOff,
            "created": created ?? isoStamp(),
            "created_epoch": createdEpoch ?? nowEpoch(),
            "sha256": sha256Hex(Data(data)),
            "data_len": data.count,
            "device": dev,
            "layout_sha256": layoutSha,
            "post_sha256": postSha,
            "payload_sha256": payloadSha
        ]
        guard let hs = headerIntegrity(header) else { return nil }
        header["header_sha256"] = hs
        guard validateRecordJSON(header, data),
              let hb = try? JSONSerialization.data(withJSONObject: header, options: [.sortedKeys]) else {
            return nil
        }
        var out = Data(backupMagic.utf8)
        out.append(hb)
        out.append(0x0A)
        out.append(contentsOf: data)
        return out
    }

    struct BackupUsage {
        let state: String
        let reason: String
        let paths: [String]
        let candidate: String
        let legacyFiles: [String]
        let rawData: Data?
        init(state: String, reason: String, paths: [String] = [], candidate: String = "",
             legacyFiles: [String] = [], rawData: Data? = nil) {
            self.state = state; self.reason = reason
            self.paths = paths; self.candidate = candidate
            self.legacyFiles = legacyFiles; self.rawData = rawData
        }
    }

    static func isFileNotFound(_ error: Error) -> Bool {
        let ns = error as NSError
        if ns.domain == NSCocoaErrorDomain && (ns.code == 4 || ns.code == 260) { return true }
        if ns.domain == NSPOSIXErrorDomain && ns.code == Int(ENOENT) { return true }
        return false
    }

    static func classifyV6Header(_ j: [String: Any], identityKey: String, mediaName: String,
                                 total: Int, bps: Int, lba: Int, inSector: Int,
                                 sectorOff: Int) -> (cls: String, reason: String) {
        guard strVal(j, "id_source") == "uuid" else {
            return ("uncertain", "备份介质标识来源与当前盘不一致，无法判断是否属于本盘")
        }
        guard let hk = strVal(j, "identity_key"), !hk.isEmpty else {
            return ("uncertain", "备份缺少规范化稳定标识，无法判断是否属于本盘")
        }
        if hk != identityKey { return ("other", "") }
        // 名称缺失（空串）时名称不作为校验条件；强身份 identity_key 与几何仍严格校验
        if !mediaName.isEmpty {
            guard strVal(j, "media_name") == mediaName else {
                return ("uncertain", "同一稳定标识的备份介质名称与当前盘不一致，请人工核对")
            }
        }
        guard intVal(j, "total_bytes") == total, intVal(j, "bps") == bps,
              intVal(j, "lba") == lba, intVal(j, "in_sector") == inSector,
              intVal(j, "sector_offset") == sectorOff else {
            return ("uncertain", "同一稳定标识的备份几何/位置与当前盘不一致，请人工核对")
        }
        return ("same", "")
    }

    static func publishBackupRaw(_ bytes: Data, base: String, dir: String) -> (name: String, path: String, err: String) {
        var tmp = ""
        var tfd: Int32 = -1
        for attempt in 0..<10000 {
            let cand = dir + "/." + base + ".\(getpid()).\(attempt).tmp"
            let fd = open(cand, O_CREAT | O_EXCL | O_WRONLY, 0o600)
            if fd >= 0 { tfd = fd; tmp = cand; break }
            if errno != EEXIST {
                return ("", "", "无法创建临时备份文件：\(String(cString: strerror(errno)))(\(errno))")
            }
        }
        if tfd < 0 { return ("", "", "无法创建不重名的临时备份文件") }
        var createdFinal = ""
        do {
            if chmod(tmp, 0o600) != 0 {
                throw NSError(domain: "DiskWriter", code: 20,
                              userInfo: [NSLocalizedDescriptionKey: "无法将备份临时文件设为仅属主可读写"])
            }
            var st = stat()
            if stat(tmp, &st) != 0 || (st.st_mode & 0o077) != 0 {
                throw NSError(domain: "DiskWriter", code: 21,
                              userInfo: [NSLocalizedDescriptionKey: "备份临时文件权限校验失败"])
            }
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
            if chmod(finalPath, 0o600) != 0 {
                throw NSError(domain: "DiskWriter", code: 22,
                              userInfo: [NSLocalizedDescriptionKey: "无法设置备份文件仅属主权限"])
            }
            var fst = stat()
            if stat(finalPath, &fst) != 0 || (fst.st_mode & 0o077) != 0 {
                throw NSError(domain: "DiskWriter", code: 23,
                              userInfo: [NSLocalizedDescriptionKey: "备份文件权限校验失败"])
            }
            let rb2 = try Data(contentsOf: URL(fileURLWithPath: finalPath))
            guard rb2 == bytes else {
                throw NSError(domain: "DiskWriter", code: 2,
                              userInfo: [NSLocalizedDescriptionKey: "备份文件落盘后校验不一致"])
            }
            return (finalPath.split(separator: "/").last.map(String.init) ?? finalPath, finalPath, "")
        } catch {
            if tfd >= 0 { close(tfd) }
            if !tmp.isEmpty { unlink(tmp) }
            if !createdFinal.isEmpty { unlink(createdFinal) }
            return ("", "", error.localizedDescription)
        }
    }

    static func legacyGeometryValid(_ j: [String: Any]) -> Bool {
        guard let total = intVal(j, "total_bytes"), let bps = intVal(j, "bps"),
              let lba = intVal(j, "lba"), let ins = intVal(j, "in_sector"),
              let so = intVal(j, "sector_offset"), let dl = intVal(j, "data_len") else { return false }
        guard bps >= 512, bps <= 65536, (bps & (bps - 1)) == 0 else { return false }
        guard total > 0, total >= bps, total >= 1024, lba >= 0, so >= 0,
              ins >= 0, ins <= bps - 512 else { return false }
        let off = (total / 512 - 2) * 512
        guard off >= 0 else { return false }
        let expSo = (off / bps) * bps
        return so == expSo && ins == off - expSo && lba == expSo / bps && dl == bps
    }

    static func legacyHeaderValid(_ j: [String: Any], fmt: String) -> Bool {
        guard strVal(j, "format") == fmt else { return false }
        if j["identity_key"] != nil || j["header_sha256"] != nil { return false }
        for k in ["media_id", "media_name", "id_source", "created", "sha256", "device"] {
            guard strVal(j, k) != nil else { return false }
        }
        for k in ["total_bytes", "bps", "lba", "in_sector", "sector_offset", "data_len"] {
            guard intVal(j, k) != nil else { return false }
        }
        guard let mediaId = strVal(j, "media_id"), !mediaId.isEmpty,
              let sha = strVal(j, "sha256"), isHex(sha, 64) else { return false }
        let has: (String) -> Bool = { j[$0] != nil }
        let layout = ["layout_sha256", "post_sha256", "payload_sha256"]
        let chain = ["record_id", "chain_id", "prev_record_id", "prev_sha256"]
        let idSource = strVal(j, "id_source") ?? ""
        if fmt == "trs-bak-2" {
            for k in ["record_id", "chain_id", "prev_record_id", "prev_sha256",
                      "status", "identity_key", "header_sha256"] {
                if has(k) { return false }
            }
            guard let kind = strVal(j, "kind"), kind == "original" || kind == "snapshot" else { return false }
            guard idSource == "" || idSource == "uuid" || idSource == "serial"
                || idSource == "attributes" else { return false }
            if has("created_epoch") {
                guard let ce = intVal(j, "created_epoch"), ce > 0 else { return false }
            }
            if layout.contains(where: { has($0) }) {
                for k in layout {
                    guard let s = strVal(j, k), isHex(s, 64) else { return false }
                }
            }
        } else if fmt == "trs-bak-3" {
            if has("status") { return false }
            guard idSource == "uuid" || idSource == "serial" else { return false }
            guard let ce = intVal(j, "created_epoch"), ce > 0 else { return false }
            for k in layout { guard let s = strVal(j, k), isHex(s, 64) else { return false } }
            guard let kind = strVal(j, "kind"), kind == "original" || kind == "snapshot" else { return false }
            for k in chain { guard strVal(j, k) != nil else { return false } }
        } else if fmt == "trs-bak-4" {
            guard idSource == "uuid" || idSource == "serial" else { return false }
            guard let ce = intVal(j, "created_epoch"), ce > 0 else { return false }
            for k in layout { guard let s = strVal(j, k), isHex(s, 64) else { return false } }
            guard let kind = strVal(j, "kind"), kind == "original" || kind == "snapshot" else { return false }
            for k in chain { guard strVal(j, k) != nil else { return false } }
            guard let st = strVal(j, "status"), st == "prepared" || st == "confirmed" else { return false }
        } else if fmt == "trs-bak-5" {
            for k in ["kind", "record_id", "chain_id", "prev_record_id", "prev_sha256",
                      "status", "identity_key", "header_sha256"] {
                if has(k) { return false }
            }
            guard idSource == "uuid" || idSource == "serial" else { return false }
            guard let ce = intVal(j, "created_epoch"), ce > 0 else { return false }
            for k in layout { guard let s = strVal(j, k), isHex(s, 64) else { return false } }
        } else {
            return false
        }
        return legacyGeometryValid(j)
    }

    static func legacyBackupValid(_ raw: Data, magic: String, fmt: String) -> Bool {
        let mb = Data(magic.utf8)
        guard raw.count >= mb.count, raw.prefix(mb.count) == mb else { return false }
        let rest = raw.dropFirst(mb.count)
        guard let nl = rest.firstIndex(of: 0x0A) else { return false }
        let hdr = Data(rest[rest.startIndex..<nl])
        guard !hdr.isEmpty,
              let obj = try? JSONSerialization.jsonObject(with: hdr),
              let j = obj as? [String: Any] else { return false }
        guard legacyHeaderValid(j, fmt: fmt) else { return false }
        let data = [UInt8](rest[rest.index(after: nl)...])
        guard let dl = intVal(j, "data_len"), data.count == dl,
              let sha = strVal(j, "sha256"),
              sha256Hex(Data(data)) == sha.lowercased() else { return false }
        return true
    }

    static func isLegacyOrBareBackup(_ raw: Data) -> Bool {
        let old: [(String, String)] = [("TRSBAK2\n", "trs-bak-2"), ("TRSBAK3\n", "trs-bak-3"),
                                       ("TRSBAK4\n", "trs-bak-4"), ("TRSBAK5\n", "trs-bak-5")]
        for (m, fmt) in old {
            let b = Data(m.utf8)
            if raw.count >= b.count && raw.prefix(b.count) == b {
                return legacyBackupValid(raw, magic: m, fmt: fmt)
            }
        }
        let prefix = Data("TRSBAK".utf8)
        if raw.count >= prefix.count && raw.prefix(prefix.count) == prefix { return false }
        // 判裸件前排除明确的结构化备份痕迹（损坏/截断的 v6 等不得被当成裸块忽略）
        let markers = ["\"format\"", "trs-bak-", "\"header_sha256\"", "\"identity_key\"",
                       "\"media_id\"", "\"data_len\"", "\"layout_sha256\"", "\"sha256\""]
        for m in markers {
            if raw.range(of: Data(m.utf8)) != nil { return false }
        }
        let n = raw.count
        return n >= 512 && n <= 65536 && (n & (n - 1)) == 0
    }

    /// 先完整扫描当前备份目录、按规范化稳定标识分类：不可读/损坏/未知/魔数矛盾 v6 候选阻止操作；
    /// 仅可识别 v2-v5 魔数或符合历史整块长度的裸件列为 legacyFiles（不参与候选/计数、不自动改动）。
    static func scanBackupUsage(mediaId: String, identityKey: String, mediaName: String,
                                total: Int, bps: Int, lba: Int, inSector: Int,
                                sectorOff: Int, layoutSha: String?) -> BackupUsage {
        let dir = backupDir(create: false)
        let fm = FileManager.default
        let names: [String]
        do { names = try fm.contentsOfDirectory(atPath: dir) }
        catch {
            if isFileNotFound(error) { return BackupUsage(state: "none", reason: "", paths: []) }
            return BackupUsage(state: "dir_error",
                               reason: "无法枚举备份目录（\(dir)）：\(error.localizedDescription)，请人工核对",
                               paths: [])
        }
        var uncertain: [String] = []
        var same: [(path: String, layout: String, token: String, raw: Data)] = []
        var legacyFiles: [String] = []
        let magic = Data(backupMagic.utf8)
        for name in names.sorted() where name.hasSuffix(".bak") {
            let path = dir + "/" + name
            let raw: Data
            do { raw = try Data(contentsOf: URL(fileURLWithPath: path)) }
            catch {
                uncertain.append("\(name)：无法读取备份文件（\(error.localizedDescription)）")
                continue
            }
            if !(raw.count >= magic.count && raw.prefix(magic.count) == magic) {
                if isLegacyOrBareBackup(raw) {
                    legacyFiles.append(path)
                } else {
                    uncertain.append("\(name)：未知格式/残缺或魔数与头矛盾（非可识别旧版或裸块）")
                }
                continue
            }
            let rest = raw.dropFirst(magic.count)
            guard let nl = rest.firstIndex(of: 0x0A) else {
                uncertain.append("\(name)：备份文件头残缺"); continue
            }
            let hdrData = rest[rest.startIndex..<nl]
            guard let obj = try? JSONSerialization.jsonObject(with: Data(hdrData)),
                  let j = obj as? [String: Any] else {
                uncertain.append("\(name)：备份文件头无法解析"); continue
            }
            let data = [UInt8](rest[rest.index(after: nl)...])
            guard validateRecordJSON(j, data) else {
                uncertain.append("\(name)：备份头完整性/字段/摘要校验失败"); continue
            }
            let c = classifyV6Header(j, identityKey: identityKey, mediaName: mediaName,
                                     total: total, bps: bps, lba: lba,
                                     inSector: inSector, sectorOff: sectorOff)
            if c.cls == "same" {
                same.append((path, strVal(j, "layout_sha256") ?? "",
                             backupCandidateToken(j), raw))
            } else if c.cls == "uncertain" {
                uncertain.append("\(name)：\(c.reason)")
            }
        }
        if !uncertain.isEmpty {
            let detail = uncertain.prefix(5).joined(separator: "；")
            return BackupUsage(state: "uncertain",
                               reason: "备份目录存在无法核实或损坏的候选（\(detail)），请人工核对",
                               paths: [], legacyFiles: legacyFiles)
        }
        if same.count == 0 {
            let note = legacyFiles.isEmpty ? "" :
                "未发现合格 v6 备份；旧版备份不兼容，已保留旧件（未删除/改写），请人工核对；"
                + "重新制作备份只能备份当前盘面、无法找回历史内容；发现的旧文件："
                + legacyFiles.joined(separator: "、")
            return BackupUsage(state: "none", reason: note, paths: [], legacyFiles: legacyFiles)
        }
        let legacyNote = legacyFiles.isEmpty ? "" :
            "；另发现旧版文件（不参与候选/计数，已保留未改动）：" + legacyFiles.joined(separator: "、")
        if same.count > 1 {
            return BackupUsage(state: "ambiguous",
                               reason: "该盘存在多份原始备份（共 \(same.count) 份），"
                                   + "无法确定覆盖哪一份，请先人工核对（未修改原盘）" + legacyNote,
                               paths: [], legacyFiles: legacyFiles)
        }
        let only = same[0]
        if let ls = layoutSha, only.layout != ls {
            return BackupUsage(state: "layout_changed",
                               reason: "该盘已有原始备份，但当前磁盘布局与备份时不一致，需要人工核对；"
                                   + "覆盖原始备份需显式 --overwrite-backup / 界面明确确认（未修改原盘）"
                                   + legacyNote,
                               paths: [only.path], candidate: only.token,
                               legacyFiles: legacyFiles, rawData: only.raw)
        }
        return BackupUsage(state: "needs_confirm",
                           reason: "该盘已有原始备份，请先恢复或确认用途；覆盖原始备份需显式 --overwrite-backup / 界面明确确认（未修改原盘）"
                               + legacyNote,
                           paths: [only.path], candidate: only.token,
                           legacyFiles: legacyFiles, rawData: only.raw)
    }

    static func tightenBackupPermissions() -> String {
        let dir = backupDir(create: false)
        let fm = FileManager.default
        let names: [String]
        do { names = try fm.contentsOfDirectory(atPath: dir) }
        catch {
            if isFileNotFound(error) { return "" }
            return "无法枚举备份目录检查权限（\(dir)）：\(error.localizedDescription)，请人工核对"
        }
        var errs: [String] = []
        if chmod(dir, 0o700) != 0 {
            errs.append("目录 \(dir)（\(String(cString: strerror(errno)))(\(errno))）")
        } else {
            var st = stat()
            if stat(dir, &st) != 0 || (st.st_mode & 0o777) != 0o700 {
                errs.append("目录 \(dir) 权限仍非 0700")
            }
        }
        let magic = Data(backupMagic.utf8)
        for name in names {
            let p = dir + "/" + name
            var isDir: ObjCBool = false
            if fm.fileExists(atPath: p, isDirectory: &isDir), isDir.boolValue {
                continue  // 无关子目录跳过，不阻止操作
            }
            let isBak = name.hasSuffix(".bak")
            let isArch = name.contains(".bak.old")
            if !(isBak || isArch) { continue }  // notes.txt 等无关文件跳过
            let head: Data
            do {
                let fh = try FileHandle(forReadingFrom: URL(fileURLWithPath: p))
                defer { try? fh.close() }
                head = try fh.read(upToCount: magic.count) ?? Data()
            } catch {
                errs.append("文件 \(p)（无法读取判断是否本工具 v6 文件：\(error.localizedDescription)）")
                continue
            }
            if head != magic { continue }  // 旧版/裸件仅保留路径，不改写内容或权限
            if chmod(p, 0o600) != 0 {
                errs.append("文件 \(p)（\(String(cString: strerror(errno)))(\(errno))）")
            } else {
                var st = stat()
                if stat(p, &st) != 0 || (st.st_mode & 0o777) != 0o600 {
                    errs.append("文件 \(p) 权限仍非 0600")
                }
            }
        }
        if !errs.isEmpty {
            return "无法收紧本工具管理的备份目录/文件权限（目录 0700、v6 原件/归档 0600）："
                + errs.joined(separator: "；") + "；请人工核对（未修改原盘）"
        }
        return ""
    }

    static func archiveBackupOld(_ path: String) -> (path: String, err: String) {
        if chmod(path, 0o600) != 0 {
            return ("", "无法限制待归档备份权限为仅属主可读写：\(String(cString: strerror(errno)))(\(errno))")
        }
        var st = stat()
        if stat(path, &st) != 0 || (st.st_mode & 0o777) != 0o600 {
            return ("", "待归档备份权限校验失败（需 0600）")
        }
        var n = 0
        while true {
            let cand = path + ".old" + (n == 0 ? "" : ".\(n)")
            // 同目录原子且拒绝覆盖的移动：目标已存在时失败，绝不产生 link 后 unlink 的丢件窗口
            if renamex_np(path, cand, UInt32(RENAME_EXCL)) == 0 { return (cand, "") }
            let e = errno
            if e == EEXIST {
                n += 1
                if n > 10000 { return ("", "无法生成不重名的归档文件名") }
                continue
            }
            return ("", "原子移动归档失败（\(cand)）：\(String(cString: strerror(e)))(\(e))")
        }
    }

    static func removeBackupFile(_ path: String) -> String {
        if path.isEmpty { return "" }
        do {
            if FileManager.default.fileExists(atPath: path) {
                try FileManager.default.removeItem(atPath: path)
            }
            return ""
        } catch {
            return "删除本次新备份失败（\(path)）：\(error.localizedDescription)"
        }
    }

    static func verifyRestoredPrev(_ path: String, expected: Data) -> (ok: Bool, reason: String) {
        var stBefore = stat()
        if stat(path, &stBefore) != 0 {
            return (false, "还原后活动路径已消失或无法读取：\(String(cString: strerror(errno)))(\(errno))")
        }
        let got: Data
        do { got = try Data(contentsOf: URL(fileURLWithPath: path)) }
        catch { return (false, "读取还原后活动备份失败：\(error.localizedDescription)") }
        guard got == expected else {
            return (false, "内容与已确认旧备份不一致（可能被截断/篡改或被替换）")
        }
        var stAfter = stat()
        if stat(path, &stAfter) != 0 {
            return (false, "还原后活动路径已消失或无法读取：\(String(cString: strerror(errno)))(\(errno))")
        }
        if stBefore.st_dev != stAfter.st_dev || stBefore.st_ino != stAfter.st_ino {
            return (false, "还原后活动路径在读取期间被替换")
        }
        return (true, "")
    }

    static func keptRollbackDesc(prevPath: String, archivedPath: String, newPath: String) -> String {
        var kept: [String] = []
        if !prevPath.isEmpty, FileManager.default.fileExists(atPath: prevPath) {
            kept.append("当前活动文件 \(prevPath)")
        }
        if !archivedPath.isEmpty, FileManager.default.fileExists(atPath: archivedPath) {
            kept.append("归档旧备份 \(archivedPath)")
        }
        if !newPath.isEmpty, FileManager.default.fileExists(atPath: newPath) {
            kept.append("新备份 \(newPath)")
        }
        return kept.isEmpty ? "现有文件" : kept.joined(separator: "、")
    }

    static func restoreActiveBackupAfterRollback(prevPath: String, archivedPath: String,
                                                 newPath: String,
                                                 prevData: Data? = nil) -> (ok: Bool, note: String) {
        if !archivedPath.isEmpty && !prevPath.isEmpty {
            guard let expected = prevData else {
                return (false, "还原原活动备份失败：缺少已确认的旧备份校验内容；已保留归档旧备份 \(archivedPath) 与新备份 \(newPath)，请人工核对")
            }
            // 还原方向同样使用同目录原子且拒绝覆盖的移动，绝不 link 后按路径 unlink
            if renamex_np(archivedPath, prevPath, UInt32(RENAME_EXCL)) != 0 {
                let e = errno
                let more = keptRollbackDesc(prevPath: prevPath, archivedPath: archivedPath, newPath: newPath)
                let reason = e == EEXIST
                    ? "目标活动路径已存在，拒绝覆盖 \(prevPath)"
                    : "原子移动 \(archivedPath) -> \(prevPath) 失败：\(String(cString: strerror(e)))(\(e))"
                return (false, "还原原活动备份失败（\(reason)）；已保留 \(more)，请人工核对")
            }
            let v1 = verifyRestoredPrev(prevPath, expected: expected)
            if !v1.ok {
                let more = keptRollbackDesc(prevPath: prevPath, archivedPath: archivedPath, newPath: newPath)
                return (false, "还原原活动备份内容校验失败（\(v1.reason)）；已保留 \(more)，请人工核对；不会删除本次新备份")
            }
            let v2 = verifyRestoredPrev(prevPath, expected: expected)
            if !v2.ok {
                let more = keptRollbackDesc(prevPath: prevPath, archivedPath: archivedPath, newPath: newPath)
                return (false, "还原原活动备份复核失败（\(v2.reason)）；已保留 \(more)，请人工核对；不会删除本次新备份")
            }
        }
        let newData: Data? = newPath.isEmpty ? nil : (try? Data(contentsOf: URL(fileURLWithPath: newPath)))
        let rem = removeBackupFile(newPath)
        if !rem.isEmpty {
            var kept: [String] = []
            if !prevPath.isEmpty, FileManager.default.fileExists(atPath: prevPath) {
                kept.append("原活动备份 \(prevPath)")
            }
            if !newPath.isEmpty, FileManager.default.fileExists(atPath: newPath) {
                kept.append("新备份 \(newPath)")
            }
            let more = kept.isEmpty ? "" : "；已保留 " + kept.joined(separator: "、")
            return (false, rem + more + "，请人工核对")
        }
        if !archivedPath.isEmpty && !prevPath.isEmpty, let expected = prevData {
            let v3 = verifyRestoredPrev(prevPath, expected: expected)
            if !v3.ok {
                var restoreNote = ""
                if let nd = newData, !newPath.isEmpty {
                    do {
                        try nd.write(to: URL(fileURLWithPath: newPath))
                        restoreNote = "；已恢复本次新备份 \(newPath)"
                    } catch {
                        restoreNote = "；且恢复本次新备份失败（\(error.localizedDescription)）"
                    }
                }
                let more = keptRollbackDesc(prevPath: prevPath, archivedPath: archivedPath, newPath: newPath)
                return (false, "还原原活动备份后活动路径消失或被替换（\(v3.reason)）；\(more)\(restoreNote)，请人工核对")
            }
            return (true, "已还原并校验原活动备份：\(prevPath)")
        }
        return (true, "已删除本次新备份")
    }

    static func finalizeRollbackState(_ code: String, _ msg: String, prevPath: String,
                                      archivedPath: String, newPath: String,
                                      prevData: Data? = nil) -> String {
        if code == "ok" {
            let r = restoreActiveBackupAfterRollback(prevPath: prevPath,
                                                     archivedPath: archivedPath,
                                                     newPath: newPath, prevData: prevData)
            if r.ok { return msg + "；" + r.note }
            return msg + "；备份还原异常：" + r.note
        }
        var kept: [String] = []
        if !newPath.isEmpty, FileManager.default.fileExists(atPath: newPath) {
            kept.append("新备份 \(newPath)")
        }
        if !archivedPath.isEmpty, FileManager.default.fileExists(atPath: archivedPath) {
            kept.append("归档旧备份 \(archivedPath)")
        }
        if archivedPath.isEmpty && !prevPath.isEmpty,
           FileManager.default.fileExists(atPath: prevPath) {
            kept.append("原活动备份 \(prevPath)")
        }
        let label: String
        switch code {
        case "not_run": label = "回退未执行（盘面状态未知）"
        case "unverified": label = "已写回但无法验证（盘面状态未知）"
        case "failed": label = "回退写入失败（盘面状态未知）"
        default: label = "回退状态未知"
        }
        let more = kept.isEmpty ? "" : "，已保留 " + kept.joined(separator: "、")
        return msg + "；" + label + more + "，请人工核对"
    }

    static func saveBackupVerified(data: [UInt8], dev: String, identityKey: String,
                                   mediaId: String, mediaName: String, idSource: String,
                                   total: Int, bps: Int, lba: Int, inSector: Int,
                                   sectorOff: Int, layoutSha: String, postSha: String,
                                   payloadSha: String) -> (name: String, path: String, err: String) {
        guard let bytes = buildBackupBytes(data: data, dev: dev, identityKey: identityKey,
                                           mediaId: mediaId, mediaName: mediaName,
                                           idSource: idSource, total: total, bps: bps,
                                           lba: lba, inSector: inSector, sectorOff: sectorOff,
                                           layoutSha: layoutSha, postSha: postSha,
                                           payloadSha: payloadSha) else {
            return ("", "", "生成备份内容失败")
        }
        let ensured = ensureBackupDir()
        if !ensured.err.isEmpty { return ("", "", ensured.err) }
        let tag = dev.split(separator: "/").last.map(String.init) ?? "disk"
        let base = "\(tag)_LBA\(lba)_\(stamp())"
        return publishBackupRaw(bytes, base: base, dir: ensured.dir)
    }

    /// 安全回退：返回结构化状态（ok/unverified/not_run/failed）与说明；不再依赖中文成功前缀。
    static func rollbackBlock(dev: String, path: String, off: Int, bps: Int, orig: [UInt8],
                              expectedPost: [UInt8], layoutSha: String,
                              expectedId: String, expectedTotal: Int, expectedBps: Int,
                              expectedLba: Int) -> (code: String, msg: String) {
        let pre = confirmDevice(dev: dev, expectedId: expectedId, expectedTotal: expectedTotal,
                                expectedBps: expectedBps, expectedLba: expectedLba)
        if !pre.isEmpty { return ("not_run", "未执行（无法确认原设备身份/几何：\(pre)）") }
        let fd = open(path, O_RDWR)
        if fd < 0 {
            return ("failed", "失败（打开设备被拒：\(String(cString: strerror(errno)))(\(errno))）")
        }
        let post = confirmOpenedFd(dev: dev, fd: fd, expectedId: expectedId,
                                   expectedTotal: expectedTotal, expectedBps: expectedBps,
                                   expectedLba: expectedLba)
        if !post.isEmpty {
            close(fd)
            return ("not_run", "未执行（打开后无法确认原设备身份/几何：\(post)）")
        }
        guard let lay = layoutAnalysisFd(fd, total: expectedTotal, bps: expectedBps),
              lay.valid, lay.fingerprint == layoutSha else {
            close(fd)
            return ("not_run", "未执行（回退前磁盘布局与本次操作前不一致或无法确认，禁止自动整块回写）")
        }
        let cur = preadFull(fd, bps, off)
        if cur.count != bps {
            close(fd)
            return ("not_run", "未执行（回退前读取目标块失败，无法确认改动属于本次操作）")
        }
        if cur == orig {
            close(fd)
            return ("ok", "成功（当前盘面已是原文，无需写回）")
        }
        if cur != expectedPost {
            close(fd)
            return ("not_run", "未执行（当前盘面内容与本次操作结果不一致，可能已被外部修改，无法确认改动属于本次操作，禁止自动整块回写）")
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
        if !errMsg.isEmpty { return ("failed", "失败（\(errMsg)）") }
        let rfd = open(path, O_RDONLY)
        if rfd < 0 {
            return ("unverified", "已写回但无法验证（回读打开被拒：\(String(cString: strerror(errno)))(\(errno))）")
        }
        let rcheck = confirmOpenedFd(dev: dev, fd: rfd, expectedId: expectedId,
                                     expectedTotal: expectedTotal, expectedBps: expectedBps,
                                     expectedLba: expectedLba)
        if !rcheck.isEmpty {
            close(rfd)
            return ("unverified", "已写回但无法验证（回读句柄无法确认原设备身份/几何：\(rcheck)）")
        }
        let back = preadFull(rfd, bps, off)
        let rcloseErr = close(rfd) != 0 ? errno : 0
        if back.count != bps {
            return ("unverified", "已写回但无法验证（回读短读 \(back.count)/\(bps) 字节）")
        }
        if back != orig {
            if let bad = (0..<bps).first(where: { back[$0] != orig[$0] }) {
                return ("unverified", "已写回但无法验证（回读第 \(bad) 字节不一致）")
            }
            return ("unverified", "已写回但无法验证（回读不一致）")
        }
        if rcloseErr != 0 {
            return ("unverified", "已写回但无法验证（关闭回读句柄失败：\(String(cString: strerror(rcloseErr)))(\(rcloseErr))）")
        }
        return ("ok", "成功（已写回原扇区并回读一致）")
    }

    static func expectError(dev: String, total: Int, bps: Int, lba: Int, inSector: Int,
                            expectId: String?, expectTotal: Int?, expectBps: Int?,
                            expectLba: Int?, expectInSector: Int?,
                            baselineId: String) -> String {
        var diffs: [String] = []
        if expectId != nil {
            guard let ident = mediaIdentity(dev) else { return "无法读取介质标识" }
            if ident.source != "uuid" { return "介质标识不足（缺少 UUID），无法可靠确认" }
            if ident.id != baselineId { diffs.append("介质标识") }
        }
        if let et = expectTotal, et != total { diffs.append("容量") }
        if let eb = expectBps, eb != bps { diffs.append("块长") }
        if let el = expectLba, el != lba { diffs.append("目标 LBA") }
        if let ei = expectInSector, ei != inSector { diffs.append("块内偏移") }
        if diffs.isEmpty { return "" }
        return "设备身份/几何与确认时不一致（\(diffs.joined(separator: "、")) 已变化：\(dev)），已取消操作（未修改原盘）。"
    }

    static func runJSON(dev: String, cmd: String, allowDedicated: Bool,
                        overwriteBackup: Bool = false,
                        overwriteCandidate: String? = nil, overwriteState: String? = nil,
                        overwriteLayout: String? = nil,
                        expectId: String? = nil, expectTotal: Int? = nil,
                        expectBps: Int? = nil, expectLba: Int? = nil,
                        expectInSector: Int? = nil) -> String {
        var ok = false, msg = "", lba = 0, backup = "", used = ""
        var writeState = "未执行", verifyState = "未执行", rollbackState = "不需要"
        var idle = false, idleReason = ""
        var identityMismatch = false, inSectorV = 0, bpsV = 0
        var needsOverwrite = false, backupState = "", archivedBackup = "", backupCandidate = ""
        var backupLayout = ""
        var legacyBackupFiles: [String] = []

        func done() -> String {
            let obj: [String: Any] = [
                "ok": ok, "msg": msg, "lba": lba,
                "in_sector": inSectorV, "bps": bpsV,
                "backup": backup, "path": used,
                "write_state": writeState, "verify_state": verifyState,
                "rollback_state": rollbackState,
                "identity_mismatch": identityMismatch,
                "needs_overwrite_confirmation": needsOverwrite,
                "backup_state": backupState,
                "backup_candidate": backupCandidate,
                "backup_layout_sha256": backupLayout,
                "legacy_backup_files": legacyBackupFiles,
                "archived_backup": archivedBackup,
                "idle": idle, "idle_reason": idleReason,
                "euid": Int(geteuid()),
                "exe": Bundle.main.executablePath ?? ""
            ]
            return DiskWriter.encodeJSON(obj)
        }

        guard let payload = buildPayload(cmd) else {
            msg = "命令过长：载荷超过 512 字节"; return done()
        }
        if dev.range(of: "^/dev/(r?disk[0-9]+)$", options: .regularExpression) == nil {
            msg = "只支持整盘设备名（/dev/rdiskN 或 /dev/diskN），拒绝分区/非法设备名：\(dev)"
            return done()
        }
        let gd = geometryWithUnmount(dev)
        guard let g = gd.g else {
            msg = geometryErrText(dev, gd.err); return done()
        }
        let (off, inSector, lbaV) = payloadOffset(total: g.total, bps: g.bps)
        lba = lbaV; inSectorV = inSector; bpsV = g.bps

        let terr = validateTarget(dev, total: g.total, bps: g.bps)
        if !terr.isEmpty { msg = terr; return done() }

        guard let initialIdent = mediaIdentity(dev), initialIdent.source == "uuid" else {
            msg = "该盘缺少可靠介质标识（UUID），仅型号+容量+块长相同无法唯一确认，已拒绝操作（未修改原盘）"
            return done()
        }
        let baselineId = expectId ?? initialIdent.id
        if let eid = expectId, initialIdent.id != eid {
            identityMismatch = true
            msg = "设备身份/几何与确认时不一致（介质标识 已变化：\(dev)），已取消操作（未修改原盘）"
            return done()
        }
        let eerr = expectError(dev: dev, total: g.total, bps: g.bps, lba: lba,
                               inSector: inSector, expectId: expectId,
                               expectTotal: expectTotal, expectBps: expectBps,
                               expectLba: expectLba, expectInSector: expectInSector,
                               baselineId: baselineId)
        if !eerr.isEmpty { identityMismatch = true; msg = eerr; return done() }

        let (lockFd, lockErr) = acquireLock(baselineId)
        if !lockErr.isEmpty { msg = lockErr; return done() }
        defer { releaseLock(lockFd) }

        let terr2 = validateTarget(dev, total: g.total, bps: g.bps)
        if !terr2.isEmpty { msg = terr2; return done() }
        guard let lockedIdent = mediaIdentity(dev) else { msg = "无法读取介质标识"; return done() }
        if lockedIdent.source != "uuid" || lockedIdent.id != baselineId {
            identityMismatch = true
            msg = "设备身份与确认时不一致（锁内复核介质标识已变化：\(dev)），已取消操作（未修改原盘）"
            return done()
        }
        let identityKey = normUUID(lockedIdent.uuid)
        if identityKey.isEmpty {
            msg = "无法规范化该盘 UUID，已拒绝操作（未修改原盘）"; return done()
        }
        let eerr2 = expectError(dev: dev, total: g.total, bps: g.bps, lba: lba,
                                inSector: inSector, expectId: expectId,
                                expectTotal: expectTotal, expectBps: expectBps,
                                expectLba: expectLba, expectInSector: expectInSector,
                                baselineId: baselineId)
        if !eerr2.isEmpty { identityMismatch = true; msg = eerr2; return done() }

        // 卸载前：用只读句柄取布局/目标状态快照
        let preFd = openDiskRead(dev)
        if preFd < 0 {
            msg = "无法只读打开设备检查布局/目标状态"; return done()
        }
        let snapPre = layoutSnapshotFd(preFd, total: g.total, bps: g.bps, sectorOff: off)
        close(preFd)
        guard let layPre = snapPre.lay, layPre.valid else {
            msg = "无法读取有效磁盘分区布局（MBR/GPT 矛盾、越界、CRC/GUID 错误或残缺），已中止写入"
                + "（未修改原盘）；写入=未执行；验证=未执行；回退=不需要"
            return done()
        }
        let stPre = targetState(layPre, targetBlock: snapPre.target, bps: g.bps,
                                targetOff: off, targetLen: g.bps)
        if stPre.state == "forbidden" {
            msg = "\(stPre.reason)。已拒绝写入（未修改原盘）；写入=未执行；验证=未执行；回退=不需要"
            return done()
        }
        if stPre.state == "occupied" && !allowDedicated {
            msg = "无法证明目标扇区空闲：\(stPre.reason)。继续可能覆盖文件内容或分区元数据，"
                + "已拒绝写入（未修改原盘）。请改用专用空盘，或在确认这是已备份的"
                + "专用盘后明确确认。"
            return done()
        }
        let layoutSha = layPre.fingerprint
        let origPre = snapPre.target

        // 卸载前再次核对身份，防止路径复用先卸载 B
        let preUm = confirmDevice(dev: dev, expectedId: baselineId, expectedTotal: g.total,
                                  expectedBps: g.bps, expectedLba: lba)
        if !preUm.isEmpty {
            msg = "卸载前核对设备身份/几何失败：\(preUm)，已停止（未卸载未修改）"
            return done()
        }
        let eerr3 = expectError(dev: dev, total: g.total, bps: g.bps, lba: lba,
                                inSector: inSector, expectId: expectId,
                                expectTotal: expectTotal, expectBps: expectBps,
                                expectLba: expectLba, expectInSector: expectInSector,
                                baselineId: baselineId)
        if !eerr3.isEmpty { identityMismatch = true; msg = eerr3; return done() }

        let umErr = unmountAndCheck(dev, expectedId: baselineId, expectedTotal: g.total,
                                    expectedBps: g.bps, expectedLba: lba)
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

        let postOpenErr = confirmOpenedFd(dev: dev, fd: fd, expectedId: baselineId,
                                          expectedTotal: g.total, expectedBps: g.bps,
                                          expectedLba: lba)
        if !postOpenErr.isEmpty {
            close(fd)
            identityMismatch = true
            msg = "设备身份/几何与确认时不一致（打开后核对：\(postOpenErr)），已取消操作（未修改原盘）"
            return done()
        }
        let eerr4 = expectError(dev: dev, total: g.total, bps: g.bps, lba: lba,
                                inSector: inSector, expectId: expectId,
                                expectTotal: expectTotal, expectBps: expectBps,
                                expectLba: expectLba, expectInSector: expectInSector,
                                baselineId: baselineId)
        if !eerr4.isEmpty { close(fd); identityMismatch = true; msg = eerr4; return done() }

        // 卸载后：用已核实句柄复核布局、目标状态与目标块内容
        let snapPost = layoutSnapshotFd(fd, total: g.total, bps: g.bps, sectorOff: off)
        guard let layPost = snapPost.lay, layPost.valid else {
            close(fd)
            msg = "卸载后无法读取有效分区布局（\((snapPost.lay?.error) ?? "未知")），已中止写入（未修改原盘）"
            return done()
        }
        let stPost = targetState(layPost, targetBlock: snapPost.target, bps: g.bps,
                                 targetOff: off, targetLen: g.bps)
        if stPost.state == "forbidden" {
            close(fd)
            msg = "卸载后布局检查：\(stPost.reason)。已中止写入（未修改原盘）"
            return done()
        }
        if layPost.fingerprint != layoutSha {
            close(fd)
            msg = "卸载后磁盘布局与卸载前不一致，已中止写入（未修改原盘）"
            return done()
        }
        if snapPost.target != origPre {
            close(fd)
            identityMismatch = true
            msg = "卸载后目标扇区内容与卸载前不一致（可能换盘或外部写入），已中止写入（未修改原盘）"
            return done()
        }
        if stPost.state == "occupied" && !allowDedicated {
            close(fd)
            msg = "无法证明目标扇区空闲：\(stPost.reason)。已拒绝写入（未修改原盘）"
            return done()
        }
        idle = stPost.state == "idle"
        idleReason = stPost.reason

        let orig = snapPost.target
        guard orig.count == g.bps else {
            close(fd)
            msg = "读目标扇区失败（整块不足 \(g.bps) 字节），已中止写入（未修改原盘）"
            return done()
        }
        var expectedPost = orig
        for i in 0..<512 { expectedPost[inSector + i] = payload[i] }
        let postSha = sha256Hex(Data(expectedPost))
        let payloadSha = sha256Hex(Data(payload))
        let tightenErr = tightenBackupPermissions()
        if !tightenErr.isEmpty {
            close(fd)
            msg = tightenErr + "；写入=未执行；验证=未执行；回退=不需要"
            return done()
        }
        let usage = scanBackupUsage(mediaId: baselineId, identityKey: identityKey,
                                    mediaName: lockedIdent.name,
                                    total: g.total, bps: g.bps,
                                    lba: lba, inSector: inSector, sectorOff: off,
                                    layoutSha: layoutSha)
        backupState = usage.state
        backupCandidate = usage.candidate
        backupLayout = layoutSha
        legacyBackupFiles = usage.legacyFiles
        if ["dir_error", "uncertain", "ambiguous"].contains(usage.state) {
            close(fd)
            msg = usage.reason + "（未修改原盘）；写入=未执行；验证=未执行；回退=不需要"
            return done()
        }
        var existingBackupPath = ""
        let hasConfirmation = !(overwriteCandidate ?? "").isEmpty
            || !(overwriteState ?? "").isEmpty || !(overwriteLayout ?? "").isEmpty
        if usage.state == "none" && overwriteBackup && hasConfirmation {
            close(fd)
            msg = "确认绑定的备份候选已消失，已停止写入（未修改原盘），请重新操作"
            return done()
        }
        if ["needs_confirm", "layout_changed"].contains(usage.state) {
            if !overwriteBackup {
                close(fd)
                needsOverwrite = true
                msg = usage.reason
                return done()
            }
            let tokenOk = !(overwriteCandidate ?? "").isEmpty
                && usage.candidate.lowercased() == (overwriteCandidate ?? "").lowercased()
            let layoutOk = !(overwriteLayout ?? "").isEmpty
                && (overwriteLayout ?? "").lowercased() == layoutSha.lowercased()
            if !tokenOk || !stateConfirmed(overwriteState, usage.state) || !layoutOk {
                close(fd)
                needsOverwrite = true
                let prefix = hasConfirmation
                    ? "确认绑定的备份候选、状态或磁盘布局已发生变化，需要重新核对；" : ""
                msg = prefix + usage.reason
                return done()
            }
            existingBackupPath = usage.paths.first ?? ""
        }
        let saved = saveBackupVerified(data: orig, dev: dev, identityKey: identityKey,
                                       mediaId: baselineId, mediaName: lockedIdent.name,
                                       idSource: "uuid", total: g.total, bps: g.bps,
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

        // 写入前再次核对句柄身份、布局与目标块未被外部修改
        let preW = confirmOpenedFd(dev: dev, fd: fd, expectedId: baselineId,
                                   expectedTotal: g.total, expectedBps: g.bps, expectedLba: lba)
        if !preW.isEmpty {
            let rem = removeBackupFile(saved.path)
            close(fd)
            msg = "写入前句柄身份复核失败：\(preW)（未修改原盘）" + (rem.isEmpty ? "" : "；\(rem)")
            return done()
        }
        guard let layW = layoutAnalysisFd(fd, total: g.total, bps: g.bps), layW.valid,
              layW.fingerprint == layoutSha else {
            let rem = removeBackupFile(saved.path)
            close(fd)
            msg = "写入前磁盘布局与筛选时不一致（未修改原盘）" + (rem.isEmpty ? "" : "；\(rem)")
            return done()
        }
        guard preadFull(fd, g.bps, off) == orig else {
            let rem = removeBackupFile(saved.path)
            close(fd)
            identityMismatch = true
            msg = "写入前目标块内容与读取时不一致（未修改原盘）" + (rem.isEmpty ? "" : "；\(rem)")
            return done()
        }
        var buf = orig
        for i in 0..<512 { buf[inSector + i] = payload[i] }
        var archivedPath = ""
        let prevBackupData: Data? = usage.rawData
        if !existingBackupPath.isEmpty {
            guard let expectedRaw = prevBackupData else {
                let rem = removeBackupFile(saved.path)
                close(fd)
                msg = "缺少扫描时已校验的旧备份原始内容，已中止写入（未修改原盘）"
                    + (rem.isEmpty ? "" : "；\(rem)") + "；请人工核对"
                return done()
            }
            let curRaw: Data
            do { curRaw = try Data(contentsOf: URL(fileURLWithPath: existingBackupPath)) }
            catch {
                close(fd)
                msg = "读取原活动备份校验失败（\(existingBackupPath)），已中止写入（未修改原盘）："
                    + error.localizedDescription + "；已保留本次可用新备份 \(saved.path)，请人工核对"
                return done()
            }
            if curRaw != expectedRaw {
                close(fd)
                msg = "原活动备份在扫描后发生变化（\(existingBackupPath)），已停止写入（未修改原盘），"
                    + "已保留当前文件与本次可用新备份 \(saved.path)，请人工核对"
                return done()
            }
            let ar = archiveBackupOld(existingBackupPath)
            if !ar.err.isEmpty {
                var origOk = false
                if let cur = try? Data(contentsOf: URL(fileURLWithPath: existingBackupPath)),
                   cur == expectedRaw { origOk = true }
                close(fd)
                if !origOk {
                    msg = "归档旧原始备份失败，且无法确认原备份仍在（\(existingBackupPath)，未修改原盘）："
                        + "\(ar.err)；已保留本次可用新备份 \(saved.path)，请人工核对"
                    return done()
                }
                let rem = removeBackupFile(saved.path)
                msg = "归档旧原始备份失败，已中止写入（未修改原盘）：\(ar.err)"
                    + (rem.isEmpty ? "" : "；\(rem)")
                return done()
            }
            archivedPath = ar.path
            archivedBackup = archivedPath
            let archRaw: Data
            do { archRaw = try Data(contentsOf: URL(fileURLWithPath: archivedPath)) }
            catch {
                close(fd)
                msg = "归档后读取旧备份校验失败（\(archivedPath)）：\(error.localizedDescription)；"
                    + "已保留归档与本次可用新备份 \(saved.path)，请人工核对（未修改原盘）"
                return done()
            }
            if archRaw != expectedRaw {
                close(fd)
                msg = "旧备份归档后内容校验失败（\(archivedPath)，与扫描时已校验原件不一致），"
                    + "已停止写入（未修改原盘）；已保留归档旧件与本次可用新备份 \(saved.path)，请人工核对"
                return done()
            }
        }
        let n2 = pwrite(fd, buf, g.bps, off_t(off))
        let werr = errno
        if n2 != g.bps {
            close(fd)
            writeState = "失败（\(String(cString: strerror(werr)))(\(werr))，写入 \(n2)/\(g.bps) 字节）"
            let rb0 = rollbackBlock(dev: dev, path: path, off: off, bps: g.bps,
                                    orig: orig, expectedPost: buf, layoutSha: layoutSha,
                                    expectedId: baselineId,
                                    expectedTotal: g.total, expectedBps: g.bps,
                                    expectedLba: lba)
            rollbackState = finalizeRollbackState(rb0.code, rb0.msg, prevPath: existingBackupPath,
                                                  archivedPath: archivedPath, newPath: saved.path,
                                                  prevData: prevBackupData)
            msg = "写入失败：写入=\(writeState)；验证=未执行；回退=\(rollbackState)"
            return done()
        }
        if fsync(fd) != 0 {
            let e = errno
            close(fd)
            writeState = "失败（同步 fsync：\(String(cString: strerror(e)))(\(e))）"
            let rb0 = rollbackBlock(dev: dev, path: path, off: off, bps: g.bps,
                                    orig: orig, expectedPost: buf, layoutSha: layoutSha,
                                    expectedId: baselineId,
                                    expectedTotal: g.total, expectedBps: g.bps,
                                    expectedLba: lba)
            rollbackState = finalizeRollbackState(rb0.code, rb0.msg, prevPath: existingBackupPath,
                                                  archivedPath: archivedPath, newPath: saved.path,
                                                  prevData: prevBackupData)
            msg = "写入同步失败：写入=\(writeState)；验证=未执行；回退=\(rollbackState)"
            return done()
        }
        if close(fd) != 0 {
            let e = errno
            writeState = "失败（关闭句柄：\(String(cString: strerror(e)))(\(e))）"
            let rb0 = rollbackBlock(dev: dev, path: path, off: off, bps: g.bps,
                                    orig: orig, expectedPost: buf, layoutSha: layoutSha,
                                    expectedId: baselineId,
                                    expectedTotal: g.total, expectedBps: g.bps,
                                    expectedLba: lba)
            rollbackState = finalizeRollbackState(rb0.code, rb0.msg, prevPath: existingBackupPath,
                                                  archivedPath: archivedPath, newPath: saved.path,
                                                  prevData: prevBackupData)
            msg = "写入关闭失败：写入=\(writeState)；验证=未执行；回退=\(rollbackState)"
            return done()
        }
        writeState = "成功"

        var verifyErr = confirmDevice(dev: dev, expectedId: baselineId, expectedTotal: g.total,
                                      expectedBps: g.bps, expectedLba: lba)
        if !verifyErr.isEmpty {
            verifyErr = "设备身份/几何已变化：\(verifyErr)"
        } else {
            let rfd = open(path, O_RDONLY)
            if rfd < 0 {
                verifyErr = "重新打开失败：\(String(cString: strerror(errno)))(\(errno))"
            } else {
                let rcheck = confirmOpenedFd(dev: dev, fd: rfd, expectedId: baselineId,
                                             expectedTotal: g.total, expectedBps: g.bps,
                                             expectedLba: lba)
                if !rcheck.isEmpty {
                    close(rfd)
                    verifyErr = "回读句柄身份无法确认：\(rcheck)"
                } else {
                    let back = preadFull(rfd, g.bps, off)
                    let closeErr = close(rfd) != 0 ? errno : 0
                    if back.count != g.bps {
                        verifyErr = "短读（只读到 \(back.count)/\(g.bps) 字节）"
                    } else if let bad = (0..<g.bps).first(where: { back[$0] != buf[$0] }) {
                        verifyErr = "第 \(bad) 字节不一致（读出 0x\(String(format: "%02x", back[bad]))"
                            + "，应为 0x\(String(format: "%02x", buf[bad]))）"
                    } else if closeErr != 0 {
                        verifyErr = "关闭回读句柄失败：\(String(cString: strerror(closeErr)))(\(closeErr))"
                    }
                }
            }
        }
        if !verifyErr.isEmpty {
            verifyState = "失败（\(verifyErr)）"
            let rb0 = rollbackBlock(dev: dev, path: path, off: off, bps: g.bps,
                                    orig: orig, expectedPost: buf, layoutSha: layoutSha,
                                    expectedId: baselineId,
                                    expectedTotal: g.total, expectedBps: g.bps,
                                    expectedLba: lba)
            rollbackState = finalizeRollbackState(rb0.code, rb0.msg, prevPath: existingBackupPath,
                                                  archivedPath: archivedPath, newPath: saved.path,
                                                  prevData: prevBackupData)
            msg = "回读校验失败：写入=\(writeState)；验证=\(verifyState)；回退=\(rollbackState)"
            return done()
        }

        verifyState = "一致（整块 \(g.bps) 字节）"
        rollbackState = "不需要"
        ok = true
        let idleText = idle ? "目标扇区位于所有分区/分区表元数据之外且当前为空"
            : "无法证明目标扇区空闲（\(idleReason)），已按专用盘确认继续"
        msg = "已写入 LBA \(lba)（逻辑块内偏移 \(inSector) 字节），回读校验一致"
            + "（写入=\(writeState)；验证=\(verifyState)；回退=\(rollbackState)）。"
            + "目标扇区：\(idleText)。"
            + (usage.legacyFiles.isEmpty ? "" :
                "注意：另发现旧版文件（不参与候选/计数，已保留未改动）："
                + usage.legacyFiles.joined(separator: "、") + "。")
            + "注意：不保证保留盘上原有文件，请仅使用专用盘。"
        return done()
    }

    // MARK: - 300.12 整盘 LVM 镜像（会清空 U 盘）

    static let lvmImageSize = 128 * 1024 * 1024
    static let lvmBlobBytes = 10752
    static let lvmAgentLBA = 131072
    static let lvmAgentBytes = 8192

    /// 整盘写 128 MiB 的 LVM 镜像（B_66030 + LBA 131072 root 代理）。
    /// 镜像文件由 lvm_usb.py --build 生成（含当前网卡 IP → REV_HOSTS），这里只负责以
    /// App 自身身份 open()/write()（TCC 归属见文件头）。
    static func runLVMJSON(dev: String, img: String) -> String {
        var ok = false, msg = "", used = ""
        func done() -> String {
            return "{\"ok\": \(ok), \"msg\": \"\(esc(msg))\", \"path\": \"\(esc(used))\", "
                 + "\"euid\": \(geteuid()), \"exe\": \"\(esc(Bundle.main.executablePath ?? ""))\"}"
        }
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: img)) else {
            msg = "读不到镜像文件 \(img)"; return done()
        }
        guard data.count == lvmImageSize else {
            msg = "镜像大小 \(data.count) 字节，应为 \(lvmImageSize)（128 MiB）"; return done()
        }
        let gd = geometryWithUnmount(dev)
        guard let g = gd.g else {
            msg = geometryErrText(dev, gd.err); return done()
        }
        guard g.total >= lvmImageSize else {
            msg = "U 盘只有 \(g.total / 1024 / 1024) MiB（< 128 MiB），放不下 LVM 镜像"
                + "（容量来源 \(g.source)，块大小 \(g.bps)）"; return done()
        }

        // 先卸载卷：挂载状态下即使 root 也会被拒
        let diskBase = dev.replacingOccurrences(of: "/dev/rdisk", with: "/dev/disk")
        _ = runDiskutil(["unmountDisk", "force", diskBase])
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

        // 分块写 128 MiB（单次 pwrite 128 MiB 在部分 USB 桥上会短写）
        let step = 4 * 1024 * 1024
        var off = 0
        while off < data.count {
            let n = min(step, data.count - off)
            let rc = data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> Int in
                pwrite(fd, raw.baseAddress! + off, n, off_t(off))
            }
            if rc != n {
                let e = errno
                msg = "写 \(path) 失败于偏移 \(off)：\(String(cString: strerror(e)))(\(e))，写入 \(rc)/\(n) 字节"
                close(fd); return done()
            }
            off += n
        }
        fsync(fd); close(fd)

        // 关句柄重新打开回读校验（只验车机真正读的两块：LBA 0..20 与 LBA 131072 起 8 KB）
        let rfd = open(path, O_RDONLY)
        if rfd < 0 { msg = "回读打开失败：\(String(cString: strerror(errno)))"; return done() }
        defer { close(rfd) }
        var blk = [UInt8](repeating: 0, count: lvmBlobBytes + lvmAgentBytes)
        let n1 = pread(rfd, &blk, lvmBlobBytes, 0)
        let n2 = pread(rfd, &blk[lvmBlobBytes], lvmAgentBytes, off_t(lvmAgentLBA * 512))
        let exp = [UInt8](data)
        if n1 != lvmBlobBytes || n2 != lvmAgentBytes {
            msg = "回读失败（blob \(n1)/\(lvmBlobBytes)，agent \(n2)/\(lvmAgentBytes)）"; return done()
        }
        if let bad = (0..<lvmBlobBytes).first(where: { blk[$0] != exp[$0] }) {
            msg = "回读校验失败：LBA 0 区第 \(bad) 字节不一致（读 0x\(String(format: "%02x", blk[bad]))"
                + "，应 0x\(String(format: "%02x", exp[bad]))），换一个 U 盘重试"
            return done()
        }
        let abase = lvmAgentLBA * 512
        if let bad = (0..<lvmAgentBytes).first(where: { blk[lvmBlobBytes + $0] != exp[abase + $0] }) {
            msg = "回读校验失败：LBA \(lvmAgentLBA) 代理第 \(bad) 字节不一致（读 0x\(String(format: "%02x", blk[lvmBlobBytes + bad]))"
                + "，应 0x\(String(format: "%02x", exp[abase + bad]))），换一个 U 盘重试"
            return done()
        }
        ok = true
        msg = "已整盘写入 128 MiB LVM 镜像（LBA 0 blob + LBA \(lvmAgentLBA) 代理），会清空该 U 盘原有数据"
        return done()
    }
}

// MARK: - 子进程输出严格解析（供 main.swift 与测试共用）

enum ResultParser {
    struct Parsed {
        let markerCount: Int
        let exitCode: Int?
        let json: [String: Any]?
        let raw: String
        let msg: String
    }

    static func parse(_ o: String) -> Parsed {
        let norm = o.replacingOccurrences(of: "\r\n", with: "\n")
                    .replacingOccurrences(of: "\r", with: "\n")
        var exitCode: Int? = nil
        var markerCount = 0
        var kept: [String] = []
        for line in norm.components(separatedBy: "\n") {
            if line.hasPrefix("__EXIT=") {
                markerCount += 1
                let t = line.dropFirst(7).trimmingCharacters(in: .whitespaces)
                if let v = Int(t) { exitCode = v } else { exitCode = nil }
            } else {
                kept.append(line)
            }
        }
        let raw = kept.joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
        guard let l = raw.firstIndex(of: "{"), let r = raw.lastIndex(of: "}"), l <= r else {
            return Parsed(markerCount: markerCount, exitCode: exitCode, json: nil, raw: raw, msg: "")
        }
        let sub = String(raw[l...r])
        guard let d = sub.data(using: .utf8),
              let j = try? JSONSerialization.jsonObject(with: d) as? [String: Any] else {
            return Parsed(markerCount: markerCount, exitCode: exitCode, json: nil, raw: raw, msg: "")
        }
        return Parsed(markerCount: markerCount, exitCode: exitCode, json: j, raw: raw,
                      msg: (j["msg"] as? String) ?? "")
    }

    static func strictBool(_ j: [String: Any]?, _ k: String) -> Bool? {
        guard let j = j, let v = j[k] else { return nil }
        if let n = v as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() {
            return n.boolValue
        }
        return nil
    }

    static func strictString(_ j: [String: Any]?, _ k: String) -> String? {
        guard let j = j, let v = j[k] as? String else { return nil }
        return v
    }

    static func isSuccessState(_ writeState: String, _ verifyState: String) -> Bool {
        let wsOk = writeState == "成功" || writeState == "未执行（已是原文）"
        return wsOk && verifyState.hasPrefix("一致")
    }
}
