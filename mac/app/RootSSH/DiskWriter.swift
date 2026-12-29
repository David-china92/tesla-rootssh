import Foundation
import CryptoKit
import CoreFoundation
import Darwin

// MARK: - 原生写盘（不经 python 子进程）
//
// 备份格式 v4（TRSBAK4 / trs-bak-4，区分 prepared/confirmed 记录）与 usbdisk.py / UsbDisk.cs 对齐：
// 强 UUID 介质标识、容量、块长、位置、布局/写后/载荷摘要、严格时间与记录链。
// 只有持久化并校验通过才改原盘；写盘/校验/回退对实际打开句柄核对身份与几何；
// 无法确认或弱身份时禁止回写并报告“回退未执行”。不保证保留盘上原有文件。

enum DiskWriter {

    static let sig = Array("Intel Raid ISM Cfg Sig. ".utf8)
    static let backupMagic = "TRSBAK4\n"
    static let backupMagicV2 = "TRSBAK2\n"
    static let backupMagicV3 = "TRSBAK3\n"
    static let backupFormat = "trs-bak-4"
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

    static func geometry(_ dev: String) -> (total: Int, bps: Int)? {
        let fd = open(dev, O_RDONLY)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        return geometryOfFd(fd)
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
        // 占位值/重复标识：必须能确认物理介质标识唯一
        guard let peers = externalPhysicalDevices() else {
            return "无法枚举外接物理盘以确认介质标识唯一性，已拒绝操作：\(dev)"
        }
        guard let cur = mediaIdentity(dev), cur.source == "uuid" else {
            return "该盘缺少可靠 UUID 介质标识（占位值或弱标识），已拒绝操作：\(dev)"
        }
        let base = dev.replacingOccurrences(of: "/dev/rdisk", with: "/dev/disk")
        let raw = dev.hasPrefix("/dev/rdisk") ? dev : dev.replacingOccurrences(of: "/dev/disk", with: "/dev/rdisk")
        for peer in peers {
            if peer == base || peer == raw || peer == dev { continue }
            guard let pi = mediaIdentity(peer) else {
                return "无法确认其它外接盘 \(peer) 的介质标识，无法确认唯一性，已拒绝操作"
            }
            if pi.id == cur.id {
                return "检测到多个外接物理盘使用相同介质标识（\(dev) 与 \(peer)，可能克隆卷或同读卡器换卡），无法区分物理介质，已拒绝操作"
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

    static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func randomHex32() -> String {
        return UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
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
        guard let g = geometry(dev) else { return "无法读取设备几何信息" }
        guard let ident = mediaIdentity(dev) else { return "无法读取介质标识" }
        if ident.source != "uuid" { return "介质标识不足（缺少 UUID），无法可靠确认原设备" }
        if ident.id != expectedId { return "介质标识已变化" }
        if g.total != expectedTotal { return "容量已变化" }
        if g.bps != expectedBps { return "块长已变化" }
        let curLba = payloadOffset(total: g.total, bps: g.bps).lba
        if curLba != expectedLba { return "目标 LBA 已变化" }
        let terr = validateTarget(dev, total: g.total, bps: g.bps)
        if !terr.isEmpty { return terr }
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
            func isEfiHeader(_ b: [UInt8]?) -> Bool {
                guard let b = b, b.count == bps, b.count >= 8 else { return false }
                return b[0..<8].elementsEqual("EFI PART".utf8)
            }
            if isEfiHeader(readBlock(1)) || isEfiHeader(readBlock(totalBlocks - 1)) {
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
                    return ("forbidden", "不支持的布局：目标扇区落在 \(r.desc)，写入会破坏 GPT 元数据；如已有旧备份请先恢复原文或换用 MBR/非 GPT 专用盘")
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

    // MARK: - 备份格式 v4 / 记录链（与 usbdisk.py / UsbDisk.cs 对齐）

    static func classifyKind(_ sectorPayload: [UInt8]) -> String {
        if sectorPayload.starts(with: sig) { return "snapshot" }
        if Data(sectorPayload).range(of: Data("E:REMOVE_CMD=".utf8)) != nil { return "snapshot" }
        return "original"
    }

    static func strVal(_ j: [String: Any], _ k: String) -> String? {
        guard let v = j[k] as? String else { return nil }
        return v
    }

    static func intVal(_ j: [String: Any], _ k: String) -> Int? {
        guard let n = j[k] as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() else { return nil }
        if CFNumberIsFloatType(n) { return nil } // 禁止浮点截断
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

    static func validateRecordJSON(_ j: [String: Any], _ data: [UInt8]) -> Bool {
        let strKeys = ["format", "kind", "media_id", "media_name", "id_source", "created",
                       "sha256", "device", "layout_sha256", "post_sha256", "payload_sha256",
                       "record_id", "chain_id", "prev_record_id", "prev_sha256", "status"]
        for k in strKeys { if strVal(j, k) == nil { return false } }
        let intKeys = ["total_bytes", "bps", "lba", "in_sector", "sector_offset",
                       "data_len", "created_epoch"]
        for k in intKeys { if intVal(j, k) == nil { return false } }
        guard strVal(j, "format") == backupFormat,
              let kind = strVal(j, "kind"), kind == "original" || kind == "snapshot",
              strVal(j, "id_source") == "uuid",
              strVal(j, "status") == "confirmed",
              let mediaId = strVal(j, "media_id"), isHex(mediaId, 64),
              let sha = strVal(j, "sha256"), isHex(sha, 64),
              let layout = strVal(j, "layout_sha256"), isHex(layout, 64),
              let post = strVal(j, "post_sha256"), isHex(post, 64),
              let payload = strVal(j, "payload_sha256"), isHex(payload, 64),
              let recId = strVal(j, "record_id"), isHex(recId, 32),
              let chainId = strVal(j, "chain_id"), isHex(chainId, 32),
              let prevId = strVal(j, "prev_record_id"),
              let prevSha = strVal(j, "prev_sha256"),
              let created = strVal(j, "created"),
              let epoch = intVal(j, "created_epoch"),
              let total = intVal(j, "total_bytes"), total > 0,
              let bps = intVal(j, "bps"), bps >= 512, bps <= 65536, (bps & (bps - 1)) == 0,
              let lba = intVal(j, "lba"), lba >= 0,
              let inS = intVal(j, "in_sector"), inS >= 0, inS + 512 <= bps,
              let so = intVal(j, "sector_offset"), so >= 0,
              let dataLen = intVal(j, "data_len"), dataLen == bps, dataLen == data.count
        else { return false }
        if prevId.isEmpty != prevSha.isEmpty { return false }
        if !prevId.isEmpty && !isHex(prevId, 32) { return false }
        if !prevSha.isEmpty && !isHex(prevSha, 64) { return false }
        if kind == "original" && !prevId.isEmpty { return false }
        if kind == "snapshot" && !prevId.isEmpty && sha != prevSha { return false }
        if !isStrictCreated(created, epoch) { return false }
        if sha256Hex(Data(data)) != sha { return false }
        let region = Array(data[inS..<(inS + 512)])
        if classifyKind(region) != kind { return false }
        return true
    }

    static func nonTargetEqual(_ a: [UInt8], _ b: [UInt8], _ inSector: Int) -> Bool {
        if a.count != b.count { return false }
        if a[0..<inSector] != b[0..<inSector] { return false }
        if a[(inSector + 512)...] != b[(inSector + 512)...] { return false }
        return true
    }

    /// 写前沿已确认记录链追溯到唯一原件根；根缺失/断链/多不同原件均返回错误，禁止自动续链或无根快照
    static func resolvePrevRecord(mediaId: String, total: Int, bps: Int, lba: Int, inSector: Int,
                                  sectorOff: Int, layoutSha: String, origBlock: [UInt8])
        -> (prev: (recordId: String, chainId: String, postSha: String)?, err: String) {
        let dir = backupDir()
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir) else {
            return (nil, "无法读取备份目录，无法追溯已确认原始根")
        }
        var records: [String: ([String: Any], [UInt8])] = [:]
        for name in names where name.hasSuffix(".bak") {
            let path = dir + "/" + name
            guard let raw = try? Data(contentsOf: URL(fileURLWithPath: path)) else { continue }
            let magic = Data(backupMagic.utf8)
            guard raw.count > magic.count, raw.prefix(magic.count) == magic else { continue }
            let rest = raw.dropFirst(magic.count)
            guard let nl = rest.firstIndex(of: 0x0A) else { continue }
            let hdrData = rest[rest.startIndex..<nl]
            guard let obj = try? JSONSerialization.jsonObject(with: Data(hdrData)),
                  let j = obj as? [String: Any] else { continue }
            let data = [UInt8](rest[rest.index(after: nl)...])
            guard validateRecordJSON(j, data) else { continue }
            guard let mId = strVal(j, "media_id"), mId == mediaId,
                  intVal(j, "total_bytes") == total, intVal(j, "bps") == bps,
                  intVal(j, "lba") == lba, intVal(j, "in_sector") == inSector,
                  intVal(j, "sector_offset") == sectorOff,
                  strVal(j, "layout_sha256") == layoutSha,
                  let rid = strVal(j, "record_id") else { continue }
            records[rid] = (j, data)
        }
        if records.isEmpty {
            return (nil, "无法追溯到已确认原始根（没有该盘已确认记录链），拒绝生成无根快照/自动续链写入（未修改原盘）")
        }
        let origHash = sha256Hex(Data(origBlock))
        let origTargetSha = sha256Hex(Data(origBlock[inSector..<(inSector + 512)]))
        var matches: [(rootHash: String, recId: String, chainId: String, post: String, epoch: Int)] = []
        var errors = Set<String>()
        for (rid, pair) in records {
            let (mh, md) = pair
            guard strVal(mh, "post_sha256") == origHash,
                  strVal(mh, "payload_sha256") == origTargetSha,
                  nonTargetEqual(md, origBlock, inSector) else { continue }
            var cur = rid
            var seen = Set<String>()
            var rootHash: String? = nil
            var traceErr = ""
            while true {
                if seen.contains(cur) { traceErr = "cycle"; break }
                guard let p = records[cur] else { traceErr = "missing"; break }
                seen.insert(cur)
                let (ch, cd) = p
                let prevId = strVal(ch, "prev_record_id") ?? ""
                if prevId.isEmpty {
                    if strVal(ch, "kind") != "original" {
                        traceErr = "root_not_original"
                    } else {
                        rootHash = sha256Hex(Data(cd))
                    }
                    break
                }
                guard let pp = records[prevId] else { traceErr = "missing_prev"; break }
                let (ph, pd) = pp
                guard strVal(ch, "prev_sha256") == strVal(ph, "post_sha256") else {
                    traceErr = "prev_sha_mismatch"; break
                }
                guard strVal(ch, "sha256") == strVal(ch, "prev_sha256") else {
                    traceErr = "link_sha_mismatch"; break
                }
                guard nonTargetEqual(cd, pd, inSector) else { traceErr = "neighbor_changed"; break }
                guard sha256Hex(Data(cd[inSector..<(inSector + 512)])) == strVal(ph, "payload_sha256") else {
                    traceErr = "payload_sha_mismatch"; break
                }
                cur = prevId
            }
            if !traceErr.isEmpty { errors.insert(traceErr); continue }
            guard let rh = rootHash, let chainId = strVal(mh, "chain_id"),
                  let post = strVal(mh, "post_sha256"), let epoch = intVal(mh, "created_epoch") else { continue }
            matches.append((rh, rid, chainId, post, epoch))
        }
        if matches.isEmpty {
            let detail = errors.isEmpty ? "未找到与当前盘面匹配的已确认前序记录" : errors.sorted().joined(separator: ",")
            return (nil, "无法追溯到可验证的已确认原始根/记录链（\(detail)），拒绝自动续链/生成无根快照写入（未修改原盘）")
        }
        let rootHashes = Set(matches.map { $0.rootHash })
        if rootHashes.count > 1 {
            return (nil, "当前盘面存在多个不同原件/链根可解释（\(rootHashes.count) 个），拒绝按时间或随机 record_id 消歧自动续链（未修改原盘）")
        }
        matches.sort { ($0.epoch, $0.recId) < ($1.epoch, $1.recId) }
        let chosen = matches.last!
        return ((chosen.recId, chosen.chainId, chosen.post), "")
    }

    static func buildBackupBytes(kind: String, data: [UInt8], dev: String,
                                 mediaId: String, mediaName: String, idSource: String,
                                 total: Int, bps: Int, lba: Int, inSector: Int,
                                 sectorOff: Int, layoutSha: String, postSha: String,
                                 payloadSha: String, chainId: String,
                                 prevRecordId: String, prevSha256: String,
                                 recordId: String = DiskWriter.randomHex32(),
                                 created: String? = nil, createdEpoch: Int? = nil,
                                 status: String = "prepared") -> Data? {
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
            "created": created ?? isoStamp(),
            "created_epoch": createdEpoch ?? nowEpoch(),
            "sha256": sha256Hex(Data(data)),
            "data_len": data.count,
            "device": dev,
            "layout_sha256": layoutSha,
            "post_sha256": postSha,
            "payload_sha256": payloadSha,
            "record_id": recordId,
            "chain_id": chainId,
            "prev_record_id": prevRecordId,
            "prev_sha256": prevSha256,
            "status": status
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

    static func saveBackupVerified(kind: String, data: [UInt8], dev: String,
                                   mediaId: String, mediaName: String, idSource: String,
                                   total: Int, bps: Int, lba: Int, inSector: Int,
                                   sectorOff: Int, layoutSha: String, postSha: String,
                                   payloadSha: String, chainId: String,
                                   prevRecordId: String, prevSha256: String) -> (name: String, path: String, err: String) {
        guard let bytes = buildBackupBytes(kind: kind, data: data, dev: dev,
                                           mediaId: mediaId, mediaName: mediaName,
                                           idSource: idSource, total: total, bps: bps,
                                           lba: lba, inSector: inSector, sectorOff: sectorOff,
                                           layoutSha: layoutSha, postSha: postSha,
                                           payloadSha: payloadSha, chainId: chainId,
                                           prevRecordId: prevRecordId, prevSha256: prevSha256,
                                           status: "prepared") else {
            return ("", "", "生成备份内容失败")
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
                return ("", "", "无法创建临时备份文件：\(String(cString: strerror(errno)))(\(errno))")
            }
        }
        if tfd < 0 { return ("", "", "无法创建不重名的临时备份文件") }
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
            return (finalPath.split(separator: "/").last.map(String.init) ?? finalPath, finalPath, "")
        } catch {
            if tfd >= 0 { close(tfd) }
            if !tmp.isEmpty { unlink(tmp) }
            if !createdFinal.isEmpty { unlink(createdFinal) }
            return ("", "", error.localizedDescription)
        }
    }

    /// 写入/回读验证成功后，把 prepared 记录原子更新为 confirmed；失败返回原因
    static func confirmBackup(_ path: String) -> String {
        do {
            let raw = try Data(contentsOf: URL(fileURLWithPath: path))
            let magic = Data(backupMagic.utf8)
            guard raw.count > magic.count, raw.prefix(magic.count) == magic else {
                return "确认记录格式错误"
            }
            let rest = raw.dropFirst(magic.count)
            guard let nl = rest.firstIndex(of: 0x0A) else { return "确认记录头残缺" }
            let hdrData = rest[rest.startIndex..<nl]
            guard let obj = try? JSONSerialization.jsonObject(with: Data(hdrData)),
                  var j = obj as? [String: Any] else { return "确认记录头无法解析" }
            let dataBytes = [UInt8](rest[rest.index(after: nl)...])
            guard validateRecordJSON({ var t = j; t["status"] = "confirmed"; return t }(), dataBytes) else {
                return "确认前记录校验失败"
            }
            j["status"] = "confirmed"
            guard let hb = try? JSONSerialization.data(withJSONObject: j, options: [.sortedKeys]) else {
                return "确认记录序列化失败"
            }
            var newRaw = Data(backupMagic.utf8)
            newRaw.append(hb); newRaw.append(0x0A); newRaw.append(contentsOf: dataBytes)
            var tmp = ""
            var tfd: Int32 = -1
            for attempt in 0..<10000 {
                let cand = path + ".confirm.\(getpid()).\(attempt).tmp"
                let fd = open(cand, O_CREAT | O_EXCL | O_WRONLY, 0o600)
                if fd >= 0 { tfd = fd; tmp = cand; break }
                if errno != EEXIST { return "无法创建确认临时文件" }
            }
            if tfd < 0 { return "无法创建确认临时文件" }
            defer { if !tmp.isEmpty { unlink(tmp) } }
            let n = newRaw.withUnsafeBytes { write(tfd, $0.baseAddress, newRaw.count) }
            if n != newRaw.count { close(tfd); return "写确认记录失败" }
            if fsync(tfd) != 0 { let e = errno; close(tfd); return "确认记录同步失败：\(String(cString: strerror(e)))" }
            if close(tfd) != 0 { return "确认记录关闭失败" }
            if rename(tmp, path) != 0 { return "确认记录替换失败：\(String(cString: strerror(errno)))" }
            tmp = ""
            let rb = try Data(contentsOf: URL(fileURLWithPath: path))
            guard rb == newRaw else { return "确认记录落盘校验不一致" }
            return ""
        } catch {
            return "确认记录异常：\(error.localizedDescription)"
        }
    }

    /// 回退：每次打开都核对实际句柄身份/几何（弱身份或无法确认即报告回退未执行）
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
        let post = confirmOpenedFd(dev: dev, fd: fd, expectedId: expectedId,
                                   expectedTotal: expectedTotal, expectedBps: expectedBps,
                                   expectedLba: expectedLba)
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
        // 已执行写回：后续任何无法验证的情况必须明确为“已写回但无法验证”
        let rfd = open(path, O_RDONLY)
        if rfd < 0 {
            return "已写回但无法验证（回读打开被拒：\(String(cString: strerror(errno)))(\(errno))）"
        }
        let rcheck = confirmOpenedFd(dev: dev, fd: rfd, expectedId: expectedId,
                                     expectedTotal: expectedTotal, expectedBps: expectedBps,
                                     expectedLba: expectedLba)
        if !rcheck.isEmpty {
            close(rfd)
            return "已写回但无法验证（回读句柄无法确认原设备身份/几何：\(rcheck)）"
        }
        var back = [UInt8](repeating: 0, count: bps)
        let rn = pread(rfd, &back, bps, off_t(off))
        let rcloseErr = close(rfd) != 0 ? errno : 0
        if rn != bps { return "已写回但无法验证（回读短读 \(rn)/\(bps) 字节）" }
        if back != orig {
            if let bad = (0..<bps).first(where: { back[$0] != orig[$0] }) {
                return "已写回但无法验证（回读第 \(bad) 字节不一致）"
            }
            return "已写回但无法验证（回读不一致）"
        }
        if rcloseErr != 0 {
            return "已写回但无法验证（关闭回读句柄失败：\(String(cString: strerror(rcloseErr)))(\(rcloseErr))）"
        }
        return "成功（已写回原扇区并回读一致）"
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
        let payloadRegion = Array(orig[inSector..<(inSector + 512)])
        kind = classifyKind(payloadRegion)
        var expectedPost = orig
        for i in 0..<512 { expectedPost[inSector + i] = payload[i] }
        let postSha = sha256Hex(Data(expectedPost))
        let payloadSha = sha256Hex(Data(payload))
        var chainId = randomHex32()
        var prevId = ""
        var prevSha = ""
        if kind == "snapshot" {
            let resolved = resolvePrevRecord(mediaId: baselineId, total: g.total, bps: g.bps,
                                             lba: lba, inSector: inSector, sectorOff: off,
                                             layoutSha: layoutSha, origBlock: orig)
            if !resolved.err.isEmpty {
                close(fd)
                msg = resolved.err
                return done()
            }
            guard let pv = resolved.prev else {
                close(fd)
                msg = "无法追溯到已确认原始根，拒绝生成无根快照写入（未修改原盘）"
                return done()
            }
            chainId = pv.chainId; prevId = pv.recordId; prevSha = pv.postSha
        }
        let saved = saveBackupVerified(kind: kind, data: orig, dev: dev,
                                       mediaId: baselineId, mediaName: lockedIdent.name,
                                       idSource: "uuid", total: g.total, bps: g.bps,
                                       lba: lba, inSector: inSector, sectorOff: off,
                                       layoutSha: layoutSha, postSha: postSha,
                                       payloadSha: payloadSha, chainId: chainId,
                                       prevRecordId: prevId, prevSha256: prevSha)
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
            close(fd)
            msg = "写入前句柄身份复核失败：\(preW)（未修改原盘）"
            return done()
        }
        guard let layW = layoutAnalysisFd(fd, total: g.total, bps: g.bps), layW.valid,
              layW.fingerprint == layoutSha else {
            close(fd)
            msg = "写入前磁盘布局与筛选时不一致（未修改原盘）"
            return done()
        }
        guard preadFull(fd, g.bps, off) == orig else {
            close(fd)
            identityMismatch = true
            msg = "写入前目标块内容与读取时不一致（未修改原盘）"
            return done()
        }
        var buf = orig
        for i in 0..<512 { buf[inSector + i] = payload[i] }
        let n2 = pwrite(fd, buf, g.bps, off_t(off))
        let werr = errno
        if n2 != g.bps {
            close(fd)
            writeState = "失败（\(String(cString: strerror(werr)))(\(werr))，写入 \(n2)/\(g.bps) 字节）"
            rollbackState = rollbackBlock(dev: dev, path: path, off: off, bps: g.bps,
                                          orig: orig, expectedId: baselineId,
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
                                          orig: orig, expectedId: baselineId,
                                          expectedTotal: g.total, expectedBps: g.bps,
                                          expectedLba: lba)
            msg = "写入同步失败：写入=\(writeState)；验证=未执行；回退=\(rollbackState)"
            return done()
        }
        if close(fd) != 0 {
            let e = errno
            writeState = "失败（关闭句柄：\(String(cString: strerror(e)))(\(e))）"
            rollbackState = rollbackBlock(dev: dev, path: path, off: off, bps: g.bps,
                                          orig: orig, expectedId: baselineId,
                                          expectedTotal: g.total, expectedBps: g.bps,
                                          expectedLba: lba)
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
            rollbackState = rollbackBlock(dev: dev, path: path, off: off, bps: g.bps,
                                          orig: orig, expectedId: baselineId,
                                          expectedTotal: g.total, expectedBps: g.bps,
                                          expectedLba: lba)
            msg = "回读校验失败：写入=\(writeState)；验证=\(verifyState)；回退=\(rollbackState)"
            return done()
        }

        // 写入与整块回读一致后，才把预备记录原子确认为 confirmed
        let confirmErr = confirmBackup(saved.path)
        if !confirmErr.isEmpty {
            rollbackState = rollbackBlock(dev: dev, path: path, off: off, bps: g.bps,
                                          orig: orig, expectedId: baselineId,
                                          expectedTotal: g.total, expectedBps: g.bps,
                                          expectedLba: lba)
            verifyState = "一致（整块 \(g.bps) 字节）"
            msg = "备份记录确认失败（\(confirmErr)）；写入=\(writeState)；验证=\(verifyState)；回退=\(rollbackState)"
            return done()
        }

        verifyState = "一致（整块 \(g.bps) 字节）"
        rollbackState = "不需要"
        ok = true
        let idleText = idle ? "目标扇区位于所有分区/分区表元数据之外且当前为空"
            : "无法证明目标扇区空闲（\(idleReason)），已按专用盘确认继续"
        msg = "已写入 LBA \(lba)（逻辑块内偏移 \(inSector) 字节），回读校验一致"
            + "（写入=\(writeState)；验证=\(verifyState)；回退=\(rollbackState)）。"
            + "目标扇区：\(idleText)。备份类型：\(kind)。"
            + "注意：不保证保留盘上原有文件，请仅使用专用盘。"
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
