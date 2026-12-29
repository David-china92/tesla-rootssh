using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace TeslaRootSSH;

public sealed class DiskInfo
{
    public int Index { get; set; }
    public string Model { get; set; } = "";
    public long Size { get; set; }
    public string Interface { get; set; } = "";
    public string Media { get; set; } = "";
    public string Serial { get; set; } = "";
    public bool IsSystem { get; set; }
    public long Sectors => Size / 512;
    public long Lba => Sectors - 2;
    public bool Removable => Media.Contains("Removable", StringComparison.OrdinalIgnoreCase)
                             || Interface.Contains("USB", StringComparison.OrdinalIgnoreCase);
    public bool Eligible => !IsSystem && Removable && Size > 0 && Sectors >= 4;
    public string Label => $"PhysicalDrive{Index} | {Model} | {Size / 1e9:F1} GB | {Sectors} 扇区";
}

public static class UsbDisk
{
    private const string Sig = "Intel Raid ISM Cfg Sig. ";
    public const int PayloadLen = 512;
    private const string BackupMagic = "TRSBAK2\n";
    private const string BackupFormat = "trs-bak-2";

    public static byte[] BuildPayload(string cmd)
    {
        var payload = Encoding.UTF8.GetBytes(Sig + "\nE:REMOVE_CMD=" + cmd + "\n");
        if (payload.Length > PayloadLen) throw new ArgumentException("命令过长");
        var buf = new byte[PayloadLen];
        Array.Copy(payload, buf, payload.Length);
        return buf;
    }

    // 枚举物理磁盘（PowerShell Win32_DiskDrive -> JSON），带系统盘标记与序列号
    public static List<DiskInfo> List()
    {
        var list = new List<DiskInfo>();
        string ps = "$sys = 0; try { $p = Get-Partition -DriveLetter ($env:SystemDrive.TrimEnd(':')) -ErrorAction Stop | Select-Object -First 1; if ($null -ne $p) { $sys = [int]$p.DiskNumber } } catch {}; Get-CimInstance Win32_DiskDrive | Select-Object Index,Model,Size,InterfaceType,MediaType,SerialNumber,@{N='IsSystem';E={[int]$_.Index -eq $sys}} | ConvertTo-Json -Compress";
        string o;
        try
        {
            var psi = new System.Diagnostics.ProcessStartInfo
            {
                FileName = "powershell.exe",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            psi.ArgumentList.Add("-NoProfile");
            psi.ArgumentList.Add("-Command");
            psi.ArgumentList.Add(ps);
            using var p = System.Diagnostics.Process.Start(psi)!;
            o = p.StandardOutput.ReadToEnd();
            p.StandardError.ReadToEnd();
            if (!p.WaitForExit(20000)) { try { p.Kill(true); } catch { } return list; }
        }
        catch { return list; }
        if (string.IsNullOrWhiteSpace(o)) return list;
        o = o.Trim();
        try
        {
            if (o.StartsWith("["))
            {
                using var doc = JsonDocument.Parse(o);
                foreach (var e in doc.RootElement.EnumerateArray()) list.Add(Parse(e));
            }
            else
            {
                using var doc = JsonDocument.Parse(o);
                list.Add(Parse(doc.RootElement));
            }
        }
        catch { }
        return list;
    }

    private static DiskInfo Parse(JsonElement e)
    {
        long size = 0;
        if (e.TryGetProperty("Size", out var s))
        {
            if (s.ValueKind == JsonValueKind.Number) size = s.GetInt64();
            else long.TryParse(s.ToString(), out size);
        }
        bool isSys = false;
        if (e.TryGetProperty("IsSystem", out var sy))
        {
            if (sy.ValueKind == JsonValueKind.True) isSys = true;
            else if (sy.ValueKind == JsonValueKind.Number && sy.TryGetInt32(out var sv)) isSys = sv != 0;
            else if (sy.ValueKind == JsonValueKind.String && bool.TryParse(sy.GetString(), out var sb)) isSys = sb;
        }
        return new DiskInfo
        {
            Index = e.TryGetProperty("Index", out var i) ? i.GetInt32() : 0,
            Model = e.TryGetProperty("Model", out var m) ? (m.GetString() ?? "").Trim() : "",
            Size = size,
            Interface = e.TryGetProperty("InterfaceType", out var it) ? (it.GetString() ?? "") : "",
            Media = e.TryGetProperty("MediaType", out var mt) ? (mt.GetString() ?? "") : "",
            Serial = e.TryGetProperty("SerialNumber", out var sn) ? (sn.GetString() ?? "").Trim() : "",
            IsSystem = isSys
        };
    }

    // ── Win32 ──
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadFile(IntPtr h, byte[] buf, uint n, out uint read, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteFile(IntPtr h, byte[] buf, uint n, out uint written, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetFilePointerEx(IntPtr h, long dist, out long newptr, uint method);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(IntPtr h, uint code, IntPtr inb, uint inl, out long outb, uint outl, out uint ret, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "DeviceIoControl")]
    private static extern bool DeviceIoControlRaw(IntPtr h, uint code, IntPtr inb, uint inl, IntPtr outb, uint outl, out uint ret, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FlushFileBuffers(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr h);

    private const uint GENERIC_READ = 0x80000000, GENERIC_WRITE = 0x40000000;
    private const uint FILE_SHARE_READ = 1, FILE_SHARE_WRITE = 2;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_FLAG_WRITE_THROUGH = 0x80000000;
    private const uint IOCTL_DISK_GET_LENGTH_INFO = 0x0007405C;
    private const uint IOCTL_DISK_GET_DRIVE_GEOMETRY_EX = 0x000700A0;
    private const uint FILE_BEGIN = 0;

    private static string Dev(int index) => @"\\.\PhysicalDrive" + index;

    private static long DiskLength(IntPtr h)
    {
        if (DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, IntPtr.Zero, 0, out long len, 8, out _, IntPtr.Zero))
            return len;
        return 0;
    }

    // 真实逻辑扇区大小（512 / 4096 …）。4Kn 盘上按 512 读写会直接 ERROR_INVALID_PARAMETER
    private static long QueryBytesPerSector(IntPtr h)
    {
        IntPtr buf = Marshal.AllocHGlobal(1024);
        try
        {
            if (DeviceIoControlRaw(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IntPtr.Zero, 0, buf, 1024, out _, IntPtr.Zero))
            {
                // DISK_GEOMETRY_EX：LARGE_INTEGER Cylinders(0..7) / uint MediaType(8) /
                // uint TracksPerCylinder(12) / uint SectorsPerTrack(16) / uint BytesPerSector(20)
                uint bps = (uint)Marshal.ReadInt32(buf, 20);
                if (bps >= 512 && bps <= 65536 && (bps & (bps - 1)) == 0) return bps;
            }
        }
        finally { Marshal.FreeHGlobal(buf); }
        return 512;
    }

    // 载荷落点：保持原有语义（总扇区(512) - 2 的那个 512 字节区间），再对齐到真实扇区边界
    private static long PayloadOffset(long len) => (len / 512 - 2) * 512;

    private static string Win32Text(int e) => e switch
    {
        5 => "拒绝访问（需以管理员身份运行）",
        19 => "U 盘写保护（物理锁开关打开，或卷被挂成只读）",
        21 => "设备未就绪（U 盘被拔出或未被识别）",
        23 => "数据校验错误（U 盘有坏块）",
        32 => "设备被占用（关掉资源管理器里该 U 盘窗口或杀毒软件后重试）",
        87 => "参数错误（扇区大小不匹配，多半是 4Kn 盘）",
        1117 => "设备 I/O 错误（U 盘可能损坏）",
        121 => "信号灯超时（设备无响应）",
        _ => "Win32 错误码 " + e
    };

    public sealed class OpResult
    {
        public bool Ok;
        public string Msg = "";
        public long Lba;
        public string Backup = "";
        public byte[]? Sector;          // 载荷所在的那 512 字节
        public long BytesPerSector = 512;
        public long DiskLength;
        public int Win32;
        public string Kind = "";
        public string WriteState = "未执行";
        public string VerifyState = "未执行";
        public string RollbackState = "不需要";
        public bool Idle;
        public string IdleReason = "";
    }

    private static bool ReadAt(IntPtr h, long off, long bs, byte[] buf, out int err)
    {
        if (!SetFilePointerEx(h, off, out _, FILE_BEGIN)) { err = Marshal.GetLastWin32Error(); return false; }
        if (!ReadFile(h, buf, (uint)bs, out uint rd, IntPtr.Zero) || rd != bs)
        {
            err = Marshal.GetLastWin32Error();
            if (err == 0) err = -1;
            return false;
        }
        err = 0; return true;
    }

    private static bool WriteAt(IntPtr h, long off, long bs, byte[] buf, out int err)
    {
        if (!SetFilePointerEx(h, off, out _, FILE_BEGIN)) { err = Marshal.GetLastWin32Error(); return false; }
        if (!WriteFile(h, buf, (uint)bs, out uint wr, IntPtr.Zero) || wr != bs)
        {
            err = Marshal.GetLastWin32Error();
            if (err == 0) err = -1;
            return false;
        }
        if (!FlushFileBuffers(h)) { err = Marshal.GetLastWin32Error(); return false; }
        err = 0; return true;
    }

    // 读出载荷所在的整个逻辑扇区，返回其中的 512 字节载荷区
    private static bool ReadPayloadRegion(IntPtr h, long sectorOff, long bs, int inSector, out byte[] payload, out int err)
    {
        var buf = new byte[bs];
        if (!ReadAt(h, sectorOff, bs, buf, out err)) { payload = Array.Empty<byte>(); return false; }
        payload = new byte[PayloadLen];
        Array.Copy(buf, inSector, payload, 0, PayloadLen);
        return true;
    }

    // 轻量几何探测：只读设备长度与逻辑扇区大小，用于界面显示真实 LBA（WMI 的 Size 未必准）
    public static bool TryGeometry(int index, out long diskLength, out long bytesPerSector, out long lba, out string err)
    {
        diskLength = 0; bytesPerSector = 0; lba = 0; err = "";
        var h = CreateFileW(Dev(index), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == new IntPtr(-1)) { err = Win32Text(Marshal.GetLastWin32Error()); return false; }
        try
        {
            long len = DiskLength(h);
            if (len <= 0) { err = "读不到磁盘大小"; return false; }
            long bs = QueryBytesPerSector(h);
            diskLength = len; bytesPerSector = bs;
            lba = PayloadOffset(len) / bs;
            return true;
        }
        finally { CloseHandle(h); }
    }

    // ── 目标复核 / 介质标识 / 备份格式 ──

    public static bool ValidateTarget(int index, out DiskInfo? info, out string err)
    {
        info = null; err = "";
        var d = List().FirstOrDefault(x => x.Index == index);
        if (d == null) { err = $"找不到物理磁盘 PhysicalDrive{index}"; return false; }
        if (d.IsSystem) { err = $"拒绝操作系统盘 PhysicalDrive{index}（系统所在磁盘）"; return false; }
        if (!d.Removable)
        {
            err = $"PhysicalDrive{index} 不是可移动/USB 介质，已拒绝操作（仅支持 U 盘/外置盘）";
            return false;
        }
        if (d.Size <= 0 || d.Sectors < 4) { err = $"PhysicalDrive{index} 容量无效或过小，已拒绝操作"; return false; }
        info = d; return true;
    }

    private static string Sha256Hex(byte[] data)
    {
        using var sha = SHA256.Create();
        return Convert.ToHexString(sha.ComputeHash(data)).ToLowerInvariant();
    }

    private static string IdSource(DiskInfo di) => string.IsNullOrEmpty(di.Serial) ? "attributes" : "serial";

    private static string MediaIdentity(DiskInfo di, long len, long bps)
    {
        var serial = (di.Serial ?? "").Trim();
        var model = (di.Model ?? "").Trim();
        if (len <= 0 || bps <= 0 || (serial.Length == 0 && model.Length == 0)) return "";
        var canon = $"win|serial={serial}|model={model}|len={len}|bps={bps}";
        return Sha256Hex(Encoding.UTF8.GetBytes(canon));
    }

    private static string ClassifySectorKind(byte[] sector, int inSector)
    {
        var region = new byte[PayloadLen];
        Array.Copy(sector, inSector, region, 0, PayloadLen);
        var sigBytes = Encoding.UTF8.GetBytes(Sig);
        bool startsSig = true;
        for (int i = 0; i < sigBytes.Length; i++)
            if (region[i] != sigBytes[i]) { startsSig = false; break; }
        var txt = Encoding.UTF8.GetString(region);
        return (startsSig || txt.Contains("E:REMOVE_CMD=")) ? "snapshot" : "original";
    }

    private sealed class BackupMeta
    {
        public string Format = "", Kind = "", MediaId = "", MediaName = "", IdSource = "";
        public string Created = "", Sha256 = "", Device = "";
        public long TotalBytes = -1, Bps = -1, Lba = -1, InSector = -1, SectorOffset = -1, DataLen = -1;
        public byte[] Data = Array.Empty<byte>();
    }

    private static byte[] BuildBackupBytes(string kind, byte[] data, DiskInfo di, string mediaId,
                                           string idSource, long total, long bps, long lba,
                                           int inSector, long sectorOff, string device)
    {
        var hdr = new Dictionary<string, object>
        {
            ["format"] = BackupFormat,
            ["kind"] = kind,
            ["media_id"] = mediaId,
            ["media_name"] = di.Model ?? "",
            ["id_source"] = idSource,
            ["total_bytes"] = total,
            ["bps"] = bps,
            ["lba"] = lba,
            ["in_sector"] = inSector,
            ["sector_offset"] = sectorOff,
            ["created"] = DateTime.Now.ToString("yyyy-MM-ddTHH:mm:ss"),
            ["sha256"] = Sha256Hex(data),
            ["data_len"] = data.Length,
            ["device"] = device
        };
        var hb = JsonSerializer.SerializeToUtf8Bytes(hdr);
        using var ms = new MemoryStream();
        var magic = Encoding.ASCII.GetBytes(BackupMagic);
        ms.Write(magic, 0, magic.Length);
        ms.Write(hb, 0, hb.Length);
        ms.WriteByte((byte)'\n');
        ms.Write(data, 0, data.Length);
        return ms.ToArray();
    }

    private static string JsonStr(JsonElement r, string name)
    {
        return r.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String
            ? (v.GetString() ?? "") : "";
    }

    private static long JsonLong(JsonElement r, string name)
    {
        if (!r.TryGetProperty(name, out var v)) return -1;
        if (v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n)) return n;
        return long.TryParse(v.ToString(), out var p) ? p : -1;
    }

    private static bool TryParseBackup(byte[] raw, out BackupMeta meta, out string err)
    {
        meta = new BackupMeta(); err = "";
        var magic = Encoding.ASCII.GetBytes(BackupMagic);
        if (raw.Length <= magic.Length || !raw.AsSpan(0, magic.Length).SequenceEqual(magic))
        {
            err = "未识别的备份格式（缺少 TRSBAK2 头，可能是旧版或残缺文件）";
            return false;
        }
        int nl = Array.IndexOf(raw, (byte)'\n', magic.Length);
        if (nl < 0) { err = "备份文件头残缺"; return false; }
        string json;
        try { json = Encoding.UTF8.GetString(raw, magic.Length, nl - magic.Length); }
        catch { err = "备份文件头无法解析"; return false; }
        try
        {
            using var doc = JsonDocument.Parse(json);
            var r = doc.RootElement;
            if (r.ValueKind != JsonValueKind.Object) { err = "备份文件头格式错误"; return false; }
            meta.Format = JsonStr(r, "format");
            meta.Kind = JsonStr(r, "kind");
            meta.MediaId = JsonStr(r, "media_id");
            meta.MediaName = JsonStr(r, "media_name");
            meta.IdSource = JsonStr(r, "id_source");
            meta.Created = JsonStr(r, "created");
            meta.Sha256 = JsonStr(r, "sha256");
            meta.Device = JsonStr(r, "device");
            meta.TotalBytes = JsonLong(r, "total_bytes");
            meta.Bps = JsonLong(r, "bps");
            meta.Lba = JsonLong(r, "lba");
            meta.InSector = JsonLong(r, "in_sector");
            meta.SectorOffset = JsonLong(r, "sector_offset");
            meta.DataLen = JsonLong(r, "data_len");
        }
        catch (Exception e) { err = "备份文件头无法解析：" + e.Message; return false; }
        int dataOff = nl + 1;
        meta.Data = new byte[raw.Length - dataOff];
        Array.Copy(raw, dataOff, meta.Data, 0, meta.Data.Length);
        if (meta.Format != BackupFormat) { err = $"不支持的备份格式：{meta.Format}"; return false; }
        if (meta.Kind != "original" && meta.Kind != "snapshot") { err = $"备份类型无法识别：{meta.Kind}"; return false; }
        if (meta.Data.Length == 0) { err = "备份数据为空"; return false; }
        if (meta.DataLen != meta.Data.Length)
        {
            err = $"备份数据长度不符（文件 {meta.Data.Length} 字节，头记录 {meta.DataLen}）";
            return false;
        }
        if (!string.Equals(meta.Sha256, Sha256Hex(meta.Data), StringComparison.OrdinalIgnoreCase))
        {
            err = "备份校验值不符（文件损坏）";
            return false;
        }
        return true;
    }

    private static bool ValidateBackupForDisk(BackupMeta m, string curMediaId, long total, long bps,
                                              long lba, int inSector, long sectorOff, out string err)
    {
        err = "";
        if (string.IsNullOrEmpty(curMediaId)) { err = "无法确定当前盘的介质标识，拒绝恢复"; return false; }
        if (string.IsNullOrEmpty(m.MediaId)) { err = "备份缺少介质标识，无法确认属于当前盘，拒绝恢复"; return false; }
        if (m.MediaId != curMediaId) { err = "备份不属于当前盘（介质标识不匹配），拒绝恢复"; return false; }
        if (m.TotalBytes != total)
        {
            err = $"备份容量与当前盘不符（备份 {m.TotalBytes}，当前 {total} 字节），拒绝恢复";
            return false;
        }
        if (m.Bps != bps)
        {
            err = $"备份块长与当前盘不符（备份 {m.Bps}，当前 {bps} 字节），拒绝恢复";
            return false;
        }
        if (m.Data.Length != bps)
        {
            err = $"备份数据长度 {m.Data.Length} 与当前块长 {bps} 不符，拒绝恢复";
            return false;
        }
        if (m.Lba != lba || m.InSector != inSector || m.SectorOffset != sectorOff)
        {
            err = $"备份位置与当前盘几何不符（备份 LBA {m.Lba}，当前 LBA {lba}），拒绝恢复";
            return false;
        }
        if (m.Kind != "original")
        {
            err = "该备份是写入后的快照（snapshot），不是原始扇区备份，拒绝恢复";
            return false;
        }
        return true;
    }

    private static string SaveBackupVerified(byte[] bytes, string bdir, string tag, long lba, out string err)
    {
        err = "";
        string baseName = $"{tag}_LBA{lba}_{DateTime.Now:yyyyMMdd_HHmmss}";
        string path = Path.Combine(bdir, baseName + ".bak");
        int n = 1;
        while (File.Exists(path)) { path = Path.Combine(bdir, baseName + "_" + n + ".bak"); n++; }
        string tmp = path + ".tmp";
        try
        {
            Directory.CreateDirectory(bdir);
            using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(true);
            }
            var rb = File.ReadAllBytes(tmp);
            if (!rb.AsSpan().SequenceEqual(bytes)) throw new IOException("备份文件回读不一致");
            if (!TryParseBackup(rb, out _, out var perr)) throw new IOException(perr);
            File.Move(tmp, path, true);
            var rb2 = File.ReadAllBytes(path);
            if (!rb2.AsSpan().SequenceEqual(bytes)) throw new IOException("备份文件落盘后校验不一致");
            return Path.GetFileName(path);
        }
        catch (Exception ex)
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            try { if (File.Exists(path)) File.Delete(path); } catch { }
            err = ex.Message;
            return "";
        }
    }

    // ── 目标扇区空闲判定（与 usbdisk.target_region_status / DiskWriter 对齐）──

    private static bool IsZero(byte[] b, int start, int len)
    {
        if (start < 0 || start + len > b.Length) return false;
        for (int i = start; i < start + len; i++) if (b[i] != 0) return false;
        return true;
    }

    private static uint U32(byte[] b, int o) => BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(o, 4));
    private static ulong U64(byte[] b, int o) => BinaryPrimitives.ReadUInt64LittleEndian(b.AsSpan(o, 8));

    private static void AnalyzeLayout(byte[] block0, Func<long, byte[]?> readBlock, long totalBytes, long bs,
                                      long targetOff, long targetLen, out bool idle, out string reason)
    {
        idle = false; reason = "";
        if (block0 == null || block0.Length < 512 || block0.Length != bs) { reason = "读不到首块"; return; }
        long totalBlocks = bs > 0 ? totalBytes / bs : 0;
        long tStart = targetOff, tEnd = targetOff + targetLen;
        bool Overlap(long a, long b) => a < tEnd && tStart < b;
        if (block0[510] != 0x55 || block0[511] != 0xAA)
        {
            if (IsZero(block0, 0, block0.Length))
            {
                idle = true; reason = "空白盘（无分区表、首块全零），目标扇区未被占用"; return;
            }
            reason = "首块无有效分区表但含数据（可能是无分区文件系统），无法证明目标扇区空闲"; return;
        }
        var entries = new List<(int type, uint start, uint count)>();
        for (int i = 0; i < 4; i++)
        {
            int off = 446 + i * 16;
            if (off + 16 > block0.Length) break;
            int ptype = block0[off + 4];
            uint start = U32(block0, off + 8);
            uint count = U32(block0, off + 12);
            if (ptype != 0 && count > 0) entries.Add((ptype, start, count));
        }
        if (entries.Count == 0)
        {
            if (IsZero(block0, 0, 446) && IsZero(block0, 446, 64))
            {
                idle = true; reason = "空白 MBR（无分区），目标扇区未被占用"; return;
            }
            reason = "首块含引导/文件系统数据但无分区表，无法证明目标扇区空闲"; return;
        }
        foreach (var (ptype, start, count) in entries)
        {
            if (ptype == 0xEE)
            {
                var hdr = readBlock(1);
                if (hdr == null || hdr.Length < 92 || Encoding.ASCII.GetString(hdr, 0, 8) != "EFI PART")
                {
                    reason = "检测到 GPT 保护分区但读不到有效 GPT 头，无法证明目标扇区空闲"; return;
                }
                ulong partLba = U64(hdr, 72);
                uint num = U32(hdr, 80);
                uint esz = U32(hdr, 84);
                if (esz < 128 || num == 0 || num > 4096)
                {
                    reason = "GPT 分区表参数异常，无法证明目标扇区空闲"; return;
                }
                long entBytes = (long)num * esz;
                long entBlocks = (entBytes + bs - 1) / bs;
                if (Overlap((long)partLba * bs, ((long)partLba + entBlocks) * bs))
                {
                    reason = "目标扇区落在主 GPT 分区项区域内"; return;
                }
                long bakStart = (totalBlocks - 1 - entBlocks) * bs;
                long bakEnd = totalBlocks * bs;
                if (Overlap(bakStart, bakEnd))
                {
                    reason = "目标扇区落在备份 GPT 分区表/头区域内"; return;
                }
                using var raw = new MemoryStream();
                for (long k = 0; k < entBlocks; k++)
                {
                    var blk = readBlock((long)partLba + k);
                    if (blk == null || blk.Length != bs)
                    {
                        reason = "读 GPT 分区项失败，无法证明目标扇区空闲"; return;
                    }
                    raw.Write(blk, 0, blk.Length);
                }
                var entRaw = raw.ToArray();
                for (int i = 0; i < (int)num; i++)
                {
                    int eo = (int)(i * esz);
                    if (eo + 48 > entRaw.Length) break;
                    if (IsZero(entRaw, eo, 16)) continue;
                    ulong s = U64(entRaw, eo + 32);
                    ulong en = U64(entRaw, eo + 40);
                    if (s <= en && Overlap((long)s * bs, ((long)en + 1) * bs))
                    {
                        reason = $"目标扇区落在 GPT 分区 #{i + 1} 内"; return;
                    }
                }
            }
            else
            {
                foreach (long unit in new[] { 512L, bs })
                {
                    if (Overlap((long)start * unit, ((long)start + count) * unit))
                    {
                        reason = $"目标扇区落在 MBR 分区内（起始扇区 {start}，扇区数 {count}）"; return;
                    }
                }
            }
        }
        idle = true; reason = "目标扇区位于所有分区/分区表元数据之外";
    }

    private static bool CheckTargetIdleHandle(IntPtr h, long sectorOff, long bs, long len, out bool idle, out string reason)
    {
        idle = false; reason = "";
        var block0 = new byte[bs];
        if (!ReadAt(h, 0, bs, block0, out int e)) { reason = "读分区表失败：" + Win32Text(e); return false; }
        byte[]? ReadBlock(long lba)
        {
            var b = new byte[bs];
            if (!ReadAt(h, lba * bs, bs, b, out _)) return null;
            return b;
        }
        AnalyzeLayout(block0, ReadBlock, len, bs, sectorOff, bs, out idle, out reason);
        return true;
    }

    public static bool TryCheckIdle(int index, out bool idle, out string reason)
    {
        idle = false; reason = "";
        if (!ValidateTarget(index, out _, out string terr)) { reason = terr; return false; }
        var h = CreateFileW(Dev(index), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == new IntPtr(-1)) { reason = "打不开磁盘：" + Win32Text(Marshal.GetLastWin32Error()); return false; }
        try
        {
            long len = DiskLength(h);
            if (len <= 0) { reason = "读不到磁盘大小"; return false; }
            long bs = QueryBytesPerSector(h);
            long off = PayloadOffset(len);
            long sectorOff = off / bs * bs;
            return CheckTargetIdleHandle(h, sectorOff, bs, len, out idle, out reason);
        }
        finally { CloseHandle(h); }
    }

    private static string TryRollback(int index, long sectorOff, long bs, byte[] orig)
    {
        try
        {
            var h = CreateFileW(Dev(index), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_WRITE_THROUGH, IntPtr.Zero);
            if (h == new IntPtr(-1))
                return "失败（打开设备被拒：" + Win32Text(Marshal.GetLastWin32Error()) + "）";
            try
            {
                if (!WriteAt(h, sectorOff, bs, orig, out int e))
                    return "失败（写入：" + Win32Text(e) + "）";
            }
            finally { CloseHandle(h); }
            var hv = CreateFileW(Dev(index), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
            if (hv == new IntPtr(-1))
                return "失败（写入后重新打开校验被拒：" + Win32Text(Marshal.GetLastWin32Error()) + "）";
            try
            {
                var back = new byte[bs];
                if (!ReadAt(hv, sectorOff, bs, back, out int e2))
                    return "失败（回读：" + Win32Text(e2) + "）";
                for (int i = 0; i < bs; i++)
                    if (back[i] != orig[i]) return $"失败（回读第 {i} 字节不一致）";
            }
            finally { CloseHandle(hv); }
            return "成功（已写回原扇区并回读一致）";
        }
        catch (Exception ex) { return "失败（" + ex.Message + "）"; }
    }

    public static OpResult Inspect(int index)
    {
        var r = new OpResult();
        var h = CreateFileW(Dev(index), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == new IntPtr(-1)) { r.Win32 = Marshal.GetLastWin32Error(); r.Msg = "打不开磁盘：" + Win32Text(r.Win32); return r; }
        try
        {
            long len = DiskLength(h);
            if (len <= 0) { r.Msg = "读不到磁盘大小"; return r; }
            long bs = QueryBytesPerSector(h);
            long off = PayloadOffset(len);
            long sectorOff = off / bs * bs;
            int inSector = (int)(off - sectorOff);

            r.Lba = sectorOff / bs; r.BytesPerSector = bs; r.DiskLength = len;
            if (!ReadPayloadRegion(h, sectorOff, bs, inSector, out var sector, out int e))
            {
                r.Win32 = e;
                r.Msg = "读扇区失败：" + Win32Text(e);
                return r;
            }
            r.Sector = sector;
            var txt = Encoding.UTF8.GetString(sector);
            r.Ok = true;
            r.Msg = txt.Contains("E:REMOVE_CMD=") ? "本盘已含触发命令" : "本盘末区为空/非触发盘";
            return r;
        }
        finally { CloseHandle(h); }
    }

    public static OpResult Write(int index, string cmd, bool dedicatedConfirmed = false)
    {
        var r = new OpResult();
        if (!ValidateTarget(index, out var di, out var terr)) { r.Msg = terr; return r; }
        if (!dedicatedConfirmed)
        {
            r.Msg = "需要明确确认这是专用空盘或已完整备份的盘，已拒绝写入（未修改原盘）。";
            return r;
        }
        if (di == null) { r.Msg = "找不到物理磁盘"; return r; }

        long sectorOff = 0, bs = 512;
        int inSector = 0;
        string bname = "";
        byte[] orig = Array.Empty<byte>();
        byte[] buf = Array.Empty<byte>();
        string mediaId = "";

        var h = CreateFileW(Dev(index), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_WRITE_THROUGH, IntPtr.Zero);
        if (h == new IntPtr(-1)) { r.Win32 = Marshal.GetLastWin32Error(); r.Msg = "打不开磁盘：" + Win32Text(r.Win32); return r; }
        try
        {
            long len = DiskLength(h);
            if (len <= 0) { r.Msg = "读不到磁盘大小"; return r; }
            bs = QueryBytesPerSector(h);
            long off = PayloadOffset(len);
            sectorOff = off / bs * bs;
            inSector = (int)(off - sectorOff);
            r.Lba = sectorOff / bs; r.BytesPerSector = bs; r.DiskLength = len;

            // 1) 读回整个扇区原内容（4Kn 盘也要整块读写）
            orig = new byte[bs];
            if (!ReadAt(h, sectorOff, bs, orig, out int e0))
            {
                r.Win32 = e0;
                r.Msg = "读原扇区失败：" + Win32Text(e0) + "；写入=未执行；验证=未执行；回退=不需要。";
                return r;
            }

            // 2) 目标空闲判定（只读分区表）
            if (!CheckTargetIdleHandle(h, sectorOff, bs, len, out bool idle, out string idleReason))
            {
                r.Msg = "无法证明目标扇区空闲：" + idleReason + "，已拒绝写入（未修改原盘）。";
                return r;
            }
            r.Idle = idle; r.IdleReason = idleReason;
            if (!idle && !dedicatedConfirmed)
            {
                r.Msg = $"无法证明目标扇区空闲：{idleReason}。继续可能覆盖文件内容或分区元数据，已拒绝写入（未修改原盘）。请改用专用空盘，或明确确认这是已备份的专用盘后重试。";
                return r;
            }

            // 3) 介质标识（身份不明不允许写盘）
            mediaId = MediaIdentity(di, len, bs);
            if (mediaId.Length == 0)
            {
                r.Msg = "无法确定介质标识（缺少序列号/型号/容量），已中止写入（未修改原盘）。";
                return r;
            }

            // 4) 持久化并校验备份，失败立即中止（不改盘）
            var kind = ClassifySectorKind(orig, inSector);
            r.Kind = kind;
            byte[] backupBytes;
            try
            {
                backupBytes = BuildBackupBytes(kind, orig, di, mediaId, IdSource(di), len, bs,
                                               r.Lba, inSector, sectorOff, Dev(index));
            }
            catch (Exception ex)
            {
                r.Msg = "备份原扇区失败，已中止写入（未修改原盘）：" + ex.Message;
                return r;
            }
            var bdir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                                    "TeslaRootSSH", "backups");
            bname = SaveBackupVerified(backupBytes, bdir, $"PhysicalDrive{index}", r.Lba, out string berr);
            if (bname.Length == 0)
            {
                r.Msg = "备份原扇区失败，已中止写入（未修改原盘）：" + berr;
                return r;
            }

            // 5) 改尾部 512 字节，整块写回
            buf = (byte[])orig.Clone();
            var payload = BuildPayload(cmd);
            Array.Copy(payload, 0, buf, inSector, PayloadLen);
            if (!WriteAt(h, sectorOff, bs, buf, out int e))
            {
                r.Win32 = e;
                r.WriteState = "失败（" + Win32Text(e) + "）";
                CloseHandle(h); h = new IntPtr(-1);
                r.RollbackState = TryRollback(index, sectorOff, bs, orig);
                r.Msg = $"写扇区失败：写入={r.WriteState}；验证=未执行；回退={r.RollbackState}。";
                return r;
            }
        }
        finally { if (h != new IntPtr(-1)) CloseHandle(h); }

        r.WriteState = "成功";
        // 6) 关掉句柄重新打开做整块回读校验，绕开写缓存；短读立即报错
        string verifyErr = "";
        var hv = CreateFileW(Dev(index), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (hv == new IntPtr(-1))
        {
            r.Win32 = Marshal.GetLastWin32Error();
            verifyErr = "重新打开失败：" + Win32Text(r.Win32);
        }
        else
        {
            try
            {
                var back = new byte[bs];
                if (!ReadAt(hv, sectorOff, bs, back, out int ev))
                {
                    r.Win32 = ev;
                    verifyErr = "回读失败：" + Win32Text(ev);
                }
                else
                {
                    for (int i = 0; i < bs; i++)
                    {
                        if (back[i] != buf[i])
                        {
                            verifyErr = $"第 {i} 字节不一致（读出 0x{back[i]:X2}，应为 0x{buf[i]:X2}）";
                            break;
                        }
                    }
                }
            }
            finally { CloseHandle(hv); }
        }
        if (verifyErr.Length > 0)
        {
            r.VerifyState = "失败（" + verifyErr + "）";
            r.RollbackState = TryRollback(index, sectorOff, bs, orig);
            r.Msg = $"回读校验失败：写入={r.WriteState}；验证={r.VerifyState}；回退={r.RollbackState}。";
            return r;
        }
        r.VerifyState = $"一致（整块 {bs} 字节）";
        r.RollbackState = "不需要";
        r.Ok = true; r.Backup = bname;
        string idleText = r.Idle ? "目标扇区位于所有分区/分区表元数据之外"
            : $"无法证明目标扇区空闲（{r.IdleReason}），已按专用盘确认继续";
        r.Msg = $"成功：已写入末 512 字节（LBA {r.Lba}，{bs} 字节扇区），回读校验一致（写入={r.WriteState}；验证={r.VerifyState}；回退={r.RollbackState}）。目标扇区：{idleText}。备份类型：{r.Kind}。注意：不保证保留盘上原有文件，请仅使用专用盘。";
        return r;
    }

    public static OpResult Restore(int index, bool confirmed = false)
    {
        var r = new OpResult();
        if (!ValidateTarget(index, out var di, out var terr)) { r.Msg = terr; return r; }
        if (!confirmed)
        {
            r.Msg = "需要明确确认恢复操作，已拒绝恢复（未修改原盘）。";
            return r;
        }
        if (di == null) { r.Msg = "找不到物理磁盘"; return r; }

        long sectorOff = 0, bs = 512;
        int inSector = 0;
        BackupMeta? best = null;
        string bestPath = "";
        byte[] cur = Array.Empty<byte>();

        var h = CreateFileW(Dev(index), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_WRITE_THROUGH, IntPtr.Zero);
        if (h == new IntPtr(-1)) { r.Win32 = Marshal.GetLastWin32Error(); r.Msg = "打不开磁盘：" + Win32Text(r.Win32); return r; }
        try
        {
            long len = DiskLength(h);
            if (len <= 0) { r.Msg = "读不到磁盘大小"; return r; }
            bs = QueryBytesPerSector(h);
            long off = PayloadOffset(len);
            sectorOff = off / bs * bs;
            inSector = (int)(off - sectorOff);
            r.Lba = sectorOff / bs; r.BytesPerSector = bs; r.DiskLength = len;

            var curId = MediaIdentity(di, len, bs);
            if (curId.Length == 0) { r.Msg = "无法确定当前盘的介质标识，拒绝恢复。"; return r; }

            var bdir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                                    "TeslaRootSSH", "backups");
            if (!Directory.Exists(bdir)) { r.Msg = "没有找到该盘的原始扇区备份。"; return r; }
            var files = Directory.GetFiles(bdir, "*.bak");
            bool sawLegacy = false, sawSnapshot = false, sawMismatch = false, sawCorrupt = false;
            foreach (var f in files)
            {
                byte[] raw;
                try { raw = File.ReadAllBytes(f); } catch { sawCorrupt = true; continue; }
                if (!TryParseBackup(raw, out var m, out var perr))
                {
                    if (perr.Contains("未识别") || perr.Contains("格式")) sawLegacy = true;
                    else sawCorrupt = true;
                    continue;
                }
                if (m.Kind == "snapshot")
                {
                    if (m.MediaId == curId && m.TotalBytes == len) sawSnapshot = true;
                    continue;
                }
                if (!ValidateBackupForDisk(m, curId, len, bs, r.Lba, inSector, sectorOff, out _))
                {
                    sawMismatch = true;
                    continue;
                }
                if (best == null || string.CompareOrdinal(m.Created, best.Created) > 0 ||
                    (m.Created == best.Created && File.GetLastWriteTimeUtc(f) > File.GetLastWriteTimeUtc(bestPath)))
                {
                    best = m; bestPath = f;
                }
            }
            if (best == null)
            {
                if (sawSnapshot) r.Msg = "只找到写入后的快照备份（snapshot），没有原始扇区备份，拒绝恢复。";
                else if (sawLegacy) r.Msg = "找到的备份是旧版/未识别格式，缺少介质标识与校验，无法确认属于当前盘，已拒绝恢复。";
                else if (sawCorrupt) r.Msg = "找到的备份文件残缺或校验失败，已拒绝恢复。";
                else if (sawMismatch) r.Msg = "找到的备份与当前盘的介质标识/容量/块长/位置不匹配，拒绝恢复。";
                else r.Msg = "没有找到该盘的原始扇区备份。";
                return r;
            }

            // 读取当前扇区用于校验失败时回退
            cur = new byte[bs];
            if (!ReadAt(h, sectorOff, bs, cur, out int e0))
            {
                r.Win32 = e0;
                r.Msg = "读取当前扇区失败：" + Win32Text(e0) + "；写入=未执行；验证=未执行；回退=不需要。";
                return r;
            }

            if (!WriteAt(h, sectorOff, bs, best.Data, out int e))
            {
                r.Win32 = e;
                r.WriteState = "失败（" + Win32Text(e) + "）";
                CloseHandle(h); h = new IntPtr(-1);
                r.RollbackState = TryRollback(index, sectorOff, bs, cur);
                r.Msg = $"恢复写入失败：写入={r.WriteState}；验证=未执行；回退={r.RollbackState}。";
                return r;
            }
        }
        finally { if (h != new IntPtr(-1)) CloseHandle(h); }

        r.WriteState = "成功";
        string verifyErr = "";
        var hv = CreateFileW(Dev(index), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (hv == new IntPtr(-1))
        {
            r.Win32 = Marshal.GetLastWin32Error();
            verifyErr = "重新打开失败：" + Win32Text(r.Win32);
        }
        else
        {
            try
            {
                var back = new byte[bs];
                if (!ReadAt(hv, sectorOff, bs, back, out int ev))
                {
                    r.Win32 = ev;
                    verifyErr = "回读失败：" + Win32Text(ev);
                }
                else
                {
                    var want = best!.Data;
                    for (int i = 0; i < bs; i++)
                    {
                        if (back[i] != want[i])
                        {
                            verifyErr = $"第 {i} 字节不一致（读出 0x{back[i]:X2}，应为 0x{want[i]:X2}）";
                            break;
                        }
                    }
                }
            }
            finally { CloseHandle(hv); }
        }
        if (verifyErr.Length > 0)
        {
            r.VerifyState = "失败（" + verifyErr + "）";
            r.RollbackState = TryRollback(index, sectorOff, bs, cur);
            r.Msg = $"恢复回读校验失败：写入={r.WriteState}；验证={r.VerifyState}；回退={r.RollbackState}。";
            return r;
        }
        r.VerifyState = $"一致（整块 {bs} 字节）";
        r.RollbackState = "不需要";
        r.Ok = true;
        r.Msg = $"已恢复原扇区：{Path.GetFileName(bestPath)}（写入={r.WriteState}；验证={r.VerifyState}；回退={r.RollbackState}）。";
        return r;
    }
}
