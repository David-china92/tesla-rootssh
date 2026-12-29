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
    public bool SystemKnown { get; set; }
    public long Sectors => Size / 512;
    public long Lba => Sectors - 2;
    public bool Removable => Media.Contains("Removable", StringComparison.OrdinalIgnoreCase)
                             || Interface.Contains("USB", StringComparison.OrdinalIgnoreCase);
    public bool Eligible => SystemKnown && !IsSystem && Removable && Size > 0 && Sectors >= 4;
    public string Label => $"PhysicalDrive{Index} | {Model} | {Size / 1e9:F1} GB | {Sectors} 扇区";
}

public sealed class TargetInfo
{
    public int Index;
    public string MediaId = "";
    public string IdSource = "";
    public string Model = "";
    public long DiskLength;
    public long BytesPerSector;
    public long Lba;
    public long InSector;
    public long SectorOffset;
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

    // 枚举物理磁盘（PowerShell Win32_DiskDrive -> JSON），核对系统卷/启动/系统分区所在盘集合；
    // 查询失败或结果为空时 SystemKnown=false，所有盘均不允许变更。
    public static List<DiskInfo> List()
    {
        var list = new List<DiskInfo>();
        string ps = "$sys = @(); $ok = $false; "
            + "try { $parts = @(); "
            + "try { $parts += Get-Partition -DriveLetter ($env:SystemDrive.TrimEnd(':')) -ErrorAction Stop } catch {} "
            + "try { $parts += Get-Partition -ErrorAction Stop | Where-Object { $_.IsSystem -or $_.IsBoot -or $_.IsActive } } catch {} "
            + "foreach ($p in $parts) { if ($null -ne $p.DiskNumber) { $sys += [int]$p.DiskNumber } } "
            + "if ($sys.Count -gt 0) { $ok = $true } } catch {} "
            + "if (-not $ok) { try { $ld = Get-CimInstance Win32_LogicalDisk -Filter \"DeviceID='$env:SystemDrive'\" -ErrorAction Stop; "
            + "$parts = @($ld | Get-CimAssociatedInstance -Association Win32_LogicalDiskToPartition -ErrorAction Stop); "
            + "$disks = @($parts | Get-CimAssociatedInstance -Association Win32_DiskPartitionToDiskDrive -ErrorAction Stop); "
            + "foreach ($d in $disks) { if ($null -ne $d.Index) { $sys += [int]$d.Index } } "
            + "if ($sys.Count -gt 0) { $ok = $true } } catch {} } "
            + "$sys = @($sys | Select-Object -Unique); "
            + "Get-CimInstance Win32_DiskDrive | Select-Object Index,Model,Size,InterfaceType,MediaType,SerialNumber,"
            + "@{N='IsSystem';E={$sys -contains [int]$_.Index}},@{N='SystemKnown';E={$ok}} | ConvertTo-Json -Compress";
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

    private static bool JsonBool(JsonElement e, string name)
    {
        if (!e.TryGetProperty(name, out var v)) return false;
        if (v.ValueKind == JsonValueKind.True) return true;
        if (v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var n)) return n != 0;
        if (v.ValueKind == JsonValueKind.String && bool.TryParse(v.GetString(), out var b)) return b;
        return false;
    }

    private static DiskInfo Parse(JsonElement e)
    {
        long size = 0;
        if (e.TryGetProperty("Size", out var s))
        {
            if (s.ValueKind == JsonValueKind.Number) size = s.GetInt64();
            else long.TryParse(s.ToString(), out size);
        }
        return new DiskInfo
        {
            Index = e.TryGetProperty("Index", out var i) ? i.GetInt32() : 0,
            Model = e.TryGetProperty("Model", out var m) ? (m.GetString() ?? "").Trim() : "",
            Size = size,
            Interface = e.TryGetProperty("InterfaceType", out var it) ? (it.GetString() ?? "") : "",
            Media = e.TryGetProperty("MediaType", out var mt) ? (mt.GetString() ?? "") : "",
            Serial = e.TryGetProperty("SerialNumber", out var sn) ? (sn.GetString() ?? "").Trim() : "",
            IsSystem = JsonBool(e, "IsSystem"),
            SystemKnown = JsonBool(e, "SystemKnown")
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

    private static long QueryBytesPerSector(IntPtr h)
    {
        IntPtr buf = Marshal.AllocHGlobal(1024);
        try
        {
            if (DeviceIoControlRaw(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IntPtr.Zero, 0, buf, 1024, out _, IntPtr.Zero))
            {
                uint bps = (uint)Marshal.ReadInt32(buf, 20);
                if (bps >= 512 && bps <= 65536 && (bps & (bps - 1)) == 0) return bps;
            }
        }
        finally { Marshal.FreeHGlobal(buf); }
        return 512;
    }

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
        public long InSector;
        public string Backup = "";
        public byte[]? Sector;
        public long BytesPerSector = 512;
        public long DiskLength;
        public int Win32;
        public string Kind = "";
        public string WriteState = "未执行";
        public string VerifyState = "未执行";
        public string RollbackState = "不需要";
        public bool Idle;
        public string IdleReason = "";
        public bool IdentityMismatch;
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

    private static bool ReadPayloadRegion(IntPtr h, long sectorOff, long bs, int inSector, out byte[] payload, out int err)
    {
        var buf = new byte[bs];
        if (!ReadAt(h, sectorOff, bs, buf, out err)) { payload = Array.Empty<byte>(); return false; }
        payload = new byte[PayloadLen];
        Array.Copy(buf, inSector, payload, 0, PayloadLen);
        return true;
    }

    public static bool TryGeometry(int index, out long diskLength, out long bytesPerSector,
                                   out long lba, out long inSector, out string err)
    {
        diskLength = 0; bytesPerSector = 0; lba = 0; inSector = 0; err = "";
        var h = CreateFileW(Dev(index), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == new IntPtr(-1)) { err = Win32Text(Marshal.GetLastWin32Error()); return false; }
        try
        {
            long len = DiskLength(h);
            if (len <= 0) { err = "读不到磁盘大小"; return false; }
            long bs = QueryBytesPerSector(h);
            long off = PayloadOffset(len);
            long sectorOff = off / bs * bs;
            diskLength = len; bytesPerSector = bs;
            lba = sectorOff / bs; inSector = off - sectorOff;
            return true;
        }
        finally { CloseHandle(h); }
    }

    // ── 目标复核 / 介质标识 ──

    public static bool ValidateTarget(int index, out DiskInfo? info, out string err)
    {
        info = null; err = "";
        var d = List().FirstOrDefault(x => x.Index == index);
        if (d == null) { err = $"找不到物理磁盘 PhysicalDrive{index}（或磁盘枚举失败）"; return false; }
        if (!d.SystemKnown)
        {
            err = $"无法确认系统卷/启动/系统分区所在磁盘集合（查询失败或结果为空），已拒绝操作 PhysicalDrive{index}";
            return false;
        }
        if (d.IsSystem) { err = $"拒绝操作系统盘 PhysicalDrive{index}（系统/启动分区所在磁盘）"; return false; }
        if (!d.Removable)
        {
            err = $"PhysicalDrive{index} 不是可移动/USB 介质，已拒绝操作（仅支持 U 盘/外置盘）";
            return false;
        }
        if (d.Size <= 0 || d.Sectors < 4) { err = $"PhysicalDrive{index} 容量无效或过小，已拒绝操作"; return false; }
        info = d; return true;
    }

    public static bool PrepareTarget(int index, out TargetInfo? target, out string err)
    {
        target = null; err = "";
        if (!ValidateTarget(index, out var di, out err) || di == null) return false;
        var h = CreateFileW(Dev(index), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == new IntPtr(-1)) { err = "打不开磁盘：" + Win32Text(Marshal.GetLastWin32Error()); return false; }
        try
        {
            long len = DiskLength(h);
            if (len <= 0) { err = "读不到磁盘大小"; return false; }
            long bs = QueryBytesPerSector(h);
            if (bs < 512 || bs > 65536 || (bs & (bs - 1)) != 0) { err = "不支持的介质块长：" + bs; return false; }
            long off = PayloadOffset(len);
            long sectorOff = off / bs * bs;
            var mediaId = MediaIdentity(di, len, bs);
            if (mediaId.Length == 0) { err = "无法确定介质标识（缺少序列号/型号/容量），已拒绝操作"; return false; }
            target = new TargetInfo
            {
                Index = index,
                MediaId = mediaId,
                IdSource = IdSource(di),
                Model = di.Model,
                DiskLength = len,
                BytesPerSector = bs,
                Lba = sectorOff / bs,
                InSector = off - sectorOff,
                SectorOffset = sectorOff
            };
            return true;
        }
        finally { CloseHandle(h); }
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

    // ── 备份格式 v2（严格字段类型/完整头校验）──

    private sealed class BackupMeta
    {
        public string Format = "", Kind = "", MediaId = "", MediaName = "", IdSource = "";
        public string Created = "", Sha256 = "", Device = "";
        public string LayoutSha256 = "", PostSha256 = "", PayloadSha256 = "";
        public long TotalBytes = -1, Bps = -1, Lba = -1, InSector = -1, SectorOffset = -1, DataLen = -1;
        public byte[] Data = Array.Empty<byte>();
    }

    private static byte[] BuildBackupBytes(string kind, byte[] data, DiskInfo di, string mediaId,
                                           string idSource, long total, long bps, long lba,
                                           int inSector, long sectorOff, string device,
                                           string layoutSha, string postSha, string payloadSha)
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
            ["device"] = device,
            ["layout_sha256"] = layoutSha,
            ["post_sha256"] = postSha,
            ["payload_sha256"] = payloadSha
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

    private static bool IsHex64(string? s)
    {
        if (s == null || s.Length != 64) return false;
        foreach (char c in s)
        {
            char l = char.ToLowerInvariant(c);
            if (!((l >= '0' && l <= '9') || (l >= 'a' && l <= 'f'))) return false;
        }
        return true;
    }

    private static bool TryGetStr(JsonElement r, string name, out string v)
    {
        v = "";
        if (!r.TryGetProperty(name, out var p) || p.ValueKind != JsonValueKind.String) return false;
        v = p.GetString() ?? "";
        return true;
    }

    private static bool TryGetLong(JsonElement r, string name, out long v)
    {
        v = -1;
        if (!r.TryGetProperty(name, out var p) || p.ValueKind != JsonValueKind.Number) return false;
        return p.TryGetInt64(out v);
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
            if (!TryGetStr(r, "format", out meta.Format)
                || !TryGetStr(r, "kind", out meta.Kind)
                || !TryGetStr(r, "media_id", out meta.MediaId)
                || !TryGetStr(r, "media_name", out meta.MediaName)
                || !TryGetStr(r, "id_source", out meta.IdSource)
                || !TryGetStr(r, "created", out meta.Created)
                || !TryGetStr(r, "sha256", out meta.Sha256)
                || !TryGetStr(r, "device", out meta.Device)
                || !TryGetStr(r, "layout_sha256", out meta.LayoutSha256)
                || !TryGetStr(r, "post_sha256", out meta.PostSha256)
                || !TryGetStr(r, "payload_sha256", out meta.PayloadSha256))
            {
                err = "备份文件头字段缺失或类型错误";
                return false;
            }
            if (!TryGetLong(r, "total_bytes", out meta.TotalBytes)
                || !TryGetLong(r, "bps", out meta.Bps)
                || !TryGetLong(r, "lba", out meta.Lba)
                || !TryGetLong(r, "in_sector", out meta.InSector)
                || !TryGetLong(r, "sector_offset", out meta.SectorOffset)
                || !TryGetLong(r, "data_len", out meta.DataLen))
            {
                err = "备份文件头数字字段缺失或类型错误";
                return false;
            }
        }
        catch (Exception e) { err = "备份文件头无法解析：" + e.Message; return false; }
        int dataOff = nl + 1;
        meta.Data = new byte[raw.Length - dataOff];
        Array.Copy(raw, dataOff, meta.Data, 0, meta.Data.Length);
        if (meta.Format != BackupFormat) { err = $"不支持的备份格式：{meta.Format}"; return false; }
        if (meta.Kind != "original" && meta.Kind != "snapshot") { err = $"备份类型无法识别：{meta.Kind}"; return false; }
        if (meta.IdSource != "serial" && meta.IdSource != "attributes" && meta.IdSource != "uuid")
        { err = $"备份介质标识来源无法识别：{meta.IdSource}"; return false; }
        if (!IsHex64(meta.MediaId)) { err = "备份介质标识格式错误"; return false; }
        if (!IsHex64(meta.Sha256) || !IsHex64(meta.LayoutSha256)
            || !IsHex64(meta.PostSha256) || !IsHex64(meta.PayloadSha256))
        { err = "备份校验值字段格式错误"; return false; }
        if (meta.TotalBytes <= 0) { err = "备份容量字段无效"; return false; }
        if (meta.Bps < 512 || meta.Bps > 65536 || (meta.Bps & (meta.Bps - 1)) != 0)
        { err = $"备份块长字段无效：{meta.Bps}"; return false; }
        if (meta.Lba < 0 || meta.SectorOffset < 0) { err = "备份位置字段无效"; return false; }
        if (meta.InSector < 0 || meta.InSector + PayloadLen > meta.Bps)
        { err = "备份块内偏移字段无效"; return false; }
        if (meta.Data.Length == 0) { err = "备份数据为空"; return false; }
        if (meta.DataLen != meta.Data.Length || meta.DataLen != meta.Bps)
        {
            err = $"备份数据长度不符（文件 {meta.Data.Length} 字节，头记录 {meta.DataLen}，块长 {meta.Bps}）";
            return false;
        }
        if (!string.Equals(meta.Sha256, Sha256Hex(meta.Data), StringComparison.OrdinalIgnoreCase))
        {
            err = "备份校验值不符（文件损坏）";
            return false;
        }
        return true;
    }

    private static bool ValidateBackupRecord(BackupMeta m, out string err)
    {
        err = "";
        if (m.Data.Length != m.DataLen || m.Data.Length != m.Bps)
        { err = $"备份数据长度 {m.Data.Length} 与头记录/块长不符"; return false; }
        if (!string.Equals(m.Sha256, Sha256Hex(m.Data), StringComparison.OrdinalIgnoreCase))
        { err = "备份校验值不符（数据与头不一致）"; return false; }
        if (m.InSector < 0 || m.InSector + PayloadLen > m.Bps)
        { err = "备份块内偏移无效"; return false; }
        var kind = ClassifySectorKind(m.Data, (int)m.InSector);
        if (kind != m.Kind)
        { err = $"备份类型与内容不一致（头为 {m.Kind}，内容判定为 {kind}）"; return false; }
        return true;
    }

    private static bool ValidateBackupForDisk(BackupMeta m, string curId, string curSource,
                                              long total, long bps, long lba, int inSector,
                                              long sectorOff, bool requireStrong, out string err)
    {
        err = "";
        if (string.IsNullOrEmpty(curId)) { err = "无法确定当前盘的介质标识，拒绝恢复"; return false; }
        if (!ValidateBackupRecord(m, out err)) return false;
        if (requireStrong)
        {
            if (curSource != "serial")
            {
                err = "当前盘介质标识不足（缺少序列号，仅型号+容量+块长相同），无法唯一确认属于当前盘，拒绝自动恢复";
                return false;
            }
            if (m.IdSource != "serial")
            {
                err = "备份介质标识不足（缺少序列号），拒绝自动恢复";
                return false;
            }
        }
        else if (m.IdSource != curSource)
        {
            err = "备份介质标识来源与当前盘不一致，拒绝恢复";
            return false;
        }
        if (m.MediaId != curId) { err = "备份不属于当前盘（介质标识不匹配），拒绝恢复"; return false; }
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

    // 独占临时文件 + fsync/close 检查 + 完整回读 + 禁止覆盖发布 + 只清理本次创建文件
    private static string SaveBackupVerified(byte[] bytes, string bdir, string tag, long lba, out string err)
    {
        err = "";
        string baseName = $"{tag}_LBA{lba}_{DateTime.Now:yyyyMMdd_HHmmss}";
        string tmp = "";
        string createdFinal = "";
        try
        {
            Directory.CreateDirectory(bdir);
            int attempt = 0;
            while (true)
            {
                string cand = Path.Combine(bdir, $".{baseName}.{Environment.ProcessId}.{Guid.NewGuid():N}.tmp");
                FileStream? fs = null;
                try
                {
                    fs = new FileStream(cand, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                    tmp = cand;
                }
                catch (IOException) when (File.Exists(cand) && attempt++ < 1000)
                {
                    continue;
                }
                using (fs)
                {
                    fs!.Write(bytes, 0, bytes.Length);
                    fs.Flush(true);
                }
                break;
            }
            var rb = File.ReadAllBytes(tmp);
            if (!rb.AsSpan().SequenceEqual(bytes)) throw new IOException("备份文件回读不一致");
            if (!TryParseBackup(rb, out _, out var perr)) throw new IOException(perr);
            int n = 0;
            while (true)
            {
                string name = baseName + (n == 0 ? "" : "_" + n) + ".bak";
                string finalPath = Path.Combine(bdir, name);
                if (File.Exists(finalPath)) { n++; continue; }
                try
                {
                    File.Move(tmp, finalPath);
                    tmp = "";
                    createdFinal = finalPath;
                    break;
                }
                catch (IOException) when (File.Exists(finalPath) && n++ < 10000)
                {
                    continue;
                }
            }
            if (createdFinal.Length == 0) throw new IOException("无法生成不重名的备份文件名");
            var rb2 = File.ReadAllBytes(createdFinal);
            if (!rb2.AsSpan().SequenceEqual(bytes)) throw new IOException("备份文件落盘后校验不一致");
            return Path.GetFileName(createdFinal);
        }
        catch (Exception ex)
        {
            try { if (tmp.Length > 0 && File.Exists(tmp)) File.Delete(tmp); } catch { }
            try { if (createdFinal.Length > 0 && File.Exists(createdFinal)) File.Delete(createdFinal); } catch { }
            err = ex.Message;
            return "";
        }
    }

    private static FileStream? AcquireLock(string bdir, string mediaId, out string err)
    {
        err = "";
        try
        {
            Directory.CreateDirectory(bdir);
            var path = Path.Combine(bdir, ".lock_" + mediaId + ".lock");
            return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        }
        catch (IOException)
        {
            err = "该盘正在被另一个写盘/备份/恢复操作占用，请稍后重试";
            return null;
        }
        catch (Exception ex)
        {
            err = "无法创建锁文件：" + ex.Message;
            return null;
        }
    }

    // ── 目标扇区空闲判定 / 布局指纹 / 写后状态（与 usbdisk.py / DiskWriter 对齐）──

    private static bool IsZero(byte[] b, int start, int len)
    {
        if (start < 0 || start + len > b.Length) return false;
        for (int i = start; i < start + len; i++) if (b[i] != 0) return false;
        return true;
    }

    private static uint U32(byte[] b, int o) => BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(o, 4));
    private static ulong U64(byte[] b, int o) => BinaryPrimitives.ReadUInt64LittleEndian(b.AsSpan(o, 8));

    private static List<(int type, uint start, uint count)> MbrEntries(byte[] block0)
    {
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
        return entries;
    }

    private static void AnalyzeLayout(byte[] block0, Func<long, byte[]?> readBlock, long totalBytes, long bs,
                                      long targetOff, long targetLen, out bool idle, out string reason)
    {
        idle = false; reason = "";
        if (block0 == null || block0.Length < 512 || block0.Length != bs) { reason = "读不到首块"; return; }
        long totalBlocks = bs > 0 ? totalBytes / bs : 0;
        long total512 = totalBytes / 512;
        long tStart = targetOff, tEnd = targetOff + targetLen;
        bool Overlap(long a, long b) => a < tEnd && tStart < b;
        if (block0[510] != 0x55 || block0[511] != 0xAA)
        {
            if (IsZero(block0, 0, block0.Length))
            {
                reason = "首块全零且无有效分区表（布局未知），无法证明目标扇区空闲"; return;
            }
            reason = "首块无有效分区表但含数据（可能是无分区文件系统），无法证明目标扇区空闲"; return;
        }
        var entries = MbrEntries(block0);
        if (entries.Count == 0)
        {
            reason = "首块无有效分区表项（空/无效 MBR，布局未知），无法证明目标扇区空闲"; return;
        }
        foreach (var (ptype, start, count) in entries)
        {
            if (start == 0 || (ptype != 0xEE && (long)start + count > total512 + 1))
            {
                reason = $"MBR 分区表项参数无效（起始扇区 {start}，扇区数 {count}），无法证明目标扇区空闲"; return;
            }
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
                long entBlocks = ((long)num * esz + bs - 1) / bs;
                if ((long)partLba < 2 || (long)partLba + entBlocks > totalBlocks)
                {
                    reason = "GPT 分区项区域越界，无法证明目标扇区空闲"; return;
                }
                if (Overlap((long)partLba * bs, ((long)partLba + entBlocks) * bs))
                {
                    reason = "目标扇区落在主 GPT 分区项区域内"; return;
                }
                long bakStart = (totalBlocks - 1 - entBlocks) * bs;
                long bakEnd = totalBlocks * bs;
                if (bakStart < 0 || Overlap(bakStart, bakEnd))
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
        var tb = readBlock(targetOff / bs);
        if (tb == null || tb.Length != bs)
        {
            reason = "读目标扇区失败，无法证明目标扇区空闲"; return;
        }
        if (!IsZero(tb, 0, tb.Length))
        {
            reason = "目标扇区已有数据，无法证明目标扇区空闲"; return;
        }
        idle = true; reason = "目标扇区位于所有分区/分区表元数据之外且当前为空";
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

    private static bool LayoutFingerprintFromHandle(IntPtr h, long bs, long totalBytes, out string fp, out string err)
    {
        fp = ""; err = "";
        var block0 = new byte[bs];
        if (!ReadAt(h, 0, bs, block0, out int e0))
        { err = "读首块失败：" + Win32Text(e0); return false; }
        byte[]? ReadBlock(long lba)
        {
            var b = new byte[bs];
            if (!ReadAt(h, lba * bs, bs, b, out _)) return null;
            return b;
        }
        using var ms = new MemoryStream();
        ms.Write(block0, 0, block0.Length);
        var entries = MbrEntries(block0);
        if (entries.Any(x => x.type == 0xEE))
        {
            long totalBlocks = totalBytes / bs;
            var hdr = ReadBlock(1);
            if (hdr == null || hdr.Length != bs || Encoding.ASCII.GetString(hdr, 0, 8) != "EFI PART")
            { err = "GPT 头无效"; return false; }
            ulong partLba = U64(hdr, 72);
            uint num = U32(hdr, 80);
            uint esz = U32(hdr, 84);
            if (esz < 128 || num == 0 || num > 4096) { err = "GPT 分区表参数异常"; return false; }
            long entBlocks = ((long)num * esz + bs - 1) / bs;
            if ((long)partLba < 2 || (long)partLba + entBlocks > totalBlocks || totalBlocks - 1 - entBlocks < 0)
            { err = "GPT 区域越界"; return false; }
            ms.Write(hdr, 0, hdr.Length);
            for (long k = 0; k < entBlocks; k++)
            {
                var blk = ReadBlock((long)partLba + k);
                if (blk == null || blk.Length != bs) { err = "读 GPT 分区项失败"; return false; }
                ms.Write(blk, 0, blk.Length);
            }
            var bakHdr = ReadBlock(totalBlocks - 1);
            if (bakHdr == null || bakHdr.Length != bs) { err = "读备份 GPT 头失败"; return false; }
            ms.Write(bakHdr, 0, bakHdr.Length);
            for (long k = 0; k < entBlocks; k++)
            {
                var blk = ReadBlock(totalBlocks - 1 - entBlocks + k);
                if (blk == null || blk.Length != bs) { err = "读备份 GPT 分区项失败"; return false; }
                ms.Write(blk, 0, blk.Length);
            }
        }
        fp = Sha256Hex(ms.ToArray());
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

    private static bool TryConfirmIdentity(int index, string expectedId, long expectedTotal,
                                           long expectedBps, long expectedLba, out string err)
    {
        err = "";
        if (!ValidateTarget(index, out var di, out string terr) || di == null)
        {
            err = "无法确认设备身份：" + terr; return false;
        }
        var h = CreateFileW(Dev(index), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == new IntPtr(-1))
        {
            err = "无法打开设备核对身份：" + Win32Text(Marshal.GetLastWin32Error()); return false;
        }
        try
        {
            long len = DiskLength(h);
            if (len <= 0) { err = "无法读取设备容量"; return false; }
            long bs = QueryBytesPerSector(h);
            var id = MediaIdentity(di, len, bs);
            if (id != expectedId) { err = "介质标识已变化"; return false; }
            if (len != expectedTotal) { err = "容量已变化"; return false; }
            if (bs != expectedBps) { err = "块长已变化"; return false; }
            long lba = PayloadOffset(len) / bs;
            if (lba != expectedLba) { err = "目标 LBA 已变化"; return false; }
            return true;
        }
        finally { CloseHandle(h); }
    }

    private static string TryRollback(int index, long sectorOff, long bs, byte[] orig,
                                      string expectedId, long expectedTotal, long expectedBps,
                                      long expectedLba)
    {
        if (!TryConfirmIdentity(index, expectedId, expectedTotal, expectedBps, expectedLba, out string pre))
            return "未执行（无法确认原设备身份/几何：" + pre + "）";
        try
        {
            var h = CreateFileW(Dev(index), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_WRITE_THROUGH, IntPtr.Zero);
            if (h == new IntPtr(-1))
                return "失败（打开设备被拒：" + Win32Text(Marshal.GetLastWin32Error()) + "）";
            if (!TryConfirmIdentity(index, expectedId, expectedTotal, expectedBps, expectedLba, out string post))
            {
                CloseHandle(h);
                return "未执行（打开后无法确认原设备身份/几何：" + post + "）";
            }
            int werr = 0;
            bool wrote = WriteAt(h, sectorOff, bs, orig, out werr);
            bool closed = CloseHandle(h);
            int cerr = closed ? 0 : Marshal.GetLastWin32Error();
            if (!wrote) return "失败（写入：" + Win32Text(werr) + "）";
            if (!closed) return "失败（关闭句柄：" + Win32Text(cerr) + "）";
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

    private static string VerifyPostState(BackupMeta m, byte[] cur, int inSector, long bps)
    {
        if (cur.Length != bps) return $"读取当前扇区长度不符（{cur.Length}/{bps} 字节）";
        if (string.Equals(Sha256Hex(cur), m.PostSha256, StringComparison.OrdinalIgnoreCase)) return "";
        for (int i = 0; i < bps; i++)
        {
            if (i >= inSector && i < inSector + PayloadLen) continue;
            if (cur[i] != m.Data[i]) return $"盘面非目标字节已变化（第 {i} 字节），拒绝恢复";
        }
        var target = new byte[PayloadLen];
        Array.Copy(cur, inSector, target, 0, PayloadLen);
        if (string.Equals(Sha256Hex(target), m.PayloadSha256, StringComparison.OrdinalIgnoreCase)) return "";
        var origTarget = new byte[PayloadLen];
        Array.Copy(m.Data, inSector, origTarget, 0, PayloadLen);
        if (target.AsSpan().SequenceEqual(origTarget)) return "";
        var txt = Encoding.UTF8.GetString(target);
        var sigBytes = Encoding.UTF8.GetBytes(Sig);
        bool startsSig = true;
        for (int i = 0; i < sigBytes.Length; i++) if (target[i] != sigBytes[i]) { startsSig = false; break; }
        if (startsSig || txt.Contains("E:REMOVE_CMD=")) return "";
        return "目标区内容与预期写入后状态不符（可能已重新分区/被其他数据占用），拒绝恢复";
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

            r.Lba = sectorOff / bs; r.BytesPerSector = bs; r.DiskLength = len; r.InSector = inSector;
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

    public static OpResult Write(int index, string cmd, bool dedicatedConfirmed = false, TargetInfo? expected = null)
    {
        var r = new OpResult();
        if (!ValidateTarget(index, out var di, out var terr)) { r.Msg = terr; return r; }
        if (!dedicatedConfirmed)
        {
            r.Msg = "需要明确确认这是专用空盘或已完整备份的盘，已拒绝写入（未修改原盘）。";
            return r;
        }
        if (di == null) { r.Msg = "找不到物理磁盘"; return r; }
        if (expected != null && expected.Index != index)
        {
            r.IdentityMismatch = true;
            r.Msg = "设备编号与确认时不一致，已取消写入（未修改原盘）。";
            return r;
        }

        long sectorOff = 0, bs = 512, lba = 0;
        int inSector = 0;
        string bname = "";
        string mediaId = "";
        byte[] orig = Array.Empty<byte>();
        byte[] buf = Array.Empty<byte>();
        FileStream? lockStream = null;

        var h = CreateFileW(Dev(index), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_WRITE_THROUGH, IntPtr.Zero);
        if (h == new IntPtr(-1)) { r.Win32 = Marshal.GetLastWin32Error(); r.Msg = "打不开磁盘：" + Win32Text(r.Win32); return r; }
        try
        {
            long len = DiskLength(h);
            if (len <= 0) { r.Msg = "读不到磁盘大小"; return r; }
            bs = QueryBytesPerSector(h);
            if (bs < 512 || bs > 65536 || (bs & (bs - 1)) != 0) { r.Msg = "不支持的介质块长：" + bs; return r; }
            long off = PayloadOffset(len);
            sectorOff = off / bs * bs;
            inSector = (int)(off - sectorOff);
            lba = sectorOff / bs;
            r.Lba = lba; r.BytesPerSector = bs; r.DiskLength = len; r.InSector = inSector;

            mediaId = MediaIdentity(di, len, bs);
            if (mediaId.Length == 0)
            {
                r.Msg = "无法确定介质标识（缺少序列号/型号/容量），已中止写入（未修改原盘）。";
                return r;
            }
            if (expected != null)
            {
                var diffs = new List<string>();
                if (expected.MediaId != mediaId) diffs.Add("介质标识");
                if (expected.DiskLength != len) diffs.Add("容量");
                if (expected.BytesPerSector != bs) diffs.Add("块长");
                if (expected.Lba != lba) diffs.Add("目标 LBA");
                if (expected.InSector != inSector) diffs.Add("块内偏移");
                if (diffs.Count > 0)
                {
                    r.IdentityMismatch = true;
                    r.Msg = "设备身份/几何与确认时不一致（" + string.Join("、", diffs)
                        + " 已变化），已取消写入（未修改原盘）。";
                    return r;
                }
            }

            var bdir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                                    "TeslaRootSSH", "backups");
            lockStream = AcquireLock(bdir, mediaId, out string lerr);
            if (lockStream == null) { r.Msg = lerr; return r; }

            orig = new byte[bs];
            if (!ReadAt(h, sectorOff, bs, orig, out int e0))
            {
                r.Win32 = e0;
                r.Msg = "读原扇区失败：" + Win32Text(e0) + "；写入=未执行；验证=未执行；回退=不需要。";
                return r;
            }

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

            if (!LayoutFingerprintFromHandle(h, bs, len, out string layoutSha, out string lerr2))
            {
                r.Msg = "无法读取磁盘分区布局，已中止写入（未修改原盘）：" + lerr2 + "；写入=未执行；验证=未执行；回退=不需要。";
                return r;
            }

            var kind = ClassifySectorKind(orig, inSector);
            r.Kind = kind;
            var expectedPost = (byte[])orig.Clone();
            var payload = BuildPayload(cmd);
            Array.Copy(payload, 0, expectedPost, inSector, PayloadLen);
            byte[] backupBytes;
            try
            {
                backupBytes = BuildBackupBytes(kind, orig, di, mediaId, IdSource(di), len, bs,
                                               lba, inSector, sectorOff, Dev(index),
                                               layoutSha, Sha256Hex(expectedPost), Sha256Hex(payload));
            }
            catch (Exception ex)
            {
                r.Msg = "备份原扇区失败，已中止写入（未修改原盘）：" + ex.Message;
                return r;
            }
            bname = SaveBackupVerified(backupBytes, bdir, $"PhysicalDrive{index}", lba, out string berr);
            if (bname.Length == 0)
            {
                r.Msg = "备份原扇区失败，已中止写入（未修改原盘）：" + berr + "；写入=未执行；验证=未执行；回退=不需要。";
                return r;
            }

            buf = (byte[])orig.Clone();
            Array.Copy(payload, 0, buf, inSector, PayloadLen);
            if (!WriteAt(h, sectorOff, bs, buf, out int e))
            {
                r.Win32 = e;
                r.WriteState = "失败（" + Win32Text(e) + "）";
                CloseHandle(h); h = new IntPtr(-1);
                r.RollbackState = TryRollback(index, sectorOff, bs, orig, mediaId, len, bs, lba);
                r.Msg = $"写扇区失败：写入={r.WriteState}；验证=未执行；回退={r.RollbackState}。";
                return r;
            }
            if (!CloseHandle(h))
            {
                int cerr = Marshal.GetLastWin32Error();
                h = new IntPtr(-1);
                r.WriteState = "失败（关闭句柄：" + Win32Text(cerr) + "）";
                r.RollbackState = TryRollback(index, sectorOff, bs, orig, mediaId, len, bs, lba);
                r.Msg = $"写入关闭失败：写入={r.WriteState}；验证=未执行；回退={r.RollbackState}。";
                return r;
            }
            h = new IntPtr(-1);
            r.WriteState = "成功";

            string verifyErr = "";
            if (!TryConfirmIdentity(index, mediaId, len, bs, lba, out string cid))
                verifyErr = "设备身份/几何已变化：" + cid;
            else
            {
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
            }
            if (verifyErr.Length > 0)
            {
                r.VerifyState = "失败（" + verifyErr + "）";
                r.RollbackState = TryRollback(index, sectorOff, bs, orig, mediaId, len, bs, lba);
                r.Msg = $"回读校验失败：写入={r.WriteState}；验证={r.VerifyState}；回退={r.RollbackState}。";
                return r;
            }
            r.VerifyState = $"一致（整块 {bs} 字节）";
            r.RollbackState = "不需要";
            r.Ok = true; r.Backup = bname;
            string idleText = r.Idle ? "目标扇区位于所有分区/分区表元数据之外且当前为空"
                : $"无法证明目标扇区空闲（{r.IdleReason}），已按专用盘确认继续";
            string weakText = IdSource(di) == "serial" ? ""
                : "介质标识强度=attributes（缺少序列号，自动恢复将被拒绝）。";
            r.Msg = $"成功：已写入末 512 字节（LBA {lba}，逻辑块内偏移 {inSector} 字节，{bs} 字节块），回读校验一致（写入={r.WriteState}；验证={r.VerifyState}；回退={r.RollbackState}）。目标扇区：{idleText}。备份类型：{r.Kind}。{weakText}注意：不保证保留盘上原有文件，请仅使用专用盘。";
            return r;
        }
        finally
        {
            if (h != new IntPtr(-1)) CloseHandle(h);
            lockStream?.Dispose();
        }
    }

    public static OpResult Restore(int index, bool confirmed = false, TargetInfo? expected = null)
    {
        var r = new OpResult();
        if (!ValidateTarget(index, out var di, out var terr)) { r.Msg = terr; return r; }
        if (!confirmed)
        {
            r.Msg = "需要明确确认恢复操作，已拒绝恢复（未修改原盘）。";
            return r;
        }
        if (di == null) { r.Msg = "找不到物理磁盘"; return r; }
        if (expected != null && expected.Index != index)
        {
            r.IdentityMismatch = true;
            r.Msg = "设备编号与确认时不一致，已取消恢复（未修改原盘）。";
            return r;
        }

        long sectorOff = 0, bs = 512, lba = 0;
        int inSector = 0;
        BackupMeta? best = null;
        string bestPath = "";
        byte[] cur = Array.Empty<byte>();
        FileStream? lockStream = null;

        var h = CreateFileW(Dev(index), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_WRITE_THROUGH, IntPtr.Zero);
        if (h == new IntPtr(-1)) { r.Win32 = Marshal.GetLastWin32Error(); r.Msg = "打不开磁盘：" + Win32Text(r.Win32); return r; }
        try
        {
            long len = DiskLength(h);
            if (len <= 0) { r.Msg = "读不到磁盘大小"; return r; }
            bs = QueryBytesPerSector(h);
            if (bs < 512 || bs > 65536 || (bs & (bs - 1)) != 0) { r.Msg = "不支持的介质块长：" + bs; return r; }
            long off = PayloadOffset(len);
            sectorOff = off / bs * bs;
            inSector = (int)(off - sectorOff);
            lba = sectorOff / bs;
            r.Lba = lba; r.BytesPerSector = bs; r.DiskLength = len; r.InSector = inSector;

            var curId = MediaIdentity(di, len, bs);
            if (curId.Length == 0) { r.Msg = "无法确定当前盘的介质标识，拒绝恢复。"; return r; }
            var curSource = IdSource(di);
            if (expected != null)
            {
                var diffs = new List<string>();
                if (expected.MediaId != curId) diffs.Add("介质标识");
                if (expected.DiskLength != len) diffs.Add("容量");
                if (expected.BytesPerSector != bs) diffs.Add("块长");
                if (expected.Lba != lba) diffs.Add("目标 LBA");
                if (expected.InSector != inSector) diffs.Add("块内偏移");
                if (diffs.Count > 0)
                {
                    r.IdentityMismatch = true;
                    r.Msg = "设备身份/几何与确认时不一致（" + string.Join("、", diffs)
                        + " 已变化），已取消恢复（未修改原盘）。";
                    return r;
                }
            }

            var bdir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                                    "TeslaRootSSH", "backups");
            lockStream = AcquireLock(bdir, curId, out string lerr);
            if (lockStream == null) { r.Msg = lerr; return r; }

            if (curSource != "serial")
            {
                r.Msg = "当前盘介质标识不足（缺少序列号，仅型号+容量+块长相同），无法唯一确认属于当前盘，拒绝自动恢复。";
                return r;
            }

            if (!Directory.Exists(bdir)) { r.Msg = "没有找到该盘的原始扇区备份。"; return r; }
            string[] files;
            try { files = Directory.GetFiles(bdir, "*.bak"); }
            catch (Exception ex) { r.Msg = "读取备份目录失败：" + ex.Message; return r; }

            bool sawLegacy = false, sawSnapshot = false, sawMismatch = false, sawCorrupt = false, sawWeak = false;
            foreach (var f in files)
            {
                try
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
                    if (m.IdSource != "serial") { sawWeak = true; continue; }
                    if (!ValidateBackupForDisk(m, curId, curSource, len, bs, lba, inSector, sectorOff, true, out _))
                    {
                        sawMismatch = true;
                        continue;
                    }
                    DateTime ft = DateTime.MinValue;
                    try { ft = File.GetLastWriteTimeUtc(f); } catch { }
                    DateTime bt = DateTime.MinValue;
                    if (best != null && bestPath.Length > 0)
                    {
                        try { bt = File.GetLastWriteTimeUtc(bestPath); } catch { }
                    }
                    if (best == null || string.CompareOrdinal(m.Created, best.Created) > 0 ||
                        (m.Created == best.Created && ft > bt))
                    {
                        best = m; bestPath = f;
                    }
                }
                catch
                {
                    sawCorrupt = true;
                    continue;
                }
            }
            if (best == null)
            {
                if (sawSnapshot) r.Msg = "只找到写入后的快照备份（snapshot），没有原始扇区备份，拒绝恢复。";
                else if (sawWeak) r.Msg = "找到的备份介质标识不足（缺少序列号，仅型号+容量+块长相同），拒绝自动恢复。";
                else if (sawLegacy) r.Msg = "找到的备份是旧版/未识别格式，缺少介质标识与校验，无法确认属于当前盘，已拒绝恢复。";
                else if (sawCorrupt) r.Msg = "找到的备份文件残缺或校验失败，已拒绝恢复。";
                else if (sawMismatch) r.Msg = "找到的备份与当前盘的介质标识/容量/块长/位置不匹配，拒绝恢复。";
                else r.Msg = "没有找到该盘的原始扇区备份。";
                return r;
            }

            if (!LayoutFingerprintFromHandle(h, bs, len, out string layoutNow, out string lerr2))
            {
                r.Msg = "无法读取当前磁盘布局：" + lerr2 + "，拒绝恢复；写入=未执行；验证=未执行；回退=不需要。";
                return r;
            }
            if (!string.Equals(layoutNow, best.LayoutSha256, StringComparison.OrdinalIgnoreCase))
            {
                r.Msg = $"磁盘分区布局已变化或无法确认（备份 {best.LayoutSha256.Substring(0, 12)}，当前 {layoutNow.Substring(0, 12)}），拒绝恢复；写入=未执行；验证=未执行；回退=不需要。";
                return r;
            }

            cur = new byte[bs];
            if (!ReadAt(h, sectorOff, bs, cur, out int e0))
            {
                r.Win32 = e0;
                r.Msg = "读取当前扇区失败：" + Win32Text(e0) + "；写入=未执行；验证=未执行；回退=不需要。";
                return r;
            }
            string postErr = VerifyPostState(best, cur, inSector, bs);
            if (postErr.Length > 0)
            {
                r.Msg = postErr + "；写入=未执行；验证=未执行；回退=不需要。";
                return r;
            }

            var newBlock = (byte[])cur.Clone();
            Array.Copy(best.Data, inSector, newBlock, inSector, PayloadLen);
            if (!WriteAt(h, sectorOff, bs, newBlock, out int e))
            {
                r.Win32 = e;
                r.WriteState = "失败（" + Win32Text(e) + "）";
                CloseHandle(h); h = new IntPtr(-1);
                r.RollbackState = TryRollback(index, sectorOff, bs, cur, curId, len, bs, lba);
                r.Msg = $"恢复写入失败：写入={r.WriteState}；验证=未执行；回退={r.RollbackState}。";
                return r;
            }
            if (!CloseHandle(h))
            {
                int cerr = Marshal.GetLastWin32Error();
                h = new IntPtr(-1);
                r.WriteState = "失败（关闭句柄：" + Win32Text(cerr) + "）";
                r.RollbackState = TryRollback(index, sectorOff, bs, cur, curId, len, bs, lba);
                r.Msg = $"恢复写入关闭失败：写入={r.WriteState}；验证=未执行；回退={r.RollbackState}。";
                return r;
            }
            h = new IntPtr(-1);
            r.WriteState = "成功";

            string verifyErr = "";
            if (!TryConfirmIdentity(index, curId, len, bs, lba, out string cid))
                verifyErr = "设备身份/几何已变化：" + cid;
            else
            {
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
                                if (back[i] != newBlock[i])
                                {
                                    verifyErr = $"第 {i} 字节不一致（读出 0x{back[i]:X2}，应为 0x{newBlock[i]:X2}）";
                                    break;
                                }
                            }
                        }
                    }
                    finally { CloseHandle(hv); }
                }
            }
            if (verifyErr.Length > 0)
            {
                r.VerifyState = "失败（" + verifyErr + "）";
                r.RollbackState = TryRollback(index, sectorOff, bs, cur, curId, len, bs, lba);
                r.Msg = $"恢复回读校验失败：写入={r.WriteState}；验证={r.VerifyState}；回退={r.RollbackState}。";
                return r;
            }
            r.VerifyState = $"一致（整块 {bs} 字节）";
            r.RollbackState = "不需要";
            r.Ok = true;
            r.Msg = $"已恢复原扇区（仅替换目标区并整块校验）：{Path.GetFileName(bestPath)}（写入={r.WriteState}；验证={r.VerifyState}；回退={r.RollbackState}）。";
            return r;
        }
        catch (Exception ex)
        {
            r.Msg = "恢复过程异常：" + ex.Message;
            return r;
        }
        finally
        {
            if (h != new IntPtr(-1)) CloseHandle(h);
            lockStream?.Dispose();
        }
    }
}
