using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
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
    public bool DuplicateSerial { get; set; }
    public long Sectors => Size / 512;
    public long Lba => Sectors - 2;
    public bool Removable => Media.Contains("Removable", StringComparison.OrdinalIgnoreCase)
                             || Interface.Contains("USB", StringComparison.OrdinalIgnoreCase);
    public bool Eligible => SystemKnown && !IsSystem && !DuplicateSerial && Removable
                            && Size > 0 && Sectors >= 4 && UsbDisk.IsValidSerial(Serial);
    public string Label => $"PhysicalDrive{Index} | {Model} | WMI 估算 {Size / 1e9:F1} GB / 512B 扇区 {Sectors}";
}

public sealed class TargetInfo
{
    public int Index;
    public string MediaId = "";
    public string IdSource = "";
    public string Model = "";
    public string Serial = "";
    public long DiskLength;
    public long BytesPerSector;
    public long Lba;
    public long InSector;
    public long SectorOffset;
}

public enum PreflightState { Idle, Occupied, Forbidden }

public static class UsbDisk
{
    private const string Sig = "Intel Raid ISM Cfg Sig. ";
    public const int PayloadLen = 512;
    private const string BackupMagic = "TRSBAK6\n";
    private const string BackupMagicV2 = "TRSBAK2\n";
    private const string BackupMagicV3 = "TRSBAK3\n";
    private const string BackupMagicV4 = "TRSBAK4\n";
    private const string BackupMagicV5 = "TRSBAK5\n";
    private const string BackupFormat = "trs-bak-6";
    private const string BackupFormatV2 = "trs-bak-2";
    private const string BackupFormatV3 = "trs-bak-3";
    private const string BackupFormatV4 = "trs-bak-4";
    private const string BackupFormatV5 = "trs-bak-5";
    private const uint IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400;

    public static byte[] BuildPayload(string cmd)
    {
        var payload = Encoding.UTF8.GetBytes(Sig + "\nE:REMOVE_CMD=" + cmd + "\n");
        if (payload.Length > PayloadLen) throw new ArgumentException("命令过长");
        var buf = new byte[PayloadLen];
        Array.Copy(payload, buf, payload.Length);
        return buf;
    }

    // 系统盘集合：必须同时完整核对系统卷（SystemDrive 所在盘）与启动/系统分区（IsBoot/IsSystem）；
    // 不使用活动标志位（普通带活动标记的 MBR U 盘会误排）；任一查询失败或标志缺失 => SystemKnown=false。
    public static List<DiskInfo> List()
    {
        var list = new List<DiskInfo>();
        string ps = "$sys = @(); $ok = $false; "
            + "try { $all = @(Get-Partition -ErrorAction Stop); "
            + "if ($all.Count -eq 0) { throw 'no partitions' }; "
            + "$flagsOk = $true; foreach ($p in $all) { if ($null -eq $p.IsSystem -or $null -eq $p.IsBoot) { $flagsOk = $false } }; "
            + "if (-not $flagsOk) { throw 'flags missing' }; "
            + "$sysParts = @($all | Where-Object { $_.IsSystem -eq $true }); "
            + "$bootParts = @($all | Where-Object { $_.IsBoot -eq $true }); "
            + "if ($sysParts.Count -eq 0 -or $bootParts.Count -eq 0) { throw 'missing system or boot partition' }; "
            + "$sv = Get-Partition -DriveLetter ($env:SystemDrive.TrimEnd(':')) -ErrorAction Stop | Select-Object -First 1; "
            + "if ($null -eq $sv -or $null -eq $sv.DiskNumber -or $null -eq $sv.IsSystem -or $null -eq $sv.IsBoot) { throw 'bad system volume' }; "
            + "$sys += [int]$sv.DiskNumber; "
            + "foreach ($p in @($sysParts + $bootParts)) { if ($null -eq $p.DiskNumber) { throw 'bad disk number' }; $sys += [int]$p.DiskNumber }; "
            + "$ok = $true } catch { $ok = $false; $sys = @() }; "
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
        var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in list)
        {
            if (IsValidSerial(d.Serial))
            {
                var k = NormSerial(d.Serial);
                counts[k] = counts.TryGetValue(k, out var c) ? c + 1 : 1;
            }
        }
        foreach (var d in list)
        {
            if (IsValidSerial(d.Serial))
            {
                var k = NormSerial(d.Serial);
                d.DuplicateSerial = counts.TryGetValue(k, out var c) && c > 1;
            }
        }
        return list;
    }

    private static string NormSerial(string? serial)
    {
        if (serial == null) return "";
        var b = new StringBuilder();
        foreach (char c in serial.Trim().ToLowerInvariant())
        {
            if (char.IsWhiteSpace(c) || c == '-' || c == '_') continue;
            b.Append(c);
        }
        return b.ToString();
    }

    public static bool IsValidSerial(string? serial)
    {
        if (serial == null) return false;
        var t = serial.Trim();
        if (t.Length < 4) return false;
        var low = t.ToLowerInvariant();
        if (low == "none" || low == "unknown" || low == "n/a" || low == "na" || low == "null"
            || low == "nil" || low == "default" || low == "not set" || low == "notset") return false;
        var compact = new string(t.Where(c => !char.IsWhiteSpace(c) && c != '-' && c != '_').ToArray());
        if (compact.Length == 0) return false;
        if (compact.All(c => c == '0') || compact.All(c => char.ToLowerInvariant(c) == 'f')) return false;
        if (compact.All(c => c == compact[0])) return false;
        return true;
    }

    private static bool JsonBoolStrict(JsonElement e, string name, out bool val)
    {
        val = false;
        if (!e.TryGetProperty(name, out var v)) return false;
        if (v.ValueKind == JsonValueKind.True) { val = true; return true; }
        if (v.ValueKind == JsonValueKind.False) return true;
        return false;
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
        bool hasSys = JsonBoolStrict(e, "IsSystem", out bool isSys);
        bool hasKnown = JsonBoolStrict(e, "SystemKnown", out bool skVal);
        bool systemKnown = hasSys && hasKnown && skVal;
        return new DiskInfo
        {
            Index = e.TryGetProperty("Index", out var i) && i.ValueKind == JsonValueKind.Number ? i.GetInt32() : 0,
            Model = e.TryGetProperty("Model", out var m) && m.ValueKind == JsonValueKind.String ? (m.GetString() ?? "").Trim() : "",
            Size = size,
            Interface = e.TryGetProperty("InterfaceType", out var it) && it.ValueKind == JsonValueKind.String ? (it.GetString() ?? "") : "",
            Media = e.TryGetProperty("MediaType", out var mt) && mt.ValueKind == JsonValueKind.String ? (mt.GetString() ?? "") : "",
            Serial = e.TryGetProperty("SerialNumber", out var sn) && sn.ValueKind == JsonValueKind.String ? (sn.GetString() ?? "").Trim() : "",
            IsSystem = isSys,
            SystemKnown = systemKnown
        };
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    internal static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool ReadFile(IntPtr h, byte[] buf, uint n, out uint read, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool WriteFile(IntPtr h, byte[] buf, uint n, out uint written, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool SetFilePointerEx(IntPtr h, long dist, out long newptr, uint method);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(IntPtr h, uint code, IntPtr inb, uint inl, out long outb, uint outl, out uint ret, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "DeviceIoControl")]
    private static extern bool DeviceIoControlRaw(IntPtr h, uint code, IntPtr inb, uint inl, IntPtr outb, uint outl, out uint ret, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool FlushFileBuffers(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr FindFirstVolumeW(StringBuilder name, uint len);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool FindNextVolumeW(IntPtr h, StringBuilder name, uint len);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FindVolumeClose(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "DeviceIoControl")]
    private static extern bool DeviceIoControlBytes(IntPtr h, uint code, IntPtr inb, uint inl, byte[] outb, uint outl, out uint ret, IntPtr ov);

    internal const uint GENERIC_READ = 0x80000000, GENERIC_WRITE = 0x40000000;
    internal const uint FILE_SHARE_READ = 1, FILE_SHARE_WRITE = 2;
    internal const uint OPEN_EXISTING = 3;
    internal const uint FILE_FLAG_WRITE_THROUGH = 0x80000000;
    private const uint IOCTL_DISK_GET_LENGTH_INFO = 0x0007405C;
    private const uint IOCTL_DISK_GET_DRIVE_GEOMETRY_EX = 0x000700A0;
    private const uint FILE_BEGIN = 0;
    private const uint FSCTL_LOCK_VOLUME = 0x00090018;
    private const uint FSCTL_UNLOCK_VOLUME = 0x0009001C;
    private const uint FSCTL_DISMOUNT_VOLUME = 0x00090020;
    private const uint IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS = 0x00560000;

    internal static string Dev(int index) => @"\\.\PhysicalDrive" + index;
    private static IntPtr CreateDiskRw(int index, out bool exclusive, out int err)
    {
        exclusive = true; err = 0;
        // 优先以拒绝其它写者的模式打开；仅共享冲突（32/33）才退回读写共享。
        var h = CreateFileW(Dev(index), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
                            IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_WRITE_THROUGH, IntPtr.Zero);
        if (h != new IntPtr(-1)) return h;
        err = Marshal.GetLastWin32Error();
        if (err != 32 && err != 33) return new IntPtr(-1);
        exclusive = false;
        h = CreateFileW(Dev(index), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_WRITE_THROUGH, IntPtr.Zero);
        if (h == new IntPtr(-1)) err = Marshal.GetLastWin32Error();
        else err = 0;
        return h;
    }

    internal static long DiskLength(IntPtr h)
    {
        if (DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, IntPtr.Zero, 0, out long len, 8, out _, IntPtr.Zero))
            return len;
        return 0;
    }

    // 供 LvmDisk 复用：查询真实逻辑扇区大小，失败回落 512
    internal static long QueryBytesPerSector(IntPtr h) => TryQueryBytesPerSector(h, out long bps) ? bps : 512;

    // 不再静默回落 512：查询失败/非法值返回 false，调用方必须报错并拒绝修改
    private static bool TryQueryBytesPerSector(IntPtr h, out long bps)
    {
        bps = 0;
        IntPtr buf = Marshal.AllocHGlobal(1024);
        try
        {
            if (DeviceIoControlRaw(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IntPtr.Zero, 0, buf, 1024, out _, IntPtr.Zero))
            {
                uint v = (uint)Marshal.ReadInt32(buf, 20);
                if (v >= 512 && v <= 65536 && (v & (v - 1)) == 0) { bps = v; return true; }
            }
        }
        finally { Marshal.FreeHGlobal(buf); }
        return false;
    }

    private static long PayloadOffset(long len) => (len / 512 - 2) * 512;

    internal static string Win32Text(int e) => e switch
    {
        5 => "拒绝访问（写盘需管理员权限；若已是管理员，多为目标扇区在已挂载卷内、卷没卸载被拒）",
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
        public long BytesPerSector;
        public long DiskLength;
        public int Win32;
        public string WriteState = "未执行";
        public string VerifyState = "未执行";
        public string RollbackState = "不需要";
        public bool Idle;
        public string IdleReason = "";
        public bool IdentityMismatch;
        public bool NeedsOverwriteConfirmation;
        public string BackupState = "";
        public string BackupCandidate = "";
        public string BackupLayoutSha256 = "";
        public string LegacyBackupFiles = "";
        public string ArchivedBackup = "";
    }

    internal static bool ReadAt(IntPtr h, long off, long bs, byte[] buf, out int err)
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

    internal static bool WriteAt(IntPtr h, long off, long bs, byte[] buf, out int err)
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

    // ── 卷锁定 / 卸载（供 LvmDisk 复用） ──
    internal sealed class VolLock
    {
        public readonly List<IntPtr> Handles = new();
        public readonly List<string> Names = new();
        public string Err = "";
        public int CountOnDisk = 0;
        public bool Failed => Err.Length > 0 || Handles.Count < CountOnDisk;
    }

    private static bool VolumeOnDisk(IntPtr vol, int diskIndex)
    {
        var buf = new byte[8 + 24 * 64];
        if (!DeviceIoControlBytes(vol, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, IntPtr.Zero, 0,
                                  buf, (uint)buf.Length, out _, IntPtr.Zero))
            return false;
        int n = BitConverter.ToInt32(buf, 0);
        if (n < 0 || n > 64) return false;
        for (int i = 0; i < n; i++)
        {
            if (BitConverter.ToInt32(buf, 8 + i * 24) == diskIndex) return true;
        }
        return false;
    }

    internal static VolLock LockVolumesOnDisk(int diskIndex)
    {
        var res = new VolLock();
        var sb = new StringBuilder(260);
        IntPtr find = FindFirstVolumeW(sb, (uint)sb.Capacity);
        if (find == new IntPtr(-1)) { res.Err = "枚举卷失败：" + Win32Text(Marshal.GetLastWin32Error()); return res; }
        try
        {
            do
            {
                string vpath = sb.ToString().TrimEnd('\\');
                var hv = CreateFileW(vpath, GENERIC_READ | GENERIC_WRITE,
                                     FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
                if (hv == new IntPtr(-1)) continue;
                if (!VolumeOnDisk(hv, diskIndex)) { CloseHandle(hv); continue; }
                res.CountOnDisk++;

                bool locked = false;
                for (int t = 0; t < 15; t++)
                {
                    if (DeviceIoControlRaw(hv, FSCTL_LOCK_VOLUME, IntPtr.Zero, 0, IntPtr.Zero, 0, out _, IntPtr.Zero))
                    { locked = true; break; }
                    System.Threading.Thread.Sleep(200);
                }
                if (!locked)
                {
                    res.Err = "卷 " + vpath + " 无法锁定（" + Win32Text(Marshal.GetLastWin32Error()) + "）";
                    CloseHandle(hv); continue;
                }
                FlushFileBuffers(hv);
                if (!DeviceIoControlRaw(hv, FSCTL_DISMOUNT_VOLUME, IntPtr.Zero, 0, IntPtr.Zero, 0, out _, IntPtr.Zero))
                {
                    res.Err = "卷 " + vpath + " 卸载失败（" + Win32Text(Marshal.GetLastWin32Error()) + "）";
                    DeviceIoControlRaw(hv, FSCTL_UNLOCK_VOLUME, IntPtr.Zero, 0, IntPtr.Zero, 0, out _, IntPtr.Zero);
                    CloseHandle(hv); continue;
                }
                res.Handles.Add(hv);
                res.Names.Add(vpath);
            } while (FindNextVolumeW(find, sb, (uint)sb.Capacity));
        }
        finally { FindVolumeClose(find); }
        return res;
    }

    internal static void ReleaseVolumes(VolLock v)
    {
        if (v == null) return;
        foreach (var h in v.Handles)
        {
            DeviceIoControlRaw(h, FSCTL_UNLOCK_VOLUME, IntPtr.Zero, 0, IntPtr.Zero, 0, out _, IntPtr.Zero);
            CloseHandle(h);
        }
        v.Handles.Clear();
    }

    internal static string WriteFailText(int e) => e switch
    {
        5 => "写扇区被拒（ERROR_ACCESS_DENIED）：目标扇区在已挂载卷内、卷未能卸载，或被其他程序占用。"
             + "请关闭资源管理器/杀毒软件对该盘的占用后重试（本程序已尝试自动锁定并卸载卷）。",
        32 => "设备被占用（残留句柄未释放），关掉占用该盘的程序后重试",
        _ => Win32Text(e)
    };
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
            if (!TryQueryBytesPerSector(h, out long bs))
            {
                err = "无法读取逻辑块大小（拒绝使用猜测值执行修改）"; return false;
            }
            long off = PayloadOffset(len);
            long sectorOff = off / bs * bs;
            diskLength = len; bytesPerSector = bs;
            lba = sectorOff / bs; inSector = off - sectorOff;
            return true;
        }
        finally { CloseHandle(h); }
    }

    // ── 句柄级存储身份（IOCTL_STORAGE_QUERY_PROPERTY）──

    private static bool TryQueryStorageIdentity(IntPtr h, out string serial, out string model, out string err)
    {
        serial = ""; model = ""; err = "";
        int inSize = 12, outSize = 1024;
        IntPtr inb = Marshal.AllocHGlobal(inSize);
        IntPtr outb = Marshal.AllocHGlobal(outSize);
        try
        {
            for (int i = 0; i < inSize; i++) Marshal.WriteByte(inb, i, 0);
            if (!DeviceIoControlRaw(h, IOCTL_STORAGE_QUERY_PROPERTY, inb, (uint)inSize, outb, (uint)outSize, out uint ret, IntPtr.Zero))
            {
                err = "无法从打开的设备句柄读取存储身份：" + Win32Text(Marshal.GetLastWin32Error());
                return false;
            }
            int avail = (int)Math.Min((long)ret, outSize);
            string ReadStr(int off)
            {
                if (off <= 0 || off >= avail) return "";
                var sb = new StringBuilder();
                for (int i = off; i < avail; i++)
                {
                    byte c = Marshal.ReadByte(outb, i);
                    if (c == 0) break;
                    if (c >= 32 && c < 127) sb.Append((char)c);
                }
                return sb.ToString().Trim();
            }
            string vendor = ReadStr(Marshal.ReadInt32(outb, 12));
            string product = ReadStr(Marshal.ReadInt32(outb, 16));
            string ser = ReadStr(Marshal.ReadInt32(outb, 24));
            model = (vendor + " " + product).Trim();
            if (model.Length == 0) model = product;
            serial = ser;
            if (!IsValidSerial(serial))
            {
                err = "设备序列号为空或占位值，无法可靠确认介质身份"; return false;
            }
            if (model.Length == 0) { err = "设备缺少型号，无法确定介质标识"; return false; }
            return true;
        }
        catch (Exception ex) { err = "读取句柄存储身份异常：" + ex.Message; return false; }
        finally { Marshal.FreeHGlobal(inb); Marshal.FreeHGlobal(outb); }
    }

    private sealed class HandleIdentity
    {
        public string MediaId = "", Serial = "", Model = "";
        public long Len, Bps, Lba, InSector, SectorOff;
    }

    private static string Sha256Hex(byte[] data)
    {
        using var sha = SHA256.Create();
        return Convert.ToHexString(sha.ComputeHash(data)).ToLowerInvariant();
    }

    private static string MediaIdentityStrings(string serial, string model, long len, long bps)
    {
        var canon = $"win|serial={serial.Trim()}|model={model.Trim()}|len={len}|bps={bps}";
        return Sha256Hex(Encoding.UTF8.GetBytes(canon));
    }

    private static bool TryGetHandleIdentity(IntPtr h, out HandleIdentity hi, out string err)
    {
        hi = new HandleIdentity(); err = "";
        long len = DiskLength(h);
        if (len <= 0) { err = "读不到磁盘大小"; return false; }
        if (!TryQueryBytesPerSector(h, out long bs))
        {
            err = "无法读取逻辑块大小（拒绝使用猜测值）"; return false;
        }
        if (bs < 512 || bs > 65536 || (bs & (bs - 1)) != 0) { err = "逻辑块大小非法：" + bs; return false; }
        if (!TryQueryStorageIdentity(h, out string serial, out string model, out string serr))
        {
            err = serr; return false;
        }
        long off = PayloadOffset(len);
        long sectorOff = off / bs * bs;
        hi.Serial = serial.Trim();
        hi.Model = model.Trim();
        hi.Len = len; hi.Bps = bs;
        hi.SectorOff = sectorOff; hi.InSector = off - sectorOff; hi.Lba = sectorOff / bs;
        hi.MediaId = MediaIdentityStrings(hi.Serial, hi.Model, hi.Len, hi.Bps);
        return true;
    }

    private static bool SerialMatches(DiskInfo di, HandleIdentity hi)
    {
        var a = NormSerial(di.Serial);
        return a.Length > 0 && a == NormSerial(hi.Serial);
    }

    private static bool ConfirmHandleIdentity(IntPtr h, int index, DiskInfo di, string expectedMediaId,
                                              long expectedTotal, long expectedBps, long expectedLba,
                                              out HandleIdentity? hi, out string err)
    {
        hi = null; err = "";
        if (!ValidateTarget(index, out var freshDi, out string vterr) || freshDi == null)
        {
            err = "无法确认设备身份/唯一性：" + vterr; return false;
        }
        if (!TryGetHandleIdentity(h, out var cur, out string e1)) { err = e1; return false; }
        if (!SerialMatches(freshDi, cur))
        {
            err = "打开的句柄与磁盘枚举序列号不一致（可能换盘）"; return false;
        }
        if (cur.MediaId != expectedMediaId) { err = "介质标识已变化"; return false; }
        if (cur.Len != expectedTotal) { err = "容量已变化"; return false; }
        if (cur.Bps != expectedBps) { err = "块长已变化"; return false; }
        if (cur.Lba != expectedLba) { err = "目标 LBA 已变化"; return false; }
        hi = cur;
        return true;
    }

    // ── 目标复核 / 准备目标快照 ──

    public static bool ValidateTarget(int index, out DiskInfo? info, out string err)
    {
        info = null; err = "";
        var d = List().FirstOrDefault(x => x.Index == index);
        if (d == null) { err = $"找不到物理磁盘 PhysicalDrive{index}（或磁盘枚举失败）"; return false; }
        if (!d.SystemKnown)
        {
            err = $"无法完整确认系统卷/启动分区所在磁盘集合（查询失败、标志缺失或结果为空），已拒绝操作 PhysicalDrive{index}";
            return false;
        }
        if (d.IsSystem) { err = $"拒绝操作系统盘 PhysicalDrive{index}（系统/启动分区所在磁盘）"; return false; }
        if (!d.Removable)
        {
            err = $"PhysicalDrive{index} 不是可移动/USB 介质，已拒绝操作（仅支持 U 盘/外置盘）";
            return false;
        }
        if (d.Size <= 0 || d.Sectors < 4) { err = $"PhysicalDrive{index} 容量无效或过小，已拒绝操作"; return false; }
        if (!IsValidSerial(d.Serial))
        {
            err = $"PhysicalDrive{index} 缺少可靠序列号（空或占位值），无法唯一确认介质身份，已拒绝操作";
            return false;
        }
        if (d.DuplicateSerial)
        {
            err = $"检测到多个物理磁盘使用相同序列号（'{d.Serial}'），可能克隆卷或同读卡器换卡，无法区分物理介质，已拒绝操作";
            return false;
        }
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
            if (!TryGetHandleIdentity(h, out var hi, out err)) return false;
            if (!SerialMatches(di, hi))
            {
                err = "磁盘枚举与打开句柄的序列号不一致（可能换盘），已拒绝操作"; return false;
            }
            target = new TargetInfo
            {
                Index = index,
                MediaId = hi.MediaId,
                IdSource = "serial",
                Model = hi.Model,
                Serial = hi.Serial,
                DiskLength = hi.Len,
                BytesPerSector = hi.Bps,
                Lba = hi.Lba,
                InSector = hi.InSector,
                SectorOffset = hi.SectorOff
            };
            return true;
        }
        finally { CloseHandle(h); }
    }

    // ── 备份格式 v6（单原件 + 头部完整性/稳定标识；旧版本不兼容仅列出路径）──

    private sealed class BackupMeta
    {
        public string Format = "", IdentityKey = "", MediaId = "", MediaName = "", IdSource = "";
        public string Created = "", Sha256 = "", Device = "";
        public string LayoutSha256 = "", PostSha256 = "", PayloadSha256 = "";
        public string HeaderSha256 = "";
        public long TotalBytes = -1, Bps = -1, Lba = -1, InSector = -1, SectorOffset = -1, DataLen = -1;
        public long CreatedEpoch = -1;
        public byte[] Data = Array.Empty<byte>();
        public byte[] Raw = Array.Empty<byte>();
    }

    private static readonly string[] HeaderKeys =
    {
        "bps", "created", "created_epoch", "data_len", "device", "format",
        "id_source", "identity_key", "in_sector", "lba", "layout_sha256",
        "media_id", "media_name", "payload_sha256", "post_sha256",
        "sector_offset", "sha256", "total_bytes"
    };

    private static string HeaderIntegrity(BackupMeta m)
    {
        var vals = new Dictionary<string, string>
        {
            ["bps"] = m.Bps.ToString(CultureInfo.InvariantCulture),
            ["created"] = m.Created,
            ["created_epoch"] = m.CreatedEpoch.ToString(CultureInfo.InvariantCulture),
            ["data_len"] = m.DataLen.ToString(CultureInfo.InvariantCulture),
            ["device"] = m.Device,
            ["format"] = m.Format,
            ["id_source"] = m.IdSource,
            ["identity_key"] = m.IdentityKey,
            ["in_sector"] = m.InSector.ToString(CultureInfo.InvariantCulture),
            ["lba"] = m.Lba.ToString(CultureInfo.InvariantCulture),
            ["layout_sha256"] = m.LayoutSha256,
            ["media_id"] = m.MediaId,
            ["media_name"] = m.MediaName,
            ["payload_sha256"] = m.PayloadSha256,
            ["post_sha256"] = m.PostSha256,
            ["sector_offset"] = m.SectorOffset.ToString(CultureInfo.InvariantCulture),
            ["sha256"] = m.Sha256,
            ["total_bytes"] = m.TotalBytes.ToString(CultureInfo.InvariantCulture)
        };
        var sb = new StringBuilder("trs-bak-header-v1\n");
        foreach (var k in HeaderKeys)
        {
            var v = vals[k];
            int n = Encoding.UTF8.GetByteCount(v);
            sb.Append(k).Append(':').Append(n).Append(':').Append(v).Append('\n');
        }
        return Sha256Hex(Encoding.UTF8.GetBytes(sb.ToString()));
    }

    private static string BackupCandidateToken(BackupMeta m)
    {
        var vals = new Dictionary<string, string>
        {
            ["media_id"] = m.MediaId,
            ["media_name"] = m.MediaName,
            ["total_bytes"] = m.TotalBytes.ToString(CultureInfo.InvariantCulture),
            ["bps"] = m.Bps.ToString(CultureInfo.InvariantCulture),
            ["lba"] = m.Lba.ToString(CultureInfo.InvariantCulture),
            ["in_sector"] = m.InSector.ToString(CultureInfo.InvariantCulture),
            ["sector_offset"] = m.SectorOffset.ToString(CultureInfo.InvariantCulture),
            ["created"] = m.Created,
            ["created_epoch"] = m.CreatedEpoch.ToString(CultureInfo.InvariantCulture),
            ["device"] = m.Device,
            ["layout_sha256"] = m.LayoutSha256,
            ["post_sha256"] = m.PostSha256,
            ["payload_sha256"] = m.PayloadSha256,
            ["sha256"] = m.Sha256
        };
        string[] keys = { "media_id", "media_name", "total_bytes", "bps", "lba", "in_sector",
            "sector_offset", "created", "created_epoch", "device", "layout_sha256",
            "post_sha256", "payload_sha256", "sha256" };
        var sb = new StringBuilder("trs-bak-candidate-v1\n");
        foreach (var k in keys)
        {
            var v = vals[k];
            int n = Encoding.UTF8.GetByteCount(v);
            sb.Append(k).Append(':').Append(n).Append(':').Append(v).Append('\n');
        }
        return Sha256Hex(Encoding.UTF8.GetBytes(sb.ToString()));
    }

    private static bool StateConfirmed(string? expected, BackupCheckState actual)
    {
        return !string.IsNullOrEmpty(expected)
            && string.Equals(expected, actual.ToString(), StringComparison.Ordinal);
    }

    private static Dictionary<string, object> MetaHeaderDict(BackupMeta m)
    {
        return new Dictionary<string, object>
        {
            ["format"] = m.Format,
            ["identity_key"] = m.IdentityKey,
            ["media_id"] = m.MediaId,
            ["media_name"] = m.MediaName,
            ["id_source"] = m.IdSource,
            ["total_bytes"] = m.TotalBytes,
            ["bps"] = m.Bps,
            ["lba"] = m.Lba,
            ["in_sector"] = m.InSector,
            ["sector_offset"] = m.SectorOffset,
            ["created"] = m.Created,
            ["created_epoch"] = m.CreatedEpoch,
            ["sha256"] = m.Sha256,
            ["data_len"] = m.DataLen,
            ["device"] = m.Device,
            ["layout_sha256"] = m.LayoutSha256,
            ["post_sha256"] = m.PostSha256,
            ["payload_sha256"] = m.PayloadSha256,
            ["header_sha256"] = m.HeaderSha256
        };
    }

    private static byte[] BuildRawFromMeta(BackupMeta m)
    {
        var hb = JsonSerializer.SerializeToUtf8Bytes(MetaHeaderDict(m));
        using var ms = new MemoryStream();
        var magic = Encoding.ASCII.GetBytes(BackupMagic);
        ms.Write(magic, 0, magic.Length);
        ms.Write(hb, 0, hb.Length);
        ms.WriteByte((byte)'\n');
        ms.Write(m.Data, 0, m.Data.Length);
        return ms.ToArray();
    }

    private static byte[] BuildBackupBytes(byte[] data, DiskInfo di, string mediaId,
                                           string idSource, long total, long bps, long lba,
                                           int inSector, long sectorOff, string device,
                                           string layoutSha, string postSha, string payloadSha)
    {
        var now = DateTimeOffset.UtcNow;
        var m = new BackupMeta
        {
            Format = BackupFormat,
            IdentityKey = NormSerial(di.Serial),
            MediaId = mediaId,
            MediaName = NormMediaName(di.Model),
            IdSource = "serial",
            TotalBytes = total, Bps = bps, Lba = lba, InSector = inSector,
            SectorOffset = sectorOff,
            Created = now.ToLocalTime().ToString("yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture),
            CreatedEpoch = now.ToUnixTimeSeconds(),
            Sha256 = Sha256Hex(data), DataLen = data.Length,
            Device = device, LayoutSha256 = layoutSha,
            PostSha256 = postSha, PayloadSha256 = payloadSha, Data = data
        };
        if (m.IdentityKey.Length == 0)
            throw new ArgumentException("该盘缺少可规范化的可靠序列号");
        m.HeaderSha256 = HeaderIntegrity(m);
        return BuildRawFromMeta(m);
    }

    private static bool IsHex(string? s, int n)
    {
        if (s == null || s.Length != n) return false;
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

    private static bool ValidateCreated(string created, long epoch)
    {
        if (epoch <= 0 || epoch > 4102444800L) return false;
        if (!DateTime.TryParseExact(created, "yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture,
                                    DateTimeStyles.None, out var dt)) return false;
        return dt.ToString("yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture) == created;
    }

    private static string OldFormatError(string fmt)
    {
        if (fmt == BackupFormatV2 || fmt == BackupFormatV3 || fmt == BackupFormatV4
            || fmt == BackupFormatV5)
            return $"旧版备份不兼容（发现旧格式 {fmt}，当前仅支持 {BackupFormat}）；请保留旧件并人工核对，重新制作备份只能备份当前盘面、无法找回历史内容";
        return "";
    }

    private static bool PopulateMetaFromJson(JsonElement r, BackupMeta meta, out string err)
    {
        err = "";
        if (r.ValueKind != JsonValueKind.Object) { err = "备份文件头格式错误"; return false; }
        if (!TryGetStr(r, "format", out meta.Format)
            || !TryGetStr(r, "media_id", out meta.MediaId)
            || !TryGetStr(r, "media_name", out meta.MediaName)
            || !TryGetStr(r, "id_source", out meta.IdSource)
            || !TryGetStr(r, "created", out meta.Created)
            || !TryGetStr(r, "sha256", out meta.Sha256)
            || !TryGetStr(r, "device", out meta.Device)
            || !TryGetStr(r, "layout_sha256", out meta.LayoutSha256)
            || !TryGetStr(r, "post_sha256", out meta.PostSha256)
            || !TryGetStr(r, "payload_sha256", out meta.PayloadSha256))
        { err = "备份文件头字段缺失或类型错误"; return false; }
        if (!TryGetLong(r, "total_bytes", out meta.TotalBytes)
            || !TryGetLong(r, "bps", out meta.Bps)
            || !TryGetLong(r, "lba", out meta.Lba)
            || !TryGetLong(r, "in_sector", out meta.InSector)
            || !TryGetLong(r, "sector_offset", out meta.SectorOffset)
            || !TryGetLong(r, "data_len", out meta.DataLen)
            || !TryGetLong(r, "created_epoch", out meta.CreatedEpoch))
        { err = "备份文件头数字字段缺失或类型错误"; return false; }
        if (!TryGetStr(r, "identity_key", out meta.IdentityKey)
            || !TryGetStr(r, "header_sha256", out meta.HeaderSha256))
        { err = "备份文件头缺少稳定标识/头部完整性字段"; return false; }
        return true;
    }

    private static bool ValidateParsedMeta(BackupMeta meta, out string err)
    {
        err = "";
        if (meta.Format == BackupFormatV2 || meta.Format == BackupFormatV3
            || meta.Format == BackupFormatV4 || meta.Format == BackupFormatV5)
        { err = OldFormatError(meta.Format); return false; }
        if (meta.Format != BackupFormat) { err = $"不支持的备份格式：{meta.Format}"; return false; }
        if (meta.IdentityKey.Length == 0 || meta.IdentityKey.Length > 256)
        { err = "备份稳定标识字段无效"; return false; }
        if (meta.IdSource != "serial")
        { err = $"备份介质标识不足（id_source={meta.IdSource}，需 serial 强标识），已拒绝"; return false; }
        if (!IsHex(meta.MediaId, 64)) { err = "备份介质标识格式错误"; return false; }
        if (!IsHex(meta.Sha256, 64) || !IsHex(meta.LayoutSha256, 64)
            || !IsHex(meta.PostSha256, 64) || !IsHex(meta.PayloadSha256, 64))
        { err = "备份校验值字段格式错误"; return false; }
        if (!IsHex(meta.HeaderSha256, 64)) { err = "备份头完整性字段格式错误"; return false; }
        if (!string.Equals(meta.HeaderSha256, HeaderIntegrity(meta), StringComparison.OrdinalIgnoreCase))
        { err = "备份头完整性校验失败（头部元数据被修改或损坏）"; return false; }
        if (!ValidateCreated(meta.Created, meta.CreatedEpoch))
        { err = "备份时间字段无效（需严格 yyyy-MM-ddTHH:mm:ss 且时间戳合法）"; return false; }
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
        { err = "备份校验值不符（文件损坏）"; return false; }
        return true;
    }

    private static bool TryParseBackup(byte[] raw, out BackupMeta meta, out string err)
    {
        meta = new BackupMeta(); err = "";
        var magicV5 = Encoding.ASCII.GetBytes(BackupMagicV5);
        if (raw.Length > magicV5.Length && raw.AsSpan(0, magicV5.Length).SequenceEqual(magicV5))
        { err = OldFormatError(BackupFormatV5); return false; }
        foreach (var (magicText, fmt) in new[]
                 {
                     (BackupMagicV2, BackupFormatV2),
                     (BackupMagicV3, BackupFormatV3),
                     (BackupMagicV4, BackupFormatV4)
                 })
        {
            var oldMagic = Encoding.ASCII.GetBytes(magicText);
            if (raw.Length > oldMagic.Length && raw.AsSpan(0, oldMagic.Length).SequenceEqual(oldMagic))
            { err = OldFormatError(fmt); return false; }
        }
        var magic = Encoding.ASCII.GetBytes(BackupMagic);
        if (raw.Length <= magic.Length || !raw.AsSpan(0, magic.Length).SequenceEqual(magic))
        {
            err = "未识别的备份格式（缺少 TRSBAK6 头，可能是更旧版本或残缺文件）";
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
            if (!PopulateMetaFromJson(doc.RootElement, meta, out err)) return false;
        }
        catch (Exception e) { err = "备份文件头无法解析：" + e.Message; return false; }
        int dataOff = nl + 1;
        meta.Data = new byte[raw.Length - dataOff];
        Array.Copy(raw, dataOff, meta.Data, 0, meta.Data.Length);
        meta.Raw = (byte[])raw.Clone(); return ValidateParsedMeta(meta, out err);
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
        return true;
    }

    private static string NormMediaName(string? name)
    {
        return (name ?? "").Trim();
    }

    private static bool MediaNameMatches(string? headerName, string? curName)
    {
        string cur = NormMediaName(curName);
        if (cur.Length == 0) return true;
        return string.Equals(NormMediaName(headerName), cur, StringComparison.Ordinal);
    }

    private static bool ValidateBackupForDisk(BackupMeta m, DiskInfo di, string curId,
                                              long total, long bps, long lba, int inSector,
                                              long sectorOff, out string err)
    {
        err = "";
        var curKey = NormSerial(di.Serial);
        if (!IsValidSerial(di.Serial) || curKey.Length == 0)
        { err = "当前盘介质标识不足（缺少有效序列号），无法唯一确认，拒绝恢复"; return false; }
        if (!ValidateBackupRecord(m, out err)) return false;
        if (m.IdSource != "serial") { err = "备份介质标识不足（缺少序列号），拒绝恢复"; return false; }
        if (!string.Equals(m.IdentityKey, curKey, StringComparison.OrdinalIgnoreCase))
        { err = "备份不属于当前盘（规范化稳定序列号不匹配），拒绝恢复"; return false; }
        if (!MediaNameMatches(m.MediaName, di.Model))
        { err = "备份介质名称与当前盘不一致，拒绝恢复"; return false; }
        if (m.TotalBytes != total)
        {
            err = $"备份容量与当前盘不符（备份 {m.TotalBytes}，当前 {total} 字节），拒绝恢复"; return false;
        }
        if (m.Bps != bps)
        {
            err = $"备份块长与当前盘不符（备份 {m.Bps}，当前 {bps} 字节），拒绝恢复"; return false;
        }
        if (m.Data.Length != bps)
        {
            err = $"备份数据长度 {m.Data.Length} 与当前块长 {bps} 不符，拒绝恢复"; return false;
        }
        if (m.Lba != lba || m.InSector != inSector || m.SectorOffset != sectorOff)
        {
            err = $"备份位置与当前盘几何不符（备份 LBA {m.Lba}，当前 LBA {lba}），拒绝恢复"; return false;
        }
        return true;
    }

    private static string BackupDir()
    {
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                            "TeslaRootSSH", "backups");
    }

    private static bool TryScanBackupFiles(string bdir, out string[] files, out string err)
    {
        files = Array.Empty<string>(); err = "";
        try { files = Directory.GetFiles(bdir, "*.bak"); return true; }
        catch (DirectoryNotFoundException) { return true; }
        catch (Exception ex) { err = $"无法枚举备份目录（{bdir}）：{ex.Message}"; return false; }
    }

    private static bool NonTargetEqual(byte[] a, byte[] b, int inSector)
    {
        if (a.Length != b.Length) return false;
        for (int i = 0; i < a.Length; i++)
        {
            if (i >= inSector && i < inSector + PayloadLen) continue;
            if (a[i] != b[i]) return false;
        }
        return true;
    }

    private sealed class BackupScan
    {
        public bool Ok = true;
        public string Err = "";
        public readonly List<(BackupMeta m, string path)> Same = new();
        public readonly List<string> LegacyFiles = new();
        public readonly List<(string path, string reason)> Uncertain = new();
    }

    private static bool HasMagic(byte[] raw, string magicText)
    {
        var magic = Encoding.ASCII.GetBytes(magicText);
        return raw.Length >= magic.Length && raw.AsSpan(0, magic.Length).SequenceEqual(magic);
    }

    private static bool LegacyGeometryValid(JsonElement r)
    {
        if (!TryGetLong(r, "total_bytes", out var total) || !TryGetLong(r, "bps", out var bps)
            || !TryGetLong(r, "lba", out var lba) || !TryGetLong(r, "in_sector", out var ins)
            || !TryGetLong(r, "sector_offset", out var so) || !TryGetLong(r, "data_len", out var dl))
            return false;
        if (bps < 512 || bps > 65536 || (bps & (bps - 1)) != 0) return false;
        if (total <= 0 || total < bps || total < 1024 || lba < 0 || so < 0 || ins < 0
            || ins > bps - PayloadLen) return false;
        long off = (total / 512 - 2) * 512;
        if (off < 0) return false;
        long expSo = (off / bps) * bps;
        return so == expSo && ins == off - expSo && lba == expSo / bps && dl == bps;
    }

    private static bool LegacyHeaderValid(JsonElement r, string fmt)
    {
        if (!TryGetStr(r, "format", out var f) || f != fmt) return false;
        if (r.TryGetProperty("identity_key", out _) || r.TryGetProperty("header_sha256", out _))
            return false;
        foreach (var k in new[] { "media_id", "media_name", "id_source", "created", "sha256", "device" })
            if (!TryGetStr(r, k, out _)) return false;
        foreach (var k in new[] { "total_bytes", "bps", "lba", "in_sector", "sector_offset", "data_len" })
            if (!TryGetLong(r, k, out _)) return false;
        if (!TryGetStr(r, "media_id", out var mid) || mid.Length == 0) return false;
        if (!TryGetStr(r, "sha256", out var sha) || !IsHex(sha, 64)) return false;
        if (!TryGetStr(r, "id_source", out var idSource)) return false;
        bool HasProp(string k) => r.TryGetProperty(k, out _);
        var layout = new[] { "layout_sha256", "post_sha256", "payload_sha256" };
        var chain = new[] { "record_id", "chain_id", "prev_record_id", "prev_sha256" };
        if (fmt == BackupFormatV2)
        {
            foreach (var k in new[] { "record_id", "chain_id", "prev_record_id", "prev_sha256",
                                      "status", "identity_key", "header_sha256" })
                if (HasProp(k)) return false;
            if (!TryGetStr(r, "kind", out var kind) || (kind != "original" && kind != "snapshot"))
                return false;
            if (!(idSource == "" || idSource == "uuid" || idSource == "serial"
                  || idSource == "attributes")) return false;
            if (HasProp("created_epoch")
                && (!TryGetLong(r, "created_epoch", out var ce) || ce <= 0)) return false;
            if (layout.Any(k => HasProp(k)))
            {
                foreach (var k in layout)
                    if (!TryGetStr(r, k, out var s) || !IsHex(s, 64)) return false;
            }
        }
        else if (fmt == BackupFormatV3)
        {
            if (HasProp("status")) return false;
            if (!(idSource == "uuid" || idSource == "serial")) return false;
            if (!TryGetLong(r, "created_epoch", out var ce) || ce <= 0) return false;
            foreach (var k in layout)
                if (!TryGetStr(r, k, out var s) || !IsHex(s, 64)) return false;
            if (!TryGetStr(r, "kind", out var kind) || (kind != "original" && kind != "snapshot"))
                return false;
            foreach (var k in chain) if (!TryGetStr(r, k, out _)) return false;
        }
        else if (fmt == BackupFormatV4)
        {
            if (!(idSource == "uuid" || idSource == "serial")) return false;
            if (!TryGetLong(r, "created_epoch", out var ce) || ce <= 0) return false;
            foreach (var k in layout)
                if (!TryGetStr(r, k, out var s) || !IsHex(s, 64)) return false;
            if (!TryGetStr(r, "kind", out var kind) || (kind != "original" && kind != "snapshot"))
                return false;
            foreach (var k in chain) if (!TryGetStr(r, k, out _)) return false;
            if (!TryGetStr(r, "status", out var st) || (st != "prepared" && st != "confirmed"))
                return false;
        }
        else if (fmt == BackupFormatV5)
        {
            foreach (var k in new[] { "kind", "record_id", "chain_id", "prev_record_id",
                                      "prev_sha256", "status", "identity_key", "header_sha256" })
                if (HasProp(k)) return false;
            if (!(idSource == "uuid" || idSource == "serial")) return false;
            if (!TryGetLong(r, "created_epoch", out var ce) || ce <= 0) return false;
            foreach (var k in layout)
                if (!TryGetStr(r, k, out var s) || !IsHex(s, 64)) return false;
        }
        else
        {
            return false;
        }
        return LegacyGeometryValid(r);
    }

    private static bool LegacyBackupValid(byte[] raw, string magic, string fmt)
    {
        if (!HasMagic(raw, magic)) return false;
        int nl = Array.IndexOf(raw, (byte)'\n', magic.Length);
        if (nl <= magic.Length) return false;
        string json;
        try { json = Encoding.UTF8.GetString(raw, magic.Length, nl - magic.Length); }
        catch { return false; }
        try
        {
            using var doc = JsonDocument.Parse(json);
            var r = doc.RootElement;
            if (r.ValueKind != JsonValueKind.Object) return false;
            if (!LegacyHeaderValid(r, fmt)) return false;
            int dataOff = nl + 1;
            int dlen = raw.Length - dataOff;
            if (!TryGetLong(r, "data_len", out var dl) || dlen != dl) return false;
            if (!TryGetStr(r, "sha256", out var sha)) return false;
            var data = new byte[dlen];
            Array.Copy(raw, dataOff, data, 0, dlen);
            return string.Equals(sha, Sha256Hex(data), StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    private static bool ContainsAscii(byte[] raw, string text)
    {
        var b = Encoding.ASCII.GetBytes(text);
        return raw.AsSpan().IndexOf(b) >= 0;
    }

    private static bool IsLegacyOrBareBackup(byte[] raw)
    {
        foreach (var (m, fmt) in new[]
                 {
                     (BackupMagicV2, BackupFormatV2), (BackupMagicV3, BackupFormatV3),
                     (BackupMagicV4, BackupFormatV4), (BackupMagicV5, BackupFormatV5)
                 })
        {
            if (HasMagic(raw, m)) return LegacyBackupValid(raw, m, fmt);
        }
        if (HasMagic(raw, "TRSBAK")) return false;
        // 判裸件前排除明确的结构化备份痕迹（损坏/截断的 v6 等不得被当成裸块忽略）
        foreach (var marker in new[] { "\"format\"", "trs-bak-", "\"header_sha256\"",
                     "\"identity_key\"", "\"media_id\"", "\"data_len\"",
                     "\"layout_sha256\"", "\"sha256\"" })
        {
            if (ContainsAscii(raw, marker)) return false;
        }
        int n = raw.Length;
        return n >= 512 && n <= 65536 && (n & (n - 1)) == 0;
    }

    private static BackupScan ScanBackups(string bdir, HandleIdentity hi, string mediaName)
    {
        var scan = new BackupScan();
        if (!TryScanBackupFiles(bdir, out var files, out string ferr))
        { scan.Ok = false; scan.Err = ferr; return scan; }
        foreach (var f in files)
        {
            BackupMeta m = new();
            try
            {
                var raw = File.ReadAllBytes(f);
                if (!HasMagic(raw, BackupMagic))
                {
                    if (IsLegacyOrBareBackup(raw))
                    {
                        // 仅可识别旧版本(v2-v5)或符合历史整块长度的裸件：记录路径，不参与候选
                        scan.LegacyFiles.Add(f);
                    }
                    else
                    {
                        scan.Uncertain.Add((f, "未知格式/残缺或魔数与头矛盾（非可识别旧版或裸块）"));
                    }
                    continue;
                }
                if (!TryParseBackup(raw, out m, out string perr))
                { scan.Uncertain.Add((f, perr)); continue; }
                if (!ValidateBackupRecord(m, out string verr))
                { scan.Uncertain.Add((f, verr)); continue; }
            }
            catch (Exception ex)
            { scan.Uncertain.Add((f, "无法读取备份文件：" + ex.Message)); continue; }
            if (m.IdSource != "serial")
            {
                scan.Uncertain.Add((f, $"备份介质标识来源（{m.IdSource}）与当前盘不一致，无法判断是否属于本盘"));
                continue;
            }
            if (!string.Equals(m.IdentityKey, NormSerial(hi.Serial), StringComparison.OrdinalIgnoreCase))
                continue; // 头部完整性通过且稳定序列号不同 => 确定为其他盘
            if (!MediaNameMatches(m.MediaName, mediaName))
            {
                scan.Uncertain.Add((f, "同一稳定标识的备份介质名称与当前盘不一致，请人工核对"));
                continue;
            }
            if (m.TotalBytes != hi.Len || m.Bps != hi.Bps || m.Lba != hi.Lba
                || m.InSector != hi.InSector || m.SectorOffset != hi.SectorOff)
            {
                scan.Uncertain.Add((f, "同一稳定标识的备份几何/位置与当前盘不一致，请人工核对"));
                continue;
            }
            scan.Same.Add((m, f));
        }
        return scan;
    }

    public enum BackupCheckState { None, NeedsConfirm, LayoutChanged, Ambiguous, Uncertain, DirError }

    private static BackupCheckState CheckBackupUsage(string bdir, HandleIdentity hi, string mediaName,
                                                     string? layoutSha,
                                                     out string reason,
                                                     out List<(BackupMeta m, string path)> candidates,
                                                     out string candidateToken,
                                                     out List<string> legacyFiles)
    {
        reason = ""; candidates = new List<(BackupMeta, string)>(); candidateToken = "";
        legacyFiles = new List<string>();
        var scan = ScanBackups(bdir, hi, mediaName);
        legacyFiles = scan.LegacyFiles;
        if (!scan.Ok)
        { reason = "无法扫描备份目录：" + scan.Err + "；请人工核对"; return BackupCheckState.DirError; }
        if (scan.Uncertain.Count > 0)
        {
            string detail = string.Join("；", scan.Uncertain.Take(5)
                .Select(x => Path.GetFileName(x.path) + "：" + x.reason));
            reason = $"备份目录存在无法核实或损坏的候选（{detail}），请人工核对";
            return BackupCheckState.Uncertain;
        }
        if (scan.Same.Count == 0)
        {
            if (legacyFiles.Count > 0)
            {
                reason = "未发现合格 v6 备份；旧版备份不兼容，已保留旧件（未删除/改写），请人工核对；"
                    + "重新制作备份只能备份当前盘面、无法找回历史内容；发现的旧文件："
                    + string.Join("、", legacyFiles);
            }
            return BackupCheckState.None;
        }
        string legacyNote = legacyFiles.Count == 0 ? ""
            : "；另发现旧版文件（不参与候选/计数，已保留未改动）：" + string.Join("、", legacyFiles);
        if (scan.Same.Count > 1)
        {
            reason = $"该盘存在多份原始备份（共 {scan.Same.Count} 份），"
                + "无法确定覆盖哪一份，请先人工核对（未修改原盘）" + legacyNote;
            return BackupCheckState.Ambiguous;
        }
        candidates = scan.Same;
        var only = scan.Same[0].m;
        candidateToken = BackupCandidateToken(only);
        if (layoutSha != null
            && !string.Equals(only.LayoutSha256, layoutSha, StringComparison.OrdinalIgnoreCase))
        {
            reason = "该盘已有原始备份，但当前磁盘布局与备份时不一致，需要人工核对；"
                + "覆盖原始备份需显式 --overwrite-backup / 界面明确确认（未修改原盘）" + legacyNote;
            return BackupCheckState.LayoutChanged;
        }
        reason = "该盘已有原始备份，请先恢复或确认用途；覆盖原始备份需显式 --overwrite-backup / 界面明确确认（未修改原盘）" + legacyNote;
        return BackupCheckState.NeedsConfirm;
    }

    public static BackupCheckState CheckExistingBackup(int index, string? layoutSha, out string reason)
    {
        reason = "";
        try
        {
            if (!ValidateTarget(index, out var di, out string terr) || di == null)
            { reason = "无法确认目标盘：" + terr; return BackupCheckState.DirError; }
            var h = CreateFileW(Dev(index), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
            if (h == new IntPtr(-1))
            { reason = "无法打开磁盘核对备份：" + Win32Text(Marshal.GetLastWin32Error()); return BackupCheckState.DirError; }
            try
            {
                if (!TryGetHandleIdentity(h, out var hi, out string ierr))
                { reason = "无法读取设备身份核对备份：" + ierr; return BackupCheckState.DirError; }
                string? ls = layoutSha;
                if (ls == null)
                {
                    if (!LayoutFingerprintFromHandle(h, hi.Bps, hi.Len, out string fp, out string lerr))
                    {
                        reason = "无法读取当前磁盘布局核对已有备份：" + lerr + "；请人工核对";
                        return BackupCheckState.Uncertain;
                    }
                    ls = fp;
                }
                return CheckBackupUsage(BackupDir(), hi, di.Model, ls, out reason, out _, out _, out _);
            }
            finally { CloseHandle(h); }
        }
        catch (Exception ex)
        { reason = "核对已有备份异常：" + ex.Message + "；请人工核对"; return BackupCheckState.DirError; }
    }

    private static string ArchiveBackupOld(string path, out string archivedPath)
    {
        archivedPath = "";
        int n = 0;
        while (true)
        {
            var cand = path + ".old" + (n == 0 ? "" : "." + n);
            try
            {
                // File.Move 默认不覆盖目标：目标已存在时抛 IOException，尝试下一编号
                File.Move(path, cand);
                archivedPath = cand;
                return "";
            }
            catch (IOException) when (File.Exists(cand))
            {
                n++;
                if (n > 10000) return "无法生成不重名的归档文件名";
            }
            catch (Exception ex) { return ex.Message; }
        }
    }

    private static string DeleteBackupFile(string path)
    {
        if (string.IsNullOrEmpty(path)) return "";
        try
        {
            if (File.Exists(path)) File.Delete(path);
            return "";
        }
        catch (Exception ex) { return $"删除本次新备份失败（{path}）：{ex.Message}"; }
    }

    private static bool VerifyRestoredPrev(string path, byte[] expected, out string reason)
    {
        reason = "";
        try
        {
            if (!File.Exists(path)) { reason = "还原后活动路径已消失或无法读取"; return false; }
            byte[] got = File.ReadAllBytes(path);
            if (!got.AsSpan().SequenceEqual(expected))
            {
                reason = "内容与已确认旧备份不一致（可能被截断/篡改或被替换）";
                return false;
            }
            if (!File.Exists(path)) { reason = "读取期间还原后活动路径已消失"; return false; }
            return true;
        }
        catch (Exception ex)
        {
            reason = "读取还原后活动备份失败：" + ex.Message;
            return false;
        }
    }

    private static string KeptRollbackDesc(string prevPath, string archivedPath, string newPath)
    {
        var kept = new List<string>();
        if (prevPath.Length > 0 && File.Exists(prevPath)) kept.Add("当前活动文件 " + prevPath);
        if (archivedPath.Length > 0 && File.Exists(archivedPath)) kept.Add("归档旧备份 " + archivedPath);
        if (newPath.Length > 0 && File.Exists(newPath)) kept.Add("新备份 " + newPath);
        return kept.Count == 0 ? "现有文件" : string.Join("、", kept);
    }

    private static (bool ok, string note) RestoreActiveBackupAfterRollback(string prevPath,
                                                                           string archivedPath,
                                                                           string newPath,
                                                                           byte[]? prevBytes = null)
    {
        if (archivedPath.Length > 0 && prevPath.Length > 0)
        {
            if (prevBytes == null)
            {
                return (false, $"还原原活动备份失败：缺少已确认的旧备份校验内容；已保留归档旧备份 {archivedPath} 与新备份 {newPath}，请人工核对");
            }
            if (File.Exists(prevPath))
            {
                string more0 = KeptRollbackDesc(prevPath, archivedPath, newPath);
                return (false, $"还原原活动备份失败（目标活动路径已存在，拒绝覆盖 {prevPath}）；已保留 {more0}，请人工核对");
            }
            try
            {
                // File.Move 默认不覆盖已存在目标；失败即保留两处文件，不按旧路径盲删
                File.Move(archivedPath, prevPath);
                if (!File.Exists(prevPath) || File.Exists(archivedPath))
                    throw new IOException("还原后文件状态不一致");
            }
            catch (Exception ex)
            {
                string more = KeptRollbackDesc(prevPath, archivedPath, newPath);
                return (false, $"还原原活动备份失败（原子移动 {archivedPath} -> {prevPath} 失败：{ex.Message}）；已保留 {more}，请人工核对");
            }
            if (!VerifyRestoredPrev(prevPath, prevBytes, out string why1))
            {
                string more = KeptRollbackDesc(prevPath, archivedPath, newPath);
                return (false, $"还原原活动备份内容校验失败（{why1}）；已保留 {more}，请人工核对；不会删除本次新备份");
            }
            if (!VerifyRestoredPrev(prevPath, prevBytes, out string why2))
            {
                string more = KeptRollbackDesc(prevPath, archivedPath, newPath);
                return (false, $"还原原活动备份复核失败（{why2}）；已保留 {more}，请人工核对；不会删除本次新备份");
            }
        }
        byte[]? newBytes = null;
        if (newPath.Length > 0)
        {
            try { newBytes = File.ReadAllBytes(newPath); }
            catch { newBytes = null; }
        }
        string rem = DeleteBackupFile(newPath);
        if (rem.Length > 0)
        {
            var kept = new List<string>();
            if (prevPath.Length > 0 && File.Exists(prevPath)) kept.Add("原活动备份 " + prevPath);
            if (newPath.Length > 0 && File.Exists(newPath)) kept.Add("新备份 " + newPath);
            string more = kept.Count == 0 ? "" : "；已保留 " + string.Join("、", kept);
            return (false, rem + more + "，请人工核对");
        }
        if (archivedPath.Length > 0 && prevPath.Length > 0 && prevBytes != null)
        {
            if (!VerifyRestoredPrev(prevPath, prevBytes, out string why3))
            {
                string restoreNote = "";
                if (newBytes != null && newPath.Length > 0)
                {
                    try
                    {
                        File.WriteAllBytes(newPath, newBytes);
                        restoreNote = "；已恢复本次新备份 " + newPath;
                    }
                    catch (Exception re)
                    {
                        restoreNote = "；且恢复本次新备份失败（" + re.Message + "）";
                    }
                }
                string more = KeptRollbackDesc(prevPath, archivedPath, newPath);
                return (false, $"还原原活动备份后活动路径消失或被替换（{why3}）；{more}{restoreNote}，请人工核对");
            }
            return (true, "已还原并校验原活动备份：" + prevPath);
        }
        return (true, "已删除本次新备份");
    }

    private static string FinalizeRollbackState(string code, string msg, string prevPath,
                                                string archivedPath, string newPath,
                                                byte[]? prevBytes = null)
    {
        if (code == "ok")
        {
            var r = RestoreActiveBackupAfterRollback(prevPath, archivedPath, newPath, prevBytes);
            if (r.ok) return msg + "；" + r.note;
            return msg + "；备份还原异常：" + r.note;
        }
        var kept = new List<string>();
        if (newPath.Length > 0 && File.Exists(newPath)) kept.Add("新备份 " + newPath);
        if (archivedPath.Length > 0 && File.Exists(archivedPath)) kept.Add("归档旧备份 " + archivedPath);
        if (archivedPath.Length == 0 && prevPath.Length > 0 && File.Exists(prevPath))
            kept.Add("原活动备份 " + prevPath);
        string label = code switch
        {
            "not_run" => "回退未执行（盘面状态未知）",
            "unverified" => "已写回但无法验证（盘面状态未知）",
            "failed" => "回退写入失败（盘面状态未知）",
            _ => "回退状态未知"
        };
        string more = kept.Count == 0 ? "" : "，已保留 " + string.Join("、", kept);
        return msg + "；" + label + more + "，请人工核对";
    }

    // ── 设备级共享锁（ProgramData，跨用户/HOME）──

    private static FileStream? AcquireLock(string mediaId, out string err)
    {
        err = "";
        try
        {
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                                   "TeslaRootSSH", "locks");
            Directory.CreateDirectory(dir);
            var path = Path.Combine(dir, ".lock_" + mediaId + ".lock");
            return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        }
        catch (IOException)
        {
            err = "该盘正在被另一个写盘/备份/恢复操作占用，或无法创建共享锁文件，请稍后重试";
            return null;
        }
        catch (Exception ex)
        {
            err = "无法创建跨用户共享锁文件：" + ex.Message;
            return null;
        }
    }

    // ── 严格布局解析 / 指纹 / 空闲判定（与 usbdisk.analyze_layout 对齐）──

    private sealed class LayoutRange
    {
        public long Start, End;
        public bool Meta;
        public string Desc = "";
    }

    private sealed class LayoutAnalysis
    {
        public bool Valid;
        public string Error = "";
        public string Fingerprint = "";
        public List<LayoutRange> Ranges = new List<LayoutRange>();
    }

    private static bool IsZero(byte[] b, int start, int len)
    {
        if (start < 0 || start + len > b.Length) return false;
        for (int i = start; i < start + len; i++) if (b[i] != 0) return false;
        return true;
    }

    private static uint U32(byte[] b, int o) => BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(o, 4));
    private static ulong U64(byte[] b, int o) => BinaryPrimitives.ReadUInt64LittleEndian(b.AsSpan(o, 8));

    private static readonly uint[] Crc32Table = BuildCrc32Table();

    private static uint[] BuildCrc32Table()
    {
        var t = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            uint c = i;
            for (int k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            t[i] = c;
        }
        return t;
    }

    private static uint Crc32(byte[] data, int offset, int count)
    {
        uint c = 0xFFFFFFFFu;
        for (int i = offset; i < offset + count; i++)
            c = Crc32Table[(c ^ data[i]) & 0xFF] ^ (c >> 8);
        return c ^ 0xFFFFFFFFu;
    }

    private static string CheckGptHeader(byte[]? hdr, long bs, string label)
    {
        if (hdr == null || hdr.Length != bs || hdr.Length < 92
            || Encoding.ASCII.GetString(hdr, 0, 8) != "EFI PART")
            return $"GPT {label}无效";
        long hsize = U32(hdr, 12);
        if (hsize < 92 || hsize > bs) return $"GPT {label}长度无效";
        var tmp = new byte[hsize];
        Array.Copy(hdr, tmp, (int)hsize);
        tmp[16] = tmp[17] = tmp[18] = tmp[19] = 0;
        if (Crc32(tmp, 0, (int)hsize) != U32(hdr, 16))
            return $"GPT {label} CRC 校验失败";
        return "";
    }

    private static LayoutAnalysis AnalyzeLayout(byte[]? block0, Func<long, byte[]?> readBlock,
                                                long totalBytes, long bs)
    {
        LayoutAnalysis Bad(string e) => new LayoutAnalysis { Valid = false, Error = e };
        if (block0 == null || block0.Length < 512 || block0.Length != bs) return Bad("读不到首块");
        if (bs < 512 || bs > 65536 || (bs & (bs - 1)) != 0) return Bad("块长无效");
        if (totalBytes <= 0 || totalBytes % bs != 0) return Bad("磁盘容量无效");
        long totalBlocks = totalBytes / bs;
        if (block0[510] != 0x55 || block0[511] != 0xAA) return Bad("首块无有效分区表签名");
        var entries = new List<(int type, uint start, uint count, long a, long b)>();
        for (int i = 0; i < 4; i++)
        {
            int off = 446 + i * 16;
            int status = block0[off];
            int ptype = block0[off + 4];
            uint start = U32(block0, off + 8);
            uint count = U32(block0, off + 12);
            if (status != 0x00 && status != 0x80)
                return Bad($"MBR 表项状态位无效（0x{status:X2}）");
            if (ptype == 0)
            {
                if (start != 0 || count != 0) return Bad("MBR 空表项残留非零起始/块数");
                continue;
            }
            if (start == 0 || count == 0)
                return Bad($"MBR 表项残缺（类型 0x{ptype:X2}，起始 {start}，块数 {count}）");
            if (start >= totalBlocks || count > totalBlocks - start)
                return Bad($"MBR 分区越界（起始块 {start}，块数 {count}，磁盘 {totalBlocks} 块）");
            long a = (long)start * bs;
            long b = ((long)start + count) * bs;
            entries.Add((ptype, start, count, a, b));
        }
        if (entries.Count == 0) return Bad("无有效分区表项（空/无效 MBR）");
        for (int i = 0; i < entries.Count; i++)
            for (int j = i + 1; j < entries.Count; j++)
                if (entries[i].a < entries[j].b && entries[j].a < entries[i].b)
                    return Bad("MBR 分区存在交叠");
        bool hasGPT = entries.Any(x => x.type == 0xEE);
        if (!hasGPT)
        {
            var ph = readBlock(1);
            if (ph == null || ph.Length != bs)
                return Bad($"GPT 主头探测块读取失败（LBA 1 不足 {bs} 字节），布局未知/禁止变更");
            var bh0 = readBlock(totalBlocks - 1);
            if (bh0 == null || bh0.Length != bs)
                return Bad($"GPT 备份头探测块读取失败（末块不足 {bs} 字节），布局未知/禁止变更");
            bool pEfi = ph.AsSpan(0, 8).SequenceEqual(Encoding.ASCII.GetBytes("EFI PART"));
            bool bEfi = bh0.AsSpan(0, 8).SequenceEqual(Encoding.ASCII.GetBytes("EFI PART"));
            if (pEfi || bEfi)
                return Bad("检测到 GPT 主/备头但 MBR 保护分区缺失或类型损坏，布局冲突");
        }
        if (hasGPT)
        {
            if (entries.Count != 1) return Bad("GPT 保护分区与其它 MBR 表项矛盾");
            var e0 = entries[0];
            long expectedProt = Math.Min(totalBlocks - 1, 0xFFFFFFFFL);
            if (e0.start != 1 || e0.count != expectedProt)
                return Bad($"GPT 保护分区范围异常（起始逻辑块 {e0.start}，块数 {e0.count}，应为 1/{expectedProt}）");
            var hdr = readBlock(1);
            string perr = CheckGptHeader(hdr, bs, "主头");
            if (perr.Length > 0) return Bad(perr);
            var h = hdr!;
            long myLba = (long)U64(h, 24), altLba = (long)U64(h, 32);
            long firstUsable = (long)U64(h, 40), lastUsable = (long)U64(h, 48);
            ulong partLbaU = U64(h, 72);
            long num = U32(h, 80), esz = U32(h, 84);
            if (myLba != 1 || altLba != totalBlocks - 1) return Bad("GPT 主头 LBA 字段矛盾");
            if (num == 0 || num > 4096 || esz < 128 || esz > 1024 || (esz & (esz - 1)) != 0)
                return Bad("GPT 分区项参数无效");
            long entBytes = num * esz;
            long entBlocks = (entBytes + bs - 1) / bs;
            if (partLbaU < 2 || partLbaU > (ulong)(totalBlocks - 1) || (ulong)entBlocks > (ulong)(totalBlocks - 1) - partLbaU)
                return Bad("GPT 主分区项区域越界");
            long partLba = (long)partLbaU;
            if (firstUsable < partLba + entBlocks || firstUsable > lastUsable)
                return Bad("GPT 可用区间字段矛盾");
            if (lastUsable > totalBlocks - 1 - entBlocks - 1)
                return Bad("GPT 可用区间与备份分区表交叠");
            if (IsZero(h, 56, 16)) return Bad("GPT 磁盘 GUID 为空");
            var primaryBlocks = new List<byte[]>();
            using var raw = new MemoryStream();
            for (long k = 0; k < entBlocks; k++)
            {
                var blk = readBlock(partLba + k);
                if (blk == null || blk.Length != bs) return Bad("读 GPT 主分区项失败");
                primaryBlocks.Add(blk);
                raw.Write(blk, 0, blk.Length);
            }
            var rawArr = raw.ToArray();
            if (Crc32(rawArr, 0, (int)entBytes) != U32(h, 88))
                return Bad("GPT 主分区项 CRC 校验失败");
            var pranges = new List<(long s, long e, string d)>();
            for (int i = 0; i < (int)num; i++)
            {
                int eo = (int)(i * esz);
                if (eo + 128 > rawArr.Length) return Bad("GPT 分区项长度不足");
                if (IsZero(rawArr, eo, 16))
                {
                    if (!IsZero(rawArr, eo + 32, 16)) return Bad("GPT 空表项残留起始/结束 LBA");
                    continue;
                }
                ulong s = U64(rawArr, eo + 32), en = U64(rawArr, eo + 40);
                if (s > en || s > (ulong)lastUsable || en > (ulong)lastUsable || (long)s < firstUsable || en >= (ulong)totalBlocks)
                    return Bad($"GPT 分区 #{i + 1} 范围无效");
                pranges.Add(((long)s * bs, ((long)en + 1) * bs, $"GPT 分区 #{i + 1}"));
            }
            for (int i = 0; i < pranges.Count; i++)
                for (int j = i + 1; j < pranges.Count; j++)
                    if (pranges[i].s < pranges[j].e && pranges[j].s < pranges[i].e)
                        return Bad("GPT 分区存在交叠");
            long bakLba = totalBlocks - 1 - entBlocks;
            var metaRanges = new List<(long s, long e, string d)>
            {
                (partLba * bs, (partLba + entBlocks) * bs, "主 GPT 分区项区域"),
                (bakLba * bs, totalBlocks * bs, "备份 GPT 分区表/头区域")
            };
            foreach (var pr in pranges)
                foreach (var mr in metaRanges)
                    if (pr.s < mr.e && mr.s < pr.e)
                        return Bad("GPT 分区与分区表元数据交叠");
            var bakHdr = readBlock(totalBlocks - 1);
            string berr = CheckGptHeader(bakHdr, bs, "备份头");
            if (berr.Length > 0) return Bad(berr);
            var bh = bakHdr!;
            long bMy = (long)U64(bh, 24), bAlt = (long)U64(bh, 32);
            long bFirst = (long)U64(bh, 40), bLast = (long)U64(bh, 48);
            ulong bPartU = U64(bh, 72);
            long bNum = U32(bh, 80), bEsz = U32(bh, 84);
            if (bMy != totalBlocks - 1 || bAlt != 1 || bPartU != (ulong)bakLba
                || bNum != num || bEsz != esz || bFirst != firstUsable || bLast != lastUsable)
                return Bad("GPT 备份头字段与主头矛盾");
            if (!h.AsSpan(56, 16).SequenceEqual(bh.AsSpan(56, 16)))
                return Bad("GPT 主/备磁盘 GUID 不一致");
            if (U32(bh, 88) != U32(h, 88))
                return Bad("GPT 主/备分区项 CRC 不一致");
            var backupBlocks = new List<byte[]>();
            using var backupRaw = new MemoryStream();
            for (long k = 0; k < entBlocks; k++)
            {
                var blk = readBlock(bakLba + k);
                if (blk == null || blk.Length != bs) return Bad("读 GPT 备份分区项失败");
                backupBlocks.Add(blk);
                backupRaw.Write(blk, 0, blk.Length);
            }
            var bakArr = backupRaw.ToArray();
            if (Crc32(bakArr, 0, (int)entBytes) != U32(bh, 88))
                return Bad("GPT 备份分区项 CRC 校验失败");
            if (!bakArr.AsSpan().SequenceEqual(rawArr))
                return Bad("GPT 主/备份分区项不一致");
            using var ms = new MemoryStream();
            ms.Write(block0, 0, block0.Length);
            ms.Write(h, 0, h.Length);
            foreach (var b in primaryBlocks) ms.Write(b, 0, b.Length);
            ms.Write(bh, 0, bh.Length);
            foreach (var b in backupBlocks) ms.Write(b, 0, b.Length);
            var ranges = new List<LayoutRange>();
            foreach (var pr in pranges)
                ranges.Add(new LayoutRange { Start = pr.s, End = pr.e, Meta = false, Desc = pr.d });
            foreach (var mr in metaRanges)
                ranges.Add(new LayoutRange { Start = mr.s, End = mr.e, Meta = true, Desc = mr.d });
            return new LayoutAnalysis
            {
                Valid = true, Fingerprint = Sha256Hex(ms.ToArray()), Ranges = ranges
            };
        }
        var rangesMbr = entries.Select(x => new LayoutRange
        { Start = x.a, End = x.b, Meta = false, Desc = "MBR 分区" }).ToList();
        return new LayoutAnalysis
        {
            Valid = true, Fingerprint = Sha256Hex(block0), Ranges = rangesMbr
        };
    }

    private static byte[]? ReadBlockHandle(IntPtr h, long lba, long bs, bool hasOverride = false,
                                           long overrideBlock = -1, int inSector = 0, byte[]? overrideData = null)
    {
        var b = new byte[bs];
        if (!ReadAt(h, lba * bs, bs, b, out _)) return null;
        if (hasOverride && lba == overrideBlock && overrideData != null
            && inSector + PayloadLen <= overrideData.Length)
        {
            Array.Copy(overrideData, inSector, b, inSector, PayloadLen);
        }
        return b;
    }

    private static bool LayoutFingerprintFromHandle(IntPtr h, long bs, long totalBytes,
                                                    out string fp, out string err,
                                                    bool hasOverride = false,
                                                    long overrideBlock = -1, int inSector = 0,
                                                    byte[]? overrideData = null)
    {
        fp = ""; err = "";
        var block0 = ReadBlockHandle(h, 0, bs, hasOverride, overrideBlock, inSector, overrideData);
        if (block0 == null) { err = "读首块失败"; return false; }
        byte[]? ReadBlock(long lba) => ReadBlockHandle(h, lba, bs, hasOverride, overrideBlock, inSector, overrideData);
        var lay = AnalyzeLayout(block0, ReadBlock, totalBytes, bs);
        if (!lay.Valid) { err = lay.Error; return false; }
        fp = lay.Fingerprint;
        return true;
    }

    private static LayoutAnalysis? AnalyzeHandleLayout(IntPtr h, long bs, long totalBytes,
                                                       out string err,
                                                       bool hasOverride = false,
                                                       long overrideBlock = -1, int inSector = 0,
                                                       byte[]? overrideData = null)
    {
        err = "";
        var block0 = ReadBlockHandle(h, 0, bs, hasOverride, overrideBlock, inSector, overrideData);
        if (block0 == null) { err = "读首块失败"; return null; }
        byte[]? ReadBlock(long lba) => ReadBlockHandle(h, lba, bs, hasOverride, overrideBlock, inSector, overrideData);
        var lay = AnalyzeLayout(block0, ReadBlock, totalBytes, bs);
        if (!lay.Valid) { err = lay.Error; return lay; }
        return lay;
    }

    private static string LayoutTargetMetaOverlap(LayoutAnalysis? lay, long sectorOff, long bs)
    {
        if (lay == null || !lay.Valid) return "";
        foreach (var r in lay.Ranges)
        {
            if (r.Meta && r.Start < sectorOff + bs && sectorOff < r.End) return r.Desc;
        }
        return "";
    }

    private static bool EvaluateTargetStateHandle(IntPtr h, long sectorOff, long bs, long len,
                                                  out PreflightState state, out string reason)
    {
        state = PreflightState.Forbidden; reason = "";
        var block0 = ReadBlockHandle(h, 0, bs);
        if (block0 == null) { reason = "读不到首块，无法检查分区布局"; return false; }
        byte[]? ReadBlock(long lba) => ReadBlockHandle(h, lba, bs);
        var lay = AnalyzeLayout(block0, ReadBlock, len, bs);
        if (!lay.Valid)
        {
            state = PreflightState.Forbidden;
            reason = $"分区布局无效/未知（{lay.Error}），无法证明目标扇区空闲"; return true;
        }
        var tb = ReadBlock(sectorOff / bs);
        if (tb == null || tb.Length != bs)
        {
            state = PreflightState.Forbidden;
            reason = $"读目标扇区失败（整块不足 {bs} 字节），无法证明目标扇区空闲，已停止"; return true;
        }
        foreach (var r in lay.Ranges)
        {
            if (r.Start < sectorOff + bs && sectorOff < r.End)
            {
                if (r.Meta)
                {
                    state = PreflightState.Forbidden;
                    reason = $"不支持的布局：目标扇区落在 {r.Desc}，写入会破坏 GPT 元数据；请换用 MBR/非 GPT 专用盘";
                    return true;
                }
                state = PreflightState.Occupied;
                reason = $"目标扇区落在 {r.Desc} 内"; return true;
            }
        }
        if (!IsZero(tb, 0, tb.Length))
        {
            state = PreflightState.Occupied;
            reason = "目标扇区已有数据"; return true;
        }
        state = PreflightState.Idle;
        reason = "目标扇区位于所有分区/分区表元数据之外且当前为空";
        return true;
    }

    public static bool CheckPreflight(int index, out PreflightState state, out string reason)
    {
        state = PreflightState.Forbidden; reason = "";
        if (!ValidateTarget(index, out _, out string terr)) { reason = terr; return false; }
        var h = CreateFileW(Dev(index), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == new IntPtr(-1)) { reason = "打不开磁盘：" + Win32Text(Marshal.GetLastWin32Error()); return false; }
        try
        {
            if (!TryGetHandleIdentity(h, out var hi, out string ierr)) { reason = ierr; return false; }
            return EvaluateTargetStateHandle(h, hi.SectorOff, hi.Bps, hi.Len, out state, out reason);
        }
        finally { CloseHandle(h); }
    }

    public static bool TryCheckIdle(int index, out bool idle, out string reason)
    {
        idle = false; reason = "";
        if (!CheckPreflight(index, out var state, out reason)) return false;
        idle = state == PreflightState.Idle;
        return true;
    }

    private static string VerifyPostState(BackupMeta m, byte[] cur, int inSector, long bps)
    {
        if (cur.Length != bps) return $"读取当前扇区长度不符（{cur.Length}/{bps} 字节）";
        if (cur.AsSpan().SequenceEqual(m.Data)) return "";
        var h = Sha256Hex(cur);
        if (string.Equals(m.PostSha256, h, StringComparison.OrdinalIgnoreCase)
            && NonTargetEqual(cur, m.Data, inSector))
        {
            var target = new byte[PayloadLen];
            Array.Copy(cur, inSector, target, 0, PayloadLen);
            if (string.Equals(Sha256Hex(target), m.PayloadSha256, StringComparison.OrdinalIgnoreCase))
                return "";
        }
        return $"当前盘面摘要与该原始备份记录不符（当前 {h.Substring(0, 12)}，预期写后 {m.PostSha256.Substring(0, 12)}），"
            + "拒绝恢复；可能已重新分区/被其他数据写入或存在外部改动";
    }

    private static bool TryConfirmIdentity(int index, string expectedId, long expectedTotal,
                                           long expectedBps, long expectedLba, out DiskInfo di, out string err)
    {
        di = null!; err = "";
        if (!ValidateTarget(index, out var d, out string terr) || d == null)
        {
            err = "无法确认设备身份：" + terr; return false;
        }
        di = d;
        var h = CreateFileW(Dev(index), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == new IntPtr(-1))
        {
            err = "无法打开设备核对身份：" + Win32Text(Marshal.GetLastWin32Error()); return false;
        }
        try
        {
            if (!ConfirmHandleIdentity(h, index, di, expectedId, expectedTotal, expectedBps, expectedLba, out _, out string e))
            {
                err = e; return false;
            }
            return true;
        }
        finally { CloseHandle(h); }
    }

    private static (string code, string msg) TryRollback(int index, long sectorOff, long bs, byte[] orig,
                                                         byte[] expectedPost, string layoutSha,
                                                         string expectedId, long expectedTotal,
                                                         long expectedBps, long expectedLba)
    {
        if (!TryConfirmIdentity(index, expectedId, expectedTotal, expectedBps, expectedLba, out var di, out string pre))
            return ("not_run", "未执行（无法确认原设备身份/几何/唯一性：" + pre + "）");
        try
        {
            var h = CreateDiskRw(index, out bool exclusive, out int oerr);
            if (h == new IntPtr(-1))
                return ("failed", "失败（打开设备被拒：" + Win32Text(oerr) + "）");
            try
            {
                if (!ConfirmHandleIdentity(h, index, di, expectedId, expectedTotal, expectedBps, expectedLba,
                                           out var rhi, out string post) || rhi == null)
                    return ("not_run", "未执行（打开后无法确认原设备身份/几何：" + post + "）");
                if (!LayoutFingerprintFromHandle(h, expectedBps, expectedTotal, out string fp, out string lerr)
                    || !string.Equals(fp, layoutSha, StringComparison.OrdinalIgnoreCase))
                    return ("not_run", "未执行（回退前磁盘布局与本次操作前不一致或无法确认" + (lerr.Length > 0 ? "：" + lerr : "")
                        + "，禁止自动整块回写）");
                var cur = new byte[expectedBps];
                if (!ReadAt(h, sectorOff, expectedBps, cur, out int ere))
                    return ("not_run", "未执行（回退前读取目标块失败：" + Win32Text(ere) + "，无法确认改动属于本次操作）");
                if (cur.AsSpan().SequenceEqual(orig))
                    return ("ok", "成功（当前盘面已是原文，无需写回）");
                if (!cur.AsSpan().SequenceEqual(expectedPost))
                    return ("not_run", "未执行（当前盘面内容与本次操作结果不一致，可能已被外部修改，无法确认改动属于本次操作，禁止自动整块回写）");
                int werr = 0;
                bool wrote = WriteAt(h, sectorOff, bs, orig, out werr);
                bool closed = CloseHandle(h);
                int cerr = closed ? 0 : Marshal.GetLastWin32Error();
                h = new IntPtr(-1);
                if (!wrote) return ("failed", "失败（写入：" + Win32Text(werr) + "）");
                if (!closed) return ("failed", "失败（关闭句柄：" + Win32Text(cerr) + "）");
                var hv = CreateFileW(Dev(index), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                     IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
                if (hv == new IntPtr(-1))
                    return ("unverified", "已写回但无法验证（回读打开被拒：" + Win32Text(Marshal.GetLastWin32Error()) + "）");
                string readMsg = "";
                try
                {
                    if (!ConfirmHandleIdentity(hv, index, di, expectedId, expectedTotal, expectedBps, expectedLba,
                                               out _, out string rev))
                        readMsg = "已写回但无法验证（回读句柄无法确认原设备身份/几何：" + rev + "）";
                    else
                    {
                        var back = new byte[bs];
                        if (!ReadAt(hv, sectorOff, bs, back, out int e2))
                            readMsg = "已写回但无法验证（回读：" + Win32Text(e2) + "）";
                        else
                        {
                            for (int i = 0; i < bs; i++)
                                if (back[i] != orig[i]) { readMsg = $"已写回但无法验证（回读第 {i} 字节不一致）"; break; }
                        }
                    }
                }
                finally
                {
                    if (!CloseHandle(hv) && readMsg.Length == 0) readMsg = "已写回但无法验证（关闭回读句柄失败）";
                }
                if (readMsg.Length > 0) return ("unverified", readMsg);
                return ("ok", "成功（已写回原扇区并回读一致）");
            }
            finally
            {
                if (h != new IntPtr(-1)) CloseHandle(h);
            }
        }
        catch (Exception ex) { return ("failed", "失败（" + ex.Message + "）"); }
    }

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

    public static OpResult Inspect(int index)
    {
        var r = new OpResult();
        var h = CreateFileW(Dev(index), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == new IntPtr(-1)) { r.Win32 = Marshal.GetLastWin32Error(); r.Msg = "打不开磁盘：" + Win32Text(r.Win32); return r; }
        try
        {
            long len = DiskLength(h);
            if (len <= 0) { r.Msg = "读不到磁盘大小"; return r; }
            if (!TryQueryBytesPerSector(h, out long bs))
            { r.Msg = "无法读取逻辑块大小（拒绝使用猜测值）"; return r; }
            long off = PayloadOffset(len);
            long sectorOff = off / bs * bs;
            int inSector = (int)(off - sectorOff);
            r.Lba = sectorOff / bs; r.BytesPerSector = bs; r.DiskLength = len; r.InSector = inSector;
            if (!ReadPayloadRegion(h, sectorOff, bs, inSector, out var sector, out int e))
            {
                r.Win32 = e; r.Msg = "读扇区失败：" + Win32Text(e); return r;
            }
            r.Sector = sector;
            var txt = Encoding.UTF8.GetString(sector);
            r.Ok = true;
            r.Msg = txt.Contains("E:REMOVE_CMD=") ? "本盘已含触发命令" : "本盘末区为空/非触发盘";
            return r;
        }
        finally { CloseHandle(h); }
    }

    private static string CompareExpected(TargetInfo? expected, HandleIdentity hi)
    {
        if (expected == null) return "";
        var diffs = new List<string>();
        if (!string.Equals(expected.MediaId, hi.MediaId, StringComparison.OrdinalIgnoreCase)) diffs.Add("介质标识");
        if (expected.DiskLength != hi.Len) diffs.Add("容量");
        if (expected.BytesPerSector != hi.Bps) diffs.Add("块长");
        if (expected.Lba != hi.Lba) diffs.Add("目标 LBA");
        if (expected.InSector != hi.InSector) diffs.Add("块内偏移");
        if (diffs.Count == 0) return "";
        return "设备身份/几何与确认时不一致（" + string.Join("、", diffs) + " 已变化），已取消操作（未修改原盘）。";
    }

    public static OpResult Write(int index, string cmd, bool dedicatedConfirmed = false,
                                 bool overwriteBackup = false, string? overwriteCandidate = null,
                                 string? overwriteState = null, string? overwriteLayout = null,
                                 TargetInfo? expected = null)
    {
        var r = new OpResult();
        if (!ValidateTarget(index, out var di, out var terr)) { r.Msg = terr; return r; }
        if (!dedicatedConfirmed)
        {
            r.Msg = "需要明确确认这是专用空盘或已确认覆盖原始备份的专用盘，已拒绝写入（未修改原盘）。"; return r;
        }
        if (di == null) { r.Msg = "找不到物理磁盘"; return r; }
        if (expected != null && expected.Index != index)
        {
            r.IdentityMismatch = true;
            r.Msg = "设备编号与确认时不一致，已取消写入（未修改原盘）。"; return r;
        }

        long sectorOff = 0, bs = 0, lba = 0;
        int inSector = 0;
        string bname = "";
        byte[] orig = Array.Empty<byte>();
        byte[] buf = Array.Empty<byte>();
        FileStream? lockStream = null;
        VolLock? vl = null;
        var h = new IntPtr(-1);
        try
        {
            h = CreateDiskRw(index, out bool exclusive, out int oerr);
            if (h == new IntPtr(-1))
            {
                r.Win32 = oerr;
                r.Msg = "打不开磁盘：" + Win32Text(oerr); return r;
            }
            if (!TryGetHandleIdentity(h, out var hi, out string ierr)) { r.Msg = ierr; return r; }
            if (!SerialMatches(di, hi))
            {
                r.IdentityMismatch = true;
                r.Msg = "打开的句柄与磁盘枚举序列号不一致（可能换盘），已取消写入（未修改原盘）。"; return r;
            }
            var expErr = CompareExpected(expected, hi);
            if (expErr.Length > 0) { r.IdentityMismatch = true; r.Msg = expErr; return r; }
            bs = hi.Bps; lba = hi.Lba; inSector = (int)hi.InSector; sectorOff = hi.SectorOff;
            r.Lba = lba; r.BytesPerSector = bs; r.DiskLength = hi.Len; r.InSector = inSector;

            var bdir = BackupDir();
            lockStream = AcquireLock(hi.MediaId, out string lerr);
            if (lockStream == null) { r.Msg = lerr; return r; }

            if (!ValidateTarget(index, out var di2, out string terr2) || di2 == null)
            { r.Msg = terr2; return r; }
            if (!ConfirmHandleIdentity(h, index, di2, expected?.MediaId ?? hi.MediaId,
                                       expected?.DiskLength ?? hi.Len,
                                       expected?.BytesPerSector ?? hi.Bps,
                                       expected?.Lba ?? hi.Lba, out var hi2, out string e2) || hi2 == null)
            {
                r.IdentityMismatch = true;
                r.Msg = "锁内核对设备身份失败：" + e2; return r;
            }
            hi = hi2; bs = hi.Bps; lba = hi.Lba; inSector = (int)hi.InSector; sectorOff = hi.SectorOff;

            // 锁内身份核对通过后锁定并卸载该盘上所有卷，避免裸写落入已挂载卷被 ERROR_ACCESS_DENIED 拒掉
            vl = LockVolumesOnDisk(index);
            if (vl.Failed)
            {
                r.Win32 = 5;
                r.Msg = "写盘前无法卸载该盘上的卷：" + (vl.Err.Length > 0 ? vl.Err : "未知错误")
                        + "。请先关掉资源管理器/杀毒软件对该盘的占用，或右键「弹出」该 U 盘后重试；写入=未执行；验证=未执行；回退=不需要。";
                return r;
            }

            if (!EvaluateTargetStateHandle(h, sectorOff, bs, hi.Len, out var state, out string stateReason))
            {
                r.Msg = stateReason + "；已拒绝写入（未修改原盘）。"; return r;
            }
            if (state == PreflightState.Forbidden)
            {
                r.Msg = stateReason + "。已拒绝写入（未修改原盘）；写入=未执行；验证=未执行；回退=不需要。"; return r;
            }
            r.Idle = state == PreflightState.Idle;
            r.IdleReason = stateReason;
            if (state == PreflightState.Occupied && !dedicatedConfirmed)
            {
                r.Msg = $"无法证明目标扇区空闲：{stateReason}。继续可能覆盖文件内容或分区元数据，已拒绝写入（未修改原盘）。请改用专用空盘，或明确确认这是已备份的专用盘后重试。";
                return r;
            }
            if (!LayoutFingerprintFromHandle(h, bs, hi.Len, out string layoutSha, out string lerr2))
            {
                r.Msg = "无法读取有效磁盘分区布局（MBR/GPT 矛盾、越界、CRC/GUID 错误或残缺），已中止写入（未修改原盘）："
                    + lerr2 + "；写入=未执行；验证=未执行；回退=不需要。"; return r;
            }

            orig = new byte[bs];
            if (!ReadAt(h, sectorOff, bs, orig, out int e0))
            {
                r.Win32 = e0;
                r.Msg = "读原扇区失败：" + Win32Text(e0) + "；写入=未执行；验证=未执行；回退=不需要。"; return r;
            }
            var expectedPost = (byte[])orig.Clone();
            var payload = BuildPayload(cmd);
            Array.Copy(payload, 0, expectedPost, inSector, PayloadLen);
            var postSha = Sha256Hex(expectedPost);
            var payloadSha = Sha256Hex(payload);

            // 按盘识别已有原件（不按布局静默当首次制作）：目录/候选错误、多份、布局变化明确处理
            var bstate = CheckBackupUsage(bdir, hi, di2.Model, layoutSha,
                                          out string breason, out var candidates, out string btoken,
                                          out var legacyFiles);
            r.BackupState = bstate.ToString();
            r.BackupCandidate = btoken;
            r.BackupLayoutSha256 = layoutSha;
            r.LegacyBackupFiles = string.Join("|", legacyFiles);
            if (bstate == BackupCheckState.DirError || bstate == BackupCheckState.Uncertain
                || bstate == BackupCheckState.Ambiguous)
            {
                r.Msg = breason + "；写入=未执行；验证=未执行；回退=不需要。"; return r;
            }
            bool hasConfirmation = !string.IsNullOrEmpty(overwriteCandidate)
                || !string.IsNullOrEmpty(overwriteState) || !string.IsNullOrEmpty(overwriteLayout);
            if (bstate == BackupCheckState.None && overwriteBackup && hasConfirmation)
            {
                r.Msg = "确认绑定的备份候选已消失，已停止写入（未修改原盘），请重新操作。"; return r;
            }
            string existingPath = "";
            if (bstate == BackupCheckState.NeedsConfirm || bstate == BackupCheckState.LayoutChanged)
            {
                if (!overwriteBackup)
                {
                    r.NeedsOverwriteConfirmation = true;
                    r.Msg = breason + "；写入=未执行；验证=未执行；回退=不需要。"; return r;
                }
                bool tokenOk = !string.IsNullOrEmpty(overwriteCandidate)
                    && string.Equals(overwriteCandidate, btoken, StringComparison.OrdinalIgnoreCase);
                bool layoutOk = !string.IsNullOrEmpty(overwriteLayout)
                    && string.Equals(overwriteLayout, layoutSha, StringComparison.OrdinalIgnoreCase);
                if (!tokenOk || !StateConfirmed(overwriteState, bstate) || !layoutOk)
                {
                    r.NeedsOverwriteConfirmation = true;
                    string prefix = hasConfirmation
                        ? "确认绑定的备份候选、状态或磁盘布局已发生变化，需要重新核对；" : "";
                    r.Msg = prefix + breason + "；写入=未执行；验证=未执行；回退=不需要。";
                    return r;
                }
                existingPath = candidates[0].path;
            }
            byte[] backupBytes;
            try
            {
                backupBytes = BuildBackupBytes(orig, di2, hi.MediaId, "serial", hi.Len, bs,
                                               lba, inSector, sectorOff, Dev(index),
                                               layoutSha, postSha, payloadSha);
            }
            catch (Exception ex)
            {
                r.Msg = "备份原扇区失败，已中止写入（未修改原盘）：" + ex.Message; return r;
            }
            bname = SaveBackupVerified(backupBytes, bdir, $"PhysicalDrive{index}", lba, out string berr);
            if (bname.Length == 0)
            {
                r.Msg = "备份原扇区失败，已中止写入（未修改原盘）：" + berr
                    + "；写入=未执行；验证=未执行；回退=不需要。"; return r;
            }
            string newBackupPath = Path.Combine(bdir, bname);

            // 写入前再次核对句柄身份、布局与目标块未被外部修改（此时尚未归档旧件）
            if (!ConfirmHandleIdentity(h, index, di2, hi.MediaId, hi.Len, bs, lba, out _, out string prerr))
            {
                string rem = DeleteBackupFile(newBackupPath);
                r.Msg = "写入前句柄身份/唯一性复核失败：" + prerr + "（未修改原盘）"
                    + (rem.Length > 0 ? "；" + rem : "")
                    + "；写入=未执行；验证=未执行；回退=不需要。"; return r;
            }
            if (!LayoutFingerprintFromHandle(h, bs, hi.Len, out string layoutRe, out string lre) || layoutRe != layoutSha)
            {
                string rem = DeleteBackupFile(newBackupPath);
                r.Msg = "写入前磁盘布局与筛选时不一致（未修改原盘）：" + lre
                    + (rem.Length > 0 ? "；" + rem : "")
                    + "；写入=未执行；验证=未执行；回退=不需要。"; return r;
            }
            var origRe = new byte[bs];
            if (!ReadAt(h, sectorOff, bs, origRe, out int eRe) || !origRe.AsSpan().SequenceEqual(orig))
            {
                string rem = DeleteBackupFile(newBackupPath);
                r.Msg = "写入前目标块内容与读取时不一致（未修改原盘）"
                    + (rem.Length > 0 ? "；" + rem : "")
                    + "；写入=未执行；验证=未执行；回退=不需要。"; return r;
            }
            string archivedPath = "";
            byte[]? prevBackupBytes = null;
            if (existingPath.Length > 0)
            {
                prevBackupBytes = candidates[0].m.Raw;
                if (prevBackupBytes == null || prevBackupBytes.Length == 0)
                {
                    string rem = DeleteBackupFile(newBackupPath);
                    r.Msg = "缺少扫描时已校验的旧备份原始内容，已中止写入（未修改原盘）"
                        + (rem.Length > 0 ? "；" + rem : "")
                        + "；写入=未执行；验证=未执行；回退=不需要；请人工核对。"; return r;
                }
                byte[] curPrev;
                try { curPrev = File.ReadAllBytes(existingPath); }
                catch (Exception pe)
                {
                    r.Msg = "读取原活动备份校验失败（" + existingPath + "），已中止写入（未修改原盘）："
                        + pe.Message + "；已保留本次可用新备份 " + newBackupPath
                        + "，请人工核对；写入=未执行；验证=未执行；回退=不需要。"; return r;
                }
                if (!curPrev.AsSpan().SequenceEqual(prevBackupBytes))
                {
                    r.Msg = "原活动备份在扫描后发生变化（" + existingPath
                        + "），已停止写入（未修改原盘），已保留当前文件与本次可用新备份 "
                        + newBackupPath + "；写入=未执行；验证=未执行；回退=不需要；请人工核对。"; return r;
                }
                string aerr = ArchiveBackupOld(existingPath, out archivedPath);
                if (aerr.Length > 0)
                {
                    bool origOk = false;
                    try
                    {
                        var chk = File.ReadAllBytes(existingPath);
                        origOk = chk.AsSpan().SequenceEqual(prevBackupBytes);
                    }
                    catch { origOk = false; }
                    if (!origOk)
                    {
                        r.Msg = "归档旧原始备份失败，且无法确认原备份仍在（" + existingPath
                            + "，未修改原盘）：" + aerr
                            + "；已保留本次可用新备份 " + newBackupPath
                            + "，请人工核对；写入=未执行；验证=未执行；回退=不需要。"; return r;
                    }
                    string rem = DeleteBackupFile(newBackupPath);
                    r.Msg = "归档旧原始备份失败，已中止写入（未修改原盘）：" + aerr
                        + (rem.Length > 0 ? "；" + rem : "")
                        + "；写入=未执行；验证=未执行；回退=不需要。"; return r;
                }
                r.ArchivedBackup = archivedPath;
                byte[] archBytes;
                try { archBytes = File.ReadAllBytes(archivedPath); }
                catch (Exception ae)
                {
                    r.Msg = "归档后读取旧备份校验失败（" + archivedPath + "）：" + ae.Message
                        + "；已保留归档与本次可用新备份 " + newBackupPath
                        + "，请人工核对（未修改原盘）；写入=未执行；验证=未执行；回退=不需要。"; return r;
                }
                if (!archBytes.AsSpan().SequenceEqual(prevBackupBytes))
                {
                    r.Msg = "旧备份归档后内容校验失败（" + archivedPath
                        + "，与扫描时已校验原件不一致），已停止写入（未修改原盘）；"
                        + "已保留归档旧件与本次可用新备份 " + newBackupPath
                        + "，请人工核对；写入=未执行；验证=未执行；回退=不需要。"; return r;
                }
            }
            buf = (byte[])expectedPost.Clone();
            if (!WriteAt(h, sectorOff, bs, buf, out int e))
            {
                r.Win32 = e;
                r.WriteState = "失败（" + WriteFailText(e) + "）";
                CloseHandle(h); h = new IntPtr(-1);
                ReleaseVolumes(vl!); vl = null;
                var rb0 = TryRollback(index, sectorOff, bs, orig, buf, layoutSha,
                                      hi.MediaId, hi.Len, bs, lba);
                r.RollbackState = FinalizeRollbackState(rb0.code, rb0.msg, existingPath,
                                                        archivedPath, newBackupPath, prevBackupBytes);
                r.Msg = $"写扇区失败：写入={r.WriteState}；验证=未执行；回退={r.RollbackState}。"; return r;
            }
            if (!CloseHandle(h))
            {
                int cerr = Marshal.GetLastWin32Error();
                h = new IntPtr(-1);
                ReleaseVolumes(vl!); vl = null;
                r.WriteState = "失败（关闭句柄：" + Win32Text(cerr) + "）";
                var rb0 = TryRollback(index, sectorOff, bs, orig, buf, layoutSha,
                                      hi.MediaId, hi.Len, bs, lba);
                r.RollbackState = FinalizeRollbackState(rb0.code, rb0.msg, existingPath,
                                                        archivedPath, newBackupPath, prevBackupBytes);
                r.Msg = $"写入关闭失败：写入={r.WriteState}；验证=未执行；回退={r.RollbackState}。"; return r;
            }
            h = new IntPtr(-1);
            ReleaseVolumes(vl!); vl = null;
            r.WriteState = "成功";

            string verifyErr = "";
            if (!TryConfirmIdentity(index, hi.MediaId, hi.Len, bs, lba, out var vdi, out string cid))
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
                        if (!ConfirmHandleIdentity(hv, index, vdi, hi.MediaId, hi.Len, bs, lba, out _, out string rerr))
                            verifyErr = "回读句柄身份无法确认：" + rerr;
                        else
                        {
                            var back = new byte[bs];
                            if (!ReadAt(hv, sectorOff, bs, back, out int ev))
                            {
                                r.Win32 = ev; verifyErr = "回读失败：" + Win32Text(ev);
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
                    }
                    finally
                    {
                        if (!CloseHandle(hv) && verifyErr.Length == 0)
                            verifyErr = "关闭回读句柄失败";
                    }
                }
            }
            if (verifyErr.Length > 0)
            {
                r.VerifyState = "失败（" + verifyErr + "）";
                var rb0 = TryRollback(index, sectorOff, bs, orig, buf, layoutSha,
                                      hi.MediaId, hi.Len, bs, lba);
                r.RollbackState = FinalizeRollbackState(rb0.code, rb0.msg, existingPath,
                                                        archivedPath, newBackupPath, prevBackupBytes);
                r.Msg = $"回读校验失败：写入={r.WriteState}；验证={r.VerifyState}；回退={r.RollbackState}。"; return r;
            }
            r.VerifyState = $"一致（整块 {bs} 字节）";
            r.RollbackState = "不需要";
            r.Ok = true; r.Backup = bname;
            string idleText = r.Idle ? "目标扇区位于所有分区/分区表元数据之外且当前为空"
                : $"无法证明目标扇区空闲（{r.IdleReason}），已按专用盘确认继续";
            string legacyNote = legacyFiles.Count == 0 ? ""
                : "注意：另发现旧版文件（不参与候选/计数，已保留未改动）："
                  + string.Join("、", legacyFiles) + "。";
            r.Msg = $"成功：已写入末 512 字节（LBA {lba}，逻辑块内偏移 {inSector} 字节，{bs} 字节块），回读校验一致（写入={r.WriteState}；验证={r.VerifyState}；回退={r.RollbackState}）。目标扇区：{idleText}。{legacyNote}注意：不保证保留盘上原有文件，请仅使用专用盘。";
            return r;
        }
        catch (Exception ex)
        {
            r.Msg = "写盘过程异常：" + ex.Message; return r;
        }
        finally
        {
            if (vl != null) ReleaseVolumes(vl);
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
            r.Msg = "需要明确确认恢复操作，已拒绝恢复（未修改原盘）。"; return r;
        }
        if (di == null) { r.Msg = "找不到物理磁盘"; return r; }
        if (expected != null && expected.Index != index)
        {
            r.IdentityMismatch = true;
            r.Msg = "设备编号与确认时不一致，已取消恢复（未修改原盘）。"; return r;
        }

        long sectorOff = 0, bs = 0, lba = 0;
        int inSector = 0;
        BackupMeta? best = null;
        string bestPath = "";
        byte[] cur = Array.Empty<byte>();
        FileStream? lockStream = null;
        VolLock? vl = null;
        var h = new IntPtr(-1);
        try
        {
            h = CreateDiskRw(index, out bool exclusive, out int oerr);
            if (h == new IntPtr(-1))
            {
                r.Win32 = oerr;
                r.Msg = "打不开磁盘：" + Win32Text(oerr); return r;
            }
            if (!TryGetHandleIdentity(h, out var hi, out string ierr)) { r.Msg = ierr; return r; }
            if (!SerialMatches(di, hi))
            {
                r.IdentityMismatch = true;
                r.Msg = "打开的句柄与磁盘枚举序列号不一致（可能换盘），已取消恢复（未修改原盘）。"; return r;
            }
            var expErr = CompareExpected(expected, hi);
            if (expErr.Length > 0) { r.IdentityMismatch = true; r.Msg = expErr; return r; }
            bs = hi.Bps; lba = hi.Lba; inSector = (int)hi.InSector; sectorOff = hi.SectorOff;
            r.Lba = lba; r.BytesPerSector = bs; r.DiskLength = hi.Len; r.InSector = inSector;

            var bdir = BackupDir();
            lockStream = AcquireLock(hi.MediaId, out string lerr);
            if (lockStream == null) { r.Msg = lerr; return r; }

            if (!ValidateTarget(index, out var di2, out string terr2) || di2 == null)
            { r.Msg = terr2; return r; }
            if (!ConfirmHandleIdentity(h, index, di2, expected?.MediaId ?? hi.MediaId,
                                       expected?.DiskLength ?? hi.Len,
                                       expected?.BytesPerSector ?? hi.Bps,
                                       expected?.Lba ?? hi.Lba, out var hi2, out string e2) || hi2 == null)
            {
                r.IdentityMismatch = true;
                r.Msg = "锁内核对设备身份失败：" + e2; return r;
            }
            hi = hi2; bs = hi.Bps; lba = hi.Lba; inSector = (int)hi.InSector; sectorOff = hi.SectorOff;

            // 锁内身份核对通过后锁定并卸载该盘上所有卷，避免恢复裸写被 ERROR_ACCESS_DENIED 拒掉
            vl = LockVolumesOnDisk(index);
            if (vl.Failed)
            {
                r.Win32 = 5;
                r.Msg = "恢复前无法卸载该盘上的卷：" + (vl.Err.Length > 0 ? vl.Err : "未知错误")
                        + "。请先关掉资源管理器/杀毒软件对该盘的占用，或右键「弹出」该 U 盘后重试；写入=未执行；验证=未执行；回退=不需要。";
                return r;
            }

            cur = new byte[bs];
            if (!ReadAt(h, sectorOff, bs, cur, out int e0))
            {
                r.Win32 = e0;
                r.Msg = "读取当前扇区失败：" + Win32Text(e0) + "；写入=未执行；验证=未执行；回退=不需要。"; return r;
            }

            var scan = ScanBackups(bdir, hi, di2.Model);
            if (!scan.Ok)
            {
                r.Msg = "无法扫描备份目录（" + scan.Err
                    + "）；无法自动确定备份，请人工核对。";
                return r;
            }
            if (scan.Uncertain.Count > 0)
            {
                string detail = string.Join("；", scan.Uncertain.Take(5)
                    .Select(x => Path.GetFileName(x.path) + "：" + x.reason));
                r.Msg = $"无法自动确定备份：备份目录存在无法核实/损坏的候选（{detail}），请人工核对；绝不按时间、随机数或内容特征猜测。";
                return r;
            }
            if (scan.Same.Count == 0)
            {
                if (scan.LegacyFiles.Count > 0)
                {
                    r.Msg = "未发现合格 v6 备份；旧版备份不兼容，已保留旧件（未自动删除或改写），请人工核对；"
                        + "重新制作备份只能备份当前盘面、无法找回历史内容；发现的旧文件："
                        + string.Join("、", scan.LegacyFiles);
                }
                else
                {
                    r.Msg = "没有找到该盘的原始扇区备份；无法自动确定备份，请人工核对。";
                }
                return r;
            }
            if (scan.Same.Count > 1)
            {
                r.Msg = $"无法自动确定备份：找到 {scan.Same.Count} 份候选原始备份，请人工核对；绝不按时间、随机数或内容特征猜测。";
                return r;
            }
            (best, bestPath) = scan.Same[0];
            if (!ValidateBackupForDisk(best, di2, hi.MediaId, hi.Len, bs, lba, inSector, sectorOff, out string vErr))
            {
                r.Msg = "找到的唯一候选备份校验失败（" + vErr + "）；无法自动确定备份，请人工核对。";
                return r;
            }
            var layNowObj = AnalyzeHandleLayout(h, bs, hi.Len, out _,
                                                true, sectorOff / bs, inSector, best.Data);
            if (layNowObj == null || !layNowObj.Valid
                || !string.Equals(layNowObj.Fingerprint, best.LayoutSha256, StringComparison.OrdinalIgnoreCase))
            {
                r.Msg = "找到的唯一候选备份但当前磁盘布局与备份记录不一致；无法自动确定备份，请人工核对。";
                return r;
            }
            if (LayoutTargetMetaOverlap(layNowObj, sectorOff, bs).Length > 0)
            {
                r.Msg = "找到的备份目标区落在 GPT 元数据区域，本版本禁止恢复覆盖 GPT 元数据的备份；无法自动确定备份，请人工核对。";
                return r;
            }
            string postErr = VerifyPostState(best, cur, inSector, bs);
            if (postErr.Length > 0)
            {
                r.Msg = postErr + "；无法自动确定备份，请人工核对。";
                return r;
            }

            if (cur.AsSpan().SequenceEqual(best.Data))
            {
                if (!TryConfirmIdentity(index, hi.MediaId, hi.Len, bs, lba, out var ndi, out string cid0))
                {
                    r.Msg = "恢复校验失败（已是原文）：设备身份已变化：" + cid0
                        + "；写入=未执行（已是原文）；验证=失败；回退=不需要。"; return r;
                }
                var hv0 = CreateFileW(Dev(index), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
                if (hv0 == new IntPtr(-1))
                {
                    r.Msg = "恢复校验失败（已是原文）：重新打开失败；写入=未执行（已是原文）；验证=失败；回退=不需要。"; return r;
                }
                string verr0 = "";
                try
                {
                    if (!ConfirmHandleIdentity(hv0, index, ndi, hi.MediaId, hi.Len, bs, lba, out _, out string re0))
                        verr0 = "回读句柄身份无法确认：" + re0;
                    else
                    {
                        var back0 = new byte[bs];
                        if (!ReadAt(hv0, sectorOff, bs, back0, out int ev0))
                            verr0 = "回读失败：" + Win32Text(ev0);
                        else
                        {
                            for (int i = 0; i < bs; i++)
                                if (back0[i] != best.Data[i]) { verr0 = $"第 {i} 字节不一致"; break; }
                        }
                    }
                }
                finally
                {
                    if (!CloseHandle(hv0) && verr0.Length == 0) verr0 = "关闭回读句柄失败";
                }
                if (verr0.Length > 0)
                {
                    r.Msg = "恢复校验失败（已是原文）：" + verr0 + "；写入=未执行（已是原文）；验证=失败；回退=不需要。"; return r;
                }
                r.WriteState = "未执行（已是原文）";
                r.VerifyState = $"一致（整块 {bs} 字节）";
                r.RollbackState = "不需要";
                r.Ok = true;
                r.Msg = $"盘面已是备份原文，无需写入；整块回读一致（写入={r.WriteState}；验证={r.VerifyState}；回退={r.RollbackState}）。";
                return r;
            }

            // 写前重新核对句柄身份/唯一性、布局和整块内容与筛选时一致（防共享写句柄期间外部改动邻区）
            if (!ConfirmHandleIdentity(h, index, di2, hi.MediaId, hi.Len, bs, lba, out _, out string prErr))
            {
                r.Msg = "恢复写入前句柄身份/唯一性复核失败：" + prErr + "（未修改原盘）；写入=未执行；验证=未执行；回退=不需要。"; return r;
            }
            var layRe = AnalyzeHandleLayout(h, bs, hi.Len, out string lre2,
                                            true, sectorOff / bs, inSector, best.Data);
            if (layRe == null || !layRe.Valid
                || !string.Equals(layRe.Fingerprint, best.LayoutSha256, StringComparison.OrdinalIgnoreCase))
            {
                r.Msg = "恢复写入前磁盘布局与筛选时不一致（未修改原盘）：" + lre2 + "；写入=未执行；验证=未执行；回退=不需要。"; return r;
            }
            var curRe = new byte[bs];
            if (!ReadAt(h, sectorOff, bs, curRe, out int eCur) || !curRe.AsSpan().SequenceEqual(cur))
            {
                r.Msg = "恢复写入前目标块内容与筛选时不一致（未修改原盘）；写入=未执行；验证=未执行；回退=不需要。"; return r;
            }
            var newBlock = (byte[])cur.Clone();
            Array.Copy(best.Data, inSector, newBlock, inSector, PayloadLen);
            if (!WriteAt(h, sectorOff, bs, newBlock, out int e))
            {
                r.Win32 = e;
                r.WriteState = "失败（" + WriteFailText(e) + "）";
                CloseHandle(h); h = new IntPtr(-1);
                ReleaseVolumes(vl!); vl = null;
                r.RollbackState = TryRollback(index, sectorOff, bs, cur, newBlock, best.LayoutSha256,
                                              hi.MediaId, hi.Len, bs, lba).msg;
                r.Msg = $"恢复写入失败：写入={r.WriteState}；验证=未执行；回退={r.RollbackState}。"; return r;
            }
            if (!CloseHandle(h))
            {
                int cerr = Marshal.GetLastWin32Error();
                h = new IntPtr(-1);
                ReleaseVolumes(vl!); vl = null;
                r.WriteState = "失败（关闭句柄：" + Win32Text(cerr) + "）";
                r.RollbackState = TryRollback(index, sectorOff, bs, cur, newBlock, best.LayoutSha256,
                                              hi.MediaId, hi.Len, bs, lba).msg;
                r.Msg = $"恢复写入关闭失败：写入={r.WriteState}；验证=未执行；回退={r.RollbackState}。"; return r;
            }
            h = new IntPtr(-1);
            ReleaseVolumes(vl!); vl = null;
            r.WriteState = "成功";

            string verifyErr = "";
            if (!TryConfirmIdentity(index, hi.MediaId, hi.Len, bs, lba, out var vdi, out string cid))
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
                        if (!ConfirmHandleIdentity(hv, index, vdi, hi.MediaId, hi.Len, bs, lba, out _, out string rerr))
                            verifyErr = "回读句柄身份无法确认：" + rerr;
                        else
                        {
                            var back = new byte[bs];
                            if (!ReadAt(hv, sectorOff, bs, back, out int ev))
                            {
                                r.Win32 = ev; verifyErr = "回读失败：" + Win32Text(ev);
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
                    }
                    finally
                    {
                        if (!CloseHandle(hv) && verifyErr.Length == 0)
                            verifyErr = "关闭回读句柄失败";
                    }
                }
            }
            if (verifyErr.Length > 0)
            {
                r.VerifyState = "失败（" + verifyErr + "）";
                r.RollbackState = TryRollback(index, sectorOff, bs, cur, newBlock, best.LayoutSha256,
                                              hi.MediaId, hi.Len, bs, lba).msg;
                r.Msg = $"恢复回读校验失败：写入={r.WriteState}；验证={r.VerifyState}；回退={r.RollbackState}。"; return r;
            }
            r.VerifyState = $"一致（整块 {bs} 字节）";
            r.RollbackState = "不需要";
            r.Ok = true;
            string legacyRestoreNote = scan.LegacyFiles.Count == 0 ? ""
                : "；另发现旧版文件（不参与候选/计数，已保留未改动）："
                  + string.Join("、", scan.LegacyFiles);
            r.Msg = $"已恢复原扇区（仅替换目标区并整块校验）：{Path.GetFileName(bestPath)}（写入={r.WriteState}；验证={r.VerifyState}；回退={r.RollbackState}）{legacyRestoreNote}。";
            return r;
        }
        catch (Exception ex)
        {
            r.Msg = "恢复过程异常：" + ex.Message; return r;
        }
        finally
        {
            if (vl != null) ReleaseVolumes(vl);
            if (h != new IntPtr(-1)) CloseHandle(h);
            lockStream?.Dispose();
        }
    }
}
