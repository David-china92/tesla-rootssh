using System;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.Text;

namespace TeslaRootSSH;

public static class ServiceMgr
{
    public static Process? Agent, Rev;
    private static readonly object _logLock = new();

    public static bool IsAdmin()
    {
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            var p = new WindowsPrincipal(id);
            return p.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    public static string LocalIps()
    {
        var ips = new System.Collections.Generic.List<string>();
        foreach (var ni in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
            if (ni.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback) continue;
            foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                if (ua.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                {
                    var s = ua.Address.ToString();
                    if (!s.StartsWith("169.254")) ips.Add(s);
                }
        }
        return string.Join(" ", ips);
    }

    public static void Start(out string msg)
    {
        Stop();
        if (!File.Exists(Backend.PythonExe)) { msg = "找不到内嵌 python：" + Backend.PythonExe; return; }
        try
        {
            Agent = Launch("agent_server.py", "agent.out");
            Rev = Launch("rev_ssh_server.py", "rev.out");
            msg = "后台服务已启动：HTTP 8000 / 反向 SSH 2222";
        }
        catch (Exception ex) { msg = "启动失败：" + ex.Message; }
    }

    private static Process Launch(string script, string logName)
    {
        var logPath = Path.Combine(Backend.ScriptsDir, logName);
        var psi = new ProcessStartInfo
        {
            FileName = Backend.PythonExe,
            Arguments = "\"" + Path.Combine(Backend.ScriptsDir, script) + "\"",
            WorkingDirectory = Backend.ScriptsDir,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        psi.EnvironmentVariables["PYTHONUTF8"] = "1";
        psi.EnvironmentVariables["PYTHONIOENCODING"] = "utf-8";
        try { File.WriteAllText(logPath, $"=== {DateTime.Now:yyyy-MM-dd HH:mm:ss} start {script} (python={Backend.PythonExe}) ===\r\n"); } catch { }
        var p = new Process { StartInfo = psi };
        p.OutputDataReceived += (s, e) => { if (e.Data != null) AppendLog(logPath, e.Data); };
        p.ErrorDataReceived += (s, e) => { if (e.Data != null) AppendLog(logPath, e.Data); };
        p.Start();
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();
        return p;
    }

    private static void AppendLog(string path, string line)
    {
        try { lock (_logLock) File.AppendAllText(path, line + "\r\n", Encoding.UTF8); } catch { }
    }

    // 调试概要：本地 IP、三个端口监听状态、python 路径是否存在
    public static string DiagSummary()
    {
        var sb = new StringBuilder();
        sb.AppendLine($"本地 IP：{LocalIps()}");
        sb.AppendLine($"HTTP 8000：{(PortUp(8000) ? "监听中 ✓" : "未监听 ✗")}    "
                      + $"反向 SSH 2222：{(PortUp(2222) ? "监听中 ✓" : "未监听 ✗")}    "
                      + $"车机隧道 2200：{(PortUp(2200) ? "已连接 ✓" : "未连接 ✗")}");
        sb.AppendLine($"python：{Backend.PythonExe}  存在={(File.Exists(Backend.PythonExe) ? "是" : "否")}    "
                      + $"scripts：{Backend.ScriptsDir}");
        return sb.ToString();
    }

    public static void Stop()
    {
        try { Agent?.Kill(true); } catch { }
        try { Rev?.Kill(true); } catch { }
        Agent = null; Rev = null;
    }

    // 以管理员身份重启自身（UAC 由用户确认）
    public static void RelaunchElevated()
    {
        var psi = new ProcessStartInfo
        {
            FileName = Environment.ProcessPath!,
            UseShellExecute = true,
            Verb = "runas",
            WorkingDirectory = AppContext.BaseDirectory
        };
        Process.Start(psi);
        System.Windows.Forms.Application.Exit();
    }

    public static bool PortUp(int port)
    {
        var (_, o) = Backend.RunShell($"netstat -ano | findstr LISTENING | findstr :{port}");
        return !string.IsNullOrWhiteSpace(o) && o.Contains(":" + port);
    }
}
