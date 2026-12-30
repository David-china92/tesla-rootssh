using System;
using System.Drawing;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace TeslaRootSSH;

internal static class PageModelManager
{
    /// <summary>供其它页（如「一键恢复」）触发本页刷新状态。</summary>
    public static Func<Task>? RefreshHook;

    public static Control Build()
    {
        var root = new Panel { Dock = DockStyle.Fill, BackColor = Ui.Bg, AutoScroll = true };
        int y = 16;
        void Add(Control c) => root.Controls.Add(c);

        var h1 = Ui.H1("车辆模型 / 全屏 UI"); h1.Location = new Point(20, y); Add(h1); y += 36;
        var sub = Ui.Sub1("集成 DooperJ/MCU2-Model-Manager v0.2.0（GPL-3.0）。本页负责安装、启动、注册图标和全屏 UI；"
                         + "模型浏览、下载、预览、切换和自定义 GitHub/GitLab 仓库请在车机应用栏的「车辆模型」App 里操作。");
        sub.Location = new Point(20, y); sub.MaximumSize = new Size(1040, 0); Add(sub); y += 44;

        var box = new GroupBox
        {
            Text = "MCU2-Model-Manager（车辆模型 / 全屏）",
            Location = new Point(20, y), Width = 1080, Height = 500,
            ForeColor = Ui.Sub, Font = new Font("Microsoft YaHei UI", 9F)
        };
        Add(box);

        var p = new Panel { Location = new Point(8, 20), Width = 1060, Height = 470 };
        box.Controls.Add(p);

        var compat = Ui.Sub1("适用：Tesla Model 3 · Intel MCU2（Atom A3950）· 中国区 2026.26.200.11 / 2025.45.32.1。"
                           + "其他车型、芯片或固件未验证；AMD 车机不适用。前置：① 页 Root 完成且 SSH 隧道已连通。");
        compat.Location = new Point(0, 0); compat.MaximumSize = new Size(1040, 0); p.Controls.Add(compat);

        var cInstall = Chip("已安装", 0, 48); p.Controls.Add(cInstall);
        var cHelper = Chip("全屏组件", 100, 48); p.Controls.Add(cHelper);
        var cRun = Chip("进程运行中", 210, 48); p.Controls.Add(cRun);
        var cReg = Chip("图标已注册", 330, 48); p.Controls.Add(cReg);
        var cModel = Chip("自定义模型", 450, 48); p.Controls.Add(cModel);
        var cFs = Chip("全屏 UI 已开", 570, 48); p.Controls.Add(cFs);

        var bRefresh = Ui.Btn("读取现状", 100); bRefresh.Location = new Point(0, 86); p.Controls.Add(bRefresh);
        var spin = new Label { Text = "", AutoSize = true, ForeColor = Ui.Accent, Location = new Point(110, 92) };
        p.Controls.Add(spin);

        var info = Ui.Sub1(""); info.Location = new Point(170, 92); info.AutoSize = true; p.Controls.Add(info);

        var bInstall = Ui.Primary("安装 / 更新 v0.2.0", 170); bInstall.Location = new Point(0, 126); p.Controls.Add(bInstall);
        var bStart = Ui.Btn("启动应用", 100); bStart.Location = new Point(178, 126); p.Controls.Add(bStart);
        var bReg = Ui.Btn("注册到应用栏", 130); bReg.Location = new Point(286, 126); p.Controls.Add(bReg);
        var bStop = Ui.Btn("停止应用", 100); bStop.Location = new Point(424, 126); p.Controls.Add(bStop);

        var bFs = Ui.Primary("开启全屏 UI", 150); bFs.Location = new Point(0, 168); p.Controls.Add(bFs);
        var bFactory = Ui.Btn("恢复原厂模型", 140); bFactory.Location = new Point(158, 168); p.Controls.Add(bFactory);

        var hintFs = Ui.Sub1("全屏为原生车辆模型可视区：2026.26 自动展开；2025.45 需手动拖左侧栏；挂挡行驶会自动收回。"
                           + "切换时会临时重启车辆模型进程，以同步它的状态。");
        hintFs.Location = new Point(310, 168); hintFs.MaximumSize = new Size(730, 0); p.Controls.Add(hintFs);

        var output = new TextBox
        {
            Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both,
            Location = new Point(0, 224), Width = 1044, Height = 170,
            BackColor = Color.FromArgb(20, 20, 22), ForeColor = Color.Gainsboro,
            Font = new Font("Consolas", 9F), WordWrap = false,
            Text = "点「读取现状」查看车辆模型与全屏 UI 状态"
        };
        p.Controls.Add(output);

        var note = Ui.Sub1("第一次安装后按顺序点「启动应用」→「注册到应用栏」；注册会重启 QtCar，中控屏黑约 10 秒，必须停车操作。"
                         + "车机重启后 Root 隧道、应用图标和进程都会复位：先重新插拔触发 U 盘拿到 Root，再回本页点启动和注册；"
                         + "已下载模型、订阅仓库和设置保留。全屏是在 QtCar 运行内存里切换，不改写文件、不重启 QtCar；"
                         + "只有模型切换和恢复原厂会 bind-mount ap_visualization.zip 并重启 apviz。");
        note.Location = new Point(0, 406); note.MaximumSize = new Size(1044, 0); p.Controls.Add(note);

        bool connected = false, installed = false, helper = false, running = false, registered = false;
        bool mounted = false, fsOn = false, fsOk = false, fsUnsupported = false, busy = false;

        void SetBusy(bool b)
        {
            busy = b;
            spin.Text = b ? "执行中…" : "";
            bRefresh.Enabled = !b;
            bInstall.Enabled = !b && connected;
            bStart.Enabled = !b && connected && installed && !running;
            bReg.Enabled = !b && connected && installed && !registered;
            bStop.Enabled = !b && connected && installed && running;
            bFs.Enabled = !b && connected && installed && helper && (fsOn || registered) && fsOk && !fsUnsupported;
            bFactory.Enabled = !b && connected && installed && helper && mounted;
        }

        void ChipSet(Label l, string title, bool on)
        {
            l.Text = (on ? "● " : "○ ") + title;
            l.ForeColor = on ? Ui.Accent : Ui.Sub;
            l.BackColor = on ? Color.FromArgb(34, 60, 46) : Color.FromArgb(44, 45, 49);
        }

        static void Show(TextBox tb, string s) => tb.Text = s.Replace("\r\n", "\n").Replace("\n", "\r\n");

        static string KindLabel(string k) => k switch
        {
            "opens" => "支持 · 自动展开",
            "byhand" => "支持 · 需手动拖",
            "unsupported" => "当前固件未适配",
            "unknown" => "未读取",
            _ => k
        };

        void ParseAndRender(string raw)
        {
            int i = raw.IndexOf('{');
            if (i < 0) return;
            try
            {
                using var doc = JsonDocument.Parse(raw.Substring(i));
                var r = doc.RootElement;
                bool B(string name) => r.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;
                string S(string name) => r.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
                connected = B("tunnel");
                installed = B("installed");
                helper = B("helper");
                running = B("running");
                registered = B("registered");
                mounted = B("model_mounted");
                fsOn = B("fullscreen_runtime");
                fsOk = B("fullscreen_ok");
                string kind = S("fullscreen_kind");
                fsUnsupported = kind == "unsupported";
                ChipSet(cInstall, "已安装", installed);
                ChipSet(cHelper, "全屏组件", helper);
                ChipSet(cRun, "进程运行中", running);
                ChipSet(cReg, "图标已注册", registered);
                ChipSet(cModel, "自定义模型", mounted);
                ChipSet(cFs, "全屏 UI 已开", fsOn);
                string ver = S("version"), arch = S("arch"), active = S("active_model");
                info.Text = "版本：" + (ver == "" ? "未安装" : "v" + ver)
                          + "   架构：" + (arch == "" ? "未知" : arch)
                          + "   全屏能力：" + KindLabel(kind == "" ? "unknown" : kind)
                          + (active == "" ? "" : "   当前模型：" + active);
                bFs.Text = fsOn ? "关闭全屏 UI" : "开启全屏 UI";
                SetBusy(busy);
            }
            catch { }
        }

        async Task Refresh()
        {
            var (rc, o) = await Task.Run(() => Backend.RunPython("model_manager.py", "--status"));
            _ = rc;
            Show(output, Friendly(o));
            ParseAndRender(o);
        }

        async Task Run(string args, string busyText)
        {
            SetBusy(true);
            Show(output, busyText);
            int timeoutMs = args.Contains("--install") ? 300000 : 120000;
            var (rc, o) = await Task.Run(() => Backend.RunPython("model_manager.py", args, timeoutMs));
            _ = rc;
            string result = Friendly(o);
            await Refresh();
            Show(output, result);
            SetBusy(false);
        }

        bRefresh.Click += async (s, e) =>
        {
            SetBusy(true);
            Show(output, "正在读取车机状态…");
            await Refresh();
            SetBusy(false);
        };
        bInstall.Click += async (s, e) =>
        {
            if (MessageBox.Show("将上传并安装 MCU2-Model-Manager v0.2.0 到 /home/thirdparty/apviz-models。\n"
                    + "仅适用于 Model 3 Intel MCU2；请确认车辆驻车 P 挡。继续？",
                    "安装确认", MessageBoxButtons.OKCancel, MessageBoxIcon.Question) != DialogResult.OK) return;
            await Run("--install", "正在上传并安装 MCU2-Model-Manager v0.2.0（约 4 MB）…");
        };
        bStart.Click += async (s, e) => await Run("--start", "正在启动车辆模型进程…");
        bReg.Click += async (s, e) =>
        {
            if (MessageBox.Show("注册图标会重启 QtCar，中控屏黑屏约 10 秒。请确认车辆驻车 P 挡，继续？",
                    "注册确认", MessageBoxButtons.OKCancel, MessageBoxIcon.Warning) != DialogResult.OK) return;
            await Run("--register", "正在注册图标并重启 QtCar，屏幕将黑约 10 秒…");
        };
        bStop.Click += async (s, e) => await Run("--stop", "正在停止车辆模型进程…");
        bFactory.Click += async (s, e) =>
        {
            if (MessageBox.Show("将停止车辆模型进程、卸载模型覆盖并恢复原厂 3D 模型。继续？",
                    "恢复原厂确认", MessageBoxButtons.OKCancel, MessageBoxIcon.Warning) != DialogResult.OK) return;
            await Run("--factory", "正在停止应用并恢复原厂 3D 模型…");
        };
        bFs.Click += async (s, e) =>
            await Run(fsOn ? "--fullscreen off" : "--fullscreen on",
                fsOn ? "正在关闭全屏 UI…" : "正在开启全屏 UI…");

        async Task InitialRefresh()
        {
            SetBusy(true);
            Show(output, "正在读取车机状态…");
            await Refresh();
            SetBusy(false);
        }
        RefreshHook = Refresh;
        _ = InitialRefresh();
        return root;
    }

    private static Label Chip(string text, int x, int y) => new()
    {
        Text = text, AutoSize = true, Font = new Font("Microsoft YaHei UI", 9F),
        Padding = new Padding(6, 3, 6, 3), Location = new Point(x, y),
        ForeColor = Ui.Sub, BackColor = Color.FromArgb(44, 45, 49)
    };

    private static string Friendly(string raw)
    {
        int i = raw.IndexOf('{');
        if (i < 0) return raw.Length > 600 ? raw.Substring(raw.Length - 600) : raw;
        try
        {
            using var doc = JsonDocument.Parse(raw.Substring(i));
            var r = doc.RootElement;
            var sb = new StringBuilder();
            if (r.TryGetProperty("msg", out var m) && m.ValueKind == JsonValueKind.String)
                sb.Append(m.GetString());
            if (r.TryGetProperty("steps", out var steps) && steps.ValueKind == JsonValueKind.Array)
            {
                foreach (var st in steps.EnumerateArray())
                {
                    bool ok = st.TryGetProperty("ok", out var okv) && okv.ValueKind == JsonValueKind.True;
                    string name = st.TryGetProperty("step", out var sn) ? sn.GetString() ?? "" : "";
                    string det = st.TryGetProperty("detail", out var sd) ? sd.GetString() ?? "" : "";
                    sb.Append('\n').Append(ok ? "✅ " : "❌ ").Append(name);
                    if (det != "") sb.Append("  — ").Append(det);
                }
            }
            string s = sb.ToString();
            return s == "" ? "（未返回内容）" : s;
        }
        catch
        {
            return raw.Length > 600 ? raw.Substring(raw.Length - 600) : raw;
        }
    }
}
