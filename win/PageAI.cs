using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Windows.Forms;

namespace TeslaRootSSH;

internal static class PageAI
{
    private static List<(string key, string desc, string module)> Pool()
    {
        var list = new List<(string, string, string)>();
        var candidates = new[]
        {
            Path.Combine(Backend.ScriptsDir, "catalog.tsv"),
            Path.Combine(AppContext.BaseDirectory, "catalog.tsv"),
            "catalog.tsv",
            "/Users/zhaoyueyin/tesla-rootssh-win/catalog.tsv",
            "/Users/zhaoyueyin/tesla-rootssh-mac/catalog.tsv"
        };
        foreach (var p in candidates)
        {
            if (!File.Exists(p)) continue;
            foreach (var line in File.ReadAllLines(p, System.Text.Encoding.UTF8))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                var a = line.Split('\t');
                if (a.Length < 4) continue;
                list.Add((a[0], a.Length > 3 ? a[3] : "", a.Length > 2 ? a[2] : ""));
            }
            break;
        }
        return list;
    }

    public static Control Build()
    {
        var root = new Panel { Dock = DockStyle.Fill, BackColor = Ui.Bg, AutoScroll = true };
        int y = 16;
        void Add(Control c) => root.Controls.Add(c);
        Label Lbl(string t, int x, int yy, bool grp = false)
        {
            var l = new Label { Text = t, AutoSize = true, ForeColor = grp ? Color.FromArgb(120, 190, 180) : Ui.Fg, Location = new Point(x, yy), Font = grp ? new Font("Microsoft YaHei UI", 9.5F, FontStyle.Bold) : new Font("Microsoft YaHei UI", 9F) };
            Add(l); return l;
        }

        var h1 = Ui.H1("AI 帮改"); h1.Location = new Point(20, y); Add(h1); y += 36;
        var sub = Ui.Sub1("按本地关键词匹配。仅可修改配置页已读取且已备份的布尔值，请先核对目标值。"); sub.Location = new Point(20, y); Add(sub); y += 30;

        Lbl("API 配置（只保存在本机，不打包进 EXE，不上传）", 20, y, true); y += 24;
        Lbl("中转地址", 24, y + 4); var baseBox = new TextBox { Location = new Point(100, y), Width = 600, Text = "https://你的中转/v1" }; Add(baseBox); y += 30;
        Lbl("API Key", 24, y + 4); var keyBox = new TextBox { UseSystemPasswordChar = true, Location = new Point(100, y), Width = 600, Text = "" }; Add(keyBox); y += 30;
        Lbl("模型", 24, y + 4); var modelBox = new TextBox { Location = new Point(100, y), Width = 600, Text = "" }; Add(modelBox); y += 34;
        var bTest = Ui.Btn("测试连接", 90); bTest.Location = new Point(24, y); Add(bTest);
        var bDemo = Ui.Btn("填入示例", 90); bDemo.Location = new Point(122, y); Add(bDemo); y += 40;

        Lbl("需求", 24, y + 4); var req = new TextBox { Location = new Point(100, y), Width = 600 }; Add(req);
        var bMatch = Ui.Primary("匹配候选", 96); bMatch.Location = new Point(712, y); Add(bMatch); y += 34;
        Lbl("快捷：", 24, y + 4); int bx = 80;
        foreach (var q in new[] { "摄像头实时查看", "改成英文", "语音助手" })
        {
            var b = Ui.Btn(q, 110); b.Location = new Point(bx, y); Add(b);
            b.Click += (s, e) => { req.Text = q; };
            bx += 118;
        }
        y += 40;

        var hint = Ui.Sub1(""); hint.Location = new Point(24, y); Add(hint); y += 26;

        var cand = new CheckedListBox
        {
            Location = new Point(24, y), Width = 1000, Height = 220,
            CheckOnClick = true, BackColor = Color.FromArgb(24, 24, 26), ForeColor = Color.Gainsboro,
            BorderStyle = BorderStyle.FixedSingle
        };
        Add(cand); y += 232;
        var target = new ComboBox { Location = new Point(200, y), Width = 175, DropDownStyle = ComboBoxStyle.DropDownList };
        target.Items.AddRange(new[] { "请选择目标值", "设为 true", "设为 false" });
        target.SelectedIndex = 0;
        Add(target);
        var bWrite = Ui.Primary("确认写入（选中项）", 160); bWrite.Location = new Point(24, y); Add(bWrite);

        var pool = Pool();
        var shown = new List<(string key, string desc, string module)>();
        bMatch.Click += (s, e) =>
        {
            target.SelectedIndex = 0;
            shown.Clear();
            cand.Items.Clear();
            var q = req.Text.Trim();
            if (q == "") return;
            var words = new List<string>(q.ToLower().Split(new[] { ' ', ',', '，', ';', '；', '/', '、' }, StringSplitOptions.RemoveEmptyEntries));
            // 中文长词切成二元组，避免「摄像头实时查看」整串命中不了
            foreach (var w in words.ToList())
                for (int i = 0; i + 2 <= w.Length; i++)
                    if (w.Length > 2 && IsCjk(w[i])) words.Add(w.Substring(i, 2));
            IEnumerable<(string key, string desc, string module)> hits = pool.Where(it =>
            {
                var hay = (it.key + " " + it.desc + " " + it.module).ToLower();
                if (words.Any(w => w.Length >= 2 && hay.Contains(w))) return true;
                if (q.Contains("摄像头") && it.key.ToLower().Contains("camera")) return true;
                if (q.Contains("语音") && it.desc.Contains("语音")) return true;
                if (q.Contains("召唤") && it.desc.Contains("召唤")) return true;
                if ((q.Contains("英文") || q.Contains("语言") || q.Contains("中文")) &&
                    (it.key.ToLower().Contains("lang") || it.desc.Contains("语言") || it.desc.Contains("英文"))) return true;
                return false;
            });
            shown = hits.Where(x => PageConfig.Preview(x.key) != null).ToList();
            cand.Items.Clear();
            foreach (var it in shown) cand.Items.Add($"{it.key}   {it.desc}");
            hint.Text = shown.Count > 0 ? $"匹配到 {shown.Count} 个候选" : "未匹配到可修改项，请先到配置页读取并确认备份。";
        };
        bTest.Click += async (s, e) =>
        {
            var b = baseBox.Text.Trim().TrimEnd('/');
            var k = keyBox.Text.Trim();
            var m = modelBox.Text.Trim();
            if (b == "" || k == "" || m == "") { hint.Text = "先填中转地址 / Key / 模型"; return; }
            hint.Text = "测试连接中…";
            try
            {
                using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
                http.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", k);
                var body = "{\"model\":\"" + m + "\",\"messages\":[{\"role\":\"user\",\"content\":\"ping\"}],\"max_tokens\":8}";
                var r = await http.PostAsync(b + "/chat/completions", new StringContent(body, Encoding.UTF8, "application/json"));
                var t = await r.Content.ReadAsStringAsync();
                hint.Text = r.IsSuccessStatusCode ? "连接成功（模型可用）" : $"连接失败 HTTP {(int)r.StatusCode}：{Trim(t, 160)}";
            }
            catch (Exception ex) { hint.Text = "连接异常：" + ex.Message; }
        };
        bDemo.Click += (s, e) => { baseBox.Text = "https://你的中转/v1"; keyBox.Text = "sk-填你自己的"; hint.Text = "示例仅用于看界面，请换成真实配置"; };
        bWrite.Click += async (s, e) =>
        {
            if (target.SelectedIndex < 1 || cand.CheckedIndices.Count == 0)
            { hint.Text = "请勾选候选并选择目标值"; return; }
            var v = target.SelectedIndex == 1 ? "true" : "false";
            var picked = new List<(string key, string vehicle, string snapshot, string current)>();
            foreach (int i in cand.CheckedIndices)
            {
                var key = shown[i].key;
                if (PageConfig.Preview(key) is not { } preview)
                { hint.Text = "配置已变化，请重新读取"; return; }
                picked.Add((key, preview.vehicle, preview.snapshot, preview.current));
            }
            var details = string.Join("\n", picked.Select(x => $"{x.key}   {x.current} → {v}"));
            if (MessageBox.Show($"确认修改以下 {picked.Count} 项？\n{details}", "核对改动",
                    MessageBoxButtons.OKCancel, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.OK) return;
            bMatch.Enabled = target.Enabled = cand.Enabled = bWrite.Enabled = false;
            var okN = 0; var failN = 0; var lines = new List<string>();
            try
            {
                bool ran = await PageConfig.RunBatchAsync(async () =>
                {
                    foreach (var item in picked)
                    {
                        if (root.IsDisposed) return;
                        var key = item.key;
                        hint.Text = $"正在核对 {key}…";
                        var (rc, o) = await Task.Run(() => Backend.RunPython("car_config.py",
                            $"--write \"{key}\" \"{v}\" --expect-vehicle {item.vehicle} --expect-snapshot {item.snapshot}"));
                        if (root.IsDisposed) return;
                        var good = rc == 0 && PageConfig.Success(o);
                        if (good) okN++; else failN++;
                        lines.Add($"{key} = {v} → {(good ? "已核对" : "失败，停止后续操作")}");
                        if (!good) break;
                    }
                });
                if (root.IsDisposed) return;
                if (!ran) { hint.Text = "配置页正在处理其他操作，请重新核对后再试"; return; }
                hint.Text = $"已核对 {okN}，失败 {failN}，未执行 {picked.Count - okN - failN}";
                using var f = new Form
                {
                    Text = "写入结果", Width = 780, Height = 460,
                    BackColor = Color.FromArgb(30, 31, 34), StartPosition = FormStartPosition.CenterParent
                };
                var tb = new TextBox
                {
                    Multiline = true, ReadOnly = true, Dock = DockStyle.Fill, ScrollBars = ScrollBars.Both,
                    BackColor = Color.FromArgb(20, 20, 22), ForeColor = Color.Gainsboro,
                    Font = new Font("Consolas", 9F), Text = string.Join("\r\n", lines)
                };
                f.Controls.Add(tb);
                f.ShowDialog(root.FindForm());
            }
            catch (Exception ex) { hint.Text = "写入异常：" + ex.Message; }
            finally
            {
                if (!root.IsDisposed)
                {
                    bMatch.Enabled = target.Enabled = cand.Enabled = bWrite.Enabled = true;
                    target.SelectedIndex = 0;
                    cand.Items.Clear();
                    shown.Clear();
                }
            }
        };
        return root;
    }

    private static bool IsCjk(char c) => c >= 0x4E00 && c <= 0x9FFF;

    private static string Trim(string s, int n) => s.Length <= n ? s : s.Substring(0, n) + "…";
}
