using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace TeslaRootSSH;

internal static class PageFiles
{

    // 只解析八个元数据字段。最后一个分隔符后的空格属于文件名。
    internal static bool TryEntry(string line, out string name, out string size, out bool directory)
    {
        name = size = "";
        directory = false;
        if (line.Length == 0 || (line[0] != '-' && line[0] != 'd') ||
            line.Contains('\uFFFD') || line.Any(char.IsControl)) return false;
        int offset = 0;
        for (int field = 0; field < 8; ++field)
        {
            while (offset < line.Length && line[offset] == ' ') ++offset;
            int end = line.IndexOf(' ', offset);
            if (end <= offset) return false;
            if (field == 4) size = line[offset..end];
            offset = end + 1;
        }
        name = line[offset..];
        directory = line[0] == 'd';
        return name != "" && name != "." && name != ".." && name == name.Trim()
            && name.IndexOfAny(new[] { '/', '\\' }) < 0 && long.TryParse(size, out var n) && n >= 0;
    }

    public static Control Build()
    {
        string curPath = "/home/tesla";
        string? openedFile = null;
        int generation = 0;
        bool saving = false;
        bool reading = false;
        bool directoryReady = false;
        string savedText = "";
        string newline = "\n";
        var root = new Panel { Dock = DockStyle.Fill, BackColor = Ui.Bg };
        int y = 12;
        void Add(Control c) => root.Controls.Add(c);

        var h1 = Ui.H1("文件管理"); h1.Location = new Point(16, y); Add(h1); y += 36;
        var sub = Ui.Sub1("浏览 / 编辑 / 导出 / 上传车机文件（需隧道连通）。保存前自动生成 .bak 备份。"); sub.Location = new Point(16, y); Add(sub); y += 28;

        var up = Ui.Btn("↑ 上一级", 84); up.Location = new Point(16, y); Add(up);
        var refresh = Ui.Btn("刷新", 64); refresh.Location = new Point(106, y); Add(refresh);
        var path = new TextBox { Location = new Point(176, y), Width = 520, Text = curPath }; Add(path);
        var go = Ui.Btn("前往", 64); go.Location = new Point(702, y); Add(go);
        var export = Ui.Btn("导出选中", 90); export.Location = new Point(772, y); Add(export);
        var upload = Ui.Btn("上传文件…", 90); upload.Location = new Point(868, y); Add(upload);
        y += 36;

        var split = new SplitContainer
        {
            Location = new Point(16, y), Width = 1052, Height = 500,
            Orientation = Orientation.Vertical, SplitterDistance = 340, BackColor = Ui.Bg
        };
        var list = new ListView
        {
            Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true,
            BackColor = Color.FromArgb(24, 24, 26), ForeColor = Color.Gainsboro, BorderStyle = BorderStyle.FixedSingle
        };
        list.Columns.Add("名称", 250); list.Columns.Add("类型", 80); list.Columns.Add("大小", 90);
        split.Panel1.Controls.Add(list);

        var editor = new TextBox
        {
            Dock = DockStyle.Fill, Multiline = true, ScrollBars = ScrollBars.Both,
            BackColor = Color.FromArgb(20, 20, 22), ForeColor = Color.Gainsboro,
            Font = new Font("Consolas", 9.5F), WordWrap = false, AcceptsReturn = true
        };
        split.Panel2.Controls.Add(editor);
        Add(split);
        y += 508;

        var save = Ui.Primary("保存（先备份 .bak）", 160); save.Location = new Point(16, y); Add(save);
        var revert = Ui.Btn("还原 .bak", 90); revert.Location = new Point(186, y); Add(revert);
        var status = Ui.Sub1(""); status.Location = new Point(290, y + 7); Add(status);
        y += 42;
        var opened = Ui.Sub1("未打开文件"); opened.Location = new Point(16, y); Add(opened);

        void SetStatus(string t) => status.Text = t;

        bool ConfirmDiscard()
        {
            if (openedFile == null || editor.Text == savedText) return true;
            return MessageBox.Show(root, $"「{openedFile}」有未保存的修改。要放弃这些修改吗？",
                "未保存的修改", MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2) == DialogResult.Yes;
        }

        void UpdateEditor()
        {
            bool active = !reading && !saving && openedFile != null;
            editor.ReadOnly = !active;
            save.Enabled = active && editor.Text != savedText;
            revert.Enabled = active;
            upload.Enabled = directoryReady && !reading && !saving;
        }

        void ClearEditor()
        {
            openedFile = null;
            editor.Text = savedText = "";
            opened.Text = "未打开文件";
            UpdateEditor();
        }
        ClearEditor();
        editor.TextChanged += (_, _) => save.Enabled = !reading && !saving && openedFile != null && editor.Text != savedText;

        int BeginRead()
        {
            reading = true;
            UpdateEditor();
            return ++generation;
        }

        void EndRead(int request)
        {
            if (root.IsDisposed || request != generation) return;
            reading = false;
            path.Text = curPath;
            if (openedFile != null)
            {
                foreach (ListViewItem entry in list.Items)
                    entry.Selected = entry.Tag is string filename &&
                        curPath.TrimEnd('/') + "/" + filename == openedFile;
            }
            UpdateEditor();
        }

        async void LoadDir()
        {
            if (saving) return;
            var p = path.Text;
            if (p != p.Trim()) { SetStatus("路径首尾有空格，请确认后重新输入"); return; }
            if (p == "") p = "/";
            var request = BeginRead();
            try
            {
                SetStatus("读取中…");
                var (rc, o) = await Backend.SshRunAsync($"ls -la {Shq(p)} 2>&1", 20000);
                if (request != generation || root.IsDisposed) return;
                if (rc != 0 || o.Contains("Permission denied") || o.Contains("Connection refused") || o.Contains("No such file"))
                {
                    var msg = o.Replace("\r", "").Split('\n').FirstOrDefault(l => l.Trim() != "") ?? "";
                    SetStatus(rc == 124 ? "读取超时（隧道未连通？）" : "读取失败（检查隧道是否连通）");
                    if (msg.Length > 0) SetStatus("读取失败：" + msg.Trim());
                    return;
                }
                var entries = new List<ListViewItem>();
                var seen = new HashSet<string>(StringComparer.Ordinal);
                int skipped = 0;
                foreach (var raw in o.Split('\n'))
                {
                    if (raw == "" || raw.StartsWith("total ")) continue;
                    if (!TryEntry(raw, out var name, out var size, out var isDir))
                    { skipped++; continue; }
                    if (!seen.Add(name))
                    {
                        SetStatus("存在重复名称，已停止加载以免误选");
                        return;
                    }
                    var it = new ListViewItem(new[] { name, isDir ? "目录" : "文件", size });
                    it.Tag = name;
                    entries.Add(it);
                }
                bool keepOpen = openedFile != null && entries.Any(it => it.SubItems[1].Text == "文件"
                    && p.TrimEnd('/') + "/" + it.Text == openedFile);
                if (!keepOpen)
                {
                    if (!ConfirmDiscard()) { SetStatus("已保留当前文件和修改"); return; }
                    ClearEditor();
                }
                list.Items.Clear();
                list.Items.AddRange(entries.ToArray());
                curPath = p;
                directoryReady = true;
                SetStatus($"{list.Items.Count} 项" + (skipped > 0 ? $"，忽略 {skipped} 行目录元数据或无法确认的条目" : ""));
            }
            finally { EndRead(request); }
        }

        async Task<(string text, string newline)?> ReadEditorText(string full)
        {
            var (rc, o) = await Backend.SshRunAsync($"cat {Shq(full)}", 30000, fileContent: true);
            if (rc != 0 || o.Contains('\0') || o.Contains('\uFFFD') || o.Length > 2_000_000)
                return null;
            var text = o.Replace("\r\n", "\n");
            var fileNewline = o.Contains("\r\n") ? "\r\n" : "\n";
            if (text.Contains('\r') || text.Replace("\n", fileNewline) != o)
                return null;
            return (text, fileNewline);
        }

        async void OpenFile(string name)
        {
            var full = curPath.TrimEnd('/') + "/" + name;
            if (saving) return;
            var request = BeginRead();
            try
            {
                SetStatus("载入中…");
                var content = await ReadEditorText(full);
                if (request != generation || root.IsDisposed) return;
                if (content == null) { SetStatus("读取失败或无法无损编辑，已保留原有内容"); return; }
                var (text, fileNewline) = content.Value;
                if (!ConfirmDiscard()) { SetStatus("已保留当前文件和修改"); return; }
                newline = fileNewline;
                editor.Text = text.Replace("\n", "\r\n");
                savedText = editor.Text;
                openedFile = full;
                opened.Text = "已打开：" + full;
                var bytes = Encoding.UTF8.GetByteCount(text.Replace("\n", fileNewline));
                SetStatus($"{bytes} 字节");
            }
            finally { EndRead(request); }
        }

        up.Click += (s, e) =>
        {
            var p = path.Text.TrimEnd('/');
            var i = p.LastIndexOf('/');
            path.Text = i > 0 ? p.Substring(0, i) : "/";
            LoadDir();
        };
        refresh.Click += (s, e) => LoadDir();
        go.Click += (s, e) => LoadDir();
        path.KeyDown += (s, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; LoadDir(); } };

        list.DoubleClick += (s, e) =>
        {
            if (list.SelectedItems.Count == 0) return;
            var it = list.SelectedItems[0];
            var name = it.Tag as string ?? it.Text;
            if (it.SubItems[1].Text == "目录")
            {
                path.Text = curPath.TrimEnd('/') + "/" + name;
                LoadDir();
            }
            else OpenFile(name);
        };

        save.Click += async (s, e) =>
        {
            if (saving || reading || openedFile == null) { SetStatus("先双击打开一个文件"); return; }
            if (editor.Text == savedText) { SetStatus("内容没有变化，保留原备份"); return; }
            if (!ServiceMgr.PortUp(2200)) { SetStatus("隧道未连通"); return; }
            saving = true;
            UpdateEditor();
            SetStatus("保存中…");
            var tmp = Path.Combine(Path.GetTempPath(), "trs_edit_" + Guid.NewGuid().ToString("N") + ".txt");
            try
            {
                var current = await ReadEditorText(openedFile);
                if (root.IsDisposed) return;
                if (current == null || current.Value.newline != newline ||
                    current.Value.text.Replace("\n", "\r\n") != savedText)
                {
                    SetStatus("原文件有变化或无法核对，已停止保存并保留草稿。");
                    return;
                }
                File.WriteAllText(tmp, editor.Text.Replace("\r\n", "\n").Replace("\n", newline), new UTF8Encoding(false));
                var (rc, o) = Backend.Scp(tmp, $"root@127.0.0.1:{openedFile}.trs_new", true);
                if (rc != 0) { SetStatus("上传失败：" + o.Trim()); return; }
                var cmd = $"cp -a {Shq(openedFile)} {Shq(openedFile + ".bak")} 2>/dev/null && mv -f {Shq(openedFile + ".trs_new")} {Shq(openedFile)} && echo __OK__";
                var (rc2, o2) = await Backend.SshRunAsync(cmd, 30000);
                if (rc2 == 0 && o2.Contains("__OK__")) savedText = editor.Text;
                SetStatus(rc2 == 0 && o2.Contains("__OK__") ? "已保存（原文件备份为 .bak）" : "保存失败：" + o2.Trim());
            }
            catch (Exception ex) { SetStatus("保存失败：" + ex.Message); }
            finally
            {
                saving = false;
                if (!root.IsDisposed) UpdateEditor();
                try { File.Delete(tmp); } catch (IOException) { }
            }
        };

        revert.Click += async (s, e) =>
        {
            if (openedFile == null) { SetStatus("先打开文件"); return; }
            if (reading || saving || !ConfirmDiscard()) return;
            saving = true;
            UpdateEditor();
            var request = generation;
            var (rc, o) = await Backend.SshRunAsync(
                $"if [ -f {Shq(openedFile + ".bak")} ]; then cp -a {Shq(openedFile + ".bak")} {Shq(openedFile)} && echo __OK__; else echo __NOBAK__; fi", 30000);
            if (request != generation || root.IsDisposed) return;
            saving = false;
            UpdateEditor();
            if (rc == 0 && o.Contains("__OK__"))
            {
                var name = Path.GetFileName(openedFile);
                ClearEditor();
                OpenFile(name);
            }
            else SetStatus("还原失败，请检查备份");
        };

        export.Click += (s, e) =>
        {
            if (list.SelectedItems.Count == 0) { SetStatus("先选中一个文件"); return; }
            var name = list.SelectedItems[0].Tag as string ?? list.SelectedItems[0].Text;
            if (list.SelectedItems[0].SubItems[1].Text == "目录") { SetStatus("目录不能导出"); return; }
            var full = curPath.TrimEnd('/') + "/" + name;
            using var dlg = new SaveFileDialog { FileName = name };
            if (dlg.ShowDialog() != DialogResult.OK) return;
            string temp = dlg.FileName + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                var (rc, o) = Backend.Scp($"root@127.0.0.1:{full}", temp, false);
                if (rc != 0) { SetStatus("导出失败：" + o.Trim()); return; }
                File.Move(temp, dlg.FileName, overwrite: true);
                SetStatus("已导出到 " + dlg.FileName);
            }
            catch (Exception ex) { SetStatus("导出失败：" + ex.Message); }
            finally { try { File.Delete(temp); } catch (IOException) { } }
        };

        upload.Click += (s, e) =>
        {
            using var dlg = new OpenFileDialog { Multiselect = false };
            if (dlg.ShowDialog() != DialogResult.OK) return;
            if (!directoryReady || saving || reading) { SetStatus("请先确认目标目录"); return; }
            var name = Path.GetFileName(dlg.FileName);
            var destination = curPath.TrimEnd('/') + "/" + name;
            if (destination == openedFile)
            { SetStatus("当前文件仍在编辑器中，已取消同名上传。请先核对修改并离开该目录。"); return; }
            if (list.Items.Cast<ListViewItem>().Any(row => row.Text == name && row.SubItems[1].Text == "目录"))
            { SetStatus("目标目录已有同名文件夹"); return; }
            if (MessageBox.Show(root, $"目标为 {destination}。\n如果已存在同名文件，上传会直接覆盖它，且不会生成 .bak。继续上传？",
                "确认上传", MessageBoxButtons.OKCancel, MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2) != DialogResult.OK) return;
            var (rc, o) = Backend.Scp(dlg.FileName, $"root@127.0.0.1:{curPath.TrimEnd('/')}/{name}", true);
            SetStatus(rc == 0 ? "已上传 " + name : "上传失败：" + o.Trim());
            if (rc == 0) LoadDir();
        };

        Form? owner = null;
        void Closing(object? sender, FormClosingEventArgs e)
        {
            if (e.Cancel) return;
            if (saving) { e.Cancel = true; SetStatus("保存尚未完成，请稍后关闭"); return; }
            e.Cancel = !ConfirmDiscard();
        }
        root.HandleCreated += (_, _) =>
        {
            if (owner != null) owner.FormClosing -= Closing;
            owner = root.FindForm();
            if (owner != null) owner.FormClosing += Closing;
        };
        root.Disposed += (_, _) => { if (owner != null) owner.FormClosing -= Closing; };

        // 首次进入自动读一次
        LoadDir();
        return root;
    }

    private static string Shq(string s) => "'" + s.Replace("'", "'\\''") + "'";
}
