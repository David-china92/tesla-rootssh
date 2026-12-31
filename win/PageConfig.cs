using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Windows.Forms;

namespace TeslaRootSSH;

internal static class PageConfig
{
    private sealed record Row(string key, string kind, string module, string desc, string def, bool liveMissing, bool editable = false, bool changed = false, string snapshot = "");
    private static readonly List<Row> catalog = new();
    private static int missingCount = 0;
    private static bool offlineMode = true;
    private static bool busy;
    private static string vehicle = "";
    private static string backupWarning = "";
    private static Func<Func<Task>, Task>? runBatch;

    internal static async Task<bool> RunBatchAsync(Func<Task> change)
    {
        var run = runBatch;
        if (busy || run == null) return false;
        await run(change);
        return true;
    }

    internal static (string vehicle, string snapshot, string current)? Preview(string key)
    {
        var item = catalog.FirstOrDefault(r => r.key == key && r.editable);
        if (busy || offlineMode || vehicle == "" || item == null || item.snapshot == "") return null;
        return (vehicle, item.snapshot, item.def);
    }

    public static Control Build()
    {
        var root = new Panel { Dock = DockStyle.Fill, BackColor = Ui.Bg, AutoScroll = true };
        int y = 16;
        void Add(Control c) => root.Controls.Add(c);
        

        var h1 = Ui.H1("车机配置开关"); h1.Location = new Point(20, y); Add(h1); y += 36;
        var sub = Ui.Sub1("点击重新读取获取当前值。仅实测的布尔值可直接切换。"); sub.Location = new Point(20, y); Add(sub); y += 30;

        var search = new TextBox { Location = new Point(70, y), Width = 210 }; Add(new Label { Text = "搜索", AutoSize = true, ForeColor = Ui.Fg, Location = new Point(24, y + 4) }); Add(search);
        var kind = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Location = new Point(300, y), Width = 110 }; Add(kind);
        var mod = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Location = new Point(420, y), Width = 150 }; Add(mod);
        var onlyEdit = new CheckBox { Text = "只看可改", Checked = false, AutoSize = true, ForeColor = Ui.Fg, Location = new Point(585, y) }; Add(onlyEdit);
        var reload = Ui.Btn("重新读取", 90); reload.Location = new Point(690, y); Add(reload);
        y += 34;

        var status = Ui.Sub1("正在读取配置…"); status.Location = new Point(20, y); Add(status);
        var countLbl = Ui.Sub1(""); countLbl.Location = new Point(860, y); Add(countLbl); y += 24;

        var grid = new DataGridView
        {
            Location = new Point(20, y), Width = 1044, Height = 300,
            AllowUserToAddRows = false, ReadOnly = true,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect, MultiSelect = false,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            BackgroundColor = Color.FromArgb(24, 24, 26), ForeColor = Ui.Fg,
            GridColor = Color.FromArgb(60, 60, 64), BorderStyle = BorderStyle.FixedSingle,
            RowHeadersVisible = false, EnableHeadersVisualStyles = false
        };
        grid.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(40, 40, 44);
        grid.ColumnHeadersDefaultCellStyle.ForeColor = Color.Gainsboro;
        grid.DefaultCellStyle.BackColor = Color.FromArgb(30, 31, 34);
        grid.DefaultCellStyle.ForeColor = Color.Gainsboro;
        grid.DefaultCellStyle.SelectionBackColor = Color.FromArgb(46, 120, 90);
        grid.Columns.Add("edit", "可改"); grid.Columns.Add("key", "原始键名"); grid.Columns.Add("cur", "当前值");
        grid.Columns.Add("desc", "中文说明"); grid.Columns.Add("mod", "模块");
        grid.Columns[0].FillWeight = 30; grid.Columns[1].FillWeight = 190;
        grid.Columns[2].FillWeight = 55; grid.Columns[3].FillWeight = 220; grid.Columns[4].FillWeight = 70;
        Add(grid); y += 312;

        var detail = Ui.Sub1("选中上方任意一项，即可改开关 / 还原 / 导出。"); detail.Location = new Point(20, y); detail.MaximumSize = new Size(1044, 0); Add(detail); y += 30;
        var bTrue = Ui.Primary("✓ 已打开 (true)", 120); bTrue.Location = new Point(20, y); Add(bTrue);
        var bFalse = Ui.Btn("关闭 (false)", 120); bFalse.Location = new Point(150, y); Add(bFalse);
        var bRestore = Ui.Btn("还原此项初读值", 130); bRestore.Location = new Point(280, y); Add(bRestore);
        var bRestoreAll = Ui.Btn("还原当前列表", 160); bRestoreAll.Location = new Point(420, y); Add(bRestoreAll);
        var bExport = Ui.Btn("导出当前表", 110); bExport.Location = new Point(590, y); Add(bExport);
        y += 40;
        var note = Ui.Sub1("仅可修改和还原已核对本车初读值的布尔开关。其他类型可查看和导出。"); note.Location = new Point(20, y); Add(note);

        async Task RunExclusive(Func<Task> action, bool propagate = false)
        {
            if (busy || root.IsDisposed) return;
            busy = true;
            root.Enabled = false;
            try { await action(); }
            catch (Exception ex)
            {
                catalog.Clear();
                offlineMode = true;
                vehicle = "";
                if (!root.IsDisposed) { Refresh(); status.Text = "操作未完成：" + ex.Message; }
                if (propagate) throw;
            }
            finally
            {
                busy = false;
                if (!root.IsDisposed) root.Enabled = true;
            }
        }

        async Task ReadAndRefresh()
        {
            if (root.IsDisposed) return;
            status.Text = "读取中…";
            var result = await Task.Run(() => Backend.RunPython("car_config.py", "--dump"));
            if (root.IsDisposed) return;
            LoadCatalog(result);
            if (kind.Items.Count == 0)
            {
                kind.Items.Add("全部大类");
                foreach (var k in catalog.Select(r => r.kind).Distinct()) kind.Items.Add(k);
                kind.SelectedIndex = 0;
                mod.Items.Add("全部模块");
                foreach (var m in catalog.Select(r => r.module).Distinct().OrderBy(x => x)) mod.Items.Add(m);
                mod.SelectedIndex = 0;
            }
            Refresh();
        }

        Row? SelectedRow() => grid.SelectedRows.Count == 1 ? grid.SelectedRows[0].Tag as Row : null;
        List<Row> VisibleChanges() => grid.Rows.Cast<DataGridViewRow>()
            .Select(r => r.Tag).OfType<Row>().Where(r => r.changed).ToList();

        void UpdateButtons()
        {
            var selected = SelectedRow();
            bTrue.Enabled = bFalse.Enabled = !offlineMode && selected?.editable == true;
            bRestore.Enabled = !offlineMode && vehicle != "" && selected?.changed == true;
            detail.Text = selected == null
                ? (grid.Rows.Count == 0 ? "没有符合当前筛选条件的配置" : "选中上方任意一项，即可改开关或还原。")
                : $"{selected.key}   [{selected.module}]   {selected.desc}"
                  + (selected.liveMissing ? "（本构建无此键，显示默认值，已禁止修改）" : "");
        }

        void Refresh()
        {
            string q = search.Text.Trim().ToLower();
            var rows = catalog.Where(r =>
                (!onlyEdit.Checked || r.editable) &&
                (kind.SelectedIndex <= 0 || r.kind == (string)kind.SelectedItem!) &&
                (mod.SelectedIndex <= 0 || r.module == (string)mod.SelectedItem!) &&
                (q == "" || r.key.ToLower().Contains(q) || r.desc.Contains(q) || r.module.Contains(q)));
            string? selectedKey = SelectedRow()?.key;
            int selectedIndex = -1;
            grid.Rows.Clear();
            foreach (var r in rows)
            {
                int idx = grid.Rows.Add(r.editable ? "是" : "否", r.key,
                    r.liveMissing ? BoolText(r.def) + " [默认]" : BoolText(r.def),
                    r.liveMissing ? r.desc + "（本构建无此键，显示默认值）" : r.desc,
                    r.module);
                grid.Rows[idx].Tag = r;
                if (selectedKey == r.key) selectedIndex = idx;
            }
            grid.ClearSelection();
            grid.CurrentCell = selectedIndex < 0 ? null : grid.Rows[selectedIndex].Cells[1];
            if (selectedIndex >= 0) grid.Rows[selectedIndex].Selected = true;
            int changed = VisibleChanges().Count;
            status.Text = offlineMode ? "读取失败或离线，当前显示内置默认值" :
                $"当前列表有 {changed} 项变化。{backupWarning}";
            UpdateButtons();
            bRestoreAll.Text = $"还原当前列表（{changed} 项）";
            bRestoreAll.Enabled = !offlineMode && vehicle != "" && changed > 0;
            countLbl.Text = $"显示 {grid.Rows.Count}/{catalog.Count}" + (missingCount > 0 ? $"  本构建无 {missingCount}" : "");
        }
        search.TextChanged += (s, e) => Refresh();
        kind.SelectedIndexChanged += (s, e) => Refresh();
        mod.SelectedIndexChanged += (s, e) => Refresh();
        onlyEdit.CheckedChanged += (s, e) => Refresh();
        reload.Click += async (s, e) => await RunExclusive(ReadAndRefresh);
        grid.SelectionChanged += (s, e) => UpdateButtons();
        async Task WriteSel(string value)
        {
            if (grid.SelectedRows.Count == 0) { Msg("先选中一行"); return; }
            if (offlineMode || SelectedRow() is not Row { editable: true } item || item.snapshot == "") return;
            var key = item.key;
            var (rc, o) = await Task.Run(() => Backend.RunPython("car_config.py", $"--write \"{key}\" \"{value}\" --expect-vehicle {vehicle} --expect-snapshot {item.snapshot}"));
            if (root.IsDisposed) return;
            var good = rc == 0 && Success(o);
            Msg(good ? $"{key} = {value} 写入成功（已回读校验）" : $"写入失败：{o.Trim()}");
            await ReadAndRefresh();
        }

        bTrue.Click += async (s, e) => await RunExclusive(() => WriteSel("true"));
        bFalse.Click += async (s, e) => await RunExclusive(() => WriteSel("false"));
        async Task Restore(List<Row> keys)
        {
            if (offlineMode || vehicle == "" || keys.Count == 0) { Msg("没有可确认的初读值差异"); return; }
            if (MessageBox.Show($"确认还原当前列表中的 {keys.Count} 个已改动项？筛选外的项目保持不变。任一项核对失败将停止。", "确认",
                MessageBoxButtons.OKCancel, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.OK) return;
            int completed = 0;
            string failure = "";
            foreach (var row in keys)
            {
                if (root.IsDisposed) return;
                var key = row.key;
                status.Text = $"正在核对 {completed+1}/{keys.Count}…";
                var (rc, o) = await Task.Run(() => Backend.RunPython("car_config.py", $"--restore \"{key}\" --expect-vehicle {vehicle} --expect-snapshot {row.snapshot}"));
                if (root.IsDisposed) return;
                if (rc != 0 || !Success(o))
                {
                    failure = $"\n{key} 未完成，已停止。请检查车辆身份和备份。";
                    break;
                }
                completed++;
            }
            await ReadAndRefresh();
            Msg($"还原核对完成 {completed}/{keys.Count}{failure}");
        }
        bRestore.Click += async (s, e) =>
        {
            if (SelectedRow() is Row { changed: true } row)
                await RunExclusive(() => Restore(new List<Row> { row }));
        };
        bRestoreAll.Click += async (s, e) => await RunExclusive(() => Restore(VisibleChanges()));
        bExport.Click += (s, e) => Export(grid);
        // 批量页与本页共用操作锁。部分完成、取消或失败也必须重新读取。
        Task Batch(Func<Task> change) => RunExclusive(async () =>
        {
            try { await change(); }
            finally { await ReadAndRefresh(); }
        }, propagate: true);
        runBatch = Batch;
        root.Disposed += (_, _) => { if (runBatch == Batch) runBatch = null; };
        root.HandleCreated += async (s, e) => await RunExclusive(ReadAndRefresh);
        return root;
    }

    private static string BoolText(string v)
    {
        var l = (v ?? "").ToLower();
        if (l == "true" || l == "1") return "开 (true)";
        if (l == "false" || l == "0") return "关 (false)";
        return v ?? "";
    }
    private static void Msg(string t) => MessageBox.Show(t, "Tesla Root SSH", MessageBoxButtons.OK, MessageBoxIcon.Information);

    internal static bool Success(string output)
    {
        catalog.Clear();
        missingCount = 0;
        offlineMode = true;
        // 先试车机真实 dump（隧道连通时 current 为真机当前值；live_missing 标记本构建无此键）
        try
        {
            using var doc = JsonDocument.Parse(output);
            return doc.RootElement.ValueKind == JsonValueKind.Object &&
                doc.RootElement.TryGetProperty("ok", out var ok) && ok.ValueKind == JsonValueKind.True;
        }
        catch (JsonException) { return false; }
    }

    private static void LoadCatalog((int code, string output) result)
    {
        catalog.Clear();
        missingCount = 0;
        offlineMode = true;
        vehicle = backupWarning = "";
        // 先试车机真实 dump（隧道连通时 current 为真机当前值；live_missing 标记本构建无此键）
        try
        {
            var (rc, o) = result;
            if (rc == 0 && o.Contains("\"items\""))
            {
                using var doc = System.Text.Json.JsonDocument.Parse(o);
                // 只有 dump 明确 offline=false 才视为连通；离线导出时「车机是否有此键」列与 mac 一致写 "-"
                offlineMode = !doc.RootElement.TryGetProperty("offline", out var om)
                              || om.ValueKind != System.Text.Json.JsonValueKind.False;
                if (doc.RootElement.TryGetProperty("vehicle", out var id) && id.GetString() is string hex
                    && hex.Length == 64 && hex.All(Uri.IsHexDigit)) vehicle = hex;
                if (doc.RootElement.TryGetProperty("backup_warning", out var warning))
                    backupWarning = warning.GetString() ?? "";
                foreach (var it in doc.RootElement.GetProperty("items").EnumerateArray())
                {
                    string G(string k) => it.TryGetProperty(k, out var v) && v.ValueKind == System.Text.Json.JsonValueKind.String ? (v.GetString() ?? "") : "";
                    bool missing = it.TryGetProperty("live_missing", out var lm) && lm.ValueKind == System.Text.Json.JsonValueKind.True;
                    var cur = G("current");
                    bool live = !offlineMode && !missing && G("source") == "live";
                    bool Flag(string k) => it.TryGetProperty(k, out var flag) && flag.ValueKind == JsonValueKind.True;
                    if (!live) cur = G("default");
                    var snapshot = G("snapshot");
                    bool backedUp = live && vehicle != "" && snapshot.Length == 64 && snapshot.All(Uri.IsHexDigit);
                    catalog.Add(new Row(G("key"), G("kind"), G("module"), G("desc"), cur, missing,
                        backedUp && Flag("editable"), backedUp && Flag("changed"), snapshot));
                    if (missing) missingCount++;
                }
                if (catalog.Count > 0) return;
            }
        }
        catch { }

        catalog.Clear();
        offlineMode = true;
        missingCount = 0;
        vehicle = backupWarning = "";
        var candidates = new[]
        {
            Path.Combine(Backend.ScriptsDir, "catalog.tsv"),
            Path.Combine(AppContext.BaseDirectory, "catalog.tsv"),
            "catalog.tsv"
        };
        foreach (var p in candidates)
        {
            if (!File.Exists(p)) continue;
            foreach (var line in File.ReadAllLines(p, System.Text.Encoding.UTF8))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                var a = line.Split('\t');
                if (a.Length < 4) continue;
                catalog.Add(new Row(a[0], a.Length > 1 ? a[1] : "", a.Length > 2 ? a[2] : "", a.Length > 3 ? a[3] : "", a.Length > 4 ? a[4] : "false", false));
            }
            break;
        }
    }

    private static void Export(DataGridView grid)
    {
        using var sfd = new SaveFileDialog { FileName = "车机配置表.csv", Filter = "CSV|*.csv" };
        if (sfd.ShowDialog() == DialogResult.OK)
        {
            try
            {
                ConfigCsv.Save(sfd.FileName, grid.Rows.Cast<DataGridViewRow>().Select(r =>
                {
                    string src = r.Tag is Row row && row.liveMissing ? "含默认值（本构建无此键）"
                               : (offlineMode ? "-" : "是");
                    return r.Cells.Cast<DataGridViewCell>().Select(c => c.Value?.ToString() ?? "").Append(src);
                }));
                Msg("已导出：" + sfd.FileName);
            }
            catch (Exception ex) { Msg("导出失败：" + ex.Message); }
        }
    }
}
