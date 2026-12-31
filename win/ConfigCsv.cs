using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace TeslaRootSSH;

internal static class ConfigCsv
{
    private static string Field(string value) => "\"" + value.Replace("\"", "\"\"") + "\"";

    public static void Save(string path, IEnumerable<IEnumerable<string>> rows)
    {
        string dest = Path.GetFullPath(path);
        if (!string.Equals(Path.GetExtension(dest), ".csv", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(Path.GetFileName(dest), "config_changes.csv", StringComparison.OrdinalIgnoreCase))
            throw new IOException("请使用独立的 CSV 文件，不能覆盖备份或变更记录。");
        string tmp = dest + "." + Guid.NewGuid().ToString("N") + ".tmp";
        var stream = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        try
        {
            using (stream)
            using (var writer = new StreamWriter(stream, new UTF8Encoding(true)))
            {
                writer.WriteLine("可改,原始键名,当前值,中文说明,模块,车机是否有此键");
                foreach (var row in rows) writer.WriteLine(string.Join(",", row.Select(Field)));
            }
            File.Move(tmp, dest, overwrite: true);
        }
        finally { File.Delete(tmp); }
    }
}
