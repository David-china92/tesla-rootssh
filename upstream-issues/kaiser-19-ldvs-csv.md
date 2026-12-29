## 现象（实车）

车机：Model 3 Intel MCU2，固件 `2026.26.200.11`，构建 `feature-2026.26.200-fsd-cn-69085-4210305de6`（x86_64，无 xpin 模块）。

在「车机 Root SSH」② 配置开关页读取当前值时，`rootssh_ops.py::parse_ldvs()` 返回的 live 值几乎为空：

- 本车 `/usr/local/bin/ldvs` 的输出是 **CSV**（带表头 `Name,Value`），不是 `key=value` 每行。例如：

```text
Name,Value
ACCOUNT_availableVaults,5e5a8c21-332a-4831-94b2-dc49cc4ecbaa
ACCOUNT_lastDownloadStatus,5e5a8c21-... | 27/12, 04:28:49
FEATURE_CamViewerServiceEnabled,false
...
```

实测 6036 行数据，其中含 `=` 的行只有 25 行（大多是值里带 `=`）。

- `parse_ldvs()` 目前只处理含 `=` 的行并按 `=` 切分，导致：
  - 绝大多数键被丢弃，`initial_config.json` 只写入了 2 个由“值里的 `=`”切出来的垃圾键，例如：
    - key=`BLUETOOTH_pairedDeviceInfo,AAAAAw...`，value=`""`
    - key=`BLUETOOTH_pairedHidDeviceInfo,AAAAAA`，value=`"="`
  - `dump_config()` 对 320 个候选键回落到 `catalog.tsv` 默认值，显示的“当前值”大多不是实车值；
  - `write_item()` 里的 `old` / 回读校验同样基于错误解析结果，`changed` 统计失真（实测显示 changed=0/1）。

## 建议修复

`parse_ldvs` 优先按 CSV 解析（值中可能还带逗号，需要保留）：

```python
def parse_ldvs(text: str) -> dict:
    vals = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line == "Name,Value":
            continue
        if "," in line:
            k, _, v = line.partition(",")
            k = k.strip()
            if k and " " not in k:
                vals[k] = v.strip()
                continue
        # 兼容旧的 key=value 输出
        if "=" in line:
            k, _, v = line.partition("=")
            k, v = k.strip(), v.strip()
            if k and " " not in k and k not in vals:
                vals[k] = v
    return vals
```

修完后本车实测可解析出 **6036 个键**，目录 320 项中 300 项匹配到实车值，`write_item` 回读校验正常。

## 其他相关实测（供参考）

- 在本车（该构建）上，**`/sys/kernel/security/xpin` 不存在**（`/sys/kernel/security/lsm` = `capability,loadpin,apparmor`）。下游移植版里需要关 xpin 的脚本（`mcu_mod.py` / `car_patch.py`）会在此报错中止，建议加 `if [ -e /sys/kernel/security/xpin/enforce ]` 判断，不存在则跳过（实测无 xpin 时 bind-mount 库副本可以正常工作）。
- 下游移植版里通过非交互 SSH 调 `sdv`/`lv` 时没有带绝对路径，而该 SSH 会话的 `PATH=/bin:/sbin:/usr/bin:/usr/sbin` 不含 `/usr/local/bin`，导致写入/回读静默失败；应使用 `/usr/local/bin/sdv`、`/usr/local/bin/lv` 并检查退出码。
- macOS 移植版的 `make_usb.py` 传 `/dev/rdiskN` 时，`disk_info()` 会拼成 `/dev/rrdiskN` 报 `FileNotFoundError`；需要传 `/dev/diskN` 或修 `disk_info()` 的 `rdisk` 处理。

以上均来自本人车辆实测；root 工具本体（U 盘触发、反向隧道、ldvs/sdv 调用）在修复上述点后都能正常工作。
