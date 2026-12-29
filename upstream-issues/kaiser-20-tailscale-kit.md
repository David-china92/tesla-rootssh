## 环境

实车：Model 3 Intel MCU2（`model3-ice`），固件 `2026.26.200.11`（`feature-2026.26.200-fsd-cn` 构建），runit 为 PID 1。root 后按 `car/README.md` 的方式 A 安装 Tailscale（1.106.6 amd64，userspace 模式）。

实测遇到 3 个问题（前两个已定位并绕过，第三个暂无解）：

## 1. `/home` 是 `noexec`，安装器下载校验通过后二进制无法执行

本车挂载：

```text
/dev/mapper/ivg-home.crypt on /home type ext4 (rw,nosuid,nodev,noexec,relatime,nosymfollow,...)
```

`install.sh` 的 `is_usable_dir()` 只检查文件系统类型（ext4 通过），没有检查 `noexec`。实际结果：

- 下载 `tailscale_1.106.6_amd64.tgz`、SHA-256 校验通过（`c5913f5e0ffe507759df6bdc318c6668b808dd798dd48ccdb085403c3b702eb7`）
- 安装到 `/home/tailscale-kit` 后报：
  `错误：二进制无法运行（架构不匹配或文件损坏）：/home/tailscale-kit/bin/tailscale`
- 手动执行：`sh: ./bin/tailscale: Permission denied`（rc=126）

**绕过**：把目录 bind 到 `/tmp` 并 remount 成 exec，再以 `/tmp` 路径作为 `--dir` 安装：

```sh
mkdir -p /tmp/tailscale-kit
mount --bind /home/tailscale-kit /tmp/tailscale-kit
mount -o remount,bind,exec,nosuid,nodev /tmp/tailscale-kit
sh install.sh --dir /tmp/tailscale-kit --hostname tesla-mcu --skip-up
```

**建议**：`is_usable_dir` 检查 `noexec`；或安装器检测到 noexec 时自动建立 exec bind 路径（连同 start 脚本/自启一起用该路径）。

## 2. 生成的 `start-tailscaled.sh` 缺 `--statedir`，Tailscale SSH 被禁用（连接被 reset）

默认安装后 `tailscaled` 日志出现：

```text
warning: unable to get SSH host keys, SSH will appear as disabled for this node: no var root for ssh keys
```

虽然 `ts up --ssh` 显示 `"RunSSH": true`、`BackendState: Running`，但 `ssh root@<tailscale-ip>` 在 `kex_exchange_identification` 阶段被 reset。检查生成的 `bin/start-tailscaled.sh`：

```sh
set -- --state="$STATE" --socket="$SOCK" --port="${TS_PORT:-41641}"
# 没有 --statedir
```

`--state` 只是单个状态文件，SSH host key 需要 statedir。**加上 `--statedir="$DIR/state"`** 后日志中 `state/ssh/` 生成 host key，`ssh root@<tailscale-ip>` 实测成功（`uid=0(root)`，`Exit status 0`）。

**建议**：在 `start-tailscaled.sh` 的启动参数里默认加入 `--statedir="$DIR/state"`（并在 `--state` 保留兼容）。

## 3. 该车型没有可用的开机自启入口

`enable-autostart.sh` 实测输出：

```text
未找到可用的开机自启机制（无 systemd / 可写 rc.local / cron / local.d）
```

本车情况：

- PID 1 = `runit`；`/etc/runit/2` 执行 `runsvdir -P /service`，`/service` 是指向 `/etc/sv/*` 的符号链接目录，整个在只读 squashfs rootfs 上；`/etc/sv` 也只读。
- `/etc` 只读；没有 `/etc/rc.local`；没有 `crontab`/cron；没有 systemd/local.d。
- `/var`、`/home`、`/opt/games/usr` 是可写持久 ext4，但全部 `noexec`；`/tmp` 是 tmpfs（不持久）。
- 车机休眠/唤醒：实测唤醒后 `tailscaled` 仍在并恢复 online；但完整重启后不会自动启动（当前只有插拔 U 盘重新触发 root 时，通过我们加的 `fixip.sh` 钩子恢复 exec bind + `start-tailscaled.sh`）。

**想请教**：对于这种 runit + 只读 rootfs 的 MCU2 车机，上游有没有推荐的持久自启方式？（例如是否存在可写的 runit 服务目录/启动钩子，或应把 `start-tailscaled.sh` 挂到某个现有开机服务里？）如果没有，建议 README 第四节明确写出该车型的限制与可用的 workaround。

## 附：正常工作的部分（供参考）

- 下载 + 官方 SHA-256 校验正常；
- 无 key 的交互登录流程正常（打印 `login.tailscale.com` 链接，授权后自动 Running）；
- userspace 模式不依赖 TUN，`--accept-dns=false`/`--accept-routes=false` 工作正常；
- 修复上述 1、2 后 `tailscale ping` 直连成功、Tailscale SSH 可 root 登录。
