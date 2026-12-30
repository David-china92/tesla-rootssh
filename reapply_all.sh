#!/bin/sh
# 车机重启后，等反向 SSH 隧道(2200)连通，再运行本脚本一键按车机
# /home/tesla/.trs_state.json 与已装自定义组件（Tailscale / 车辆模型与全屏 / AllPlay）
# 重放所有已启用补丁（统一重启一次，不硬写与 EAP 冲突的 FEATURE_fullSelfDriving 等键）。
# 用法: sh reapply_all.sh
set -e
cd "$(dirname "$0")/mac" || exit 1
if [ -x .venv/bin/python ]; then
  PY=.venv/bin/python
else
  PY=python3
fi
exec "$PY" restore.py --restore
