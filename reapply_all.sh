#!/bin/sh
# 车机重启后，等反向 SSH 隧道(2200)连通，再运行本脚本一键重打所有已启用补丁。
# 用法: sh reapply_all.sh
cd "$(dirname "$0")/mac" || exit 1
PY=.venv/bin/python
echo "== FSD 组";  $PY car_patch.py --apply --id fsd    | tail -c 300; echo
echo "== extras 组"; $PY car_patch.py --apply --id extras | tail -c 300; echo
echo "== media 组"; $PY car_patch.py --apply --id media  | tail -c 300; echo
echo "== 哨兵回放 + 实时画面"; $PY mcu_mod.py --apply | tail -c 300; echo
echo "== FSD 功能标记（瞬态键需在 qtcar 稳定后写入）"
for k in FEATURE_fullSelfDriving FEATURE_euFsdAllowRegionOverride FEATURE_dasHasFSDStopsMaps FEATURE_dasNoConfirmULCEnabled FEATURE_enableSpeedCamAlerts FEATURE_enableSpeedLimitFromSigns FEATURE_enableSeatAdjustment FEATURE_fsdBetaEarlyAccess FEATURE_enableEUFSDBehavior; do
  $PY car_config.py --write "$k" true | tail -c 120; echo
done
echo "== 全屏 UI"; $PY model_manager.py --fullscreen on | tail -c 200; echo
