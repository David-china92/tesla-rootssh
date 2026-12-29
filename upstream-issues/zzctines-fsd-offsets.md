## 背景

实车：Model 3 Intel MCU2（`model3-ice`），固件 `2026.26.200.11`，构建 `feature-2026.26.200-fsd-cn-69085-4210305de6`（x86_64）。

按仓库 README 的 `patches.txt` / `patches.txt` 偏移在 `libQtCarGUI.so.1.0.0`、`libQtCarVAPI.so.1.0.0` 上核对时，**24 处全部与预期原字节不符**（脚本已中止，未写入）。看起来 `2026.26.200.11` 的 fsd-cn 分支构建和仓库内置偏移所对应的构建不是同一份库。

本车原版库 SHA-256：

```text
libQtCarGUI.so.1.0.0   b8a42a8b26f25570ff956c13b3e4ec3e09d75e1d6ce9e91dfd0a30f2aab6f755  (79,864,856 B)
libQtCarVAPI.so.1.0.0  d52430e8b04bf95ffdd68369e8a2b25f45f62deb72f5a84129b39b985883a377  (13,733,768 B)
libQtCarUtils.so.1.0.0 6303842dba0919c71e59d0d2ac254556703830b10ca30986b63cec4428e48385  (5,391,480 B)
```

不匹配示例（期望 `old` / 实际字节）：

```text
CG@63995552  expect 4157415641  got 8905b2fa01
CV@7693984   expect 4157415641  got 0f2ac04889
CG@63981584  expect 4155415455  got 4155beffff
```

此外 `allowFSDControl` 的入口序言在本构建是 `488d6424f8`（仓库 old 为 `4883ec08e8`），说明是重新编译/不同分支的布局。

## 好消息：用 `.dynsym` 符号表可以定位，24 处全部可用

这些函数在 `.dynsym` 都有导出，按 `st_value` 经 `PT_LOAD` 换算成文件偏移后，在入口写 `b001c39090`（`mov al,1; ret; nop; nop`）即可；在本车实测 24/24 回读一致、bind-mount 后 `qtcar` / `qtcar-vehicle` 启动正常，FSD 菜单相关标志也有变化。

供你参考的本车真实文件偏移（GUI / VAPI 顺序与仓库 patches 一致，old 取各自入口前 5 字节）：

| 函数（namespace::name） | GUI file off | VAPI file off | old（GUI / VAPI） |
|---|---:|---:|---|
| `VehicleUtils::hasFSDControl` | 57967088 | 7333648 | `4157415641` / `4157415641` |
| `VehicleUtils::isCarLocalizedToFsdApprovedRegion` | 57953872 | 7320432 | `4155415455` / `4155415455` |
| `VehicleUtils::hasFsdApp` | 57843056 | 7209616 | `4154555348` / `4154555348` |
| `VehicleUtils::allowFSDControl` | 57976288 | 7342848 | `488d6424f8` / `488d6424f8` |
| `VehicleUtils::allowAutoEnableFsd` | 57845872 | 7212432 | `4154555348` / `4154555348` |
| `VehicleUtils::hasStartFsdFromPark` | 57975216 | 7341776 | `4154555348` / `4154555348` |
| `VehicleUtils::startFsdFromFsdPanelEnabled` | 57975632 | 7342192 | `4154555348` / `4154555348` |
| `VehicleUtils::enableStartFsdFromParkPreference` | 57975472 | 7342032 | `415653488d` / `415653488d` |
| `VehicleUtils::hasFsdDestinationBehavior` | 57975792 | 7342352 | `4155415455` / `4155415455` |
| `DasUtils::startFsdFromParkEnabled` | 43965952 | 7567472 | `4155415455` / `4155415455` |
| `DasUtils::hasFullSelfDriving` | 43964704 | 7566224 | `5553488d64` / `5553488d64` |
| `DasUtils::fullSelfDrivingEnabled` | 43964832 | 7566352 | `5553488d64` / `5553488d64` |

（Mangled names：`_ZN12VehicleUtils<len><name>Ev`、`_ZN8DasUtils<len><name>Ev`。）

## 建议

1. 在 README 标明每个 patches 表适用的原版库 SHA-256（例如本仓库那套偏移对应的是哪份 GUI/VAPI 库）；
2. 或者改为按 `.dynsym` 符号名动态定位入口（本仓库用到的那 12 个函数都有导出），这样不同 `2026.26.200.11` 构建也能用；找不到符号再回退到内置偏移。

## 其他相关仓库（同一构建应该也有类似问题）

同样的 `fsd-cn` 构建下，`tesla-infoz-vent-intro`、`tesla-infoz-theater-video`、`tesla-infoz-drive-modes-tlssc`、`tesla-infoz-ota-hide`、`tesla-infoz-smart-summon-utils` 的内置偏移/旧字节也和本车对不上（多数旧字节在本车库中不存在或是多重匹配）。其中部分可以符号定位并实测成功，例如：

- GUI `TheaterManager::theaterAllowed(int)` @ 44200640、`VideoManager::allowVideoPlaybackInAllGears()` @ 49444928、`VehicleUtils::fullscreenAppsInGearAllowed()` @ 57838912 → `b001c39090`
- GUI `SoftwareInstallPopup::canUpdate()` @ 37540960 → `31c0c390`；`ScheduleStatusBarItem::updateAvailableChanged()` @ 38158704、`SoftwareUpdateStatusItem::updateIcon()` @ 50403312、`SoftwareUpdateManager::gearChanged()` @ 41744304 → `c390909090`
- GUI/VAPI `VehicleUtils` 的 `supportsVentShutoff` @57918048/7284608、`hasTractionControlSlider` @57924880/7291440、`isSmartShiftEnabled` @57904864/7271424、TLSSC 相关 `hasFSDStopsControl` @57970000/7336560、`hasFSDFollowCipvOnGreen` @57970160/7336720、`isFSDStopsControlAllowed` @57970336/7336896、`hasFSDStopsMaps` @57851136/7217696、`isStopsLocationApproved` @57940704/7307264 → `b001c39090`

如果愿意，我可以把这些整理成 PR（把固定偏移改成符号定位、并补充本构建的 hash/说明）。
