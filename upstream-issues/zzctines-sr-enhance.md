## 背景

实车：Model 3 Intel MCU2（`model3-ice`），固件 `2026.26.200.11`，构建 `feature-2026.26.200-fsd-cn-69085-4210305de6`。

尝试按 README / 构建脚本应用 SR 显示增强（工具中的 `sr_enhance.py` 移植自本仓库），但源文件哈希不符被中止（未修改车机任何字节）：

| 文件 | 本仓库要求的原版 SHA-256 | 本车实际 SHA-256 | 大小 |
|---|---|---|---|
| `/usr/tesla/UI/lib/libApVizGodot.so.1.0.0` | `2b302656634bd2acfbfc0e7c4e16c07c253bddf3503e00a7b60e6acda98faa6d` | `de3592dcf1de79bd397eb6b0efd4887fac13aac1fe185f8efa25efebdda34052` | 2,288,504 B |
| `/usr/tesla/UI/assets/ap_visualization.zip` | `c87b77f94d0cb5871e52e81ac01ff29b68f5fd1f41a77a7e33fe004ced9eabf0` | `de19bdb307f9d75a5684745602d7da0356d2a789592e6d827d0462460f74bcce` | 125,466,891 B |

看起来同一版本号的 `fsd-cn` 构建与仓库基线（非 fsd-cn 构建）是两份不同的二进制/资源包。

## 把 `_build_ca.py` 的 dd 旧字节拿到本车库中匹配的结果（仅只读分析）

- 完全不存在的旧字节：`#20 showBev`（`80bf492c000000c5f857c074`）、`#24 laneHealth`（`e80b37f3ff`）、`#25 B6`（`0fb60573e60100`）
- 多重匹配、无法确定位置：`#22 C1a` 10 处、`#22 C1b` 39 处、`#25 B1` 53 处、`#25 B2` 39 处、`#25 B5` 448 处、`#28 Y1` 57 处、`#33 gate1` 15 处、`#33 gate2` 8 处、`#32 truck` 3 处、`#26 cam1/2/3` 各 1 处但文件偏移均不同（本车 575416/575504/575304，仓库 577496/577600/577384）
- 唯一的 `#23 C2` 在本车出现在文件偏移 **681213**（仓库为 1670048）
- hook 签名（`smooth.py` 的 routes）：`weights`（`e8bc0ef5ff...`）、`side`（`c5f828d3ffd0`）、`ego`（`c5fa7e4c242841ffd3`）、`ego_right`、`map_side`（`4c89fe41ffd2`）、`second`（`c5f8292424`）在本车库中**全部 0 次匹配**；`draw_frame`（`415741564155`）有 341 处、`gold`（`488bbe08070000`）有 18 处，无法直接确定。
- ELF 布局：本车最大 PT_LOAD 文件偏移 0x22dec0 / vaddr 0x230ec0，代码页/state 的固定虚拟地址（0x280000 / 0x243aa0 等）与 hook VA（0x14b2f0 等）无法直接按本仓库假设使用。

## 想请教

1. 本仓库是否计划适配 `2026.26.200.11` 的 **fsd-cn 构建**（上述哈希）？还是仅支持非 fsd-cn 的 2026.26.200.11？
2. 如果暂时不适配，是否可以在 README 里明确写出所支持的原版库 SHA-256，避免别人在其他 `2026.26.200.11` 构建上盲试导致 apviz/SR 黑屏？
3. 有没有可能把 hook 点/补丁点改成基于 `.dynsym` 符号或特征定位（该库 `.dynsym` 有约 2598 个 STT_FUNC，含 `SceneValues::showBev` 等），以便多构建共用？

## 本车已验证可做的一个子点（供参考）

`libApVizGodot` 的 `.dynsym` 里 `_ZNK11SceneValues7showBevEv` 存在，理论上可直接在函数入口改返回 `1.0f`（`b8 00 00 80 3f c3`）替代 `#20` 的内部偏移补丁；但其余 dd 点、lane_smooth C 代码页注入（需要按本车库地址重编并重定位 hook）与 zip 资源包条目（9 个 `entry` 的 zip 布局也会因资源包不同而变）尚未移植，所以没有在实车上做任何修改。

如果需要我可以提供本车 `libApVizGodot`/zip 的更多只读分析（例如 `smooth.py` 路由签名在本车的等价位置候选）。
