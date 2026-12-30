"""车机库补丁数据（Tesla INFOZ 2026.26.200.11）。

偏移逐条移植自上游公开仓库：
  vent        ZZctines/tesla-infoz-vent-intro
  theater     ZZctines/tesla-infoz-theater-video
  drivemodes  ZZctines/tesla-infoz-drive-modes-tlssc
  otahide     ZZctines/tesla-infoz-ota-hide
  summon      ZZctines/tesla-infoz-smart-summon-utils
  fsd         ZZctines/tesla-infoz-fsd-control

六组共用 /home/tesla/car-menu/libGUI.patch 等副本，偏移互不重叠：每次下发的都是
「绝对目标字节」，启用/回退只改本组的几处，互不影响。
每处带 old（原版字节）：下发前在副本上核对，不符即中止（固件变了就是不符）。

双构建（2026.26.200.11 原版 / fsd-cn）兼容：
  - 每个条目的基础 off/old/new 保持原版构建（上游）的偏移与字节不变；
  - per_build['fsd-cn'] 给出 fsd-cn 构建的偏移/原字节/补丁字节（符号定位优先）；
  - 带 sym 的条目换构建时按 .dynsym 符号重定位（old 取入口实际字节）；
  - fsd-cn 上确认移除/无法 100% 确认的条目安全跳过（skip / per_build skip），
    不影响同组其它条目，并在 status/apply 返回中明确列出。
"""

FILES = {
    "CG": {"path": "/usr/tesla/UI/lib/libQtCarGUI.so.1.0.0",
           "copy": "/home/tesla/car-menu/libGUI.patch", "svc": "qtcar"},
    "CV": {"path": "/usr/tesla/UI/lib/libQtCarVAPI.so.1.0.0",
           "copy": "/home/tesla/car-menu/libVAPI.patch", "svc": "qtcar-vehicle"},
    "CU": {"path": "/usr/tesla/UI/lib/libQtCarUtils.so.1.0.0",
           "copy": "/home/tesla/car-menu/libUtils.patch", "svc": "qtcar-vehicle"},
}

XPIN = "/sys/kernel/security/xpin/enforce"

GROUPS = [
    {
        "id": 'vent',
        "title": '副驾出风关闭 / 车辆欢迎动画',
        "desc": '把 VehicleUtils::supportsVentShutoff() 改成恒 true，中国区也能关副驾出风；supportsVehicleIntro() 仅原版构建可用（fsd-cn 已无该符号，安全跳过，不影响出风关闭）。',
        "patches": [
            {"sub": 'supportsVentShutoff 恒 true（副驾出风关闭）', "var": 'CG', "off": 63942000, "old": 'e9ab8360fe', "sym": '_ZN12VehicleUtils19supportsVentShutoffEv', "new": 'b001c39090', "per_build": {'fsd-cn': {'off': 57918048, 'old': 'e9bba098fe'}}},
            {"sub": 'supportsVehicleIntro 恒 true（欢迎动画）', "var": 'CG', "off": 63839056, "old": '55534883', "sym": '_ZN12VehicleUtils20supportsVehicleIntroEv', "new": 'b001c390', "skip_builds": ['fsd-cn'], "skip_reason": 'fsd-cn 三库全量 .dynstr 与 strings 均无 supportsVehicleIntro / VehicleIntro（函数已移除/内联，无对应入口），安全跳过'},
        ],
    },
    {
        "id": 'theater',
        "title": '剧场 / 全档位视频 / 剧场全屏 / 个性喇叭',
        "desc": '放开剧场可点与全档位视频播放、挡内剧场全屏按钮（符号定位，双构建通用）；Boombox 9 处双构建适配（fsd-cn 对应 ExternalSpeakerSettings / ExternalSoundDropdown 内站点，跳转距离按该构建布局修正）。',
        "patches": [
            {"sub": '剧场可点 + 全档播放', "var": 'CG', "off": 47288112, "old": '415455534883ec2064488b2c2528', "sym": '_ZN14TheaterManager14theaterAllowedEi', "new": 'b001c39090909090909090909090', "per_build": {'fsd-cn': {'off': 44200640, 'old': '5389f3e858', 'new': 'b001c39090'}}},
            {"sub": '剧场可点 + 全档播放', "var": 'CG', "off": 53530928, "old": '4156534883ec', "sym": '_ZN12VideoManager28allowVideoPlaybackInAllGearsEv', "new": 'b801000000c3', "per_build": {'fsd-cn': {'off': 49444928, 'old': '415653488d', 'new': 'b001c39090'}}},
            {"sub": '剧场挡内全屏（左上角全屏/还原按钮）', "var": 'CG', "off": 63853440, "old": '4156534883ec', "sym": '_ZN12VehicleUtils27fullscreenAppsInGearAllowedEv', "new": 'b001c3909090', "per_build": {'fsd-cn': {'off': 57838912, 'old': '415653488d', 'new': 'b001c39090'}}},
            {"sub": '个性喇叭 Boombox（9 处：5 立即数 / 2 恒 0 / 1 跳转 / 1 换调用）', "var": 'CG', "off": 48202226, "old": 'e879e655ff', "new": 'b801000000', "per_build": {'fsd-cn': {'off': 45055970, 'old': 'e8898861ff', 'new': 'b801000000'}}},
            {"sub": '个性喇叭 Boombox（9 处：5 立即数 / 2 恒 0 / 1 跳转 / 1 换调用）', "var": 'CG', "off": 48202363, "old": 'e8f0e555ff', "new": 'b801000000', "per_build": {'fsd-cn': {'off': 45056091, 'old': 'e8108861ff', 'new': 'b801000000'}}},
            {"sub": '个性喇叭 Boombox（9 处：5 立即数 / 2 恒 0 / 1 跳转 / 1 换调用）', "var": 'CG', "off": 48202385, "old": 'e8dae555ff', "new": 'b801000000', "per_build": {'fsd-cn': {'off': 45056113, 'old': 'e8fa8761ff', 'new': 'b801000000'}}},
            {"sub": '个性喇叭 Boombox（9 处：5 立即数 / 2 恒 0 / 1 跳转 / 1 换调用）', "var": 'CG', "off": 48202661, "old": 'e8c6e455ff', "new": 'b801000000', "per_build": {'fsd-cn': {'off': 45056381, 'old': 'e8ee8661ff', 'new': 'b801000000'}}},
            {"sub": '个性喇叭 Boombox（9 处：5 立即数 / 2 恒 0 / 1 跳转 / 1 换调用）', "var": 'CG', "off": 48203656, "old": 'e8e3e055ff', "new": 'b801000000', "per_build": {'fsd-cn': {'off': 45057300, 'old': 'e8578361ff', 'new': 'b801000000'}}},
            {"sub": '个性喇叭 Boombox（9 处：5 立即数 / 2 恒 0 / 1 跳转 / 1 换调用）', "var": 'CG', "off": 48057770, "old": 'e8a11a58ff', "new": '31c0909090', "per_build": {'fsd-cn': {'off': 44923482, 'old': 'e8f18d63ff', 'new': '31c0909090'}}},
            {"sub": '个性喇叭 Boombox（9 处：5 立即数 / 2 恒 0 / 1 跳转 / 1 换调用）', "var": 'CG', "off": 48058333, "old": 'e86e1858ff', "new": '31c0909090', "per_build": {'fsd-cn': {'off': 44923962, 'old': 'e8118c63ff', 'new': '31c0909090'}}},
            {"sub": '个性喇叭 Boombox（9 处：5 立即数 / 2 恒 0 / 1 跳转 / 1 换调用）', "var": 'CG', "off": 48058341, "old": '7504', "new": 'eb59', "per_build": {'fsd-cn': {'off': 44923970, 'old': '7504', 'new': 'eb2c'}}},
            {"sub": '个性喇叭 Boombox（9 处：5 立即数 / 2 恒 0 / 1 跳转 / 1 换调用）', "var": 'CG', "off": 48203909, "old": 'e8e6f155ff', "new": 'e8c6f155ff', "per_build": {'fsd-cn': {'off': 45057565, 'old': 'e84e9361ff', 'new': 'e82e9361ff'}}},
        ],
    },
    {
        "id": 'drivemodes',
        "title": '加速模式 / 牵引力控制 / TLSSC / 自动换挡 / AP 限速 / USS 十区',
        "desc": '牵引力滑块 / TLSSC（GUI+VAPI）/ 自动换挡（GUI+VAPI）/ AP 限速 / USS 十区（符号/双构建表适配）；加速模式 4 处双构建适配，TLSSC 国家批准在 fsd-cn 为显式国家比较（无 1 字节位图），改 isStopsApprovedCountryCode 恒 true 覆盖 CN；USS 十区改回 RUBBERBAND_status 在 fsd-cn 原厂已满足，安全跳过。',
        "patches": [
            {"sub": '加速模式多档位（4 处）', "var": 'CG', "off": 66735133, "old": '0f85bd000000', "new": '909090909090', "per_build": {'fsd-cn': {'off': 60524606, 'old': '0f85bc000000', 'new': '909090909090'}}},
            {"sub": '加速模式多档位（4 处）', "var": 'CG', "off": 66735205, "old": 'e866303bfe', "new": 'e9e9020000', "per_build": {'fsd-cn': {'off': 60524678, 'old': 'e8559375fe', 'new': 'e9c7020000'}}},
            {"sub": '加速模式多档位（4 处）', "var": 'CG', "off": 66641082, "old": 'be03000000', "new": 'be02000000', "per_build": {'fsd-cn': {'off': 60437074, 'old': 'be03000000', 'new': 'be02000000'}}},
            {"sub": '加速模式多档位（4 处）', "var": 'CG', "off": 66641136, "old": '400fb6f68d4602c3', "new": 'b8020000009090c3', "per_build": {'fsd-cn': {'off': 60437136, 'old': '400fb6f68d4602c3', 'new': 'b8020000009090c3'}}},
            {"sub": '牵引力控制滑块恒显示（2 处）', "var": 'CG', "off": 68907263, "old": 'e89c1b1afe', "new": 'b801000000', "per_build": {'fsd-cn': {'off': 57924880, 'old': '488d6424f8', 'sym': '_ZN12VehicleUtils24hasTractionControlSliderEv', 'new': 'b001c39090'}}},
            {"sub": '牵引力控制滑块恒显示（2 处）', "var": 'CG', "off": 68910466, "old": 'e8190f1afe', "new": 'b801000000', "per_build": {'fsd-cn': {'var': 'CV', 'off': 7291440, 'old': '488d6424f8', 'sym': '_ZN12VehicleUtils24hasTractionControlSliderEv', 'new': 'b001c39090'}}},
            {"sub": 'TLSSC · GUI 侧（5 处，含国家位图加 CN）', "var": 'CG', "off": 63998624, "old": '55534883ec28', "new": 'b001c3909090', "per_build": {'fsd-cn': {'off': 57970000, 'old': '5553488d64', 'sym': '_ZN12VehicleUtils18hasFSDStopsControlEv', 'new': 'b001c39090'}}},
            {"sub": 'TLSSC · GUI 侧（5 处，含国家位图加 CN）', "var": 'CG', "off": 63998800, "old": '415455534883ec20', "new": 'b001c39090909090', "per_build": {'fsd-cn': {'off': 57970160, 'old': '4154555348', 'sym': '_ZN12VehicleUtils23hasFSDFollowCipvOnGreenEv', 'new': 'b001c39090'}}},
            {"sub": 'TLSSC · GUI 侧（5 处，含国家位图加 CN）', "var": 'CG', "off": 63998976, "old": '4883ec08', "new": 'b001c390', "per_build": {'fsd-cn': {'off': 57970336, 'old': '488d6424f8', 'sym': '_ZN12VehicleUtils24isFSDStopsControlAllowedEv', 'new': 'b001c39090'}}},
            {"sub": 'TLSSC · GUI 侧（5 处，含国家位图加 CN）', "var": 'CG', "off": 63866224, "old": '55534883ec28', "new": 'b001c3909090', "per_build": {'fsd-cn': {'off': 57851136, 'old': '5553488d64', 'sym': '_ZN12VehicleUtils15hasFSDStopsMapsEv', 'new': 'b001c39090'}}},
            {"sub": 'TLSSC · GUI 侧（5 处，含国家位图加 CN）', "var": 'CG', "off": 64092203, "old": '48', "new": '68', "per_build": {'fsd-cn': {'off': 57850768, 'old': '4154555348', 'sym': '_ZN12VehicleUtils26isStopsApprovedCountryCodeEv', 'new': 'b001c39090'}}},
            {"sub": 'TLSSC · VAPI 侧（5 处）', "var": 'CV', "off": 7697056, "old": '55534883ec28', "new": 'b001c3909090', "per_build": {'fsd-cn': {'off': 7336560, 'old': '5553488d64', 'sym': '_ZN12VehicleUtils18hasFSDStopsControlEv', 'new': 'b001c39090'}}},
            {"sub": 'TLSSC · VAPI 侧（5 处）', "var": 'CV', "off": 7697232, "old": '415455534883ec20', "new": 'b001c39090909090', "per_build": {'fsd-cn': {'off': 7336720, 'old': '4154555348', 'sym': '_ZN12VehicleUtils23hasFSDFollowCipvOnGreenEv', 'new': 'b001c39090'}}},
            {"sub": 'TLSSC · VAPI 侧（5 处）', "var": 'CV', "off": 7697408, "old": '4883ec08', "new": 'b001c390', "per_build": {'fsd-cn': {'off': 7336896, 'old': '488d6424f8', 'sym': '_ZN12VehicleUtils24isFSDStopsControlAllowedEv', 'new': 'b001c39090'}}},
            {"sub": 'TLSSC · VAPI 侧（5 处）', "var": 'CV', "off": 7564656, "old": '55534883ec28', "new": 'b001c3909090', "per_build": {'fsd-cn': {'off': 7217696, 'old': '5553488d64', 'sym': '_ZN12VehicleUtils15hasFSDStopsMapsEv', 'new': 'b001c39090'}}},
            {"sub": 'TLSSC · VAPI 侧（5 处）', "var": 'CV', "off": 7666624, "old": '4883ec08', "new": 'b001c390', "per_build": {'fsd-cn': {'off': 7307264, 'old': '488d6424f8', 'sym': '_ZN12VehicleUtils23isStopsLocationApprovedEv', 'new': 'b001c39090'}}},
            {"sub": '自动换挡 · GUI 侧（2 处）', "var": 'CG', "off": 63861024, "old": '4883ec08', "new": 'b001c390', "per_build": {'fsd-cn': {'off': 57904864, 'old': '4154555348', 'sym': '_ZN12VehicleUtils19isSmartShiftEnabledEv', 'new': 'b001c39090'}}},
            {"sub": '自动换挡 · GUI 侧（2 处）', "var": 'CG', "off": 63861072, "old": '55534883', "new": 'b001c390', "per_build": {'fsd-cn': {'off': 57846208, 'old': '488d6424f8', 'sym': '_ZN12VehicleUtils19isSmartShiftAllowedEv', 'new': 'b001c39090'}}},
            {"sub": '自动换挡 · VAPI 侧（2 处）', "var": 'CV', "off": 7559456, "old": '4883ec08', "new": 'b001c390', "per_build": {'fsd-cn': {'off': 7271424, 'old': '4154555348', 'sym': '_ZN12VehicleUtils19isSmartShiftEnabledEv', 'new': 'b001c39090'}}},
            {"sub": '自动换挡 · VAPI 侧（2 处）', "var": 'CV', "off": 7559504, "old": '55534883', "new": 'b001c390', "per_build": {'fsd-cn': {'off': 7212768, 'old': '488d6424f8', 'sym': '_ZN12VehicleUtils19isSmartShiftAllowedEv', 'new': 'b001c39090'}}},
            {"sub": 'AP 速度限制（2 处）', "var": 'CV', "off": 7900101, "old": '83e07f', "new": '83c880', "per_build": {'fsd-cn': {'off': 7531762, 'old': '83e07f', 'new': '83c880'}}},
            {"sub": 'AP 速度限制（2 处）', "var": 'CV', "off": 7932238, "old": '83e001', "new": '31c090', "per_build": {'fsd-cn': {'off': 7537822, 'old': '83e001', 'new': '31c090'}}},
            {"sub": 'USS 十区 · VAPI 侧（2 处）', "var": 'CV', "off": 10066855, "old": '0f85e3000000', "new": '909090909090', "per_build": {'fsd-cn': {'off': 9494911, 'old': '0f85db000000', 'new': '909090909090'}}},
            {"sub": 'USS 十区 · VAPI 侧（2 处）', "var": 'CV', "off": 10068915, "old": '01f33e00', "new": '091e3f00', "per_build": {'fsd-cn': {'skip': True, 'skip_reason': 'fsd-cn 原厂 ParkSensorManager 构造时最终 ParkDataValue 已加载 PARK_AP_RUBBERBAND_status（GOT 0xcb69e8，.rela.dyn 核对），前/后 5 区加载 RUBBERBAND_front/back（0xcb69d8/0xcb69e0），已原生满足上游目标态，无需写入；安全跳过'}}},
        ],
    },
    {
        "id": 'otahide',
        "title": '关闭 OTA / 屏蔽更新弹窗与图标',
        "desc": 'canUpdate 恒返回 0（挡住倒计时与 gostaged）；fsd-cn 4 处按 .dynsym 符号重定位，原版后 3 处为函数内站点（ScheduleStatusBarItem::updateAvailableChanged / SoftwareUpdateStatusItem::updateIcon / SoftwareUpdateManager::gearChanged）。',
        "patches": [
            {"sub": 'SoftwareInstallPopup::canUpdate 恒 0（唯一门控点）', "var": 'CG', "off": 40052272, "old": '41564155', "sym": '_ZN20SoftwareInstallPopup9canUpdateEv', "new": '31c0c390', "per_build": {'fsd-cn': {'off': 37540960, 'old': '41564155', 'sym': '_ZN20SoftwareInstallPopup9canUpdateEv', 'new': '31c0c390'}}},
            {"sub": '屏蔽更新弹窗与状态栏图标（3 处）', "var": 'CG', "off": 40704503, "old": '0f95c2', "sym": '_ZN21ScheduleStatusBarItem22updateAvailableChangedEv', "entry_new": 'c3909090', "new": '31d290', "per_build": {'fsd-cn': {'off': 38158704, 'old': '41574156', 'sym': '_ZN21ScheduleStatusBarItem22updateAvailableChangedEv', 'new': 'c3909090'}}},
            {"sub": '屏蔽更新弹窗与状态栏图标（3 处）', "var": 'CG', "off": 55252345, "old": '400f9fc6', "sym": '_ZN24SoftwareUpdateStatusItem10updateIconEv', "entry_new": 'c3909090', "new": '31f69090', "per_build": {'fsd-cn': {'off': 50403312, 'old': '55534889', 'sym': '_ZN24SoftwareUpdateStatusItem10updateIconEv', 'new': 'c3909090'}}},
            {"sub": '屏蔽更新弹窗与状态栏图标（3 处）', "var": 'CG', "off": 44677392, "old": '41554154', "sym": '_ZN21SoftwareUpdateManager11gearChangedEv', "new": 'c3909090', "per_build": {'fsd-cn': {'off': 41744304, 'old': '41554154', 'sym': '_ZN21SoftwareUpdateManager11gearChangedEv', 'new': 'c3909090'}}},
        ],
    },
    {
        "id": 'summon',
        "title": '智能召唤距离限值 1000m / 配置变化不自动重启',
        "desc": 'readDasSmartSummonMessage 把 Travel/Proximity 限值固定 1000.0f；配置变化触发器恒真，改配置不再重启 QtCar 进程（双构建适配：fsd-cn 为 SSE 指令流，按原厂反汇编定位两处 float 写入与 Utils quit 调用站点）。',
        "patches": [
            {"sub": '智能召唤限值 1000m（2 处 float 写 1000.0f）', "var": 'CG', "off": 47460321, "old": 'c5f857c06685c90f85b2010000c5fa114318', "new": 'c7431800007a449090909090909090909090', "per_build": {'fsd-cn': {'off': 44353809, 'old': '0f57c06685c90f859b0100006683fa10f30f1143180f867afbffff', 'new': 'c7431800007a446683fa10909090909090909090900f867afbffff'}}},
            {"sub": '智能召唤限值 1000m（2 处 float 写 1000.0f）', "var": 'CG', "off": 47460353, "old": 'c5f857c06685c90f8582010000c5fa11431c', "new": 'c7431c00007a449090909090909090909090', "per_build": {'fsd-cn': {'off': 44353840, 'old': '0f57c06685c90f856c0100006683fa16f30f11431c0f8662fbffff', 'new': 'c7431c00007a446683fa16909090909090909090900f8662fbffff'}}},
            {"sub": '配置变化不自动重启 · libQtCarUtils', "var": 'CU', "off": 4706215, "old": 'e8a474e3ff', "new": 'b801000000', "per_build": {'fsd-cn': {'off': 4675737, 'old': 'e842eee3ff', 'new': 'b801000000'}}},
        ],
    },
    {
        "id": 'fsd',
        "title": 'FSD 控制权 / FSD 全能力放开',
        "desc": 'VehicleUtils / DasUtils 共 12 个 FSD 相关判定恒 true（GUI + VAPI 各 12 处，共 24 处）：FSD 控制权、批准区域、FSD 应用、允许 FSD 控制、允许自动启用 FSD、驻车启动 FSD、FSD 面板启动、驻车启动偏好、FSD 目的地行为、DAS 驻车启动、DAS 全自动驾驶、DAS 全自动驾驶启用。',
        "patches": [
            {"sub": 'VehicleUtils::hasFSDControl 恒 true（FSD 控制权）', "var": 'CG', "off": 57967088, "old": '4157415641', "sym": '_ZN12VehicleUtils13hasFSDControlEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::hasFSDControl 恒 true（FSD 控制权）', "var": 'CV', "off": 7333648, "old": '4157415641', "sym": '_ZN12VehicleUtils13hasFSDControlEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::isCarLocalizedToFsdApprovedRegion 恒 true（FSD 批准区域）', "var": 'CG', "off": 57953872, "old": '4155415455', "sym": '_ZN12VehicleUtils33isCarLocalizedToFsdApprovedRegionEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::isCarLocalizedToFsdApprovedRegion 恒 true（FSD 批准区域）', "var": 'CV', "off": 7320432, "old": '4155415455', "sym": '_ZN12VehicleUtils33isCarLocalizedToFsdApprovedRegionEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::hasFsdApp 恒 true（FSD 应用）', "var": 'CG', "off": 57843056, "old": '4154555348', "sym": '_ZN12VehicleUtils9hasFsdAppEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::hasFsdApp 恒 true（FSD 应用）', "var": 'CV', "off": 7209616, "old": '4154555348', "sym": '_ZN12VehicleUtils9hasFsdAppEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::allowFSDControl 恒 true（允许 FSD 控制）', "var": 'CG', "off": 57976288, "old": '488d6424f8', "sym": '_ZN12VehicleUtils15allowFSDControlEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::allowFSDControl 恒 true（允许 FSD 控制）', "var": 'CV', "off": 7342848, "old": '488d6424f8', "sym": '_ZN12VehicleUtils15allowFSDControlEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::allowAutoEnableFsd 恒 true（允许自动启用 FSD）', "var": 'CG', "off": 57845872, "old": '4154555348', "sym": '_ZN12VehicleUtils18allowAutoEnableFsdEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::allowAutoEnableFsd 恒 true（允许自动启用 FSD）', "var": 'CV', "off": 7212432, "old": '4154555348', "sym": '_ZN12VehicleUtils18allowAutoEnableFsdEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::hasStartFsdFromPark 恒 true（驻车启动 FSD）', "var": 'CG', "off": 57975216, "old": '4154555348', "sym": '_ZN12VehicleUtils19hasStartFsdFromParkEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::hasStartFsdFromPark 恒 true（驻车启动 FSD）', "var": 'CV', "off": 7341776, "old": '4154555348', "sym": '_ZN12VehicleUtils19hasStartFsdFromParkEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::startFsdFromFsdPanelEnabled 恒 true（FSD 面板启动）', "var": 'CG', "off": 57975632, "old": '4154555348', "sym": '_ZN12VehicleUtils27startFsdFromFsdPanelEnabledEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::startFsdFromFsdPanelEnabled 恒 true（FSD 面板启动）', "var": 'CV', "off": 7342192, "old": '4154555348', "sym": '_ZN12VehicleUtils27startFsdFromFsdPanelEnabledEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::enableStartFsdFromParkPreference 恒 true（驻车启动偏好）', "var": 'CG', "off": 57975472, "old": '415653488d', "sym": '_ZN12VehicleUtils32enableStartFsdFromParkPreferenceEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::enableStartFsdFromParkPreference 恒 true（驻车启动偏好）', "var": 'CV', "off": 7342032, "old": '415653488d', "sym": '_ZN12VehicleUtils32enableStartFsdFromParkPreferenceEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::hasFsdDestinationBehavior 恒 true（FSD 目的地行为）', "var": 'CG', "off": 57975792, "old": '4155415455', "sym": '_ZN12VehicleUtils25hasFsdDestinationBehaviorEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::hasFsdDestinationBehavior 恒 true（FSD 目的地行为）', "var": 'CV', "off": 7342352, "old": '4155415455', "sym": '_ZN12VehicleUtils25hasFsdDestinationBehaviorEv', "new": 'b001c39090'},
            {"sub": 'DasUtils::startFsdFromParkEnabled 恒 true（DAS 驻车启动）', "var": 'CG', "off": 43965952, "old": '4155415455', "sym": '_ZN8DasUtils23startFsdFromParkEnabledEv', "new": 'b001c39090'},
            {"sub": 'DasUtils::startFsdFromParkEnabled 恒 true（DAS 驻车启动）', "var": 'CV', "off": 7567472, "old": '4155415455', "sym": '_ZN8DasUtils23startFsdFromParkEnabledEv', "new": 'b001c39090'},
            {"sub": 'DasUtils::hasFullSelfDriving 恒 true（DAS 全自动驾驶）', "var": 'CG', "off": 43964704, "old": '5553488d64', "sym": '_ZN8DasUtils18hasFullSelfDrivingEv', "new": 'b001c39090'},
            {"sub": 'DasUtils::hasFullSelfDriving 恒 true（DAS 全自动驾驶）', "var": 'CV', "off": 7566224, "old": '5553488d64', "sym": '_ZN8DasUtils18hasFullSelfDrivingEv', "new": 'b001c39090'},
            {"sub": 'DasUtils::fullSelfDrivingEnabled 恒 true（DAS 全自动驾驶启用）', "var": 'CG', "off": 43964832, "old": '5553488d64', "sym": '_ZN8DasUtils22fullSelfDrivingEnabledEv', "new": 'b001c39090'},
            {"sub": 'DasUtils::fullSelfDrivingEnabled 恒 true（DAS 全自动驾驶启用）', "var": 'CV', "off": 7566352, "old": '5553488d64', "sym": '_ZN8DasUtils22fullSelfDrivingEnabledEv', "new": 'b001c39090'},
        ],
    },
    {
        "id": 'extras',
        "title": '本车额外可用功能（符号定位）',
        "desc": '按 .dynsym 符号重定位（原版与 fsd-cn 双构建通用）：副驾出风关闭 / 牵引力控制滑块 / 智能换挡 / TLSSC 红绿灯 5 项 / 屏蔽 OTA 更新门控。',
        "patches": [
            {"sub": 'VehicleUtils::supportsVentShutoff 恒 true（副驾出风关闭）', "var": 'CG', "off": 57918048, "old": 'e9bba098fe', "sym": '_ZN12VehicleUtils19supportsVentShutoffEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::supportsVentShutoff 恒 true（副驾出风关闭）', "var": 'CV', "off": 7284608, "old": 'e90b22e8ff', "sym": '_ZN12VehicleUtils19supportsVentShutoffEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::hasTractionControlSlider 恒 true（牵引力控制滑块恒显示）', "var": 'CG', "off": 57924880, "old": '488d6424f8', "sym": '_ZN12VehicleUtils24hasTractionControlSliderEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::hasTractionControlSlider 恒 true（牵引力控制滑块恒显示）', "var": 'CV', "off": 7291440, "old": '488d6424f8', "sym": '_ZN12VehicleUtils24hasTractionControlSliderEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::isSmartShiftEnabled 恒 true（智能换挡）', "var": 'CG', "off": 57904864, "old": '4154555348', "sym": '_ZN12VehicleUtils19isSmartShiftEnabledEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::isSmartShiftEnabled 恒 true（智能换挡）', "var": 'CV', "off": 7271424, "old": '4154555348', "sym": '_ZN12VehicleUtils19isSmartShiftEnabledEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::hasFSDStopsControl 恒 true（TLSSC 红绿灯/停止标志控制）', "var": 'CG', "off": 57970000, "old": '5553488d64', "sym": '_ZN12VehicleUtils18hasFSDStopsControlEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::hasFSDStopsControl 恒 true（TLSSC 红绿灯/停止标志控制）', "var": 'CV', "off": 7336560, "old": '5553488d64', "sym": '_ZN12VehicleUtils18hasFSDStopsControlEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::hasFSDFollowCipvOnGreen 恒 true（TLSSC 绿灯跟随）', "var": 'CG', "off": 57970160, "old": '4154555348', "sym": '_ZN12VehicleUtils23hasFSDFollowCipvOnGreenEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::hasFSDFollowCipvOnGreen 恒 true（TLSSC 绿灯跟随）', "var": 'CV', "off": 7336720, "old": '4154555348', "sym": '_ZN12VehicleUtils23hasFSDFollowCipvOnGreenEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::isFSDStopsControlAllowed 恒 true（TLSSC 允许）', "var": 'CG', "off": 57970336, "old": '488d6424f8', "sym": '_ZN12VehicleUtils24isFSDStopsControlAllowedEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::isFSDStopsControlAllowed 恒 true（TLSSC 允许）', "var": 'CV', "off": 7336896, "old": '488d6424f8', "sym": '_ZN12VehicleUtils24isFSDStopsControlAllowedEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::hasFSDStopsMaps 恒 true（TLSSC 地图）', "var": 'CG', "off": 57851136, "old": '5553488d64', "sym": '_ZN12VehicleUtils15hasFSDStopsMapsEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::hasFSDStopsMaps 恒 true（TLSSC 地图）', "var": 'CV', "off": 7217696, "old": '5553488d64', "sym": '_ZN12VehicleUtils15hasFSDStopsMapsEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::isStopsLocationApproved 恒 true（TLSSC 地点批准）', "var": 'CG', "off": 57940704, "old": '488d6424f8', "sym": '_ZN12VehicleUtils23isStopsLocationApprovedEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::isStopsLocationApproved 恒 true（TLSSC 地点批准）', "var": 'CV', "off": 7307264, "old": '488d6424f8', "sym": '_ZN12VehicleUtils23isStopsLocationApprovedEv', "new": 'b001c39090'},
            {"sub": 'SoftwareInstallPopup::canUpdate 恒 0（OTA 更新门控 canUpdate 恒 0）', "var": 'CG', "off": 37540960, "old": '41564155', "sym": '_ZN20SoftwareInstallPopup9canUpdateEv', "new": '31c0c390'},
        ],
    },
    {
        "id": 'media',
        "title": '剧场核心 + OTA 图标隐藏（符号定位）',
        "desc": '按 .dynsym 符号定位（双构建通用）：剧场可点 / 全挡位播放 / 挡内全屏 3 个判定恒 true；软件更新状态栏/图标更新 3 个 UI 方法置空。',
        "patches": [
            {"sub": 'TheaterManager::theaterAllowed 恒 true（剧场应用可点）', "var": 'CG', "off": 44200640, "old": '5389f3e858', "sym": '_ZN14TheaterManager14theaterAllowedEi', "new": 'b001c39090'},
            {"sub": 'VideoManager::allowVideoPlaybackInAllGears 恒 true（全挡位播放视频）', "var": 'CG', "off": 49444928, "old": '415653488d', "sym": '_ZN12VideoManager28allowVideoPlaybackInAllGearsEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::fullscreenAppsInGearAllowed 恒 true（挡内剧场全屏）', "var": 'CG', "off": 57838912, "old": '415653488d', "sym": '_ZN12VehicleUtils27fullscreenAppsInGearAllowedEv', "new": 'b001c39090'},
            {"sub": 'ScheduleStatusBarItem::updateAvailableChanged 置空（隐藏更新提示）', "var": 'CG', "off": 38158704, "old": '41574156', "sym": '_ZN21ScheduleStatusBarItem22updateAvailableChangedEv', "new": 'c3909090'},
            {"sub": 'SoftwareUpdateStatusItem::updateIcon 置空（隐藏更新图标）', "var": 'CG', "off": 50403312, "old": '55534889', "sym": '_ZN24SoftwareUpdateStatusItem10updateIconEv', "new": 'c3909090'},
            {"sub": 'SoftwareUpdateManager::gearChanged 置空（挡位切换不再更新更新图标）', "var": 'CG', "off": 41744304, "old": '41554154', "sym": '_ZN21SoftwareUpdateManager11gearChangedEv', "new": 'c3909090'},
        ],
    },
    {
        "id": 'fullscreen',
        "title": '全屏 UI（扩展可视化，无需车辆模型 App）',
        "desc": '静态放开 libQtCarGUI 的 supportsExtendedAutopilotViz（入口恒 true）与 allowExtendedAutopilotVizForCurrentShiftState（仅改函数内缓存配置判定为恒 1，完整保留倒车/挡位自动收回逻辑）；无需常驻 apviz-modelsd，QtCar 重启不掉全屏，启用/恢复后自动展开。',
        "patches": [
            {"sub": 'VehicleUtils::supportsExtendedAutopilotViz 恒 true（全局支持全屏可视化）', "var": 'CG', "off": 57976368, "old": '5553488d64', "sym": '_ZN12VehicleUtils28supportsExtendedAutopilotVizEv', "new": 'b001c39090'},
            {"sub": 'VehicleUtils::allowExtendedAutopilotVizForCurrentShiftState 缓存配置恒 1（保留挡位/倒车判定）', "var": 'CG', "off": 57976813, "old": '803d155b5a0100744a0fb6051b5b5a01', "sym": '_ZN12VehicleUtils45allowExtendedAutopilotVizForCurrentShiftStateEv', "body_pattern": 'cached_bool_true', "new": 'b8010000009090909090909090909090'},
        ],
    },
]

BY_ID = {g["id"]: g for g in GROUPS}
