# BtRpaFix

一个轻量级 **Lilu 内核插件**（版本 `0.2.0`），用于解决非 Apple 原生蓝牙控制器（如 MediaTek MT7925 等）在 macOS 上因 **BLE 随机隐私地址（RPA）过滤接收表匹配失败** 以及 **PHY 就绪状态等待超时** 导致的 Apple Watch 建连失败问题。

> **免修改系统文件 / 无需关闭 SIP**：通过 Lilu hook `_cs_validate_page` 在内核页校验阶段对 `/usr/sbin/bluetoothd` 进行动态特征码扫描与运行时内存补丁，不触碰系统磁盘快照。

---

## 一、工作原理与能力边界

### 1. 本插件修复的问题（仅 `BtRpaFix.kext`）

Apple Watch 与 Mac 交互时会持续轮换 **BLE 随机隐私地址（Resolvable Private Address, RPA）**，但 macOS 的 `bluetoothd` 默认假设 Broadcom 芯片可在硬件层完成 RPA 解析，导致非原生芯片卡在两处：

| 补丁项 | 对应位置 | 解决的问题 |
| :--- | :--- | :--- |
| **`h1` (`hook1_save_rpa`)** | RPA 解析后写回点 | 记录对端 `身份地址 ↔ 最新实时 RPA` 映射关系到进程尾洞表 |
| **`h2` (`hook2_add_fal`)** | `LE_Add_Device_To_Filter_Accept_List (0x2011)` | 往蓝牙控制器写过滤接收表时，自动替换为对端最新 **实时 RPA**，让非原生芯片直接命中连接 |
| **`h3` (`hook3_rem_fal`)** | `LE_Remove_Device_From_Filter_Accept_List (0x2012)` | 删除过滤表项时，使用此前写入控制器的对应 `active_rpa` |
| **`h4` (`hook4_clr_fal`)** | `LE_Clear_Filter_Accept_List (0x2010)` | 清空控制器过滤表时同步清除活跃标记 |
| **`cave`** | `__TEXT` 段尾零洞 | 动态解析 Mach-O `__TEXT` / `__DATA` 段尾可用零洞，在运行时重定位 x86_64 跳板代码 |
| **`phy` (`phy_wait_bypass`)** | `LE_READY_WAIT_FOR_PHY` 状态分支 | 绕过等待 Broadcom 私有 PHY 状态返回的死等卡顿，使 `sharingd` 立即收到 BLE 就绪事件 |

自 **`0.2.0`** 起，插件完全使用 **动态 Mach-O 解析 + 带掩码字节特征码扫描 + 运行时 RIP 重定位**（已在 macOS Tahoe `26.6.2 (25G83)` 与 `26.7.3 (25G342)` 两份不同的 `/usr/sbin/bluetoothd` 上交叉验证通过，若版本不匹配特征码则自动跳过，不会盲目写入）。

### 2. 与 Wi-Fi 驱动的分工

- **单独安装 `BtRpaFix.kext`**：
  - 修复 BLE 建连与密钥交换，可直接启用 **密码应用、`sudo`、系统设置等场景的 Apple Watch 手动双击确认**。
- **配合支持 AWDL + Ranging（测距）的 Wi-Fi 驱动（例如 `WTLWireless.kext`）**：
  - 在 BLE 建连基础上打通 AWDL + `RANGING_*` 测距接口，从而同时支持 **锁屏 Apple Watch 自动解锁**。

---

## 二、安全性说明（请务必阅读）

### 1. 哪些核心安全机制与原生 Mac 完全一致？

- **端到端加密鉴权 100% 完整保留**：Mac 与 Apple Watch 仍严格走苹果完整的 iCloud 配对密钥体系、BLE 加密信道和 `AuthToken` 握手。没有**本人佩戴在手腕上且处于已解锁状态的 Apple Watch**，无法解锁 Mac，也无法完成任何授权。
- **离腕锁定与双击确认不受影响**：Watch 离腕即锁；涉及钥匙串密码读取、`sudo`、系统敏感设置的授权仍严格要求在手表侧手动双击按钮确认。
- **零外联、零持久化写入**：`BtRpaFix.kext` 仅在内存中为 `/usr/sbin/bluetoothd` 维护 BLE 广播地址映射与 PHY 状态转发，不访问钥匙串、不记录密码、没有任何网络通信。

### 2. 锁屏自动解锁的距离判定机制与风险边界（RSSI 测距 vs 硬件 FTM）

当配合基于信号强度的 Wi-Fi Ranging 实现（如 `WTLWireless.kext`）使用**锁屏自动解锁**时，请注意其与苹果原生 Broadcom 网卡的差异：

- **真 Mac（Broadcom 原生网卡）**：使用硬件 **802.11mc FTM（Fine Timing Measurement，纳秒级光速飞行时间 ToF）** 测量物理距离，可防止有人携带无线电中继器从远处放大手表信号实施中继攻击。
- **黑苹果 / 非原生网卡（如 MT7925）**：macOS 下不具备苹果私有 FTM 固件测距通道，只能依靠**真实 AWDL 空口帧时效（仅认可最近 5 秒内收到的真实 Wi-Fi 帧）+ 真实硬件测得的 RSSI 信号强度门槛（例如默认 `-60 dBm`）**来判定手表是否在桌前近距离范围内。
- **安全边界提示**：
  - 日常居家、办公室、咖啡厅等常见环境下，信号衰减与 5 秒时效校验已经能够有效过滤远距离设备；
  - **但基于 RSSI（信号强度）的近场判定在原理上无法防御专业级高功率射频中继放大攻击（RF Relay Attack）**。

### 3. 给注重安全性用户的加固建议

如果你在公共高敏环境使用，或希望进一步收紧锁屏解锁边界，可通过 `boot-args` 调整或降级模式（以 `WTLWireless.kext` 为例）：

- **收紧解锁距离半径**：添加 `mtkrangingrssi=-55` 或 `mtkrangingrssi=-50`（仅当手表紧靠电脑时测得 ≥ -55 / -50 dBm 才放行锁屏解锁）。
- **关闭锁屏自动解锁、只保留手动双击确认**：添加 `mtkranging=0`，彻底关闭基于 RSSI 的锁屏测距放行，仅由 `BtRpaFix.kext` 维持 BLE 通道，此时只有你在手表上**亲手双击侧边按钮**才会完成密码应用/系统授权。

---

## 三、安装、验证与应急开关

### 1. 安装与加载顺序

1. 将 `BtRpaFix.kext` 放入 `EFI/OC/Kexts/` 并在 OpenCore `config.plist -> Kernel -> Add` 中启用。
2. 确保加载顺序在 **`Lilu.kext` 之后**。

### 2. 验证是否生效

重启后在终端运行：

```bash
sysctl debug.btrpafix
```

正常命中输出示例（每项为 `1` 或 `>=1` 表示已成功定位并挂载）：

```text
debug.btrpafix: v=0.2.0 rt=1 lay=1 h1=1 h2=1 h3=1 h4=1 cave=1 phy=1
```

### 3. 启动参数开关（`boot-args`）

- `-btrpafixoff`：完全禁用 `BtRpaFix` 所有运行时补丁（可用于排查蓝牙兼容性或系统升级应急回退）。
- `-btrpafixdbg`：开启调试日志（打印运行时动态解析出的 Mach-O 尾洞及地址信息）。

---

## 四、本地编译（供开发者）

依赖 Xcode / Command Line Tools（不需要完整 Xcode 工程）：

```bash
./build.sh
```

编译脚本会先调用 `gen_trampoline.py` 汇编 `trampoline.S` 生成位置无关跳板模板与重定位表 `trampoline_blob.h`，随后输出 `out/BtRpaFix.kext`。

---

## 五、开源协议

本项目采用 **[Apache License 2.0](LICENSE)** 开源发布。

- 本仓库全部源码为独立编写，不包含或链接任何 GPL 代码。
- 运行时依赖 [Lilu](https://github.com/acidanthera/Lilu)（BSD-3-Clause）与 macOS 系统 KPI；使用或再分发二进制时请遵守相应协议条款。

---

## English Summary

**BtRpaFix** (`0.2.0`) is a lightweight **Lilu kernel plugin** that resolves Apple Watch BLE **Resolvable Private Address (RPA)** Filter Accept List mismatches and Broadcom-specific `LE_READY_WAIT_FOR_PHY` stalls in `/usr/sbin/bluetoothd` on non-Apple Bluetooth controllers (such as MediaTek MT7925) on macOS.

- **How it works**: Hooks `_cs_validate_page` via Lilu at page-validation time without modifying system files or disabling SIP. Dynamically parses the `bluetoothd` Mach-O `__TEXT` / `__DATA` tail zero caves, scans 5 masked x86_64 signatures (`h1`–`h4`, `phy`), and relocates the position-independent trampolines at runtime (tested across macOS Tahoe `26.6.2 (25G83)` and `26.7.3 (25G342)`).
- **Requirements**: Load after `Lilu.kext` (`>= 1.2.0`).
  - Standalone `BtRpaFix.kext`: fixes BLE connection & key exchange, enabling **Apple Watch double-click approvals** (Passwords, `sudo`, System Settings).
  - Paired with an AWDL + Ranging Wi-Fi driver (e.g. `WTLWireless.kext`): additionally enables **Auto Unlock on lock screen**.
- **Security Note (RSSI vs. FTM)**: Real Apple Broadcom cards use hardware **802.11mc FTM** (Time-of-Flight) for proximity verification, whereas Hackintosh Wi-Fi implementations rely on AWDL frame freshness and hardware **RSSI thresholds** (e.g. `-60 dBm`). RSSI cannot defend against dedicated RF relay amplification attacks in principle; harden via Wi-Fi driver boot-args if needed (e.g. tighter RSSI threshold or disabling lock-screen ranging). End-to-end iCloud/BLE AuthToken crypto and wrist-detection remain intact.
- **Verification**:
  ```bash
  sysctl debug.btrpafix
  # Expected: debug.btrpafix: v=0.2.0 rt=1 lay=1 h1=1 h2=1 h3=1 h4=1 cave=1 phy=1
  ```
- **Boot-args**: `-btrpafixoff` (disable all runtime patches), `-btrpafixdbg` (verbose kernel log).
- **License**: [Apache License 2.0](LICENSE).
