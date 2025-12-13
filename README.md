# Windows Defender 禁用工具

<!-- Language Switch / 语言切换 -->
**�🇳 中文 | [🇺🇸 English](README_en-US.md)**

---

## 📋 项目简介

这是一个功能强大的Windows Defender完全禁用工具，提供分阶段执行选项，能够彻底关闭Windows Defender的所有防护功能。

**v4.0 更新 - 完全支持 Windows 11 24H2/25H2！**

### 🆕 v4.0 新增功能（针对 Windows 11 25H2）

1. **TrustedInstaller 权限方法** - 使用系统最高权限执行关键操作
2. **MpCmdRun -DisableService** - 直接调用 Defender 命令行禁用服务  
3. **进程启动阻止 (IFEO)** - 使用 Image File Execution Options 阻止 Defender 进程重新启动
4. **注册表类清理** - 清除 Defender COM 组件和 WMI 日志注册
5. **自动检测系统版本** - 自动识别 Windows 11 25H2 并应用最新方法
6. **新服务支持** - 禁用 Win11 新增的 WebThreatDefense、MsSecCore 等服务

## � 文件说明

- `Disable-Windows-Defender.ps1` - 主要的PowerShell禁用脚本
- `Disable-Windows-Defender-Run.bat` - 批处理启动文件（自动获取管理员权限）
- `Enable-Windows-Defender.ps1` - PowerShell启用脚本（恢复Defender功能）
- `Enable-Windows-Defender-Run.bat` - 启用脚本的批处理启动文件
- `PsExec.exe` - 微软官方工具，用于系统级权限操作

## 🚀 使用方法

### 方法一：使用批处理文件（推荐）
直接双击运行 `Disable-Windows-Defender-Run.bat`，会自动请求管理员权限并执行脚本。

### 方法二：直接运行PowerShell脚本
以管理员身份打开PowerShell，执行：
```powershell
.\Disable-Windows-Defender.ps1
```

### 分阶段执行选项
```powershell
# 仅执行第一阶段（基础禁用）
.\Disable-Windows-Defender.ps1 -Phase1

# 仅执行第二阶段（服务和注册表）
.\Disable-Windows-Defender.ps1 -Phase2

# 仅执行第三阶段（高级设置和清理）
.\Disable-Windows-Defender.ps1 -Phase3

# 执行所有阶段
.\Disable-Windows-Defender.ps1 -All
```

## 🔄 启用/恢复 Windows Defender

### 方法一：使用批处理文件（推荐）
直接双击运行 `Enable-Windows-Defender-Run.bat`，会自动请求管理员权限并执行启用脚本。

### 方法二：直接运行PowerShell脚本
以管理员身份打开PowerShell，执行：
```powershell
.\Enable-Windows-Defender.ps1 -All
```

### 分阶段启用选项
```powershell
# 仅执行第一阶段（启用基础功能）
.\Enable-Windows-Defender.ps1 -Phase1

# 仅执行第二阶段（启用服务和注册表）
.\Enable-Windows-Defender.ps1 -Phase2

# 仅执行第三阶段（启用高级设置）
.\Enable-Windows-Defender.ps1 -Phase3

# 启用所有功能
.\Enable-Windows-Defender.ps1 -All
```

## ⚠️ 重要提醒

1. **管理员权限必需** - 脚本必须以管理员身份运行
2. **系统兼容性** - 适用于Windows 10/11系统
3. **安全风险** - 禁用Windows Defender会降低系统安全性，请确保有其他安全措施
4. **可逆操作** - 提供了完整的启用脚本来恢复所有Defender功能
5. **备份建议** - 建议在使用前创建系统还原点

## 🛠️ 系统要求

- Windows 10/11 (包括最新的 Windows 11 24H2/25H2)
- PowerShell 5.0+
- 管理员权限

## ⚡ Windows 11 25H2 特别说明

如果在 Windows 11 25H2 上禁用失败：

1. **首先手动关闭"篡改保护"**：
   - 打开 Windows 安全中心
   - 病毒和威胁防护 → 病毒和威胁防护设置
   - 关闭"篡改保护"
   
2. **重新运行脚本**

3. **如仍然失败**，可尝试进入安全模式后运行

4. **运行两次**：Windows 11 25H2 可能需要运行两次脚本才能完全禁用

## ✅ 测试状态

- **Windows 11 25H2** - ✅ 测试通过 (v4.0)
- **Windows 11 24H2** - ✅ 测试通过 (v4.0)
- **Windows 10/11 其他版本** - ✅ 兼容

## 📄 免责声明

此工具仅供学习和测试目的使用，使用者需自行承担使用风险。建议在使用前创建系统还原点。
