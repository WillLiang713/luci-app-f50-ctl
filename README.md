# zte-f50

读取中兴 F50（B16 固件 `F50_FLYMODEM_ZYV1.0.0B16` / `MU300_ZYV1.0.0B16`）信号、流量与在线设备状态的小脚本（零第三方依赖，仅用 Python 3 标准库）。

## 用法

```powershell
# 交互式输入管理后台密码（推荐，不留命令历史）
python C:\Projects\zte-f50\f50_status.py

# 每 2 秒刷新一次
python C:\Projects\zte-f50\f50_status.py --watch 2

# 输出原始 JSON
python C:\Projects\zte-f50\f50_status.py --json

# 指定其他管理地址（如本机通过 SSH 转发后访问）
python C:\Projects\zte-f50\f50_status.py --host http://127.0.0.1:18080
```

也可通过环境变量 `F50_PASSWORD` 传入密码（脚本不会把密码写入任何文件，退出时默认自动带 `AD` 调用 `LOGOUT`，避免占住 Web 后台会话）。

## 轻量重拨与软重启

脚本额外封装了两个互斥的维护参数（与 `--watch` 也互斥）：

```powershell
# 预览步骤与 goformId（不登录、不发请求、不改动设备状态）
python C:\Projects\zte-f50\f50_status.py --reconnect --dry-run
python C:\Projects\zte-f50\f50_status.py --reboot --dry-run

# 轻量重拨蜂窝网络（DISCONNECT_NETWORK -> 等待 5 秒 -> CONNECT_NETWORK）
python C:\Projects\zte-f50\f50_status.py --reconnect
python C:\Projects\zte-f50\f50_status.py --reconnect --reconnect-delay 8 --yes

# 软重启 F50 整机（REBOOT_DEVICE，期间网络会中断）
python C:\Projects\zte-f50\f50_status.py --reboot
python C:\Projects\zte-f50\f50_status.py --reboot --yes
```

安全说明：

- 未传 `--yes` 时：交互式终端下会弹出中文 `[y/N]` 确认（默认否）；非交互 `stdin`（如管道/计划任务）下会直接拒绝执行并返回非零退出码。
- `--dry-run` 仅用于预览将执行的步骤与 `goformId`，不会登录也不会发送任何 POST 请求。
- `--reconnect` 结束后会在 `finally` 中安全调用 `LOGOUT`（除非传入 `--keep-login`）；`--reboot` 发出后若连接因设备重启立即超时/断开，会优雅提示已发送，且不再强制调用 `LOGOUT`。
- 脚本不暴露关机接口（`SHUTDOWN_DEVICE`），避免无人值守设备误关机失联。

## `luci-app-f50-ctl`（ImmortalWrt / OpenWrt LuCI 插件）

目录位于 `luci-app-f50-ctl/`，菜单位置：**服务 → F50 监控**（4 个页签：`状态` / `自动` / `记录` / `设置`），后端使用 OpenWrt 内置 `ucode` + `curl`，**路由器端零 Python 依赖**。

- **状态**：网络类型（`5G` / `5G SA` / `5G NSA` / `4G LTE` / `4G+ LTE-A`）、运营商、频段（如 `n78`）、信号、选网模式、网速、本次/本月在线时长、本月流量与剩余流量、联网状态、设备信息、自动重拨与下次重启；**基站与地址**（`RSRP` / `SINR` / `PCI` / 频点 / 小区 ID / `APN` / IPv4 / IPv6，通过 F50 B16 的 `network_information` 伪命令单次合并查询）；**在线设备**表；底部提供 `重拨` 与二次确认 `重启`。
- **自动**：断网 / 掉回 4G 自动重拨（检查间隔、连续异常、重拨间隔、每日上限、其他端已登录或密码错误自动暂停）、定时重启（周期、时间、用网延后；仅在 `[设定时间, 设定时间 + 15 分钟)` 窗口内触发，防止首次启用或非计划时段重启服务时误触发）。
- **记录**：自动重拨、定时重启、跳过原因与测试连接记录，支持清空。
- **设置**：设备地址、管理密码（前端本地计算大写 SHA-256，不存明文、不回显，配置权限 `0600`）、连接等待、断开等待、页面刷新，以及带防连点加载态的 `测试连接`。

### 部署依赖

- OpenWrt / ImmortalWrt 23.05+（含 25.12，已实测 Argon v2.4.7 亮/暗色主题及桌面/手机端布局）。
- 依赖：`luci-base`、`ucode`、`ucode-mod-fs`、`ucode-mod-digest`、`ucode-mod-math`、`curl`（无需安装 Python）。
- 手动拷贝 `luci-app-f50-ctl/root/*` 到 `/`、`luci-app-f50-ctl/htdocs/*` 到 `/www/` 后执行 `/etc/uci-defaults/99-luci-app-f50-ctl` 即可启用；或在 OpenWrt Buildroot 中按 `luci-app-f50-ctl/Makefile` 编译 `.ipk` / `.apk`。
- 守护进程 `/etc/init.d/f50-watchdog` 与 `rpcd` 接口共用 `/var/run/f50/f50.lock` 互斥锁，避免与网页端并发登录抢占 F50 会话。
