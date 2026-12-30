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
