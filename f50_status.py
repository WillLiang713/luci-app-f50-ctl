#!/usr/bin/env python3
"""Read signal, traffic, temperature/battery, and online devices from ZTE F50 (B16).

Zero third-party dependencies (Python 3 stdlib only).
Verified against firmware:
  wa_inner_version: F50_FLYMODEM_ZYV1.0.0B16
  cr_version:       MU300_ZYV1.0.0B16

Auth scheme (read from js/config/config.js, js/util.js, js/service.js):
  - WEB_ATTR_IF_SUPPORT_SHA256 = 2
  - ACCESSIBLE_ID_SUPPORT      = true
  - SHA256 hex output          = UPPERCASE (d = 1)
  - LOGIN password             = SHA256_UPPER(SHA256_UPPER(password) + LD)
  - AD (for LOGOUT/other POST) = SHA256_UPPER(SHA256_UPPER(wa_inner_version + cr_version) + RD)

Password source (never pass on CLI):
  1. Environment variable F50_PASSWORD
  2. Interactive getpass prompt
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

SIGNAL_FIELDS = [
    "network_type",
    "network_provider",
    "Operator",
    "signalbar",
    "Z5g_rsrp",
    "Z5g_SINR",
    "Z5g_snr",
    "Z5g_CELL_ID",
    "Z5g_dlEarfcn",
    "nr5g_action_band",
    "nr5g_action_channel",
    "nr5g_cell_id",
    "nr5g_pci",
    "lte_rsrp",
    "lte_rsrq",
    "rssi",
    "rscp",
    "wan_lte_ca",
    "wan_active_band",
    "net_select",
    "wan_apn",
    "ppp_status",
    "wan_ipaddr",
    "ipv6_wan_ipaddr",
]

NET_SELECT_LABELS = {
    "WL_AND_5G": "5G/4G/3G 自动",
    "LTE_AND_5G": "5G NSA",
    "Only_5G": "5G SA",
    "WCDMA_AND_LTE": "4G/3G",
    "Only_LTE": "4G Only",
    "Only_WCDMA": "3G Only",
}

TRAFFIC_FIELDS = [
    "realtime_tx_bytes",
    "realtime_rx_bytes",
    "realtime_time",
    "realtime_tx_thrpt",
    "realtime_rx_thrpt",
    "monthly_tx_bytes",
    "monthly_rx_bytes",
    "monthly_time",
    "date_month",
    "data_volume_limit_switch",
    "data_volume_limit_size",
    "data_volume_limit_unit",
    "data_volume_alert_percent",
]

HARDWARE_FIELDS = [
    "wifi_chip_temp",
    "pm_sensor_mdm",
    "pm_modem_5g",
    "pm_sensor_pa1",
    "therm_pa_level",
    "therm_tj_level",
    "battery_value",
    "battery_vol_percent",
    "battery_pers",
    "battery_charging",
    "battery_temp",
    "wifi_access_sta_num",
    "wifi_chip1_ssid1_access_sta_num",
    "wifi_chip2_ssid1_access_sta_num",
]


def sha256_upper(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest().upper()


def fmt_bytes(value: Any) -> str:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return "-"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(num) < 1024 or unit == "TB":
            return f"{num:.2f} {unit}"
        num /= 1024.0
    return f"{num:.2f} TB"


def fmt_rate(bytes_per_sec: Any) -> str:
    """B16 thrpt fields are Bytes/s; Web UI multiplies by 8 for bps."""
    try:
        bps = float(bytes_per_sec) * 8.0
    except (TypeError, ValueError):
        return "-"
    for unit in ("bps", "Kbps", "Mbps", "Gbps"):
        if abs(bps) < 1024 or unit == "Gbps":
            return f"{bps:.2f} {unit}"
        bps /= 1024.0
    return f"{bps:.2f} Gbps"


def fmt_duration(seconds: Any) -> str:
    try:
        total = int(float(seconds))
    except (TypeError, ValueError):
        return "-"
    h, rem = divmod(max(0, total), 3600)
    m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def fmt_limit(size_raw: Any, unit: Any) -> tuple[float | None, str]:
    """Parse B16 data_volume_limit_size like '140_1024' (140 GB in MB units)."""
    raw = str(size_raw or "").strip()
    if not raw or str(unit or "") != "data":
        return None, "-"
    if "_" in raw:
        num_s, mult_s = raw.split("_", 1)
        try:
            total_bytes = float(num_s) * float(mult_s) * 1024.0 * 1024.0
            return total_bytes, fmt_bytes(total_bytes)
        except ValueError:
            return None, raw
    try:
        total_bytes = float(raw) * 1024.0 * 1024.0
        return total_bytes, fmt_bytes(total_bytes)
    except ValueError:
        return None, raw


def safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


class ZteF50Client:
    def __init__(self, base_url: str, timeout: float = 8.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.referer = f"{self.base_url}/index.html"
        self.timeout = timeout
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookies)
        )
        self.rd0 = ""
        self.rd1 = ""
        self.logged_in = False
        self._last_post_stage = ""

    def get_cmd(self, cmd: str | list[str]) -> dict[str, Any]:
        params: dict[str, str] = {"isTest": "false"}
        if isinstance(cmd, list):
            params["cmd"] = ",".join(cmd)
            params["multi_data"] = "1"
        else:
            params["cmd"] = cmd
        url = f"{self.base_url}/goform/goform_get_cmd_process?{urllib.parse.urlencode(params)}"
        req = urllib.request.Request(url, headers={"Referer": self.referer})
        with self.opener.open(req, timeout=self.timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        return json.loads(raw) if raw.strip() else {}

    def _compute_ad(self) -> str:
        if not self.rd0 and not self.rd1:
            info = self.get_cmd(["cr_version", "wa_inner_version"])
            self.rd0 = str(info.get("wa_inner_version", ""))
            self.rd1 = str(info.get("cr_version", ""))
        rd_resp = self.get_cmd("RD")
        rd = str(rd_resp.get("RD", ""))
        step1 = sha256_upper(self.rd0 + self.rd1)
        return sha256_upper(step1 + rd)

    def post_cmd(self, data: dict[str, str], with_ad: bool = True) -> dict[str, Any]:
        payload = {"isTest": "false", **data}
        if with_ad:
            self._last_post_stage = "ad"
            payload["AD"] = self._compute_ad()
        self._last_post_stage = "send"
        body = urllib.parse.urlencode(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/goform/goform_set_cmd_process",
            data=body,
            method="POST",
            headers={
                "Referer": self.referer,
                "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
            },
        )
        with self.opener.open(req, timeout=self.timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        return json.loads(raw) if raw.strip() else {}

    def precheck(self) -> dict[str, Any]:
        info = self.get_cmd(
            [
                "Language",
                "cr_version",
                "wa_inner_version",
                "loginfo",
                "psw_fail_num_str",
                "login_lock_time",
            ]
        )
        self.rd0 = str(info.get("wa_inner_version", ""))
        self.rd1 = str(info.get("cr_version", ""))
        self.logged_in = info.get("loginfo") == "ok"
        return info

    def login(self, password: str) -> None:
        info = self.precheck()
        if info.get("loginfo") == "ok":
            self.logged_in = True
            return

        remain = safe_int(info.get("psw_fail_num_str"), default=5)
        lock_sec = safe_int(info.get("login_lock_time"), default=0)
        if lock_sec > 0 or remain <= 0:
            raise RuntimeError(
                f"账号已锁定，剩余解锁时间约 {lock_sec} 秒（psw_fail_num_str={remain}），已放弃登录。"
            )

        ld = str(self.get_cmd("LD").get("LD", ""))
        if not ld:
            raise RuntimeError("未能获取到登录挑战值 LD。")

        encoded = sha256_upper(sha256_upper(password) + ld)
        resp = self.post_cmd({"goformId": "LOGIN", "password": encoded}, with_ad=False)
        result = str(resp.get("result", ""))

        if result in ("0", "4"):
            self.logged_in = True
            return
        if result == "5":
            raise RuntimeError("当前设备屏幕端（LCD）已处于登录状态（result=5）。")

        reason_map = {
            "1": "登录失败（Login Fail）",
            "2": "已有其他用户登录（duplicateUser）",
            "3": "密码错误（badPassword）",
        }
        reason = reason_map.get(result, f"未知返回码 result={result!r}")
        after = self.get_cmd(["psw_fail_num_str", "login_lock_time"])
        left = after.get("psw_fail_num_str", "?")
        lock = after.get("login_lock_time", "0")
        raise RuntimeError(f"{reason}，剩余尝试次数: {left}，锁定秒数: {lock}")

    def logout(self) -> bool:
        if not self.logged_in:
            return True
        resp = self.post_cmd({"goformId": "LOGOUT"}, with_ad=True)
        ok = resp.get("result") == "success"
        if ok:
            self.logged_in = False
        return ok

    def disconnect_network(self) -> dict[str, Any]:
        return self.post_cmd({"goformId": "DISCONNECT_NETWORK"}, with_ad=True)

    def connect_network(self) -> dict[str, Any]:
        return self.post_cmd({"goformId": "CONNECT_NETWORK"}, with_ad=True)

    def reboot_device(self) -> dict[str, Any]:
        self._last_post_stage = ""
        try:
            resp = self.post_cmd({"goformId": "REBOOT_DEVICE"}, with_ad=True)
            return {
                "sent": True,
                "disconnected": False,
                "response": resp,
                "message": "重启指令已发送。",
            }
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"发送重启指令失败（HTTP {exc.code}: {exc.reason}）。") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if self._last_post_stage == "ad":
                raise RuntimeError(f"未能获取重启鉴权参数（尚未发送重启指令）: {exc}") from exc
            return {
                "sent": True,
                "disconnected": True,
                "error": str(exc),
                "message": "重启指令已发送，连接可能因设备重启而断开。",
            }

    def fetch_snapshot(self) -> dict[str, Any]:
        signal = self.get_cmd(SIGNAL_FIELDS)
        traffic = self.get_cmd(TRAFFIC_FIELDS)
        hardware = self.get_cmd(HARDWARE_FIELDS)
        wifi_stations = self.get_cmd("station_list").get("station_list") or []
        lan_stations = self.get_cmd("lan_station_list").get("lan_station_list") or []
        return {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "version": {"wa_inner_version": self.rd0, "cr_version": self.rd1},
            "signal": signal,
            "traffic": traffic,
            "hardware": hardware,
            "wifi_stations": wifi_stations,
            "lan_stations": lan_stations,
        }


def print_snapshot(snap: dict[str, Any]) -> None:
    sig = snap["signal"]
    trf = snap["traffic"]
    hw = snap["hardware"]

    print(f"=== ZTE F50 状态 [{snap['timestamp']}] ===")
    print(f"固件: {snap['version']['wa_inner_version']} / {snap['version']['cr_version']}")
    print()
    print("[网络与信号]")
    net_type = sig.get("network_type") or "-"
    net_sel = sig.get("net_select") or ""
    net_sel_txt = (
        f"{net_sel}（{NET_SELECT_LABELS[net_sel]}）"
        if net_sel in NET_SELECT_LABELS
        else (net_sel or "-")
    )
    print(
        f"  制式/运营商: {net_type} / "
        f"{sig.get('network_provider') or sig.get('Operator') or '-'} "
        f"(CA: {sig.get('wan_lte_ca') or '-'})"
    )
    print(f"  网络模式/APN: {net_sel_txt} | APN: {sig.get('wan_apn') or '-'}")
    if net_type not in ("-", "5G"):
        print(f"  [提示] 当前未驻留在 5G（当前制式: {net_type}）")
    print(
        f"  信号格/频段: {sig.get('signalbar') or '-'} | "
        f"NR频段: {sig.get('nr5g_action_band') or '-'} "
        f"(ARFCN: {sig.get('nr5g_action_channel') or '-'}, PCI: {sig.get('nr5g_pci') or '-'})"
    )
    nr_rsrp_val = sig.get("Z5g_rsrp")
    nr_rsrp_txt = f"{nr_rsrp_val} dBm" if nr_rsrp_val not in (None, "") else "-"
    print(
        f"  5G RSRP/SINR/SNR: {nr_rsrp_txt} / "
        f"{sig.get('Z5g_SINR') or '-'} / {sig.get('Z5g_snr') or '-'}"
    )
    lte_rsrp_val = sig.get("lte_rsrp")
    lte_rsrp_txt = f"{lte_rsrp_val} dBm" if lte_rsrp_val not in (None, "") else "-"
    print(
        f"  4G RSRP/RSRQ/RSSI: {lte_rsrp_txt} / "
        f"{sig.get('lte_rsrq') or '-'} / {sig.get('rssi') or '-'}"
    )
    print(f"  拨号/IP: {sig.get('ppp_status') or '-'} | IPv4: {sig.get('wan_ipaddr') or '-'}")
    if sig.get("ipv6_wan_ipaddr"):
        print(f"  IPv6: {sig.get('ipv6_wan_ipaddr')}")
    print()
    print("[流量与速率]")
    print(
        f"  实时速率: ↓ {fmt_rate(trf.get('realtime_rx_thrpt'))} "
        f"({trf.get('realtime_rx_thrpt') or 0} B/s) | "
        f"↑ {fmt_rate(trf.get('realtime_tx_thrpt'))} "
        f"({trf.get('realtime_tx_thrpt') or 0} B/s)"
    )
    print(
        f"  本次会话: ↓ {fmt_bytes(trf.get('realtime_rx_bytes'))} | "
        f"↑ {fmt_bytes(trf.get('realtime_tx_bytes'))} | "
        f"时长 {fmt_duration(trf.get('realtime_time'))}"
    )
    monthly_rx = trf.get("monthly_rx_bytes") or 0
    monthly_tx = trf.get("monthly_tx_bytes") or 0
    monthly_total = float(monthly_rx) + float(monthly_tx)
    print(
        f"  本月流量: ↓ {fmt_bytes(monthly_rx)} | "
        f"↑ {fmt_bytes(monthly_tx)} | 合计 {fmt_bytes(monthly_total)} | "
        f"时长 {fmt_duration(trf.get('monthly_time'))}"
    )
    if str(trf.get("data_volume_limit_switch")) == "1":
        limit_bytes, limit_text = fmt_limit(
            trf.get("data_volume_limit_size"), trf.get("data_volume_limit_unit")
        )
        pct = f" ({monthly_total / limit_bytes * 100:.1f}%)" if limit_bytes else ""
        alert = trf.get("data_volume_alert_percent") or "-"
        print(f"  月流量限额: {fmt_bytes(monthly_total)} / {limit_text}{pct}（提醒阈值 {alert}%）")
    print()
    has_hw = any(
        hw.get(k) not in (None, "")
        for k in (
            "wifi_chip_temp",
            "pm_sensor_mdm",
            "pm_modem_5g",
            "pm_sensor_pa1",
            "battery_vol_percent",
            "battery_value",
        )
    )
    if has_hw:
        print("[温度与电量]")
        print(
            f"  温度: WiFi {hw.get('wifi_chip_temp') or '-'} | "
            f"MDM {hw.get('pm_sensor_mdm') or '-'} | "
            f"5G {hw.get('pm_modem_5g') or '-'} | "
            f"PA1 {hw.get('pm_sensor_pa1') or '-'}"
        )
        print(
            f"  电量: {hw.get('battery_vol_percent') or hw.get('battery_value') or '-'}% "
            f"(充电状态: {hw.get('battery_charging') or '-'}, 温度: {hw.get('battery_temp') or '-'})"
        )
        print()
    wifi_devs = snap["wifi_stations"]
    lan_devs = snap["lan_stations"]
    print(f"[在线设备] Wi-Fi: {len(wifi_devs)} | 有线/USB: {len(lan_devs)}")
    for dev in wifi_devs:
        print(
            f"  [WiFi-{dev.get('ssid_index', '?')}] "
            f"{dev.get('hostname') or 'unknown':<20} "
            f"{dev.get('ip_addr', '-'):<15} {dev.get('mac_addr', '-')}"
        )
    for dev in lan_devs:
        print(
            f"  [LAN/USB] "
            f"{dev.get('hostname') or 'unknown':<20} "
            f"{dev.get('ip_addr', '-'):<15} {dev.get('mac_addr', '-')}"
        )


def confirm_action(prompt: str, assume_yes: bool) -> bool:
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        print("错误: 非交互模式下执行该操作必须显式传入 --yes，已拒绝执行。", file=sys.stderr)
        return False
    try:
        answer = input(f"{prompt} [y/N]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        print("已取消操作。", file=sys.stderr)
        return False
    if answer in ("y", "yes"):
        return True
    print("已取消操作。", file=sys.stderr)
    return False


def format_dry_run_steps(action: str, host: str, delay: float) -> list[str]:
    base = host.rstrip("/")
    if action == "reconnect":
        return [
            f"[dry-run] 目标: {base}（不登录、不发送任何 POST 请求、不改动设备状态）",
            "  1. POST goformId=DISCONNECT_NETWORK (with AD)",
            f"  2. 等待 {delay:g} 秒",
            "  3. POST goformId=CONNECT_NETWORK (with AD)",
            "  4. finally 中安全调用 POST goformId=LOGOUT (with AD)",
        ]
    return [
        f"[dry-run] 目标: {base}（不登录、不发送任何 POST 请求、不改动设备状态）",
        "  1. POST goformId=REBOOT_DEVICE (with AD)",
        "  2. 若连接因重启立即超时/断开，优雅提示已发送",
        "  3. 指令发出后不强制执行 LOGOUT",
    ]


def execute_reconnect(client: ZteF50Client, delay: float, as_json: bool = False) -> int:
    disc_resp = client.disconnect_network()
    if delay > 0:
        time.sleep(delay)
    conn_resp = client.connect_network()
    if as_json:
        print(
            json.dumps(
                {
                    "action": "reconnect",
                    "disconnect": disc_resp,
                    "delay_seconds": delay,
                    "connect": conn_resp,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(f"断开网络 (DISCONNECT_NETWORK): {disc_resp.get('result', disc_resp)}")
        print(f"已等待 {delay:g} 秒")
        print(f"重新连接 (CONNECT_NETWORK): {conn_resp.get('result', conn_resp)}")
    return 0


def execute_reboot(client: ZteF50Client, as_json: bool = False) -> int:
    res = client.reboot_device()
    if as_json:
        print(json.dumps({"action": "reboot", **res}, ensure_ascii=False, indent=2))
    else:
        msg = res.get("message", "重启指令已发送。")
        if res.get("disconnected"):
            print(msg)
        else:
            resp = res.get("response") or {}
            result_val = resp.get("result", resp) if isinstance(resp, dict) else resp
            print(f"{msg} 响应: {result_val}")
    resp = res.get("response")
    if isinstance(resp, dict) and str(resp.get("result", "")).lower() in ("failure", "error"):
        return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="读取中兴 F50 (B16) 信号、流量与在线设备状态")
    parser.add_argument(
        "--host",
        default=os.environ.get("F50_HOST", "http://192.168.0.1"),
        help="路由器管理地址（默认 http://192.168.0.1）",
    )
    parser.add_argument("--json", action="store_true", help="输出原始 JSON")
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument("--watch", type=float, default=0.0, help="每隔 N 秒刷新一次")
    mode_group.add_argument(
        "--reconnect",
        action="store_true",
        help="轻量重拨蜂窝网络（DISCONNECT_NETWORK -> 等待 -> CONNECT_NETWORK）",
    )
    mode_group.add_argument(
        "--reboot",
        action="store_true",
        help="软重启 F50 整机（REBOOT_DEVICE）",
    )
    parser.add_argument(
        "--reconnect-delay",
        type=float,
        default=5.0,
        help="轻量重拨断开与重连之间的等待秒数（默认 5）",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="跳过 --reconnect / --reboot 的交互式确认提示",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="仅预览 --reconnect / --reboot 将调用的步骤与 goformId，不登录也不发请求",
    )
    parser.add_argument("--keep-login", action="store_true", help="退出时不发送 LOGOUT")
    args = parser.parse_args()

    if args.reconnect_delay < 0:
        parser.error("--reconnect-delay 不能为负数")
    if args.dry_run and not (args.reconnect or args.reboot):
        parser.error("--dry-run 仅可与 --reconnect 或 --reboot 一起使用")

    if args.dry_run:
        action = "reconnect" if args.reconnect else "reboot"
        for line in format_dry_run_steps(action, args.host, args.reconnect_delay):
            print(line)
        return 0

    if args.reconnect:
        prompt = (
            f"确认对 {args.host} 执行轻量重拨蜂窝网络"
            f"（DISCONNECT_NETWORK -> 等待 {args.reconnect_delay:g} 秒 -> CONNECT_NETWORK）？"
        )
        if not confirm_action(prompt, args.yes):
            return 1
    elif args.reboot:
        prompt = f"确认对 {args.host} 执行软重启（REBOOT_DEVICE，期间网络会中断）？"
        if not confirm_action(prompt, args.yes):
            return 1

    client = ZteF50Client(args.host)
    skip_logout = False

    try:
        info = client.precheck()
        if info.get("loginfo") != "ok":
            password = os.environ.get("F50_PASSWORD")
            if password is None:
                password = getpass.getpass("请输入 F50 管理后台密码: ")
            if not password:
                print("密码为空，已取消登录。", file=sys.stderr)
                return 1
            client.login(password)

        if args.reconnect:
            return execute_reconnect(client, args.reconnect_delay, as_json=args.json)

        if args.reboot:
            skip_logout = True
            try:
                return execute_reboot(client, as_json=args.json)
            except Exception:
                skip_logout = False
                raise

        while True:
            snap = client.fetch_snapshot()
            if args.json:
                print(json.dumps(snap, ensure_ascii=False, indent=2))
            else:
                if args.watch > 0:
                    print("\033[2J\033[H", end="")
                print_snapshot(snap)
            if args.watch <= 0:
                break
            time.sleep(args.watch)
    except KeyboardInterrupt:
        return 0
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, RuntimeError) as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 1
    finally:
        if not args.keep_login and not skip_logout and client.logged_in:
            try:
                client.logout()
            except Exception:
                pass

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
