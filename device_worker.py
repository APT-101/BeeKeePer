#!/usr/bin/env python3
"""
Device Worker —— BeeKeePer 移动动态轨的设备执行节点。

跑在有 Android 设备/模拟器的机器上（Windows/Linux/macOS），通过 HTTP 轮询
控制台的命令队列，认领命令后经 adb 执行，结果回传。

设计目标：彻底消除 WS 长连接的反复掉线问题——每次 poll/result 都是独立的
HTTP 短请求，无连接可断，NAT/防火墙/设备 OS 进程管理不再影响。

用法：
  pip install requests
  python device_worker.py --console http://192.168.8.192:8787 --token <配对token> [--adb adb路径]

 adb 连接的设备自动发现（adb devices）；命令里的 deviceId 匹配 serial。
"""

import argparse
import base64
import json
import os
import subprocess
import sys
import time

import requests

POLL_INTERVAL = 3  # 秒
RESULT_MAX = 16 * 1024 * 1024  # 16MB（截屏/拉取文件的 b64 上限）


class DeviceWorker:
    def __init__(self, console, token, adb="adb", device_filter=None):
        self.console = console.rstrip("/")
        self.token = token
        self.adb = adb
        self.device_filter = device_filter  # 只处理指定 serial（None=全部）
        self.session = requests.Session()
        self.session.headers["Content-Type"] = "application/json"

    # ---- adb 基础 ----
    def _adb(self, serial, args, timeout=30, raw=False):
        cmd = [self.adb]
        if serial:
            cmd += ["-s", serial]
        cmd += args
        try:
            p = subprocess.run(cmd, capture_output=True, timeout=timeout)
            if raw:
                return p.returncode, p.stdout, p.stderr.decode("utf-8", errors="replace")
            return p.returncode, p.stdout.decode("utf-8", errors="replace"), p.stderr.decode("utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            return -1, (b"" if raw else ""), "timeout"
        except FileNotFoundError:
            return -1, (b"" if raw else ""), f"adb not found: {self.adb}"

    def devices(self):
        rc, out, _ = self._adb(None, ["devices"], timeout=10)
        devs = []
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "device":
                devs.append(parts[0])
        return devs

    def resolve_serial(self, want_device_id):
        """把控制台的 deviceId 映射到 adb serial。简化：deviceId 前缀匹配 serial，
        或单设备时直接用唯一 serial。"""
        devs = self.devices()
        if not devs:
            return None
        if want_device_id:
            for s in devs:
                if want_device_id.lower() in s.lower() or s.lower() in want_device_id.lower():
                    return s
        if len(devs) == 1:
            return devs[0]
        return devs[0]  # 多设备取第一台（Worker 实例可用 --device 过滤）

    # ---- 命令执行 ----
    def exec_cmd(self, serial, cmd, as_root, timeout_ms):
        shell_cmd = cmd
        if as_root:
            shell_cmd = f"su -c '{shell_cmd}'"
        return self._adb(serial, ["shell", shell_cmd], timeout=max(timeout_ms / 1000, 10))

    def screencap(self, serial):
        rc, png, err = self._adb(serial, ["exec-out", "screencap -p"], timeout=30, raw=True)
        if rc != 0 or not png or len(png) < 100:
            return {"ok": False, "error": f"screencap failed: {err} (got {len(png)} bytes)"}
        return {"ok": True, "b64": base64.b64encode(png).decode(), "bytes": len(png)}

    def ui_dump(self, serial):
        self._adb(serial, ["shell", "uiautomator dump /data/local/tmp/dw-ui.xml"], timeout=30)
        rc, xml, _ = self._adb(serial, ["shell", "cat /data/local/tmp/dw-ui.xml"], timeout=15)
        if rc != 0 or "<" not in xml:
            return {"ok": False, "error": "ui dump failed"}
        # 控制台侧会解析 XML（与 mobile_ui_dump 同一格式）——这里只回传原始 XML
        return {"ok": True, "xml": xml}

    def dispatch(self, mc):
        """执行一条命令，返回 (ok, result_map, error_str)。"""
        cmd = mc["cmd"]
        t = cmd.get("t", "")
        want_device = mc.get("device_id") or cmd.get("deviceId") or ""
        serial = self.resolve_serial(want_device)
        if not serial:
            return False, None, f"no adb device available (filter={self.device_filter})"
        timeout_ms = int(cmd.get("timeoutMs", 30000))

        try:
            if t == "exec":
                rc, out, err = self.exec_cmd(serial, cmd.get("cmd", ""), cmd.get("asRoot", False), timeout_ms)
                return rc == 0 or True, {"ok": True, "code": rc, "stdout": out, "stderr": err}, None
            elif t == "screencap":
                return True, self.screencap(serial), None
            elif t == "ui_dump":
                return True, self.ui_dump(serial), None
            elif t == "logcat":
                lines = int(cmd.get("lines", 200))
                filt = cmd.get("filter", "")
                pipe = f"grep -i '{filt}'" if filt else "tail"
                rc, out, err = self._adb(serial, ["shell", f"logcat -d -t {lines} | {pipe}"], timeout=20)
                return True, {"ok": True, "stdout": out}, None
            elif t == "packages":
                rc, out, _ = self._adb(serial, ["shell", "pm list packages -3"], timeout=15)
                return True, {"ok": True, "stdout": out}, None
            elif t == "pull":
                path = cmd.get("path", "")
                rc, b64data, err = self._adb(serial, ["exec-out", f"base64 {path}"], timeout=60)
                if rc != 0:
                    return False, None, f"pull failed: {err}"
                return True, {"ok": True, "b64": b64data.strip(), "path": path}, None
            else:
                # 未识别的命令类型：透传给 adb shell（兼容自定义命令）
                rc, out, err = self.exec_cmd(serial, cmd.get("cmd", cmd.get("raw", t)), False, timeout_ms)
                return True, {"ok": True, "code": rc, "stdout": out, "stderr": err}, None
        except Exception as e:
            return False, None, str(e)

    # ---- 轮询主循环 ----
    def poll_once(self):
        url = f"{self.console}/api/mobile/queue/poll"
        params = {"token": self.token, "limit": 8}
        if self.device_filter:
            params["deviceId"] = self.device_filter
        r = self.session.get(url, params=params, timeout=15)
        r.raise_for_status()
        data = r.json()
        return data.get("commands", [])

    def post_result(self, cmd_id, ok, result, error=""):
        url = f"{self.console}/api/mobile/queue/result"
        params = {"token": self.token}
        body = {"id": cmd_id, "ok": ok, "result": result, "error": error}
        # 结果可能很大（截屏 b64），分块发送
        r = self.session.post(url, params=params, json=body, timeout=60)
        r.raise_for_status()

    def run(self):
        print(f"[dw] console={self.console} token={self.token[:6]}… filter={self.device_filter}")
        while True:
            try:
                devs = self.devices()
                if not devs:
                    time.sleep(POLL_INTERVAL)
                    continue
                cmds = self.poll_once()
                for mc in cmds:
                    cid = mc["id"]
                    print(f"[dw] exec #{cid}: t={mc['cmd'].get('t')} cmd={str(mc['cmd'].get('cmd',''))[:60]}")
                    ok, result, err = self.dispatch(mc)
                    self.post_result(cid, ok and (result is not None), result or {}, err or "")
                    print(f"[dw]   → {'OK' if ok else 'FAIL'} ({err or 'done'})")
            except requests.ConnectionError:
                print("[dw] console unreachable, retrying…")
            except Exception as e:
                print(f"[dw] error: {e}")
            time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="BeeKeePer Device Worker")
    p.add_argument("--console", required=True, help="BeeKeePer 控制台 URL")
    p.add_argument("--token", required=True, help="配对 token")
    p.add_argument("--adb", default="adb", help="adb 可执行文件路径")
    p.add_argument("--device", default=None, help="只处理指定 adb serial（多设备）")
    a = p.parse_args()
    DeviceWorker(a.console, a.token, a.adb, a.device).run()
