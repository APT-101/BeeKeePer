#!/usr/bin/env python3
"""
Device Worker —— BeeKeePer 移动动态轨的设备执行节点。

跑在有 Android 设备/模拟器的机器上（Windows/Linux/macOS），通过 HTTP 轮询
控制台的命令队列，认领命令后经 adb 执行，结果回传。

设计目标：彻底消除 WS 长连接的反复掉线问题——每次 poll/result 都是独立的
HTTP 短请求，无连接可断，NAT/防火墙/设备 OS 进程管理不再影响。

用法：
  # 模式一：PC 中介（跑在有 adb 的电脑上，驱动模拟器/USB 真机）
  pip install requests
  python device_worker.py --console http://192.168.8.192:8787 --token <配对token> [--adb adb路径]

  # 模式二：B2 设备端直连（跑在 Android 设备的 Termux 里，远程真机无 PC 场景）
  curl -O <console>/api/mobile/worker/download
  pip install requests
  python device_worker.py --console http://<console>:8787 --token <配对token> --local

 adb 连接的设备自动发现（adb devices）；命令里的 deviceId 匹配 serial。
 --local 模式：serial 取 getprop ro.serialno，命令直接 sh/su 执行（root 需设备已 root）。
"""

import argparse
import hashlib
import base64
import glob
import json
import os
import shutil
import subprocess
import sys
import time

import requests

POLL_INTERVAL = 3  # 秒
RESULT_MAX = 16 * 1024 * 1024  # 16MB（截屏/拉取文件的 b64 上限）


def detect_adb(explicit=None):
    """adb 自动探测：--adb 显式指定 → PATH → 常见安装位置。
    找到返回可执行路径；全部失败返回 None（调用方报错退出）。"""
    candidates = []
    if explicit:
        candidates.append(explicit)
    candidates.append("adb")  # PATH
    # Windows 常见位置（Android SDK / Android Studio / 独立 platform-tools / 模拟器自带）
    if os.name == "nt":
        home = os.environ.get("LOCALAPPDATA", "")
        sdk = os.environ.get("ANDROID_HOME", "") or os.environ.get("ANDROID_SDK_ROOT", "")
        for base in [sdk, home + r"\Android\Sdk", r"C:\Android", r"C:\platform-tools"]:
            if base:
                candidates.append(os.path.join(base, "platform-tools", "adb.exe"))
                candidates.append(os.path.join(base, "adb.exe"))
        # 雷电/MuMu/夜神自带 adb
        for pat in [r"D:\*\Leidian*\adb.exe", r"C:\Program Files\*\Nox*\adb.exe",
                    r"D:\*\MuMu*\adb.exe", r"C:\Program Files\BlueStacks*\adb.exe"]:
            candidates.extend(glob.glob(pat))
    else:
        for p in ["/usr/bin/adb", "/usr/local/bin/adb", "/opt/android-sdk/platform-tools/adb",
                  os.path.expanduser("~/Android/Sdk/platform-tools/adb")]:
            candidates.append(p)
    seen = set()
    for cand in candidates:
        if not cand or cand in seen:
            continue
        seen.add(cand)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
        if cand == "adb" and shutil.which("adb"):
            return shutil.which("adb")
    return None


class DeviceWorker:
    def __init__(self, console, token, adb=None, device_filter=None, local_mode=False):
        self.console = console.rstrip("/")
        self.token = token
        self.local_mode = local_mode  # B2：设备端直连（Termux 内运行，无 adb 层）
        self.device_filter = device_filter  # 只处理指定 serial（None=全部）
        self.session = requests.Session()
        self.session.headers["Content-Type"] = "application/json"
        try:
            SCRIPT_SHA = hashlib.sha256(open(os.path.abspath(__file__), "rb").read()).hexdigest()[:16]
        except Exception:
            SCRIPT_SHA = ""
        self.script_sha = SCRIPT_SHA
        if local_mode:
            # 设备端直连：Android(Termux) 用 getprop；Windows 用主机名 + PowerShell
            import platform as _pf
            self.platform_name = _pf.system()  # Windows / Linux / Darwin
            if self.platform_name == "Windows":
                self.local_serial = "win-" + _pf.node().lower()
                self.local_model = _pf.node() + " (" + _pf.release() + ")"
                print(f"[dw] local WINDOWS mode: serial={self.local_serial}")
            else:
                rc, out, _ = self._local_run("getprop ro.serialno 2>/dev/null || getprop ro.boot.serialno 2>/dev/null || echo local-device", 10)
                self.local_serial = out.strip() or "local-device"
                self.local_model = ""
                rc2, mout, _ = self._local_run("getprop ro.product.model 2>/dev/null", 10)
                self.local_model = (mout or "").strip()
                print(f"[dw] local mode: serial={self.local_serial} model={self.local_model}")
        else:
            self.adb = detect_adb(adb)
            if not self.adb:
                print("[dw] 错误：找不到 adb。请安装 Android platform-tools 或用 --adb 指定路径。", file=sys.stderr)
                sys.exit(2)
            print(f"[dw] adb = {self.adb}")

    # ---- 执行抽象：adb 模式包一层 adb shell；local 模式直接 sh -c ----
    def _run(self, shell_cmd, timeout=30, raw=False):
        """执行一条 shell 命令字符串，返回 (rc, stdout_bytes_or_str, stderr_str)。"""
        try:
            if self.local_mode:
                if self.platform_name == "Windows":
                    # 绝对路径：PATH 缺失环境解析不到 powershell（WinError 2）
                    ps = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"),
                                      "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
                    if os.path.exists(ps):
                        argv = [ps, "-NoProfile", "-NonInteractive", "-Command", shell_cmd]
                    else:
                        argv = [os.environ.get("ComSpec", "cmd.exe"), "/c", shell_cmd]
                elif self._is_root_cmd(shell_cmd):
                    argv = ["su", "-c", shell_cmd]
                else:
                    argv = ["sh", "-c", shell_cmd]
                p = subprocess.run(argv, capture_output=True, timeout=timeout)
            else:
                cmd = [self.adb, "shell", shell_cmd]
                if self.device_filter:
                    cmd = [self.adb, "-s", self.device_filter] + cmd[1:]
                p = subprocess.run(cmd, capture_output=True, timeout=timeout)
            if raw:
                return p.returncode, p.stdout, p.stderr.decode("utf-8", errors="replace")
            return p.returncode, p.stdout.decode("utf-8", errors="replace"), p.stderr.decode("utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            return -1, (b"" if raw else ""), "timeout"
        except FileNotFoundError as e:
            return -1, (b"" if raw else ""), f"executor not found: {e}"

    @staticmethod
    def _is_root_cmd(shell_cmd):
        """local 模式的 root 判定：显式 su 前缀。其余命令用普通 shell。"""
        return shell_cmd.startswith("su -c") or shell_cmd.startswith("su  -c")

    # ---- 兼容旧接口：_adb 保留（内部走 _run 语义差异由调用方管理）----
    def _adb(self, serial, args, timeout=30, raw=False):
        """adb 语义入口：args[0] 是 'shell'/'exec-out' 等。local 模式下：
        shell/exec-out 后面的命令直接本地执行（exec-out 用于二进制输出）。"""
        if self.local_mode:
            if args and args[0] == "exec-out":
                # exec-out <cmd>：本地跑，stdout 原样二进制返回
                return self._run(" ".join(args[1:]), timeout=timeout, raw=True)
            if args and args[0] == "shell":
                return self._run(" ".join(args[1:]), timeout=timeout, raw=raw)
            # Windows win_* 命令直接透传（由 dispatch 的 win 分支经 _run_ps 执行）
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
        if self.local_mode:
            return [self.local_serial]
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
    @staticmethod
    def sanitize(text, max_len=4 * 1024 * 1024):
        """清掉会破坏 JSON/PostgreSQL JSONB 的内容：NUL 字节（JSONB 拒绝
        \\u0000）与其他 C0 控制字符，并截断超大字段（16MB body 上限）。"""
        if not isinstance(text, str):
            return text
        cleaned = text.translate({i: None for i in range(0, 9)})  # NUL~BS
        cleaned = cleaned.replace("\x0b", "").replace("\x0c", "")
        cleaned = cleaned.translate({i: None for i in range(14, 32)})  # SO~US
        if len(cleaned) > max_len:
            cleaned = cleaned[:max_len] + f"\n…[truncated {len(cleaned) - max_len} chars]"
        return cleaned

    def exec_cmd(self, serial, cmd, as_root, timeout_ms):
        shell_cmd = cmd
        if as_root:
            # 单引号标准转义（'\''）：命令含引号（grep 'x' 等）不再碎裂
            escaped = cmd.replace("'", "'\\''")
            shell_cmd = f"su -c '{escaped}'"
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
                return rc == 0 or True, {"ok": True, "code": rc, "stdout": self.sanitize(out), "stderr": self.sanitize(err)}, None
            elif t == "screencap":
                return True, self.screencap(serial), None
            elif t == "ui_dump":
                return True, self.ui_dump(serial), None
            elif t == "logcat":
                lines = int(cmd.get("lines", 200))
                filt = cmd.get("filter", "")
                pipe = f"grep -i '{filt}'" if filt else "tail"
                rc, out, err = self._adb(serial, ["shell", f"logcat -d -t {lines} | {pipe}"], timeout=20)
                return True, {"ok": True, "stdout": self.sanitize(out)}, None
            elif t == "packages":
                rc, out, _ = self._adb(serial, ["shell", "pm list packages -3"], timeout=15)
                return True, {"ok": True, "stdout": self.sanitize(out)}, None
            elif t == "pull":
                path = cmd.get("path", "")
                rc, b64data, err = self._adb(serial, ["exec-out", f"base64 {path}"], timeout=60)
                if rc != 0:
                    return False, None, f"pull failed: {err}"
                b64clean = b64data.strip()  # exec-out base64 输出是纯 ASCII，无需 sanitize（ sanitize 的 4MB 截断会损坏大文件）
                if len(b64clean) > 10 * 1024 * 1024:  # 10MB b64 ≈ 7.5MB 文件
                    b64clean = b64clean[:10 * 1024 * 1024]
                    return True, {"ok": True, "b64": b64clean, "path": path,
                                  "truncated": True}, None
                return True, {"ok": True, "b64": b64clean, "path": path}, None
            elif t == "win_exec":
                rc, out, err = self._run_ps(cmd.get("cmd", ""), timeout=max(timeout_ms / 1000, 10))
                return True, {"ok": True, "code": rc, "stdout": self.sanitize(out), "stderr": self.sanitize(err)}, None
            elif t == "win_baseline":
                return True, self.win_baseline(), None
            elif t == "win_install":
                return self.win_install(cmd.get("path", ""), cmd.get("silentArgs", ""), timeout_ms)
            elif t == "win_netstat":
                return True, {"ok": True, "stdout": self.sanitize(self.win_netstat())}, None
            elif t == "win_process":
                return True, {"ok": True, "stdout": self.sanitize(self.win_process())}, None
            elif t == "win_registry":
                key = cmd.get("key", "Run")
                return True, {"ok": True, "stdout": self.sanitize(self.win_registry(key))}, None
            elif t == "win_sigcheck":
                return True, {"ok": True, "stdout": self.sanitize(self.win_sigcheck(cmd.get("path", "")))}, None
            elif t == "win_eventlog":
                return True, {"ok": True, "stdout": self.sanitize(self.win_eventlog(int(cmd.get("lines", 50))))}, None
            elif t == "win_screencap":
                return True, self.win_screencap(), None
            elif t == "win_fetch":
                # 从控制台下载文件到 Windows 本地（path=数据目录相对路径，dest=本地目标路径）
                return True, self.win_fetch(cmd.get("path", ""), cmd.get("dest", ""), int(cmd.get("timeoutMs", 600000)) / 1000), None
            else:
                # 未识别的命令类型：透传给 adb shell（兼容自定义命令）
                rc, out, err = self.exec_cmd(serial, cmd.get("cmd", cmd.get("raw", t)), False, timeout_ms)
                return True, {"ok": True, "code": rc, "stdout": self.sanitize(out), "stderr": self.sanitize(err)}, None
        except Exception as e:
            return False, None, str(e)

    # ---- 轮询主循环 ----

    # ---- Windows 动态分析（Phase 2 · win_* 命令族）----
    def _run_ps(self, ps_cmd, timeout=60):
        """PowerShell 执行：Windows local 模式的原语。"""
        rc, out, err = self._run(ps_cmd, timeout=timeout)
        return rc, out, err

    def win_baseline(self):
        """安装前/后基线快照：程序清单+服务+Run键+监听端口（差分用同结构）。"""
        ps = r"""
$prog = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
  Select-Object DisplayName, DisplayVersion, Publisher | ConvertTo-Json -Compress
$svc = Get-Service | Select-Object Name, Status, StartType | ConvertTo-Json -Compress
$run = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue |
  Select-Object * -ExcludeProperty PS* | ConvertTo-Json -Compress
$task = schtasks /query /fo csv 2>$null | ConvertTo-Json -Compress
$net = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
  Select-Object LocalAddress, LocalPort, OwningProcess | ConvertTo-Json -Compress
@{ programs = $prog; services = $svc; run_keys = $run; scheduled_tasks = $task; listening = $net } | ConvertTo-Json -Depth 3 -Compress
"""
        rc, out, err = self._run_ps(ps, timeout=90)
        return {"ok": rc == 0, "baseline": self.sanitize(out), "stderr": self.sanitize(err)}

    def win_install(self, path, silent_args, timeout_ms):
        """静默安装目标应用（按扩展名+安装器类型选静默参数）+ 安装期截屏。"""
        ext = path.rsplit(".", 1)[-1].lower() if "." in path else ""
        silent = {"msi": "/qn /norestart", "msix": "/qn", "exe": "/S", "ps1": ""}.get(ext, "/S")
        # .exe 安装器类型嗅探：InnoSetup 静默参数是 /VERYSILENT（/S 是 NSIS 专用）
        if ext == "exe" and not silent_args:
            try:
                head = open(path, "rb").read(4096).decode("latin-1", errors="ignore")
                if "Inno Setup" in head or "InnoSetup" in head:
                    silent = "/VERYSILENT /NORESTART /SUPPRESSMSGBOXES"
            except OSError:
                pass
        if silent_args:
            silent = silent_args
        rc, out, err = self._run_ps(f"Start-Process -FilePath '{path}' -ArgumentList '{silent}' -Wait -PassThru | Select-Object ExitCode | ConvertTo-Json -Compress", timeout=max(timeout_ms / 1000, 120))
        shot = self.win_screencap()
        return True, {"ok": rc == 0, "code": rc, "stdout": self.sanitize(out),
                      "stderr": self.sanitize(err), "installer_type": ext,
                      "screenshot_b64": shot.get("b64", "")}, None

    def win_netstat(self):
        rc, out, err = self._run_ps(
            "Get-NetTCPConnection -ErrorAction SilentlyContinue | "
            "Select-Object State, LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess | "
            "ConvertTo-Json -Compress", timeout=30)
        return out

    def win_process(self):
        rc, out, err = self._run_ps(
            "Get-Process | Where-Object {$_.Path} | "
            "Select-Object Id, ProcessName, Path, StartTime | ConvertTo-Json -Compress", timeout=30)
        return out

    def win_registry(self, key="Run"):
        paths = {"Run": "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                 "RunOnce": "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                 "Services": "HKLM:\\SYSTEM\\CurrentControlSet\\Services"}
        p = paths.get(key, paths["Run"])
        rc, out, err = self._run_ps(
            f"Get-ItemProperty '{p}' -ErrorAction SilentlyContinue | "
            "Select-Object * -ExcludeProperty PS* | ConvertTo-Json -Compress", timeout=30)
        return out

    def win_sigcheck(self, path):
        rc, out, err = self._run_ps(
            f"Get-AuthenticodeSignature '{path}' | "
            "Select-Object Status, StatusMessage, SignerCertificate | ConvertTo-Json -Compress", timeout=30)
        return out

    def win_eventlog(self, lines=50):
        rc, out, err = self._run_ps(
            f"Get-WinEvent -LogName Application -MaxEvents {lines} -ErrorAction SilentlyContinue | "
            "Select-Object TimeCreated, Id, LevelDisplayName, Message | ConvertTo-Json -Compress", timeout=30)
        return out

    def win_fetch(self, path, dest, timeout=600):
        """从控制台下载目标文件到 Windows 本地（Invoke-WebRequest，支持大文件）。"""
        if not path or not dest:
            return {"ok": False, "error": "path 与 dest 必填"}
        url = f"{self.console}/api/mobile/file?token={self.token}&path={path}"
        rc, out, err = self._run_ps(
            f"Invoke-WebRequest -Uri '{url}' -OutFile '{dest}' -UseBasicParsing; "
            f"(Get-Item '{dest}').Length", timeout=timeout)
        if rc != 0:
            return {"ok": False, "error": self.sanitize(err)[:200]}
        size = out.strip()
        return {"ok": True, "dest": dest, "bytes": size, "source_path": path}

    def win_screencap(self):
        rc, out, err = self._run_ps(
            "Add-Type -AssemblyName System.Windows.Forms,System.Drawing;"
            "$b = New-Object System.Drawing.Bitmap([System.Windows.Forms.Screen]::PrimaryScreen.Bounds.Width,"
            "[System.Windows.Forms.Screen]::PrimaryScreen.Bounds.Height);"
            "$g = [System.Drawing.Graphics]::FromImage($b);"
            "$g.CopyFromScreen(0,0,0,0,$b.Size);"
            "$ms = New-Object System.IO.MemoryStream;"
            "$b.Save($ms,[System.Drawing.Imaging.ImageFormat]::Png);"
            "[Convert]::ToBase64String($ms.ToArray())", timeout=30, raw=False)
        if rc != 0 or not out or len(out) < 100:
            return {"ok": False, "error": f"win screencap failed: {self.sanitize(err)[:120]}"}
        b64 = out.strip()
        return {"ok": True, "b64": b64, "bytes": len(b64) * 3 // 4}

    def poll_once(self, heartbeat_only=False):
        url = f"{self.console}/api/mobile/queue/poll"
        params = {"token": self.token, "limit": 8,
                  "devices": ",".join(self.devices())}  # 心跳：上报设备列表
        params["script_sha"] = getattr(self, "script_sha", "")  # 版本握手：脚本哈希
        if self.device_filter:
            params["deviceId"] = self.device_filter
        elif self.local_mode:
            # Windows local 模式：deviceId 必须与命令的 device_id 一致才能认领
            # （服务端 ClaimMobileCommands 按 deviceId 精确匹配 OR 空值）
            params["deviceId"] = self.local_serial
        if heartbeat_only:
            params["hbOnly"] = "1"  # 无设备时只上报心跳，不认领命令
        r = self.session.get(url, params=params, timeout=15)
        r.raise_for_status()
        data = r.json()
        return data.get("commands") or []  # Go nil slice → JSON null → Python None

    def post_result(self, cmd_id, ok, result, error=""):
        url = f"{self.console}/api/mobile/queue/result"
        params = {"token": self.token}
        # 逐字段 sanitize（server 端 FinishMobileCommand 要求 result 为 JSON 对象）。
        # b64/xml 跳过 sanitize：它们是纯 ASCII（base64/XML 本身不含控制字符），
        # 且体积大——默认 4MB 截断会把高分辨率截图/大文件产物弄成损坏数据。
        skip = {"b64", "xml"}
        safe_result = None
        if result:
            safe_result = {}
            for k, v in result.items():
                if k in skip:
                    safe_result[k] = v
                else:
                    safe_result[k] = self.sanitize(v) if isinstance(v, str) else v
        body = {"id": cmd_id, "ok": ok, "result": safe_result, "error": self.sanitize(error)}
        r = self.session.post(url, params=params, json=body, timeout=120)
        r.raise_for_status()

    def run(self):
        print(f"[dw] console={self.console} token={self.token[:6]}… filter={self.device_filter}")
        while True:
            try:
                devs = self.devices()
                if not devs:
                    # 无设备也要 poll（hbOnly 心跳）——GUI 显示「Worker 在线 · 0 台设备」
                    # 而非「离线」，区分「进程活着但没设备」和「进程死了」。
                    self.poll_once(heartbeat_only=True)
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
    p.add_argument("--adb", default=None, help="adb 路径（可选——默认自动探测 PATH 与常见安装位置）")
    p.add_argument("--device", default=None, help="只处理指定 adb serial（多设备）")
    p.add_argument("--local", action="store_true",
                   help="B2 设备端直连：在 Android 设备（Termux）本机运行，命令直接 sh/su 执行，"
                        "无需 adb 与 PC 中介。serial 取 getprop ro.serialno。")
    a = p.parse_args()
    DeviceWorker(a.console, a.token, a.adb, a.device, local_mode=a.local).run()
