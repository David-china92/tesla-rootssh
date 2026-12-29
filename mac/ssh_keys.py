# -*- coding: utf-8 -*-
"""SSH 密钥配对校验与修复（对齐上游 v1.0.4 rootssh_kit.ensure_keys）。

私钥存在时用 `ssh-keygen -y -f <priv>` 导出公钥材料（只比较算法+base64，忽略注释），
与 `.pub` 比较；按文件 mtime/size 缓存结果，避免每次调用都执行 ssh-keygen。
不匹配则删除这对旧密钥并重新生成；ssh-keygen 不可用时跳过校验、不报错。
三套密钥：id_tesla（PC→车机 root）、id_rev（车机→PC 反向隧道）、host_rev_key（反向 SSH 服务端）。
"""
import os
import platform
import shutil
import subprocess
from pathlib import Path


class SSHKeyError(RuntimeError):
    pass


_keypair_check_cache = {}


def key_paths(base=None):
    root = Path(base) if base is not None else Path(__file__).resolve().parent / "ssh"
    return {
        "tesla": root / "id_tesla",
        "rev": root / "id_rev",
        "host_rev": root / "host_rev_key",
    }


def _keygen_exe():
    exe = shutil.which("ssh-keygen")
    if exe:
        return exe
    if platform.system() == "Windows":
        root = os.environ.get("SystemRoot") or r"C:\Windows"
        candidate = Path(root) / "System32" / "OpenSSH" / "ssh-keygen.exe"
        if candidate.exists():
            return str(candidate)
    raise SSHKeyError(
        "未找到 ssh-keygen：请确认已安装 OpenSSH 客户端"
        "（macOS/Linux 自带；Windows 10/11 自带 OpenSSH 客户端）"
    )


def _pub_material(text):
    """取 OpenSSH 公钥的算法和 base64 部分，忽略注释与空行。"""
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            return " ".join(parts[:2])
    return ""


pub_material = _pub_material


def _keypair_matches(priv, pub, keygen):
    """校验私钥是否和 .pub 配对；按文件 mtime/size 缓存结果。"""
    try:
        ps, qs = priv.stat(), pub.stat()
        sig = (ps.st_mtime_ns, ps.st_size, qs.st_mtime_ns, qs.st_size)
    except OSError:
        return False
    cached = _keypair_check_cache.get(str(priv))
    if cached and cached[0] == sig:
        return cached[1]
    try:
        proc = subprocess.run(
            [keygen, "-y", "-f", str(priv)],
            capture_output=True, text=True, timeout=15,
        )
        derived = _pub_material(proc.stdout) if proc.returncode == 0 else ""
        ok = bool(derived) and derived == _pub_material(pub.read_text(encoding="utf-8"))
    except (OSError, subprocess.SubprocessError, UnicodeError):
        ok = False
    _keypair_check_cache[str(priv)] = (sig, ok)
    return ok


def ensure_keys(base=None):
    """确保三套密钥存在且私钥/.pub 配对；不匹配则重建；ssh-keygen 不可用时跳过校验。"""
    paths = key_paths(base)
    specs = (
        ("tesla", "tesla-usb-root-tesla"),
        ("rev", "tesla-usb-root-rev"),
        ("host_rev", "tesla-usb-root-host"),
    )
    keygen = None
    keygen_unavailable = False
    for name, comment in specs:
        priv = paths[name]
        pub = Path(str(priv) + ".pub")
        if priv.exists() and pub.exists():
            try:
                os.chmod(str(priv), 0o600)
            except OSError:
                pass
            # 文件存在不代表私钥和 .pub 匹配；旧公钥会让车机 authorized_keys
            # 写入错误公钥，导致隧道通但 root 登录 Permission denied。
            if not keygen_unavailable and keygen is None:
                try:
                    keygen = _keygen_exe()
                except SSHKeyError:
                    keygen_unavailable = True
            if keygen_unavailable or not keygen or _keypair_matches(priv, pub, keygen):
                continue
            for stale in (priv, pub):
                try:
                    stale.unlink()
                except OSError:
                    pass
            _keypair_check_cache.pop(str(priv), None)
        if keygen is None:
            keygen = _keygen_exe()
        # 只有私钥时先尝试用 ssh-keygen -y 修复 .pub（先收紧私有权限，避免 0644 被 ssh-keygen 拒绝）
        if priv.exists() and not pub.exists():
            try:
                os.chmod(str(priv), 0o600)
            except OSError:
                pass
            proc = subprocess.run(
                [keygen, "-y", "-f", str(priv)],
                capture_output=True, text=True, timeout=15,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                pub.write_text(proc.stdout.strip() + "\n", encoding="utf-8")
                try:
                    os.chmod(str(priv), 0o600)
                except OSError:
                    pass
                _keypair_check_cache.pop(str(priv), None)
                continue
        for stale in (priv, pub):
            try:
                stale.unlink()
            except OSError:
                pass
        proc = subprocess.run(
            [keygen, "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(priv)],
            capture_output=True, text=True, timeout=20,
        )
        if proc.returncode != 0 or not priv.exists() or not pub.exists():
            detail = (proc.stderr or proc.stdout or "").strip() or "ssh-keygen 返回非零"
            raise SSHKeyError("生成 SSH 密钥失败：%s" % detail)
        try:
            os.chmod(str(priv), 0o600)
        except OSError:
            pass
        _keypair_check_cache.pop(str(priv), None)
    return paths
