#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests for upstream v1.0.4 sync: SSH keypair repair, fixip.new trigger, tunnel probe."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAC = os.path.join(ROOT, "mac")
WIN_SCRIPTS = os.path.join(ROOT, "win", "scripts")
if MAC not in sys.path:
    sys.path.insert(0, MAC)

import ssh_keys  # noqa: E402
import make_fixip  # noqa: E402
import make_usb  # noqa: E402
import car_config  # noqa: E402

HAS_KEYGEN = bool(shutil.which("ssh-keygen"))


def _copy_keys(dst):
    shutil.copytree(os.path.join(MAC, "ssh"), dst)
    return Path(dst)


class SSHKeyTests(unittest.TestCase):
    def setUp(self):
        ssh_keys._keypair_check_cache.clear()

    def test_pub_material_ignores_comment_and_blank(self):
        self.assertEqual(
            ssh_keys._pub_material("\n# comment\nssh-ed25519 AAAAC3Nza comment text\n"),
            "ssh-ed25519 AAAAC3Nza",
        )
        self.assertEqual(ssh_keys._pub_material("   \n# only comment\n"), "")

    @unittest.skipUnless(HAS_KEYGEN, "需要 ssh-keygen")
    def test_matching_keys_not_regenerated_and_private_mode_0600(self):
        with tempfile.TemporaryDirectory() as td:
            base = _copy_keys(os.path.join(td, "ssh"))
            before = {n: Path(str(base / n) + ".pub").read_bytes()
                      for n in ("id_tesla", "id_rev", "host_rev_key")}
            priv_before = {n: (base / n).read_bytes()
                           for n in ("id_tesla", "id_rev", "host_rev_key")}
            paths = ssh_keys.ensure_keys(base)
            self.assertEqual(set(paths), {"tesla", "rev", "host_rev"})
            self.assertEqual(paths["tesla"], base / "id_tesla")
            self.assertEqual(paths["rev"], base / "id_rev")
            self.assertEqual(paths["host_rev"], base / "host_rev_key")
            for n in ("id_tesla", "id_rev", "host_rev_key"):
                self.assertEqual((base / n).read_bytes(), priv_before[n])
                self.assertEqual(Path(str(base / n) + ".pub").read_bytes(), before[n])
                self.assertEqual((base / n).stat().st_mode & 0o777, 0o600)

    @unittest.skipUnless(HAS_KEYGEN, "需要 ssh-keygen")
    def test_mismatched_pub_rebuilds_only_that_pair(self):
        with tempfile.TemporaryDirectory() as td:
            base = _copy_keys(os.path.join(td, "ssh"))
            tesla_priv = base / "id_tesla"
            tesla_pub = base / "id_tesla.pub"
            rev_priv_before = (base / "id_rev").read_bytes()
            rev_pub_before = (base / "id_rev.pub").read_bytes()
            host_before = (base / "host_rev_key").read_bytes()
            priv_before = tesla_priv.read_bytes()
            old_stat = tesla_pub.stat()
            tesla_pub.write_text((base / "id_rev.pub").read_text(encoding="utf-8"),
                                 encoding="utf-8")
            os.utime(tesla_pub, ns=(old_stat.st_atime_ns, old_stat.st_mtime_ns + 1_000_000))
            ssh_keys.ensure_keys(base)
            self.assertNotEqual(tesla_priv.read_bytes(), priv_before)
            self.assertEqual((base / "id_rev").read_bytes(), rev_priv_before)
            self.assertEqual((base / "id_rev.pub").read_bytes(), rev_pub_before)
            self.assertEqual((base / "host_rev_key").read_bytes(), host_before)
            derived = subprocess.run(
                ["ssh-keygen", "-y", "-f", str(tesla_priv)],
                capture_output=True, text=True, timeout=15)
            self.assertEqual(derived.returncode, 0, derived.stderr)
            self.assertEqual(
                ssh_keys._pub_material(derived.stdout),
                ssh_keys._pub_material(tesla_pub.read_text(encoding="utf-8")),
            )

    @unittest.skipUnless(HAS_KEYGEN, "需要 ssh-keygen")
    def test_missing_pub_rebuilt_without_replacing_private(self):
        with tempfile.TemporaryDirectory() as td:
            base = _copy_keys(os.path.join(td, "ssh"))
            priv = base / "id_rev"
            pub = base / "id_rev.pub"
            priv_before = priv.read_bytes()
            pub.unlink()
            ssh_keys.ensure_keys(base)
            self.assertEqual(priv.read_bytes(), priv_before)
            self.assertTrue(pub.exists())
            derived = subprocess.run(
                ["ssh-keygen", "-y", "-f", str(priv)],
                capture_output=True, text=True, timeout=15)
            self.assertEqual(derived.returncode, 0, derived.stderr)
            self.assertEqual(
                ssh_keys._pub_material(derived.stdout),
                ssh_keys._pub_material(pub.read_text(encoding="utf-8")),
            )

    def test_ssh_keygen_unavailable_skips_validation_without_error(self):
        with tempfile.TemporaryDirectory() as td:
            base = _copy_keys(os.path.join(td, "ssh"))
            pub = base / "id_tesla.pub"
            pub.write_text((base / "id_rev.pub").read_text(encoding="utf-8"),
                           encoding="utf-8")
            priv_before = (base / "id_tesla").read_bytes()
            pub_before = pub.read_bytes()
            with mock.patch.object(ssh_keys, "_keygen_exe",
                                   side_effect=ssh_keys.SSHKeyError("no ssh-keygen")):
                ssh_keys.ensure_keys(base)
            self.assertEqual((base / "id_tesla").read_bytes(), priv_before)
            self.assertEqual(pub.read_bytes(), pub_before)

    @unittest.skipUnless(HAS_KEYGEN, "需要 ssh-keygen")
    def test_pair_check_cache_avoids_repeated_keygen(self):
        with tempfile.TemporaryDirectory() as td:
            base = _copy_keys(os.path.join(td, "ssh"))
            calls = {"n": 0}
            real_run = subprocess.run

            def counting_run(*a, **kw):
                calls["n"] += 1
                return real_run(*a, **kw)

            with mock.patch.object(ssh_keys.subprocess, "run", side_effect=counting_run):
                ssh_keys.ensure_keys(base)
                first = calls["n"]
                self.assertEqual(first, 3)
                ssh_keys.ensure_keys(base)
                self.assertEqual(calls["n"], first)


class FixipAndTriggerTests(unittest.TestCase):
    def test_templates_use_placeholders_not_static_keys(self):
        for path in (os.path.join(MAC, "fixip.template.sh"),
                     os.path.join(WIN_SCRIPTS, "fixip.template.sh")):
            with open(path, encoding="utf-8") as f:
                text = f.read()
            self.assertIn("__TESLA_AUTH_PUBKEY__", text)
            self.assertIn("__REV_PRIVATE_KEY__", text)
            self.assertNotIn("AAAAC3NzaC1lZDI1NTE5AAAAIItNlI1mXEKNMuc9B4U1QkN7GiRM4Oardt+uYHjFeo0z", text)
            self.assertNotIn("-----BEGIN OPENSSH PRIVATE KEY-----", text)

    @unittest.skipUnless(HAS_KEYGEN, "需要 ssh-keygen")
    def test_render_fixip_injects_current_paired_keys_and_runs_sh_n(self):
        for src_dir in (MAC, WIN_SCRIPTS):
            with tempfile.TemporaryDirectory() as td:
                shutil.copyfile(os.path.join(src_dir, "fixip.template.sh"),
                                os.path.join(td, "fixip.template.sh"))
                _copy_keys(os.path.join(td, "ssh"))
                dst = make_fixip.render_fixip(td, ["192.168.50.2"], "aa:bb:cc:dd:ee:ff")
                with open(dst, encoding="utf-8") as f:
                    text = f.read()
                self.assertNotIn("__TESLA_AUTH_PUBKEY__", text)
                self.assertNotIn("__REV_PRIVATE_KEY__", text)
                self.assertNotIn("__PC_IPS__", text)
                self.assertNotIn("__PC_MAC__", text)
                self.assertIn("192.168.50.2", text)
                self.assertIn("aa:bb:cc:dd:ee:ff", text)
                tesla_pub = ssh_keys._pub_material(
                    Path(os.path.join(td, "ssh", "id_tesla.pub")).read_text(encoding="utf-8"))
                self.assertIn(tesla_pub, text)
                rev_priv = Path(os.path.join(td, "ssh", "id_rev")).read_text(encoding="utf-8").strip()
                self.assertIn(rev_priv, text)
                cp = subprocess.run(["sh", "-n", dst], capture_output=True, text=True)
                self.assertEqual(cp.returncode, 0, cp.stderr)

    def test_trigger_command_fixip_new_structure_length_and_syntax(self):
        cmd = make_usb.trigger_cmd(["192.168.0.22"])
        self.assertIn("/home/tesla/fixip.new", cmd)
        self.assertIn("mv /home/tesla/fixip.new /home/tesla/fixip.sh", cmd)
        self.assertIn("sh /home/tesla/fixip.sh && exit; done", cmd)
        self.assertNotIn("&& break;", cmd)
        self.assertNotIn("done; chmod", cmd)
        self.assertLessEqual(len(cmd.encode("utf-8")), 474)
        cp = subprocess.run(["sh", "-n", "-c", cmd], capture_output=True, text=True)
        self.assertEqual(cp.returncode, 0, cp.stderr)
        # 474 字节上限校验
        many = ["192.168.%d.%d" % (i // 250, i % 250 + 1) for i in range(30)]
        with self.assertRaises(ValueError):
            make_usb.trigger_cmd(many)

    def test_mac_win_trigger_tunnel_static_contracts(self):
        with open(os.path.join(MAC, "app", "RootSSH", "main.swift"), encoding="utf-8") as f:
            swift = f.read()
        for token in ("/home/tesla/fixip.new",
                      "mv /home/tesla/fixip.new /home/tesla/fixip.sh",
                      "sh /home/tesla/fixip.sh && exit; done",
                      "474", "--tunnel-status", "tunnelError"):
            self.assertIn(token, swift, token)
        with open(os.path.join(ROOT, "win", "PageHome.cs"), encoding="utf-8") as f:
            page = f.read()
        for token in ("/home/tesla/fixip.new",
                      "mv /home/tesla/fixip.new /home/tesla/fixip.sh",
                      "sh /home/tesla/fixip.sh && exit; done",
                      "474", "TunnelStatus", "tErr"):
            self.assertIn(token, page, token)
        with open(os.path.join(ROOT, "win", "Backend.cs"), encoding="utf-8") as f:
            backend = f.read()
        for token in ("TunnelStatus", "car_config.py", "--tunnel-status", "up", "error"):
            self.assertIn(token, backend, token)
        with open(os.path.join(ROOT, "win", "ServiceMgr.cs"), encoding="utf-8") as f:
            svc = f.read()
        for token in ("make_fixip.py", "--nics", "--mac", "LocalMac"):
            self.assertIn(token, svc, token)
        # Windows 脚本目录需与 mac 同步包含生成/密钥校验所需脚本
        for f in ("make_fixip.py", "netinfo.py", "ssh_keys.py"):
            self.assertTrue(os.path.exists(os.path.join(WIN_SCRIPTS, f)), f)


class TunnelProbeTests(unittest.TestCase):
    def test_tunnel_probe_not_listening(self):
        car_config._tunnel_probe["error"] = ""
        with mock.patch.object(car_config, "port_open", return_value=False):
            st = car_config.tunnel_status()
        self.assertFalse(st["up"])
        self.assertEqual(st["port"], 2200)
        self.assertIn("2200", st["error"])
        self.assertIn("未监听", st["error"])

    def test_tunnel_probe_permission_denied_message(self):
        car_config._tunnel_probe["error"] = ""
        with mock.patch.object(car_config, "port_open", return_value=True), \
             mock.patch.object(car_config, "ssh_run",
                               return_value=(255, "", "debug1: ...\r\nPermission denied (publickey).\r\n")):
            st = car_config.tunnel_status()
        self.assertFalse(st["up"])
        self.assertIn("拒绝 root 公钥", st["error"])
        self.assertIn("重新制作 U 盘", st["error"])
        self.assertIn("id_tesla", st["error"])

    def test_tunnel_probe_other_error_last_line_and_success(self):
        car_config._tunnel_probe["error"] = ""
        with mock.patch.object(car_config, "port_open", return_value=True), \
             mock.patch.object(car_config, "ssh_run",
                               return_value=(255, "", "line1\nssh: connect to host 127.0.0.1 port 2200: Connection refused\r\n")):
            st = car_config.tunnel_status()
        self.assertFalse(st["up"])
        self.assertEqual(st["error"], "ssh: connect to host 127.0.0.1 port 2200: Connection refused")
        with mock.patch.object(car_config, "port_open", return_value=True), \
             mock.patch.object(car_config, "ssh_run", return_value=(0, "__OK__\n", "")):
            st2 = car_config.tunnel_status()
        self.assertTrue(st2["up"])
        self.assertEqual(st2["error"], "")


if __name__ == "__main__":
    unittest.main()
