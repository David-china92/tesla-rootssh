#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""用本机 IP/MAC 与当前配对校验后的 SSH 公/私钥填充 fixip.template.sh，生成车机侧 fixip.sh。"""
import argparse
import os
import re
import sys
from pathlib import Path

import ssh_keys
from netinfo import pc_ips, pc_mac

HERE = os.path.dirname(os.path.abspath(__file__))


def _auto_ips():
    try:
        return pc_ips()
    except Exception:
        return []


def _auto_mac():
    try:
        return pc_mac() or ''
    except Exception:
        return ''


def render_fixip(here, ips, mac=None):
    if not ips:
        raise ValueError('没找到局域网 IPv4，检查网络连接')
    if mac is None:
        mac = _auto_mac()
    keys = ssh_keys.ensure_keys(os.path.join(here, 'ssh'))
    tesla_pub = ssh_keys.pub_material(
        Path(str(keys['tesla']) + '.pub').read_text(encoding='utf-8')).strip()
    rev_priv = Path(keys['rev']).read_text(encoding='utf-8').strip()
    if not tesla_pub or not rev_priv:
        raise ValueError('SSH 公钥/私钥内容为空')
    tpl_path = os.path.join(here, 'fixip.template.sh')
    with open(tpl_path, encoding='utf-8') as f:
        tpl = f.read()
    out = (tpl.replace('__TESLA_AUTH_PUBKEY__', tesla_pub)
              .replace('__REV_PRIVATE_KEY__', rev_priv)
              .replace('__PC_IPS__', ' '.join(ips))
              .replace('__PC_MAC__', mac or ''))
    left = re.search(r'__[A-Z_]+__', out)
    if left:
        raise ValueError('fixip.sh 模板中仍有未替换占位符：%s' % left.group(0))
    dst = os.path.join(here, 'fixip.sh')
    with open(dst, 'w', encoding='utf-8') as f:
        f.write(out)
    os.chmod(dst, 0o755)
    return dst


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--nics', default='')
    ap.add_argument('--mac', default=None)
    a = ap.parse_args()
    sel = [x for x in a.nics.split() if x]
    ips = []
    for x in sel + _auto_ips():
        if x not in ips:
            ips.append(x)
    try:
        dst = render_fixip(HERE, ips, a.mac)
    except Exception as e:
        sys.stderr.write('[!] %s\n' % e)
        sys.exit(1)
    mac = a.mac if a.mac is not None else _auto_mac()
    print('[+] 已生成 fixip.sh')
    print('    PC_IPS =', ' '.join(ips))
    print('    PC_MAC =', mac)
    print('    path   =', dst)


if __name__ == '__main__':
    main()
