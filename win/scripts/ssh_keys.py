# -*- coding: utf-8 -*-
"""SSH 密钥配对校验与安全修复（对齐上游 v1.0.4 rootssh_kit.ensure_keys 的本地改进版）。

与上游 d7e092b 的差异（本地安全要求）：上游在配对不匹配时直接删除旧私钥/公钥再重建；
本模块默认绝不删除现有密钥。校验不确定（文件属性/读取失败、ssh-keygen 超时/非零/工具异常、
解码失败）时停止并保留原文件、抛出明确 SSHKeyError；只有确认公钥缺失或内容无效且私钥可正常
导出时才安全修复 .pub；确需替换已有密钥对时必须显式传 allow_replace=True，并先把旧私钥/公钥
复制备份为 .old（冲突递增 .old.N，权限 0600）再原子替换；替换失败会回滚恢复原文件逐字节内容。
ssh-keygen 不可用且私/公钥都存在时跳过校验不报错。
三套密钥：id_tesla（PC→车机 root）、id_rev（车机→PC 反向隧道）、host_rev_key（反向 SSH 服务端）。
"""
import os
import platform
import shutil
import subprocess
import tempfile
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


def _err_text(e):
    return getattr(e, 'strerror', None) or str(e) or e.__class__.__name__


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


def _stat_or_none(path):
    """读取文件属性；只有确认不存在才返回 None，其余读取失败均为不确定错误。"""
    try:
        return os.stat(str(path))
    except FileNotFoundError:
        return None
    except OSError as e:
        raise SSHKeyError('无法读取 SSH 密钥文件属性（%s）：%s；已停止并保留原文件'
                          % (path, _err_text(e)))


def _derive_pub_material(priv, keygen):
    """用 ssh-keygen -y 从私钥导出公钥文本与材料；超时/解码/非零/空输出均为不确定错误。"""
    try:
        proc = subprocess.run(
            [keygen, "-y", "-f", str(priv)],
            capture_output=True, text=True, timeout=15,
        )
    except subprocess.TimeoutExpired:
        raise SSHKeyError('ssh-keygen 导出公钥超时（%s）；未修改或删除原密钥文件' % priv)
    except (OSError, subprocess.SubprocessError, UnicodeError) as e:
        raise SSHKeyError('ssh-keygen 导出公钥失败（%s）：%s；未修改或删除原密钥文件'
                          % (priv, _err_text(e)))
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        if len(detail) > 300:
            detail = detail[-300:]
        raise SSHKeyError('ssh-keygen 导出公钥返回非零（%s，rc=%s）：%s；未修改或删除原密钥文件'
                          % (priv, proc.returncode, detail or '未知错误'))
    text = (proc.stdout or "").strip()
    material = _pub_material(text)
    if not material:
        raise SSHKeyError('ssh-keygen 导出的公钥内容无效（%s）；未修改或删除原密钥文件' % priv)
    return text + "\n", material


def _keypair_status(priv, pub, keygen):
    """返回 (status, detail)：match / mismatch / incomplete_pub / uncertain。
    读取失败、超时、解码错误、工具异常一律 uncertain，不缓存、不删除原文件。"""
    try:
        ps, qs = os.stat(str(priv)), os.stat(str(pub))
        sig = (ps.st_mtime_ns, ps.st_size, qs.st_mtime_ns, qs.st_size)
    except OSError as e:
        return 'uncertain', '读取密钥文件属性失败：%s' % _err_text(e)
    cached = _keypair_check_cache.get(str(priv))
    if cached and cached[0] == sig:
        return cached[1]
    try:
        pub_text = Path(pub).read_text(encoding="utf-8")
    except (OSError, UnicodeError) as e:
        return 'uncertain', '读取公钥文件失败：%s' % _err_text(e)
    try:
        _text, derived = _derive_pub_material(priv, keygen)
    except SSHKeyError as e:
        return 'uncertain', str(e)
    pub_mat = _pub_material(pub_text)
    if not pub_mat:
        result = ('incomplete_pub', '公钥内容为空或无法解析')
    elif derived == pub_mat:
        result = ('match', '')
    else:
        result = ('mismatch', '私钥导出的公钥材料与 .pub 不一致')
    _keypair_check_cache[str(priv)] = (sig, result)
    return result


def _keypair_matches(priv, pub, keygen):
    """兼容旧调用：仅明确 match 才返回 True（不确定/残缺/不匹配均为 False，不删除文件）。"""
    status, _detail = _keypair_status(priv, pub, keygen)
    return status == 'match'


def _backup_existing_file(path):
    """把已有密钥文件逐字节复制到 .old/.old.N（权限 0600）并回读校验；失败不改原文件。"""
    path = Path(path)
    try:
        data = path.read_bytes()
    except OSError as e:
        raise SSHKeyError('读取待备份 SSH 密钥失败（%s）：%s；原文件未修改'
                          % (path, _err_text(e)))
    n = 0
    while True:
        cand = Path(str(path) + '.old' + ('' if n == 0 else '.%d' % n))
        created = False
        try:
            with open(cand, 'xb') as f:
                created = True
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            try:
                os.chmod(str(cand), 0o600)
            except OSError as e:
                if os.name != 'nt':
                    raise OSError('无法设置旧密钥备份权限 0600：%s' % _err_text(e))
            if os.name != 'nt':
                st = os.stat(str(cand))
                if (st.st_mode & 0o777) != 0o600:
                    raise OSError('旧密钥备份权限仍非 0600')
            with open(cand, 'rb') as f:
                if f.read() != data:
                    raise OSError('旧密钥备份回读内容不一致')
            return cand, data
        except FileExistsError:
            n += 1
            if n > 10000:
                raise SSHKeyError('无法生成不重名的旧密钥备份文件名（%s）' % path)
        except Exception as e:
            if created:
                try:
                    os.remove(str(cand))
                except OSError:
                    pass
            raise SSHKeyError('备份旧 SSH 密钥失败（%s -> %s）：%s；原文件未修改'
                              % (path, cand, _err_text(e)))


def _write_temp_file(parent, prefix, data, mode=0o600):
    fd, tmp = tempfile.mkstemp(prefix=prefix, dir=str(parent))
    try:
        with os.fdopen(fd, 'wb') as f:
            fd = -1
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        if os.name != 'nt' and (os.stat(tmp).st_mode & 0o777) != mode:
            raise OSError('临时文件权限设置失败')
        with open(tmp, 'rb') as f:
            if f.read() != data:
                raise OSError('临时文件回读内容不一致')
        return tmp
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def _restore_original(path, original):
    """把单个目标恢复到 original=(bytes, mode) 或 None（原不存在）；返回错误文本或空串。"""
    try:
        if original is None:
            if os.path.exists(str(path)):
                os.remove(str(path))
        else:
            data, mode = original
            with open(str(path), 'wb') as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            try:
                os.chmod(str(path), mode)
            except OSError:
                pass
            with open(str(path), 'rb') as f:
                if f.read() != data:
                    raise OSError('回滚后回读内容与原件不一致')
    except Exception as e:
        return _err_text(e)
    return ''


def _rollback_targets(paths, originals):
    errs = []
    for path in paths:
        msg = _restore_original(path, originals.get(path))
        if msg:
            errs.append('%s：%s' % (path, msg))
    return errs


def _generate_keypair_to_temp(priv, pub, comment, keygen):
    """在密钥同目录的临时目录生成并校验新密钥对，不触碰现有密钥。"""
    parent = priv.parent
    try:
        tmpdir = tempfile.mkdtemp(prefix='.sshkeys-', dir=str(parent))
    except OSError as e:
        raise SSHKeyError('无法创建临时密钥目录（%s）：%s；原文件未修改'
                          % (parent, _err_text(e)))
    tmp_priv = Path(tmpdir) / priv.name
    tmp_pub = Path(str(tmp_priv) + '.pub')
    try:
        proc = subprocess.run(
            [keygen, "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(tmp_priv)],
            capture_output=True, text=True, timeout=20,
        )
    except subprocess.TimeoutExpired:
        shutil.rmtree(tmpdir, ignore_errors=True)
        raise SSHKeyError('生成 SSH 密钥超时（%s）；原文件未修改' % priv)
    except (OSError, subprocess.SubprocessError, UnicodeError) as e:
        shutil.rmtree(tmpdir, ignore_errors=True)
        raise SSHKeyError('生成 SSH 密钥失败（%s）：%s；原文件未修改' % (priv, _err_text(e)))
    if proc.returncode != 0 or not tmp_priv.exists() or not tmp_pub.exists():
        detail = (proc.stderr or proc.stdout or "").strip() or "ssh-keygen 返回非零"
        shutil.rmtree(tmpdir, ignore_errors=True)
        raise SSHKeyError('生成 SSH 密钥失败：%s；原文件未修改' % detail)
    try:
        os.chmod(str(tmp_priv), 0o600)
        if os.name != 'nt' and (os.stat(str(tmp_priv)).st_mode & 0o777) != 0o600:
            raise OSError('新私钥权限不是 0600')
        _keypair_check_cache.pop(str(tmp_priv), None)
        status, detail = _keypair_status(tmp_priv, tmp_pub, keygen)
        _keypair_check_cache.pop(str(tmp_priv), None)
        if status != 'match':
            raise SSHKeyError('新生成 SSH 密钥对校验失败：%s' % detail)
        return tmpdir, tmp_priv, tmp_pub
    except Exception as e:
        _keypair_check_cache.pop(str(tmp_priv), None)
        shutil.rmtree(tmpdir, ignore_errors=True)
        if isinstance(e, SSHKeyError):
            raise
        raise SSHKeyError('生成 SSH 密钥校验失败（%s）：%s；原文件未修改'
                          % (priv, _err_text(e)))


def _replace_keypair(priv, pub, comment, keygen):
    """显式授权后替换密钥对：先备份现有文件(.old,0600)，再安装新对；失败回滚并保留备份。"""
    tmpdir, tmp_priv, tmp_pub = _generate_keypair_to_temp(priv, pub, comment, keygen)
    originals = {}
    backups = []
    installed = []
    try:
        for target in (priv, pub):
            st = _stat_or_none(target)
            if st is not None:
                backup_path, data = _backup_existing_file(target)
                backups.append(backup_path)
                originals[target] = (data, st.st_mode & 0o777)
            else:
                originals[target] = None
        try:
            os.replace(str(tmp_priv), str(priv))
            installed.append(priv)
            try:
                os.chmod(str(priv), 0o600)
            except OSError:
                pass
            os.replace(str(tmp_pub), str(pub))
            installed.append(pub)
            _keypair_check_cache.pop(str(priv), None)
            status, detail = _keypair_status(priv, pub, keygen)
            if status != 'match':
                raise SSHKeyError('替换后密钥对校验失败：%s' % detail)
        except Exception as install_err:
            _keypair_check_cache.pop(str(priv), None)
            rb_errs = _rollback_targets(installed, originals)
            bk_text = '、'.join(str(b) for b in backups)
            if rb_errs:
                raise SSHKeyError('替换 SSH 密钥对失败（%s）：%s；回滚未完成：%s；旧密钥备份保留在：%s'
                                  % (priv, _err_text(install_err), '；'.join(rb_errs),
                                     bk_text or '无'))
            raise SSHKeyError('替换 SSH 密钥对失败（%s）：%s；已回滚，原密钥文件保持逐字节不变%s'
                              % (priv, _err_text(install_err),
                                 ('；旧密钥备份：' + bk_text) if bk_text else ''))
        return backups
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def _repair_pub_from_priv(priv, pub, keygen):
    """确认公钥缺失/无效且私钥可导出时，只修复 .pub，绝不删除或重建私钥。"""
    try:
        text, material = _derive_pub_material(priv, keygen)
    except SSHKeyError as e:
        raise SSHKeyError('%s；已保留原私钥与公钥文件（%s），未删除或重建' % (e, priv))
    data = (text.strip() + "\n").encode("utf-8")
    st = _stat_or_none(pub)
    orig = None
    backup_path = ''
    if st is not None:
        backup_path, old_data = _backup_existing_file(pub)
        orig = (old_data, st.st_mode & 0o777)
    tmp = None
    installed = []
    try:
        tmp = _write_temp_file(pub.parent, '.sshkeys-pub-', data, 0o600)
        os.replace(str(tmp), str(pub))
        tmp = None
        installed.append(pub)
        _keypair_check_cache.pop(str(priv), None)
        got = Path(pub).read_text(encoding="utf-8")
        if _pub_material(got) != material:
            raise OSError('写入公钥后回读内容不一致')
        return backup_path
    except Exception as e:
        if tmp:
            try:
                os.remove(tmp)
            except OSError:
                pass
        rb_errs = _rollback_targets(installed, {pub: orig}) if installed else []
        if rb_errs:
            raise SSHKeyError('修复 SSH 公钥失败（%s）：%s；回滚未完成：%s；旧公钥备份：%s'
                              % (pub, _err_text(e), '；'.join(rb_errs), backup_path or '无'))
        raise SSHKeyError('修复 SSH 公钥失败（%s）：%s；已保留原私钥与公钥文件%s'
                          % (pub, _err_text(e),
                             ('；旧公钥备份：' + str(backup_path)) if backup_path else ''))


def ensure_keys(base=None, allow_replace=False):
    """确保三套密钥存在且私钥/.pub 配对。

    本地改进（与上游不同）：默认不自动删除现有密钥；校验不确定停止并保留原文件报错；
    缺失/无效公钥可由有效私钥安全导出时自动修复 .pub（不动私钥）；配对不匹配或缺少私钥
    但存在公钥时默认报错保留，只有显式 allow_replace=True 才先备份旧密钥(.old,0600)再替换，
    替换失败会回滚。ssh-keygen 不可用且双文件存在时跳过校验不报错。
    """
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
        ps = _stat_or_none(priv)
        qs = _stat_or_none(pub)
        if ps is not None and qs is not None:
            try:
                os.chmod(str(priv), 0o600)
            except OSError:
                pass
            if not keygen_unavailable and keygen is None:
                try:
                    keygen = _keygen_exe()
                except SSHKeyError:
                    keygen_unavailable = True
            if keygen_unavailable or not keygen:
                continue
            status, detail = _keypair_status(priv, pub, keygen)
            if status == 'match':
                continue
            if status == 'incomplete_pub':
                # 已确认公钥内容无效且私钥可导出：只安全修复 .pub（备份旧 .pub）
                _repair_pub_from_priv(priv, pub, keygen)
                continue
            if status == 'mismatch':
                if not allow_replace:
                    raise SSHKeyError(
                        'SSH 密钥对不匹配（%s）：%s；已停止并保留原私钥与公钥，未自动删除或重建。'
                        '如确认要替换该密钥对，请显式传入 allow_replace=True'
                        '（会先把旧私钥/公钥备份为 .old 并保留 0600）' % (priv, detail))
                _replace_keypair(priv, pub, comment, keygen)
                continue
            raise SSHKeyError(
                'SSH 密钥校验无法确认（%s）：%s；已停止并保留原文件，未删除或重建，请人工核对'
                % (priv, detail))
        if ps is not None and qs is None:
            if keygen is None:
                keygen = _keygen_exe()
            try:
                os.chmod(str(priv), 0o600)
            except OSError:
                pass
            _repair_pub_from_priv(priv, pub, keygen)
            continue
        if ps is None and qs is not None:
            if not allow_replace:
                raise SSHKeyError(
                    'SSH 密钥文件残缺（%s）：缺少私钥但存在公钥；已保留原公钥，未自动删除或重建。'
                    '如确认要替换该密钥对，请显式传入 allow_replace=True'
                    '（会先把旧公钥备份为 .old 并保留 0600）' % priv)
            if keygen is None:
                keygen = _keygen_exe()
            _replace_keypair(priv, pub, comment, keygen)
            continue
        # 双文件均不存在：生成新密钥对（不涉及删除已有密钥）
        if keygen is None:
            keygen = _keygen_exe()
        _replace_keypair(priv, pub, comment, keygen)
    return paths
