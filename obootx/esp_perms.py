from __future__ import annotations

from .presence import path_is_dir, path_is_file
import re
from typing import Any, Dict, List, Tuple

from .boot_chain import BootChain
from .knowledge import _GRUB_ENV, _GRUB_USERCFG
from .paths import file_uid, is_group_writable, is_world_readable, is_world_writable, mode_str, safe_listdir, sticky
from .rules import finding

def parse_fstab(text: str) -> List[Tuple[str, str, str, str, int]]:
    out = []
    for i, ln in enumerate(text.splitlines(), 1):
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        p = s.split()
        if len(p) >= 4:
            out.append((p[0], p[1], p[2], p[3], i))
    return out


def audit_perms(bc: BootChain) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    summ: Dict[str, Any] = {"role": "/boot & ESP"}
    boot = bc.p("/boot")
    offline = bool(bc.ctx.root)
    if path_is_dir(boot):
        if is_world_writable(boot) and not sticky(boot):
            ff.append(finding("OBX-601", file=bc.d(boot), evidence=mode_str(boot)))
        elif is_world_writable(boot):
            ff.append(finding("OBX-601", file=bc.d(boot), evidence=mode_str(boot) + " (sticky)"))
        elif is_group_writable(boot):
            ff.append(finding("OBX-602", file=bc.d(boot), evidence=mode_str(boot)))
        if not offline and file_uid(boot) not in (0, None):
            ff.append(finding("OBX-610", file=bc.d(boot), evidence="uid " + str(file_uid(boot))))
        summ["/boot"] = mode_str(boot)
        for f in safe_listdir(boot):
            if not path_is_file(f) or f.is_symlink():
                continue
            n = f.name
            if re.match(r"^(vmlinuz|vmlinux|bzImage|kernel|Image)([-.].*)?$", n) or n.endswith(".efi"):
                if is_world_writable(f) or is_group_writable(f):
                    ff.append(finding("OBX-606", file=bc.d(f), evidence=mode_str(f)))
                if not offline and file_uid(f) not in (0, None):
                    ff.append(finding("OBX-610", file=bc.d(f), evidence="uid " + str(file_uid(f))))
            elif n.startswith("System.map") and is_world_readable(f):
                ff.append(finding("OBX-607", file=bc.d(f), evidence=mode_str(f)))
            elif n.startswith("config-") and is_world_readable(f):
                ff.append(finding("OBX-611", file=bc.d(f), evidence=mode_str(f)))
    for esp in ("/boot/efi/EFI", "/efi/EFI"):
        for vend in safe_listdir(bc.p(esp)):
            for f in safe_listdir(vend):
                if f.suffix.lower() == ".efi" and (is_world_writable(f) or is_group_writable(f)):
                    ff.append(finding("OBX-606", file=bc.d(f), evidence=mode_str(f)))
    for cfg in bc.grub_cfgs:
        if is_world_writable(cfg) or is_group_writable(cfg):
            ff.append(finding("OBX-604", file=bc.d(cfg), evidence=mode_str(cfg)))
        elif is_world_readable(cfg):
            ff.append(finding("OBX-603", file=bc.d(cfg), evidence=mode_str(cfg)))
        summ["grub.cfg"] = mode_str(cfg)
    for g in [bc.p(x) for x in _GRUB_ENV + _GRUB_USERCFG]:
        if path_is_file(g) and (is_world_writable(g) or is_group_writable(g)):
            ff.append(finding("OBX-612", file=bc.d(g), evidence=mode_str(g)))
    targets = ([bc.grub_default_path] if bc.grub_default_path else []) + list(bc.grub_d)
    gd = bc.p("/etc/grub.d")
    if path_is_dir(gd):
        targets.append(gd)
    for t in targets:
        if is_world_writable(t) or is_group_writable(t):
            ff.append(finding("OBX-605", file=bc.d(t), evidence=mode_str(t)))
    fst = bc.p("/etc/fstab")
    if path_is_file(fst):
        for dev, mnt, fs, opts, ln in parse_fstab(bc.text(fst) or ""):
            if mnt in ("/boot/efi", "/efi", "/boot") and fs.lower() in ("vfat", "msdos", "fat"):
                o = opts.lower()
                good = re.search(r"umask=0?0?77\b", o) or (re.search(r"fmask=0?[01]77\b", o) and
                                                          re.search(r"dmask=0?0?77\b", o))
                if not good:
                    ff.append(finding("OBX-609", file=bc.d(fst), line=ln, evidence=mnt + " " + fs + " " + opts))
    return ff, summ
