from __future__ import annotations

from .presence import path_is_file
import re
from typing import Any, Dict, List, Tuple

from .boot_chain import BootChain
from .esp_perms import parse_fstab
from .paths import is_group_readable, is_world_readable, mode_str
from .rules import finding

def parse_crypttab(text: str) -> List[Tuple[str, str, str, str, int]]:
    out = []
    for i, ln in enumerate(text.splitlines(), 1):
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        p = s.split()
        while len(p) < 4:
            p.append("")
        out.append((p[0], p[1], p[2], p[3], i))
    return out


def audit_crypto(bc: BootChain) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    summ: Dict[str, Any] = {"role": "Boot encryption"}
    ct = bc.p("/etc/crypttab")
    entries = parse_crypttab(bc.text(ct) or "") if path_is_file(ct) else []
    fst = bc.p("/etc/fstab")
    mounts = parse_fstab(bc.text(fst) or "") if path_is_file(fst) else []
    root_dev = next((m[0] for m in mounts if m[1] == "/"), "")
    boot_m = next((m for m in mounts if m[1] == "/boot"), None)
    mapped = {e[0] for e in entries}
    root_luks = bool(root_dev.startswith("/dev/mapper/") and (not mapped or root_dev.split("/")[-1] in mapped or
                                                             any(x in root_dev for x in mapped))) or \
        bool(entries and re.search(r"(root|crypt|luks)", root_dev))
    if bc.proc_cmdline and re.search(r"\b(rd\.luks|cryptdevice=|rd\.luks\.uuid|luks\.uuid)", bc.proc_cmdline):
        root_luks = True
    boot_plain = boot_m is not None and not boot_m[0].startswith("/dev/mapper/")
    cryptodisk = bc.grub_default.get("GRUB_ENABLE_CRYPTODISK", "").lower() == "y"
    if root_luks and boot_plain and not cryptodisk:
        ff.append(finding("OBX-701", file=bc.d(fst), line=boot_m[4] if boot_m else 0,
                          evidence="/ on " + root_dev + ", /boot on " + (boot_m[0] if boot_m else "?")))
    if not entries and not root_luks and mounts:
        ff.append(finding("OBX-704", file=bc.d(fst), evidence="root=" + (root_dev or "?")))
    for name, dev, key, opts, ln in entries:
        if "keyscript=" in opts:
            ff.append(finding("OBX-705", file=bc.d(ct), line=ln, evidence=name + " " + opts))
        if key and key not in ("none", "-") and key.startswith("/") and not key.startswith("/dev/"):
            kp = bc.p(key)
            if path_is_file(kp) and (is_world_readable(kp) or is_group_readable(kp)):
                ff.append(finding("OBX-702", file=bc.d(kp), evidence=mode_str(kp)))
            if key.startswith("/boot/") and boot_plain:
                ff.append(finding("OBX-703", file=bc.d(ct), line=ln, evidence=name + " keyfile " + key))
    summ.update({"crypttab": str(len(entries)) + " entr" + ("y" if len(entries) == 1 else "ies"),
                 "root": root_dev or "?", "root LUKS": str(root_luks),
                 "/boot": (boot_m[0] if boot_m else "on root fs"), "cryptodisk": str(cryptodisk)})
    return ff, summ
