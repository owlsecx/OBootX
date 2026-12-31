from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from .boot_chain import BootChain
from .knowledge import _ESP_DIRS, _SHELL_LIKE, classify_dangerous
from .paths import is_group_writable, is_world_writable, mode_str, safe_listdir, tokenize_cmdline
from .rules import finding

def parse_loader_conf(text: str) -> Tuple[Dict[str, str], Dict[str, int]]:
    vals: Dict[str, str] = {}
    lines: Dict[str, int] = {}
    for i, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split(None, 1)
        vals[parts[0].lower()] = parts[1].strip() if len(parts) > 1 else ""
        lines[parts[0].lower()] = i
    return vals, lines


def _yes(v: str) -> bool:
    return v.strip().lower() in ("yes", "y", "1", "true", "on")


def audit_sdboot(bc: BootChain) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    summ: Dict[str, Any] = {"role": "systemd-boot"}
    vals: Dict[str, str] = {}
    if bc.loader_conf is not None:
        disp = bc.d(bc.loader_conf)
        t = bc.text(bc.loader_conf) or ""
        vals, lines = parse_loader_conf(t)
        ed = vals.get("editor")
        if ed is None or _yes(ed):
            ff.append(finding("OBX-101", file=disp, line=lines.get("editor", 0),
                              evidence="editor " + (ed if ed is not None else "<unset, default yes>")))
        to = vals.get("timeout", "")
        if to and to not in ("0", "menu-hidden") and (ed is None or _yes(ed or "")):
            ff.append(finding("OBX-102", file=disp, line=lines.get("timeout", 0), evidence="timeout " + to))
        elif to in ("menu-force",):
            ff.append(finding("OBX-102", file=disp, line=lines.get("timeout", 0), evidence="timeout " + to))
        af = vals.get("auto-firmware")
        if af is None or _yes(af):
            ff.append(finding("OBX-103", file=disp, line=lines.get("auto-firmware", 0),
                              evidence="auto-firmware " + (af if af is not None else "<unset, default yes>")))
        if vals.get("secure-boot-enroll", "").lower() == "force":
            ff.append(finding("OBX-105", file=disp, line=lines.get("secure-boot-enroll", 0),
                              evidence="secure-boot-enroll force"))
        for chk in (bc.loader_conf,):
            if is_world_writable(chk) or is_group_writable(chk):
                ff.append(finding("OBX-608", file=disp, evidence=mode_str(chk)))
    names = []
    for e in bc.loader_entries:
        disp = bc.d(e)
        names.append(e.name)
        t = bc.text(e) or ""
        for i, ln in enumerate(t.splitlines(), 1):
            m = re.match(r"^\s*(efi|linux)\s+(\S+)", ln)
            if m and re.search(r"shell(x64|ia32|aa64)?\.efi$", m.group(2), re.I):
                ff.append(finding("OBX-104", file=disp, line=i, evidence=ln.strip()))
            m = re.match(r"^\s*options\s+(.*)$", ln)
            if m:
                for rid, ev in classify_dangerous(tokenize_cmdline(m.group(1))):
                    if rid in _SHELL_LIKE:
                        ff.append(finding("OBX-106", file=disp, line=i, evidence=ev))
        if is_world_writable(e) or is_group_writable(e):
            ff.append(finding("OBX-608", file=disp, evidence=mode_str(e)))
    for esp in _ESP_DIRS:
        for sub in ("", "EFI/tools", "EFI/BOOT", "EFI/Boot"):
            base = bc.p(esp) / sub if sub else bc.p(esp)
            for f in safe_listdir(base):
                if re.match(r"^shell(x64|ia32|aa64)?\.efi$", f.name, re.I):
                    ff.append(finding("OBX-104", file=bc.d(f), evidence="EFI shell binary on ESP"))
    if names:
        ff.append(finding("OBX-107", evidence=str(len(names)) + " entr" + ("y" if len(names) == 1 else "ies") + ": " +
                          ", ".join(names[:6])))
    summ.update({"loader.conf": bc.d(bc.loader_conf) if bc.loader_conf else "not found",
                 "editor": vals.get("editor", "<default yes>"), "timeout": vals.get("timeout", "<default>"),
                 "entries": str(len(names))})
    return ff, summ
