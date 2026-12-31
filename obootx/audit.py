from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Set, Tuple

from .identity import __version__
from .ansi import C
from .boot_chain import BootChain
from .encryption import audit_crypto
from .esp_perms import audit_perms
from .configuration import CONFIG
from .findings import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .grub2 import audit_grub
from .kernel_cmdline import audit_cmdline
from .paths import Ctx
from .rules import finding
from .secure_boot import initrd_images, audit_initramfs, audit_secureboot, secureboot_lockdown_check
from .systemd_boot import audit_sdboot
from .ui import stamp

def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"


_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}


def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)


def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}


def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out


def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))


def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> None:
    try:
        ff.extend(fn())
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OBX-907", title="Internal check error", file=display, severity="info",
                          evidence=type(e).__name__ + ": " + str(e)))


_COMPONENTS: List[Tuple[str, str, Any]] = [
    ("grub", "GRUB2 bootloader", audit_grub),
    ("sdboot", "systemd-boot", audit_sdboot),
    ("cmdline", "Kernel command line", audit_cmdline),
    ("secureboot", "Secure Boot / MOK", audit_secureboot),
    ("initramfs", "initramfs", audit_initramfs),
    ("boot", "/boot & ESP permissions", audit_perms),
    ("crypto", "Boot encryption layout", audit_crypto),
]


def _has_data(bc: BootChain, key: str) -> bool:
    """False if there is nothing this part could judge."""
    if key == "cmdline":
        return bool(bc.sources)
    if key == "secureboot":
        return bool(not bc.ctx.root or bc.sb_state_file or bc.mok_list_file or bc.p("/sys/firmware").is_dir())
    if key == "initramfs":
        return bool(initrd_images(bc)) or any(bc.p(d).exists() for d in (
            "/etc/initramfs-tools", "/etc/dracut.conf", "/etc/dracut.conf.d", "/etc/cryptsetup-initramfs"))
    if key == "boot":
        return bc.p("/boot").is_dir() or bc.p("/efi").is_dir()
    if key == "crypto":
        return bc.p("/etc/crypttab").is_file() or bc.p("/etc/fstab").is_file()
    return True


def audit_chain(bc: BootChain, only: Optional[List[str]] = None) -> Dict[str, Any]:
    t0 = time.time()
    if not bc.sources and not bc.grub_cfgs and bc.loader_conf is None:
        bc.load()
    reports: List[Dict[str, Any]] = []
    absent: List[str] = []
    for key, label, fn in _COMPONENTS:
        if only and key not in only:
            continue
        if key == "grub" and not bc.has_grub():
            continue
        if key == "sdboot" and not bc.has_sdboot():
            continue
        if key == "boot" and not CONFIG.get("check_perms", True):
            continue
        if not _has_data(bc, key):
            absent.append(label)
            continue
        ff: List[Dict[str, Any]] = []
        summ: Dict[str, Any] = {}
        t1 = time.time()
        try:
            got, summ = fn(bc)
            ff.extend(got)
        except Exception as e:  # never let one check kill the audit
            ff.append(finding("OBX-907", title="Internal check error", file=label, severity="info",
                              evidence=type(e).__name__ + ": " + str(e)))
        if key == "secureboot":
            _safe_run(ff, lambda: secureboot_lockdown_check(bc), label)
        ff = sort_findings(dedupe(ff))
        reports.append({"target": label, "kind": key, "role": summ.get("role", label), "summary": summ,
                        "findings": ff, "score": compute_score(ff), "elapsed": round(time.time() - t1, 3),
                        "timestamp": stamp(utc=True) + "Z"})
    if not reports:
        return {"tool": "OBootX", "version": __version__, "generated": stamp(utc=True) + "Z",
                "root": str(bc.ctx.root) if bc.ctx.root else None, "host": bc.ctx.label(),
                "elapsed": round(time.time() - t0, 3), "reports": [], "overall": compute_score([])}
    inv: List[Dict[str, Any]] = []
    for disp, e in bc.errors:
        inv.append(finding("OBX-908", file=disp, evidence=e))
    if not bc.has_grub() and not bc.has_sdboot() and (not only or "grub" in only or "sdboot" in only):
        inv.append(finding("OBX-909", evidence="searched /boot/grub*, /etc/default/grub, /boot/loader, /efi/loader"))
    if absent:
        inv.append(finding("OBX-906", title="Not graded, nothing found", evidence=", ".join(absent)))
    inv.append(finding("OBX-906", evidence="grub=" + str(bc.has_grub()) + " systemd-boot=" + str(bc.has_sdboot()) +
                       " cmdline sources=" + str(len(bc.sources)) + " secure-boot=" +
                       {True: "on", False: "off", None: "unknown"}[bc.sb_enabled]))
    reports.append({"target": "Inventory", "kind": "parser", "role": "Inventory", "summary": {},
                    "findings": inv, "score": compute_score(inv), "elapsed": 0.0,
                    "timestamp": stamp(utc=True) + "Z"})
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OBootX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(bc.ctx.root) if bc.ctx.root else None, "host": bc.ctx.label(),
            "elapsed": round(time.time() - t0, 3), "reports": reports, "overall": compute_score(allf)}


def run_audit(root: Optional[str] = None, cmdline: Optional[str] = None, sb_state: Optional[str] = None,
              mok_list: Optional[str] = None, live_mokutil: bool = False,
              only: Optional[List[str]] = None) -> Dict[str, Any]:
    bc = BootChain(Ctx(root), cmdline=cmdline, sb_state=sb_state, mok_list=mok_list,
                   live_mokutil=live_mokutil).load()
    return audit_chain(bc, only)


def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out


def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
