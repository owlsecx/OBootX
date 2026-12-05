from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .boot_chain import BootChain
from .knowledge import classify_dangerous, missing_hardening
from .paths import cmd_params, tokenize_cmdline
from .rules import finding

def audit_cmdline(bc: BootChain) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    summ: Dict[str, Any] = {"role": "Kernel cmdline"}
    if not bc.sources:
        ff.append(finding("OBX-906", evidence="no kernel command line available (no /proc/cmdline, GRUB or"
                                              " loader entries) — pass --cmdline"))
        return ff, summ
    eff = bc.effective
    for label, cl, f, ln in bc.sources:
        # GRUB defaults are reported by the GRUB auditor; loader shell entries by the sd-boot auditor.
        if label.startswith("GRUB_CMDLINE") and eff is not None and eff[0] != label:
            continue
        for rid, ev in classify_dangerous(tokenize_cmdline(cl)):
            ff.append(finding(rid, file=f, line=ln, evidence=ev + "   [" + label + "]"))
    if eff is not None:
        toks = tokenize_cmdline(eff[1])
        p = cmd_params(toks)
        bc.lockdown_requested = p.get("lockdown", "") in ("integrity", "confidentiality")
        for rid, ev in missing_hardening(toks):
            ff.append(finding(rid, file=eff[2], line=eff[3], evidence=ev + "   [" + eff[0] + "]"))
        shown = " ".join(toks)
        summ.update({"source": eff[0], "cmdline": shown[:160] + ("…" if len(shown) > 160 else ""),
                     "parameters": str(len(toks)),
                     "lockdown": p.get("lockdown", "none"),
                     "mitigations": p.get("mitigations", "auto"),
                     "LSM": p.get("lsm", p.get("security", "kernel default"))})
    return ff, summ
