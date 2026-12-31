from __future__ import annotations

from .presence import path_is_file
import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .knowledge import _GRUB_CFG_CANDIDATES, _LOADER_DIRS
from .paths import Ctx, parse_shell_vars, read_text, safe_listdir

class BootChain:
    """Everything OBootX knows about one boot chain (live host or offline tree)."""

    def __init__(self, ctx: Ctx, cmdline: Optional[str] = None, sb_state: Optional[str] = None,
                 mok_list: Optional[str] = None, live_mokutil: bool = False) -> None:
        self.ctx = ctx
        self.errors: List[Tuple[str, str]] = []
        self.cmdline_arg = cmdline
        self.sb_state_file = sb_state
        self.mok_list_file = mok_list
        self.live_mokutil = live_mokutil
        self.grub_default: Dict[str, str] = {}
        self.grub_default_lines: Dict[str, int] = {}
        self.grub_default_path: Optional[Path] = None
        self.grub_cfgs: List[Path] = []
        self.grub_d: List[Path] = []
        self.loader_conf: Optional[Path] = None
        self.loader_entries: List[Path] = []
        self.proc_cmdline: Optional[str] = None
        self.sources: List[Tuple[str, str, str, int]] = []   # (label, cmdline, file, line)
        self.effective: Optional[Tuple[str, str, str, int]] = None
        self.sb_enabled: Optional[bool] = None
        self.efi: Optional[bool] = None
        self.lockdown_requested = False

    def p(self, path: str) -> Path:
        return self.ctx.real(path)

    def d(self, real: Path) -> str:
        return self.ctx.display(real)

    def text(self, real: Path) -> Optional[str]:
        return read_text(real, self.errors, self.d(real))

    def load(self) -> "BootChain":
        dg = self.p("/etc/default/grub")
        if path_is_file(dg):
            self.grub_default_path = dg
            t = self.text(dg) or ""
            extra = ""
            dd = self.p("/etc/default/grub.d")
            for f in safe_listdir(dd):
                if f.suffix == ".cfg" and path_is_file(f):
                    extra += "\n" + (self.text(f) or "")
            self.grub_default, self.grub_default_lines = parse_shell_vars(t + extra)
        seen: Set[str] = set()
        for c in _GRUB_CFG_CANDIDATES:
            rp = self.p(c)
            if path_is_file(rp):
                try:
                    key = str(rp.resolve())
                except OSError:
                    key = str(rp)
                if key not in seen:
                    seen.add(key)
                    self.grub_cfgs.append(rp)
        self.grub_d = [f for f in safe_listdir(self.p("/etc/grub.d")) if path_is_file(f)]
        for ld in _LOADER_DIRS:
            rp = self.p(ld)
            if path_is_file(rp / "loader.conf") and self.loader_conf is None:
                self.loader_conf = rp / "loader.conf"
            for e in safe_listdir(rp / "entries"):
                if e.suffix == ".conf" and e not in self.loader_entries:
                    self.loader_entries.append(e)
        self._collect_cmdlines()
        return self

    def _collect_cmdlines(self) -> None:
        if self.cmdline_arg is not None:
            self.sources.append(("--cmdline", self.cmdline_arg, "<argument>", 0))
        pc = self.p("/proc/cmdline")
        if path_is_file(pc):
            t = self.text(pc)
            if t is not None:
                self.proc_cmdline = t.strip().replace("\x00", " ")
                self.sources.append(("running kernel", self.proc_cmdline, self.d(pc), 0))
        if self.grub_default:
            joined = (self.grub_default.get("GRUB_CMDLINE_LINUX", "") + " " +
                      self.grub_default.get("GRUB_CMDLINE_LINUX_DEFAULT", "")).strip()
            ln = self.grub_default_lines.get("GRUB_CMDLINE_LINUX_DEFAULT",
                                             self.grub_default_lines.get("GRUB_CMDLINE_LINUX", 0))
            self.sources.append(("GRUB_CMDLINE_LINUX[_DEFAULT]", joined,
                                 self.d(self.grub_default_path) if self.grub_default_path else "", ln))
        kc = self.p("/etc/kernel/cmdline")
        if path_is_file(kc):
            t = self.text(kc) or ""
            self.sources.append(("/etc/kernel/cmdline (UKI / kernel-install)", " ".join(t.split()), self.d(kc), 1))
        for e in self.loader_entries:
            t = self.text(e) or ""
            for i, ln in enumerate(t.splitlines(), 1):
                m = re.match(r"^\s*options\s+(.*)$", ln)
                if m:
                    self.sources.append(("loader entry " + e.name, m.group(1).strip(), self.d(e), i))
        # effective cmdline: explicit > running > grub default > kernel/cmdline > first entry
        for s in self.sources:
            if s[0] in ("--cmdline", "running kernel"):
                self.effective = s
                break
        if self.effective is None and self.sources:
            self.effective = self.sources[0]

    def has_grub(self) -> bool:
        return bool(self.grub_cfgs or self.grub_default_path or self.grub_d)

    def has_sdboot(self) -> bool:
        return self.loader_conf is not None or bool(self.loader_entries)
