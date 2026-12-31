from __future__ import annotations

from .presence import path_entries
import re
import shlex
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .configuration import CONFIG

class Ctx:
    """Audit context: an optional filesystem root for offline image / tree audits."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None

    def real(self, p: str) -> Path:
        p = (p or "").strip()
        if self.root:
            return self.root / p.lstrip("/")
        return Path(p)

    def display(self, real_path: Path) -> str:
        if self.root:
            try:
                return "/" + str(real_path.relative_to(self.root))
            except ValueError:
                return str(real_path)
        return str(real_path)

    def label(self) -> str:
        return str(self.root) if self.root else "localhost"


def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None


def file_uid(p: Path) -> Optional[int]:
    try:
        return p.stat().st_uid
    except OSError:
        return None


def is_world_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IROTH)


def is_group_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IRGRP)


def is_world_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWOTH)


def is_group_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWGRP)


def mode_str(p: Path) -> str:
    m = file_mode(p)
    if m is None:
        return "?"
    try:
        return oct(m)[2:].zfill(4) + " " + stat.filemode(p.stat().st_mode)
    except OSError:
        return oct(m)


def sticky(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_ISVTX)


def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]


def read_text(p: Path, errors: List[Tuple[str, str]], disp: str = "", limit: int = 4 * 1024 * 1024) -> Optional[str]:
    try:
        with open(p, "rb") as f:
            data = f.read(limit)
        return data.decode("utf-8", errors="replace")
    except FileNotFoundError:
        return None
    except OSError as e:
        errors.append((disp or str(p), type(e).__name__ + ": " + str(e)))
        return None


def safe_listdir(p: Path) -> List[Path]:
    try:
        return sorted(x for x in path_entries(p))
    except OSError:
        return []


def strip_comment(line: str) -> str:
    out = []
    q = ""
    for ch in line:
        if q:
            if ch == q:
                q = ""
        elif ch in ("'", '"'):
            q = ch
        elif ch == "#":
            break
        out.append(ch)
    return "".join(out).strip()


def parse_shell_vars(text: str) -> Tuple[Dict[str, str], Dict[str, int]]:
    """Parse KEY=value shell-style assignments (/etc/default/grub, initramfs.conf, dracut.conf)."""
    vals: Dict[str, str] = {}
    lines: Dict[str, int] = {}
    for i, raw in enumerate(text.splitlines(), 1):
        s = strip_comment(raw)
        if s.startswith("export "):
            s = s[7:].strip()
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(\+?=)(.*)$", s)
        if not m:
            continue
        k, op, v = m.group(1), m.group(2), m.group(3).strip()
        try:
            parts = shlex.split(v, posix=True) if v else [""]
            v2 = " ".join(parts)
        except ValueError:
            v2 = v.strip("\"'")
        v2 = re.sub(r"\$\{?" + re.escape(k) + r"\}?", vals.get(k, ""), v2).strip()
        if op == "+=":
            v2 = (vals.get(k, "") + " " + v2).strip()
        vals[k] = v2
        lines[k] = i
    return vals, lines


def tokenize_cmdline(s: str) -> List[str]:
    s = (s or "").strip()
    try:
        return shlex.split(s, posix=True)
    except ValueError:
        return s.split()


def norm_key(k: str) -> str:
    return k.replace("-", "_").lower()


def cmd_params(tokens: List[str]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for t in tokens:
        if t == "--":
            break
        if "=" in t:
            k, v = t.split("=", 1)
            out[norm_key(k)] = v
        else:
            out[norm_key(t)] = ""
    return out


def has_param(p: Dict[str, str], key: str, values: Optional[Tuple[str, ...]] = None) -> bool:
    k = norm_key(key)
    if k not in p:
        return False
    if values is None:
        return True
    return p[k].lower() in values
