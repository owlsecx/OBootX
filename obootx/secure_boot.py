from __future__ import annotations

from .presence import path_exists, path_is_dir, path_is_file
import gzip
import lzma
import re
import shutil
import stat
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .boot_chain import BootChain
from .configuration import CONFIG
from .knowledge import _EFI_GLOBAL, _EFI_SHIM, _PRIVKEY_MAGIC, _SECRET_NAME_OK_RE, _SECRET_NAME_RE, _SHELL_LIKE, _TEST_KEY_RE, classify_dangerous
from .paths import file_uid, is_group_readable, is_group_writable, is_world_readable, is_world_writable, mask_secret, mode_str, parse_shell_vars, read_text, safe_listdir, tokenize_cmdline
from .rules import finding

def read_efivar(path: Path) -> Optional[bytes]:
    """efivarfs files: 4-byte attributes followed by the payload."""
    try:
        with open(path, "rb") as f:
            data = f.read(4096)
    except OSError:
        return None
    return data[4:] if len(data) > 4 else b""


def parse_sb_state(text: str) -> Dict[str, Optional[bool]]:
    t = text.lower()
    out: Dict[str, Optional[bool]] = {"enabled": None, "setup": None, "validation_off": None}
    if "secureboot enabled" in t:
        out["enabled"] = True
    elif "secureboot disabled" in t or "efi variables are not supported" in t:
        out["enabled"] = False
    if "platform is in setup mode" in t or "setupmode: 1" in t:
        out["setup"] = True
    if "secureboot validation is disabled in shim" in t or "validation is disabled" in t:
        out["validation_off"] = True
    return out


_MONTHS = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct",
                                        "nov", "dec"), 1)}


def _parse_cert_date(s: str) -> Optional[datetime]:
    m = re.search(r"([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})", s)
    if not m:
        return None
    try:
        return datetime(int(m.group(6)), _MONTHS[m.group(1).lower()], int(m.group(2)), int(m.group(3)),
                        int(m.group(4)), int(m.group(5)), tzinfo=timezone.utc)
    except (KeyError, ValueError):
        return None


def parse_mok_list(text: str) -> List[Dict[str, Any]]:
    """Parse `mokutil --list-enrolled` text (openssl-like X.509 dumps separated by [key N])."""
    keys: List[Dict[str, Any]] = []
    blocks = re.split(r"^\s*\[key\s+\d+\]\s*$", text, flags=re.M)
    for b in blocks:
        if not b.strip() or ("Subject" not in b and "SHA1 Fingerprint" not in b):
            continue
        k: Dict[str, Any] = {"subject": "", "issuer": "", "not_after": None, "sigalg": "", "bits": 0, "fp": ""}
        for ln in b.splitlines():
            s = ln.strip()
            if s.startswith("Subject:"):
                k["subject"] = s[8:].strip()
            elif s.startswith("Issuer:"):
                k["issuer"] = s[7:].strip()
            elif s.startswith("Not After"):
                k["not_after"] = _parse_cert_date(s)
            elif s.startswith("Signature Algorithm:") and not k["sigalg"]:
                k["sigalg"] = s.split(":", 1)[1].strip()
            elif "Public-Key:" in s:
                m = re.search(r"\((\d+)\s*bit", s)
                if m:
                    k["bits"] = int(m.group(1))
            elif s.startswith("SHA1 Fingerprint"):
                k["fp"] = s.split("=", 1)[-1].split(":", 1)[-1].strip()
        keys.append(k)
    return keys


def _run_mokutil(args: List[str]) -> Optional[str]:
    exe = shutil.which("mokutil")
    if not exe:
        return None
    try:
        r = subprocess.run([exe] + args, capture_output=True, text=True, timeout=10)
        return (r.stdout or "") + (r.stderr or "")
    except (OSError, subprocess.SubprocessError):
        return None


def audit_secureboot(bc: BootChain) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    summ: Dict[str, Any] = {"role": "Secure Boot / MOK"}
    state: Dict[str, Optional[bool]] = {"enabled": None, "setup": None, "validation_off": None}
    src = ""
    sb_text: Optional[str] = None
    sb_file = ""
    if bc.sb_state_file:
        sb_text = read_text(Path(bc.sb_state_file).expanduser(), bc.errors, bc.sb_state_file)
        sb_file = bc.sb_state_file
    elif bc.live_mokutil and not bc.ctx.root:
        sb_text = _run_mokutil(["--sb-state"])
        sb_file = "mokutil --sb-state"
    if sb_text:
        state = parse_sb_state(sb_text)
        src = sb_file
    efi_dir = bc.p("/sys/firmware/efi")
    vars_dir = efi_dir / "efivars"
    if path_is_dir(efi_dir):
        bc.efi = True
    if path_is_dir(vars_dir):
        sbv = read_efivar(vars_dir / ("SecureBoot-" + _EFI_GLOBAL))
        if sbv is not None and state["enabled"] is None:
            state["enabled"] = bool(sbv[:1] == b"\x01")
            src = src or bc.d(vars_dir)
        smv = read_efivar(vars_dir / ("SetupMode-" + _EFI_GLOBAL))
        if smv is not None and state["setup"] is None:
            state["setup"] = bool(smv[:1] == b"\x01")
        for name in ("MokSBStateRT-" + _EFI_SHIM, "MokSBState-" + _EFI_SHIM):
            mv = read_efivar(vars_dir / name)
            if mv is not None and mv[:1] == b"\x01":
                state["validation_off"] = True
        pend = [n for n in ("MokNew-" + _EFI_SHIM, "MokDel-" + _EFI_SHIM, "MokPW-" + _EFI_SHIM)
                if path_exists(vars_dir / n)]
        if pend:
            ff.append(finding("OBX-411", file=bc.d(vars_dir), evidence=", ".join(p.split("-")[0] for p in pend)))
    if state["enabled"] is None:
        if bc.efi is False or (path_is_dir(bc.p("/sys/firmware")) and not path_is_dir(efi_dir)):
            ff.append(finding("OBX-412", evidence="/sys/firmware/efi absent"))
        else:
            ff.append(finding("OBX-404"))
    elif state["enabled"]:
        bc.sb_enabled = True
        ff.append(finding("OBX-409", evidence="SecureBoot enabled (" + src + ")"))
    else:
        bc.sb_enabled = False
        ff.append(finding("OBX-401", file=src, evidence="SecureBoot disabled"))
    if state["setup"]:
        ff.append(finding("OBX-402", file=src, evidence="SetupMode=1"))
    if state["validation_off"]:
        ff.append(finding("OBX-403", file=src, evidence="MokSBState: validation disabled in shim"))
    mok_text: Optional[str] = None
    mok_src = ""
    if bc.mok_list_file:
        mok_text = read_text(Path(bc.mok_list_file).expanduser(), bc.errors, bc.mok_list_file)
        mok_src = bc.mok_list_file
    elif bc.live_mokutil and not bc.ctx.root:
        mok_text = _run_mokutil(["--list-enrolled"])
        mok_src = "mokutil --list-enrolled"
    keys = parse_mok_list(mok_text) if mok_text else []
    now = datetime.now(timezone.utc)
    for k in keys:
        who = (k["subject"] or k["issuer"] or k["fp"])[:90]
        if _TEST_KEY_RE.search(k["subject"] + " " + k["issuer"]):
            ff.append(finding("OBX-405", file=mok_src, evidence=who))
        if k["not_after"] is not None and k["not_after"] < now:
            ff.append(finding("OBX-406", file=mok_src, evidence=who + " — expired " +
                              k["not_after"].strftime("%Y-%m-%d")))
        if "sha1" in k["sigalg"].lower() or (k["bits"] and k["bits"] < 2048):
            ff.append(finding("OBX-410", file=mok_src, evidence=who + " — " + (k["sigalg"] or "?") + " " +
                              str(k["bits"] or "?") + " bit"))
    if len(keys) > 5:
        ff.append(finding("OBX-407", file=mok_src, evidence=str(len(keys)) + " MOKs enrolled"))
    summ.update({"source": src or "none", "secure boot": {True: "enabled", False: "DISABLED", None: "unknown"}[
        state["enabled"]], "setup mode": str(bool(state["setup"])),
        "shim validation": "DISABLED" if state["validation_off"] else "on/unknown", "MOKs": str(len(keys))})
    return ff, summ


def secureboot_lockdown_check(bc: BootChain) -> List[Dict[str, Any]]:
    if bc.sb_enabled and not bc.lockdown_requested and bc.effective is not None:
        return [finding("OBX-408", file=bc.effective[2], evidence="Secure Boot on, lockdown= not on cmdline")]
    return []


def _decompress(blob: bytes) -> Tuple[Optional[bytes], str]:
    if blob[:2] == b"\x1f\x8b":
        try:
            return gzip.decompress(blob), "gzip"
        except (OSError, EOFError, ValueError):
            # gzip.decompress rejects trailing garbage; fall back to a streaming decoder
            try:
                import zlib
                d = zlib.decompressobj(16 + zlib.MAX_WBITS)
                return d.decompress(blob), "gzip"
            except Exception:
                return None, "gzip (corrupt)"
    if blob[:6] == b"\xfd7zXZ\x00":
        try:
            dec = lzma.LZMADecompressor()
            return dec.decompress(blob), "xz"
        except lzma.LZMAError:
            return None, "xz (corrupt)"
    if blob[:3] == b"\x5d\x00\x00":
        try:
            dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
            return dec.decompress(blob), "lzma"
        except lzma.LZMAError:
            return None, "lzma (corrupt)"
    if blob[:4] == b"\x28\xb5\x2f\xfd":
        return None, "zstd"
    if blob[:4] in (b"\x04\x22\x4d\x18", b"\x02\x21\x4c\x18"):
        return None, "lz4"
    if blob[:6] in (b"070701", b"070702"):
        return blob, "cpio"
    return None, "unknown"


def cpio_entries(data: bytes, limit: int = 200000) -> Tuple[List[Tuple[str, int, bytes]], int]:
    """Yield (name, mode, head-of-content) for every member of a newc archive; returns (entries, end offset)."""
    out: List[Tuple[str, int, bytes]] = []
    off = 0
    n = len(data)
    while off + 110 <= n and len(out) < limit:
        hdr = data[off:off + 110]
        if hdr[:6] not in (b"070701", b"070702"):
            break
        try:
            mode = int(hdr[14:22], 16)
            fsize = int(hdr[54:62], 16)
            nsize = int(hdr[94:102], 16)
        except ValueError:
            break
        name_start = off + 110
        name = data[name_start:name_start + nsize - 1].decode("utf-8", "replace")
        doff = (name_start + nsize + 3) & ~3
        content = data[doff:doff + min(fsize, 4096)]
        off = (doff + fsize + 3) & ~3
        if name == "TRAILER!!!":
            # skip zero padding between concatenated archives
            while off < n and data[off:off + 1] == b"\x00":
                off += 1
            break
        out.append((name, mode, content))
    return out, off


def scan_initramfs(path: Path, max_mb: int = 256) -> Dict[str, Any]:
    res: Dict[str, Any] = {"formats": [], "files": 0, "secrets": [], "error": ""}
    try:
        size = path.stat().st_size
        if size > max_mb * 1024 * 1024:
            res["error"] = "image larger than " + str(max_mb) + " MiB"
            return res
        blob = path.read_bytes()
    except OSError as e:
        res["error"] = type(e).__name__ + ": " + str(e)
        return res
    off = 0
    rounds = 0
    while off < len(blob) and rounds < 8:
        rounds += 1
        seg = blob[off:]
        data, fmt = _decompress(seg)
        res["formats"].append(fmt)
        if data is None:
            if fmt in ("zstd", "lz4", "unknown") and res["files"] == 0:
                res["error"] = "compression '" + fmt + "' not supported by the Python stdlib"
            break
        ents, end = cpio_entries(data)
        res["files"] += len(ents)
        for name, mode, head in ents:
            if not stat.S_ISREG(mode):
                continue
            full = "/" + name.lstrip("./")
            hit = ""
            if any(head.startswith(m) or m in head[:200] for m in _PRIVKEY_MAGIC):
                hit = "private key material"
            elif _SECRET_NAME_RE.search(full) and not _SECRET_NAME_OK_RE.search(full):
                hit = "secret-looking file name"
            if hit:
                res["secrets"].append((full, hit))
        if fmt != "cpio":
            break          # compressed main archive is last
        off += end
        # align to next archive start (early microcode cpio + compressed main image)
        nxt = blob.find(b"\x1f\x8b", off)
        cands = [x for x in (nxt, blob.find(b"\xfd7zXZ\x00", off), blob.find(b"070701", off),
                             blob.find(b"\x28\xb5\x2f\xfd", off)) if x >= 0]
        if not cands:
            break
        off = min(cands)
    return res


def initrd_images(bc: BootChain) -> List[Path]:
    out: List[Path] = []
    for f in safe_listdir(bc.p("/boot")):
        if path_is_file(f) and re.match(r"^(initrd(\.img)?|initramfs)([-.].*)?$", f.name) and "kdump" not in f.name:
            out.append(f)
    return out


def _ini_conf_files(bc: BootChain) -> List[Path]:
    fs = [bc.p("/etc/initramfs-tools/initramfs.conf")]
    fs += [f for f in safe_listdir(bc.p("/etc/initramfs-tools/conf.d")) if path_is_file(f)]
    return [f for f in fs if path_is_file(f)]


def audit_initramfs(bc: BootChain) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    summ: Dict[str, Any] = {"role": "initramfs"}
    builder = []
    umask_ok = True
    keyfile_pattern = ""
    # initramfs-tools ------------------------------------------------------
    it_conf = _ini_conf_files(bc)
    if it_conf:
        builder.append("initramfs-tools")
        merged: Dict[str, str] = {}
        where: Dict[str, Tuple[str, int]] = {}
        for f in it_conf:
            v, ln = parse_shell_vars(bc.text(f) or "")
            for k in v:
                merged[k] = v[k]
                where[k] = (bc.d(f), ln[k])
        um = merged.get("UMASK", "")
        if um and um.lstrip("0") not in ("77", "077"):
            umask_ok = False
            w = where["UMASK"]
            ff.append(finding("OBX-503", file=w[0], line=w[1], evidence="UMASK=" + um))
    ch = bc.p("/etc/cryptsetup-initramfs/conf-hook")
    if path_is_file(ch):
        v, ln = parse_shell_vars(bc.text(ch) or "")
        keyfile_pattern = v.get("KEYFILE_PATTERN", "")
        if keyfile_pattern:
            ff.append(finding("OBX-504", file=bc.d(ch), line=ln.get("KEYFILE_PATTERN", 0),
                              evidence="KEYFILE_PATTERN=" + keyfile_pattern))
    for hd in ("/etc/initramfs-tools/hooks", "/etc/initramfs-tools/scripts", "/etc/initramfs-tools/conf.d",
               "/etc/dracut.conf.d", "/usr/lib/dracut/modules.d"):
        base = bc.p(hd)
        if not path_is_dir(base):
            continue
        stack = [base]
        cnt = 0
        while stack and cnt < 500:
            cur = stack.pop()
            for f in safe_listdir(cur):
                cnt += 1
                if f.is_symlink():
                    continue
                if path_is_dir(f):
                    stack.append(f)
                if is_world_writable(f) or (is_group_writable(f) and not path_is_dir(f)):
                    ff.append(finding("OBX-511", file=bc.d(f), evidence=mode_str(f)))
    # dropbear ---------------------------------------------------------------
    for ddir in ("/etc/dropbear/initramfs", "/etc/dropbear-initramfs"):
        dd = bc.p(ddir)
        if not path_is_dir(dd):
            continue
        builder.append("dropbear")
        ak = dd / "authorized_keys"
        if path_is_file(ak):
            if is_world_readable(ak) or is_group_writable(ak) or is_world_writable(ak):
                ff.append(finding("OBX-506", file=bc.d(ak), evidence=mode_str(ak)))
            for i, ln in enumerate((bc.text(ak) or "").splitlines(), 1):
                s = ln.strip()
                if not s or s.startswith("#"):
                    continue
                if not re.search(r'command="[^"]*cryptroot-unlock', s) or "no-port-forwarding" not in s:
                    ff.append(finding("OBX-505", file=bc.d(ak), line=i, evidence=mask_secret(s[:60])))
        cfg = dd / "config"
        if path_is_file(cfg):
            v, ln = parse_shell_vars(bc.text(cfg) or "")
            opts = v.get("DROPBEAR_OPTIONS", "")
            if not ("-s" in opts.split() and "-j" in opts.split() and "-k" in opts.split()):
                ff.append(finding("OBX-507", file=bc.d(cfg), line=ln.get("DROPBEAR_OPTIONS", 0),
                                  evidence="DROPBEAR_OPTIONS=" + (opts or "<unset>")))
        for hk in safe_listdir(dd):
            if hk.name.startswith("dropbear_") and hk.name.endswith("_host_key"):
                if is_world_readable(hk) or is_group_readable(hk):
                    ff.append(finding("OBX-516", file=bc.d(hk), evidence=mode_str(hk)))
    # dracut -----------------------------------------------------------------
    dfiles = [bc.p("/etc/dracut.conf")] + [f for f in safe_listdir(bc.p("/etc/dracut.conf.d")) if f.suffix == ".conf"]
    dfiles = [f for f in dfiles if path_is_file(f)]
    if dfiles:
        builder.append("dracut")
    for f in dfiles:
        v, ln = parse_shell_vars(bc.text(f) or "")
        for key in ("install_items", "install_optional_items"):
            for item in v.get(key, "").split():
                if _SECRET_NAME_RE.search(item) and not _SECRET_NAME_OK_RE.search(item):
                    ff.append(finding("OBX-508", file=bc.d(f), line=ln.get(key, 0), evidence=key + ": " + item))
        if v.get("early_microcode", "").lower() == "no":
            ff.append(finding("OBX-509", file=bc.d(f), line=ln.get("early_microcode", 0), evidence='early_microcode="no"'))
        if re.search(r"\bdebug\b", v.get("add_dracutmodules", "")):
            ff.append(finding("OBX-510", file=bc.d(f), line=ln.get("add_dracutmodules", 0),
                              evidence="add_dracutmodules=" + v["add_dracutmodules"]))
        kc = v.get("kernel_cmdline", "")
        for rid, ev in classify_dangerous(tokenize_cmdline(kc)):
            if rid in _SHELL_LIKE:
                ff.append(finding("OBX-510", file=bc.d(f), line=ln.get("kernel_cmdline", 0), evidence="kernel_cmdline: " + ev))
        um = v.get("umask", "")
        if um and um.lstrip("0") not in ("77", "077"):
            umask_ok = False
            ff.append(finding("OBX-503", file=bc.d(f), line=ln.get("umask", 0), evidence="umask=" + um))
    # images -----------------------------------------------------------------
    imgs = initrd_images(bc)
    scanned = 0
    with_secrets = 0
    for img in imgs:
        disp = bc.d(img)
        if is_world_writable(img) or is_group_writable(img) or (file_uid(img) not in (0, None) and not bc.ctx.root):
            ff.append(finding("OBX-512", file=disp, evidence=mode_str(img)))
        secrets: List[Tuple[str, str]] = []
        if CONFIG.get("scan_initramfs", True):
            res = scan_initramfs(img, int(CONFIG.get("max_initrd_mb", 256)))
            if res["error"]:
                ff.append(finding("OBX-514", file=disp, evidence=res["error"]))
            else:
                scanned += 1
                secrets = res["secrets"]
                for name, why in secrets[:12]:
                    ff.append(finding("OBX-501", file=disp, evidence=name + " (" + why + ")"))
        if secrets or keyfile_pattern:
            with_secrets += 1
            if is_world_readable(img) or is_group_readable(img):
                ff.append(finding("OBX-502", file=disp, evidence=mode_str(img) + " and contains " +
                                  (str(len(secrets)) + " secret(s)" if secrets else "KEYFILE_PATTERN keyfiles")))
        elif is_world_readable(img):
            ff.append(finding("OBX-513", file=disp, evidence=mode_str(img)))
    ff.append(finding("OBX-515", evidence="builders: " + (", ".join(builder) or "none") + "; images: " +
                      str(len(imgs)) + " (" + str(scanned) + " scanned)"))
    summ.update({"builders": ", ".join(builder) or "none", "images": str(len(imgs)), "scanned": str(scanned),
                 "images with secrets": str(with_secrets), "umask 0077": str(umask_ok)})
    return ff, summ
