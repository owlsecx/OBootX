<h1 align="center">🦉 OBootX</h1>

<p align="center"><b>Offline Linux Boot-Chain Security Auditor</b><br/>
GRUB2 · systemd-boot · kernel cmdline · Secure Boot / MOK · initramfs · /boot &amp; ESP</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OHarden-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OBootX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only systems you administer. OBootX reads the boot chain offline and changes nothing. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OBootX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OBootX audits the Linux boot chain for the gaps that let an attacker tamper with
early boot: an unprotected GRUB2 / systemd-boot menu, a weak or missing kernel
command line (lockdown, IOMMU, `init=` exposure), Secure Boot / MOK state, an
unsigned or world-readable initramfs, loose `/boot` and ESP permissions, and
missing boot-disk encryption. It scores the result A+…F and prints hardened
configuration templates.

---

## 💭 Why I built this

Everyone hardens the running system and forgets that the boot chain decides what
"the running system" even is. The checks are scattered across GRUB config, the
kernel cmdline, `mokutil`, the ESP mount options and LUKS headers — easy to get
half-right. I wanted one offline auditor that reads all of it from `/boot` (or a
mounted image), tells me where early boot can be subverted, and hands me the
exact config to fix it, without touching the bootloader. That is OBootX.

---

## ✨ Features

- **GRUB2** and **systemd-boot** configuration audit (menu protection, scripts)
- **Kernel command line** review — lockdown, IOMMU, `init=`/debug exposure
- **Secure Boot / MOK** state and key hygiene
- **initramfs** inspection, **/boot** and **ESP** permission checks
- **Boot-disk encryption** layout (LUKS / PBKDF2 iterations)
- CWE + MITRE ATT&CK mapping, 0–100 score, A+…F grade
- Hardened configuration templates; `--demo` self-test; `--fail-on` CI gate
- Exports HTML / TXT / MD / JSON / CSV / SARIF; `--root` for mounted images
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any mokutil setting is refused instead of graded

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OBootX` from the
[v2.0.0 release](https://github.com/owlsecx/OBootX/releases/tag/v2.0.0):

```bash
chmod +x OBootX
./OBootX
```

**From source:**

```bash
git clone https://github.com/owlsecx/OBootX.git
cd OBootX
python3 -m obootx --help
```

---

## 🚀 Usage

```bash
OBootX                                   # interactive menu
OBootX --demo                            # self-test
OBootX --scan                            # audit this host's boot chain
OBootX --root /mnt/image --format sarif -o boot.sarif --fail-on high
OBootX --list-rules
OBootX --root ./image -o report.html            # the file name decides the format
OBootX --root ./image --accept accepted.json    # known exceptions, see below
OBootX --root ./image --baseline old.json       # new and resolved findings
OBootX --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a mokutil configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "OBX-001", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

Run `python3 -m obootx` with no arguments for the interactive menu where available. `--help` lists every option.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
obootx/
obootx/__init__.py
obootx/__main__.py
obootx/ansi.py
obootx/audit.py
obootx/boot_chain.py
obootx/cli.py
obootx/configuration.py
obootx/demo.py
obootx/encryption.py
obootx/entry.py
obootx/esp_perms.py
obootx/findings.py
obootx/grub2.py
obootx/hardened_templates.py
obootx/kernel_cmdline.py
obootx/knowledge.py
obootx/menu.py
obootx/modules.py
obootx/paths.py
obootx/rendering.py
obootx/rules.py
obootx/save.py
obootx/secure_boot.py
obootx/systemd_boot.py
obootx/identity.py
obootx/accepted.py
obootx/compare.py
obootx/html_report.py
obootx/htmlkit.py
obootx/interrupt.py
obootx/presence.py
obootx/recognise.py
obootx/ui.py
```

---

## 🔍 Transparency

OBootX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** Verify it
yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OBootX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
