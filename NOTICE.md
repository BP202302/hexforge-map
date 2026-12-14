# Credits

HexForge Map is small on purpose: it stitches together ideas and data that other
projects already got right. Thank you to all of them.

| Project | What we use | License |
|---|---|---|
| [gitleaks](https://github.com/gitleaks/gitleaks) | The secret patterns in `hexforge_map/detect/rules.py` are adapted from its rule set (simplified to Python regex, fewer rules). | MIT, Copyright (c) 2019 Zachary Rice |
| [OSV.dev](https://osv.dev) | Known-vulnerability lookups for pinned dependencies, through its public API. Only package names and versions are sent. Skipped with `--offline`. | API by Google, Apache-2.0; advisory data under each source's license (see osv.dev) |
| [STRIDE](https://learn.microsoft.com/azure/security/develop/threat-modeling-tool-threats) | The threat categories every finding is tagged with (Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege). | Methodology from Microsoft (Kohnfelder and Garg, 1999) |
| [CWE](https://cwe.mitre.org) | Weakness ids on each rule. | © MITRE, free to use |
| [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) | Output format for GitHub code scanning. | OASIS standard |
| [Agent Skills](https://agentskills.io) | The `skills/hexforge-map/SKILL.md` format, so Claude Code, Codex, Cursor and OpenCode can run the review step. | Open format |
| [PyInstaller](https://pyinstaller.org) | Builds the downloadable executables. Its bootloader is bundled into each executable. | GPL-2.0 with the PyInstaller bootloader exception, which allows distributing the built executables under any license |
| [Python](https://www.python.org) | The interpreter and standard library bundled inside the executables. | Python Software Foundation License |
| [Tcl/Tk](https://www.tcl-lang.org) | The window toolkit (through tkinter) bundled inside the desktop app. | BSD-style Tcl/Tk license |
| [RealWorld](https://github.com/gothinkster/realworld) example apps | Scan targets used to check the Go, Spring, Laravel and Rails detection by hand. Not included in this repo. | MIT |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) | Only as a scan target for the demo map in `docs/demo/`. The map quotes short code snippets from v17.1.1. | MIT, Copyright (c) 2014-2024 Bjoern Kimminich and the OWASP Juice Shop contributors |

No code from these projects is vendored. The rule ideas for injection, SSRF, XSS and
unsafe deserialization follow the public OWASP Top 10 and CWE descriptions.
