# PersistScan

> **Status:** Early Scaffold / Planning

Cross-platform persistence & startup auditor for **Windows, macOS, and Linux**. Snapshots autoruns, scheduled tasks/LaunchAgents/systemd units, and flags unsigned binaries or YARA matches.

## Planned Features

- Unified JSON snapshot across Windows, macOS, and Linux
- Baseline diffing (spot newly added startup entries after installs/incidents)
- Code-signature verification & optional YARA scanning
- Exportable HTML / Markdown audit report

> **Authorized Use Only:** Defensive auditing tool for machines you own or administer.
