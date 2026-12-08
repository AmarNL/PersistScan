"""PersistScan — Cross-platform defensive startup & persistence auditor."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import sys

VERSION = "0.1.0"

DEFAULT_INDICATORS: list[tuple[str, re.Pattern[str]]] = [
    ("Encoded PowerShell", re.compile(r"(?i)powershell.*(?:-enc|-encodedcommand)\b")),
    ("Temp Directory Execution", re.compile(r"(?i)(?:\\temp\\|/tmp/|/dev/shm/)")),
    ("Shell Download Pipe", re.compile(r"(?i)(?:curl|wget)\s+.*\|\s*(?:sh|bash)")),
    ("LOLBin Download", re.compile(r"(?i)\b(?:certutil\s+-urlcache|mshta|bitsadmin|regsvr32\s+/i)\b")),
]


@dataclass
class PersistenceEntry:
    platform: str
    category: str
    source: str
    name: str
    command: str
    matches: list[str] = field(default_factory=list)


def load_custom_rules(rules_path: Path) -> list[tuple[str, re.Pattern[str]]]:
    """Load YARA-lite / keyword rules from a text file (supports `name: regex` or plain keywords)."""
    rules: list[tuple[str, re.Pattern[str]]] = []
    for idx, raw in enumerate(rules_path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if ":" in line and not line.startswith("http"):
            name, pat = line.split(":", 1)
            rules.append((name.strip(), re.compile(pat.strip(), re.IGNORECASE)))
        else:
            rules.append((f"Rule-{idx}", re.compile(re.escape(line), re.IGNORECASE)))
    return rules


def evaluate_patterns(
    text: str,
    patterns: list[tuple[str, re.Pattern[str]]],
) -> list[str]:
    """Return names of all patterns matching text."""
    return [name for name, regex in patterns if regex.search(text)]


def collect_windows_registry(patterns: list[tuple[str, re.Pattern[str]]]) -> list[PersistenceEntry]:
    """Collect HKCU and HKLM Run/RunOnce entries on Windows."""
    if sys.platform != "win32":
        return []
    import winreg

    entries: list[PersistenceEntry] = []
    hives = [
        ("HKCU", winreg.HKEY_CURRENT_USER),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE),
    ]
    subkeys = [
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    ]
    for hive_name, hive in hives:
        for subkey in subkeys:
            try:
                with winreg.OpenKey(hive, subkey) as key:
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, i)
                            cmd = str(value)
                            entries.append(
                                PersistenceEntry(
                                    platform="windows",
                                    category="registry_run",
                                    source=f"{hive_name}\\{subkey}",
                                    name=str(name),
                                    command=cmd,
                                    matches=evaluate_patterns(f"{name} {cmd}", patterns),
                                )
                            )
                            i += 1
                        except OSError:
                            break
            except OSError:
                continue
    return entries


def collect_startup_dir(
    directory: Path,
    patterns: list[tuple[str, re.Pattern[str]]],
    category: str = "startup_folder",
) -> list[PersistenceEntry]:
    """Collect startup items from a directory (e.g., Windows Startup folder)."""
    entries: list[PersistenceEntry] = []
    if not directory.is_dir():
        return entries
    for item in sorted(directory.iterdir()):
        if item.name.lower() == "desktop.ini" or not item.is_file():
            continue
        cmd = str(item)
        if item.suffix.lower() in {".bat", ".cmd", ".ps1", ".vbs", ".txt"}:
            try:
                snippet = item.read_text(encoding="utf-8", errors="replace")[:512]
                cmd = f"{item} :: {snippet.strip()}"
            except OSError:
                pass
        entries.append(
            PersistenceEntry(
                platform="windows",
                category=category,
                source=str(directory),
                name=item.name,
                command=cmd,
                matches=evaluate_patterns(cmd, patterns),
            )
        )
    return entries


def collect_launchd_dir(
    directory: Path,
    patterns: list[tuple[str, re.Pattern[str]]],
    category: str = "launchd",
) -> list[PersistenceEntry]:
    """Collect macOS LaunchAgents / LaunchDaemons plist entries."""
    entries: list[PersistenceEntry] = []
    if not directory.is_dir():
        return entries
    for plist_path in sorted(directory.glob("*.plist")):
        cmd = str(plist_path)
        name = plist_path.stem
        try:
            with plist_path.open("rb") as fh:
                data = plistlib.load(fh)
            name = str(data.get("Label", name))
            prog_args = data.get("ProgramArguments")
            prog = data.get("Program")
            if isinstance(prog_args, list):
                cmd = " ".join(str(x) for x in prog_args)
            elif prog:
                cmd = str(prog)
        except Exception:
            pass
        entries.append(
            PersistenceEntry(
                platform="darwin",
                category=category,
                source=str(plist_path),
                name=name,
                command=cmd,
                matches=evaluate_patterns(f"{name} {cmd}", patterns),
            )
        )
    return entries


def collect_systemd_dir(
    directory: Path,
    patterns: list[tuple[str, re.Pattern[str]]],
) -> list[PersistenceEntry]:
    """Collect Linux systemd service unit ExecStart entries."""
    entries: list[PersistenceEntry] = []
    if not directory.is_dir():
        return entries
    for unit_path in sorted(directory.glob("*.service")):
        exec_cmds: list[str] = []
        try:
            for line in unit_path.read_text(encoding="utf-8", errors="replace").splitlines():
                stripped = line.strip()
                if stripped.startswith("ExecStart="):
                    exec_cmds.append(stripped.split("=", 1)[1].strip())
        except OSError:
            continue
        cmd = " ; ".join(exec_cmds) if exec_cmds else str(unit_path)
        entries.append(
            PersistenceEntry(
                platform="linux",
                category="systemd",
                source=str(unit_path),
                name=unit_path.name,
                command=cmd,
                matches=evaluate_patterns(f"{unit_path.name} {cmd}", patterns),
            )
        )
    return entries


def collect_cron_entries(
    paths: list[Path],
    patterns: list[tuple[str, re.Pattern[str]]],
) -> list[PersistenceEntry]:
    """Collect Linux cron entries from files or directories."""
    entries: list[PersistenceEntry] = []
    files: list[Path] = []
    for p in paths:
        if p.is_file():
            files.append(p)
        elif p.is_dir():
            files.extend(sorted(item for item in p.iterdir() if item.is_file()))

    for cron_file in files:
        try:
            lines = cron_file.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for idx, raw in enumerate(lines, 1):
            line = raw.strip()
            if not line or line.startswith("#") or "=" in line.split()[0]:
                continue
            entries.append(
                PersistenceEntry(
                    platform="linux",
                    category="cron",
                    source=str(cron_file),
                    name=f"{cron_file.name}:{idx}",
                    command=line,
                    matches=evaluate_patterns(line, patterns),
                )
            )
    return entries


def run_audit(patterns: list[tuple[str, re.Pattern[str]]]) -> list[PersistenceEntry]:
    """Run platform-appropriate persistence audit."""
    entries: list[PersistenceEntry] = []
    if sys.platform == "win32":
        entries.extend(collect_windows_registry(patterns))
        appdata = os.environ.get("APPDATA")
        progdata = os.environ.get("PROGRAMDATA")
        if appdata:
            entries.extend(
                collect_startup_dir(
                    Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
                    patterns,
                )
            )
        if progdata:
            entries.extend(
                collect_startup_dir(
                    Path(progdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
                    patterns,
                )
            )
    elif sys.platform == "darwin":
        for d, cat in [
            (Path.home() / "Library" / "LaunchAgents", "launch_agent_user"),
            (Path("/Library/LaunchAgents"), "launch_agent_global"),
            (Path("/Library/LaunchDaemons"), "launch_daemon"),
        ]:
            entries.extend(collect_launchd_dir(d, patterns, category=cat))
    else:
        entries.extend(collect_systemd_dir(Path("/etc/systemd/system"), patterns))
        entries.extend(collect_systemd_dir(Path.home() / ".config" / "systemd" / "user", patterns))
        entries.extend(
            collect_cron_entries(
                [Path("/etc/crontab"), Path("/etc/cron.d"), Path("/var/spool/cron/crontabs")],
                patterns,
            )
        )
    return entries


def diff_entries(
    baseline: list[PersistenceEntry],
    current: list[PersistenceEntry],
) -> dict[str, list[dict[str, object]]]:
    """Compute added and removed persistence entries."""
    def key(e: PersistenceEntry) -> tuple[str, str, str]:
        return (e.source, e.name, e.command)

    base_map = {key(e): e for e in baseline}
    curr_map = {key(e): e for e in current}

    added = [asdict(curr_map[k]) for k in sorted(set(curr_map) - set(base_map))]
    removed = [asdict(base_map[k]) for k in sorted(set(base_map) - set(curr_map))]
    return {"added": added, "removed": removed}


def format_text_report(entries: list[PersistenceEntry]) -> str:
    flagged = [e for e in entries if e.matches]
    lines = [
        f"PersistScan v{VERSION} ({platform.system()}) — {len(entries)} entries, {len(flagged)} flagged",
        "=" * 60,
    ]
    for e in entries:
        flag_str = f" [MATCH: {', '.join(e.matches)}]" if e.matches else ""
        lines.append(f"- [{e.category}] {e.name}{flag_str}")
        lines.append(f"  Source : {e.source}")
        lines.append(f"  Command: {e.command}")
    return "\n".join(lines) + "\n"


def build_patterns(keywords: list[str] | None, rules_file: str | None) -> list[tuple[str, re.Pattern[str]]]:
    patterns = list(DEFAULT_INDICATORS)
    if keywords:
        for kw in keywords:
            patterns.append((f"Keyword:{kw}", re.compile(re.escape(kw), re.IGNORECASE)))
    if rules_file:
        patterns.extend(load_custom_rules(Path(rules_file)))
    return patterns


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="persistscan",
        description="PersistScan — Cross-platform defensive startup & persistence auditor.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_p = subparsers.add_parser("scan", help="Audit persistence locations on the current host.")
    scan_p.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")
    scan_p.add_argument("--save", "-o", help="Save JSON snapshot to file.")
    scan_p.add_argument("--keyword", "-k", action="append", help="Extra keyword to flag (repeatable).")
    scan_p.add_argument("--rules", help="Path to YARA-lite / keyword rules file.")

    diff_p = subparsers.add_parser("diff", help="Diff current persistence state against a baseline JSON.")
    diff_p.add_argument("baseline", help="Path to baseline JSON file.")
    diff_p.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")
    diff_p.add_argument("--keyword", "-k", action="append", help="Extra keyword to flag.")
    diff_p.add_argument("--rules", help="Path to YARA-lite / keyword rules file.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    patterns = build_patterns(getattr(args, "keyword", None), getattr(args, "rules", None))

    if args.command == "scan":
        entries = run_audit(patterns)
        payload = {
            "version": VERSION,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "platform": platform.system(),
            "entries": [asdict(e) for e in entries],
        }
        json_text = json.dumps(payload, indent=2) + "\n"
        if args.save:
            Path(args.save).write_text(json_text, encoding="utf-8")
        if args.format == "json":
            sys.stdout.write(json_text)
        else:
            sys.stdout.write(format_text_report(entries))
        return 0

    if args.command == "diff":
        base_path = Path(args.baseline)
        if not base_path.is_file():
            print(f"Error: baseline not found: {base_path}", file=sys.stderr)
            return 2
        raw = json.loads(base_path.read_text(encoding="utf-8"))
        baseline = [PersistenceEntry(**e) for e in raw.get("entries", [])]
        current = run_audit(patterns)
        diff = diff_entries(baseline, current)
        if args.format == "json":
            sys.stdout.write(json.dumps({"version": VERSION, **diff}, indent=2) + "\n")
        else:
            sys.stdout.write(
                f"PersistScan v{VERSION} — Added: {len(diff['added'])}, Removed: {len(diff['removed'])}\n"
            )
            for item in diff["added"]:
                sys.stdout.write(f"  + [{item['category']}] {item['name']}: {item['command']}\n")
            for item in diff["removed"]:
                sys.stdout.write(f"  - [{item['category']}] {item['name']}: {item['command']}\n")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
