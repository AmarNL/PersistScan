# PersistScan

> **Guide & Preview:** [amarnl.github.io/guides/persistscan.html](https://amarnl.github.io/guides/persistscan.html) · **Hub:** [amarnl.github.io](https://amarnl.github.io/)

> **Status:** v0.1.0 Working CLI (Pure Python 3.12 stdlib, zero external dependencies)

Cross-platform defensive startup & persistence auditor for **Windows, macOS, and Linux**. Audits autorun locations, outputs text or JSON snapshots, diffs against baselines, and flags suspicious command patterns using built-in or custom YARA-lite/keyword rules.

## Features (v0.1.0)

- **Windows:** Audits `HKCU` / `HKLM` `Run` & `RunOnce` registry keys and User / Common Startup folders
- **macOS:** Audits `~/Library/LaunchAgents`, `/Library/LaunchAgents`, and `/Library/LaunchDaemons` `.plist` files
- **Linux:** Audits systemd `.service` units (`ExecStart`) and cron jobs (`/etc/crontab`, `/etc/cron.d`, `/var/spool/cron/crontabs`)
- **Pattern matching:** Built-in suspicious indicator patterns plus `--keyword` and `--rules` YARA-lite/regex rule files
- **Baseline diffing:** Compare current persistence state against a saved JSON baseline

## Usage

```bash
# Audit current host and print text report
python -m src.main scan

# Save JSON baseline with extra keyword matching
python -m src.main scan --format json --save baseline.json --keyword suspicious_bin

# Diff current persistence entries against baseline.json
python -m src.main diff baseline.json
```

## Tests

```bash
python -m unittest discover -s tests
```

> **Authorized Use Only:** Defensive auditing tool for machines you own or administer.
