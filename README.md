<p align="center">
  <img src="docs/assets/logo.png" alt="Checksum Charlie: the neighborhood file watchdog" width="560">
</p>

<p align="center">
  <b>A tamper-evident file integrity monitor.</b><br>
  Signed baselines. Hash-chained audit log. One-shot or continuous. No dependencies.
</p>

<p align="center">
  <img alt="Python 3.9+" src="https://img.shields.io/badge/python-3.9%2B-blue">
  <img alt="Dependencies: none" src="https://img.shields.io/badge/dependencies-none-brightgreen">
  <img alt="Hashes: SHA-256, SHA-512, SHA3-256, BLAKE2b" src="https://img.shields.io/badge/hashes-SHA--256%20%7C%20SHA--512%20%7C%20SHA3%20%7C%20BLAKE2b-lightgrey">
</p>

---

Checksum Charlie takes a cryptographic snapshot of files and folders, then tells you when anything is **modified, deleted,
added, unreadable, or has its permissions changed**. Unlike a plain checksum list, its own records are **signed and
hash-chained**, so editing them leaves evidence, and a damaged ledger is never silently replaced with an empty one.

It is a small, auditable alternative for people who want host-based file integrity monitoring (HIDS-style FIM) without
deploying a manager/agent stack or compiling a C tool.

## Contents

[Features](#features) · [Install](#install) · [Quick start](#quick-start) · [Sample output](#sample-output) ·
[How it works](#how-it-works) · [Commands](#commands) · [Events](#events) · [Deployment](#deployment-recipes) ·
[Integrations](#integrations) · [Files and formats](#files-and-formats) · [Trust model](#trust-model-and-limits) ·
[How it compares](#how-it-compares) · [Roadmap](#roadmap) · [FAQ](#faq) · [Development](#development)

## Features

| | |
|---|---|
| **Signed ledger** | Baselines live in a schema-v2 JSON ledger signed with HMAC-SHA256, written atomically (temp file, fsync, `os.replace`) with a rolling `.bak`. |
| **Tamper-evident audit log** | JSON Lines, UTC timestamps, every entry keyed-hash-chained to the one before it. `verify-log` proves nothing in the middle was edited, reordered or removed. |
| **Fails closed** | Corrupt JSON, bad or missing signature, deleted ledger with a surviving backup, missing key: the command stops with exit code 3 and touches nothing. |
| **Files and folders** | Recursive watch roots with glob excludes. Detects new files and deleted files, not only changed ones. |
| **Alerts on change, not on a timer** | `watch` fires once per state change (modified, missing, new, unreadable, recovered) and reminds on a schedule you choose. |
| **Accountable approvals** | `approve --reason` accepts a legitimate change and keeps the old hash, the reason and the time in the ledger history and the log. Nothing is overwritten silently. |
| **Fast and stable** | Parallel hashing, a size+mtime fast path with periodic full re-hash, and files that change mid-read are retried instead of mis-reported. |
| **Pipeline-friendly** | Exit codes for schedulers and CI, `--json` output, webhook and syslog forwarding. |
| **Choice of hash** | SHA-256 (default), SHA-512, SHA3-256, BLAKE2b, recorded per file. |
| **Zero dependencies** | Python 3.9+ standard library only. The friendly Charlie persona appears only in an interactive terminal, never in logs or JSON. |

## Install

```bash
git clone <your repository URL> && cd checksum-charlie
pip install .            # installs the `checksum-charlie` command
# or, with no install at all:
python -m checksum_charlie --help
```

## Quick start

```bash
checksum-charlie init                                              # data directory + signing key
checksum-charlie baseline ~/important --exclude "*.tmp" --reason "initial baseline"
checksum-charlie verify                                            # one-shot; exit code says the result
checksum-charlie watch --interval 5                                # continuous patrol
checksum-charlie approve ~/important/app.conf --reason "deployed v2 config"
checksum-charlie status                                            # ledger, key and log health
```

Run it with no command for the interactive control room. Coming from v1? `python file_integrity_checker.py -b PATH`
and `-a` still work, and `checksum-charlie import-legacy checksum_baselines.json` brings your old ledger across.

## Sample output

Real output from `watch` after a file was edited, a new file appeared and the edited file was then deleted:

```text
[*] Patrolling every 0.3s (full re-hash every 3600s). Ctrl+C to stop.
[2026-12-13T06:35:18Z] TAMPER_DETECTED: /tmp/cc_w/a.txt
    expected: 2c8b08da5ce60398e1f19af0e5dccc744df274b826abe585eaba68c525434806
    found   : 27dd8ed44a83ff94d557f9fd0412ed5a8cbca69ea04922d88c01184a07300a5a
    detail  : sha256 mismatch
[2026-12-13T06:35:18Z] NEW_FILE: /tmp/cc_w/b.txt
    detail  : file is not in the baseline
[2026-12-13T06:35:19Z] FILE_MISSING: /tmp/cc_w/a.txt
    expected: 2c8b08da5ce60398e1f19af0e5dccc744df274b826abe585eaba68c525434806
    detail  : file was deleted or moved since baseline
```

Each condition is reported once, however many patrol cycles pass. The same events with `--json`:

```json
{"details": {"detail": "sha256 mismatch", "expected": "2c8b08da...", "found": "27dd8ed4..."}, "event": "TAMPER_DETECTED", "mac": "...", "path": "/tmp/cc_w/a.txt", "prev": "...", "seq": 4, "severity": "high", "ts": "2026-12-13T06:35:18Z"}
```

## How it works

```mermaid
flowchart LR
    A[baseline / approve] -->|hash + metadata| L[(Signed ledger<br/>HMAC-SHA256)]
    D[Disk] --> C{check}
    L --> C
    C -->|observations| T[Alert tracker<br/>state machine]
    T -->|transitions only| R[Reporter]
    R --> J[(Audit log<br/>hash chain)]
    R --> O[Console / JSON]
    R --> W[Webhook / syslog]
```

Every file moves through a small state machine, and an alert fires only when the state changes:

| From | To | Event |
|---|---|---|
| clean | modified | `TAMPER_DETECTED` |
| clean | missing | `FILE_MISSING` |
| clean | unreadable | `FILE_UNREADABLE` |
| clean | permission bits changed (POSIX) | `METADATA_CHANGED` |
| not in baseline | present in a watched folder | `NEW_FILE` |
| any problem | matches its baseline again | `FILE_RECOVERED` |
| modified or new | `approve` or `baseline` | silent (the approval itself is logged) |

The hash is always the authority. Size, mtime and mode are only used for the optional fast path and for the metadata event.

## Commands

| Command | What it does |
|---|---|
| `init` | Create the data directory and signing key |
| `baseline PATH...` | Track files or whole folders (recursive by default; `--no-recursive`, `--exclude GLOB`, `--algorithm`, `--reason`). Already-tracked files are never overwritten |
| `approve PATH... --reason R` | Accept the current state of changed or new files. Old hash and reason go to the ledger history and the log |
| `remove PATH...` | Stop tracking files or folders |
| `verify [--fast]` | Check everything once. `--fast` skips hashing files whose size and mtime are unchanged |
| `watch` | Continuous patrol. `--interval`, `--full-interval` (full re-hash period, default 1 h), `--realert` (repeat unresolved alerts, default 1 h, `0` = never) |
| `list`, `status` | Inspect the ledger; show ledger, key and log health |
| `verify-log`, `log --tail N` | Verify the audit log chain; show recent entries |
| `import-legacy FILE` | Import a v1 `checksum_baselines.json` |

Options available on every command: `--data-dir`, `--key-file`, `--plain`, `--json`, `--quiet`, `--workers`,
`--webhook URL`, `--syslog host[:port]|/dev/log`.

**Exit codes:** `0` clean · `1` changes detected · `2` read or usage errors only · `3` ledger, key or log integrity failure.

## Events

Alerts: `TAMPER_DETECTED`, `FILE_MISSING`, `NEW_FILE`, `FILE_UNREADABLE`, `METADATA_CHANGED`, `LEDGER_INVALID`,
and the all-clear events `FILE_RECOVERED` and `LEDGER_RECOVERED`.
Bookkeeping (audit log only): `BASELINE_SET`, `ROOT_ADDED`, `CHANGE_APPROVED`, `BASELINE_REMOVED`, `ROOT_REMOVED`,
`BASELINE_IMPORTED`, `VERIFY_COMPLETE`, `WATCH_STARTED`, `WATCH_STOPPED`. Start and stop events make gaps in monitoring visible.

Severities: `high` (modified, missing, ledger invalid), `medium` (new, unreadable), `low` (metadata), `info` (recoveries).

## Deployment recipes

These are templates; adjust paths and accounts. Give Charlie read access to what it watches and write access only to its data directory.
Keep the key somewhere the monitored account cannot read (see the [trust model](#trust-model-and-limits)).

**Scheduled one-shot (cron)**, exit code 1 or 3 is your signal:

```cron
*/15 * * * *  CHECKSUM_CHARLIE_HOME=/var/lib/checksum-charlie CHECKSUM_CHARLIE_KEY=/etc/checksum-charlie/ledger.key  checksum-charlie verify --plain --quiet --syslog /dev/log
```

A scheduled `verify` has no memory between runs, so an unresolved change is reported on every run until you `approve` or fix it.
Use `watch` if you want one alert per change.

**Long-running service (systemd)**:

```ini
[Unit]
Description=Checksum Charlie integrity patrol

[Service]
User=charlie
Environment=CHECKSUM_CHARLIE_HOME=/var/lib/checksum-charlie
Environment=CHECKSUM_CHARLIE_KEY=/etc/checksum-charlie/ledger.key
ExecStart=/usr/local/bin/checksum-charlie watch --plain --interval 10 --syslog /dev/log
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

`watch` exits cleanly on SIGTERM and writes `WATCH_STOPPED`.

**Windows Task Scheduler**:

```bat
schtasks /Create /SC MINUTE /MO 15 /TN "ChecksumCharlie" /TR "checksum-charlie verify --plain --quiet" 
```

**CI or a pre-deploy gate**: `checksum-charlie verify --json` and fail the job on a non-zero exit code.

## Integrations

* `--webhook https://host/path` POSTs every event as a JSON object (`Content-Type: application/json`). Sends are synchronous with a 5 second timeout; failures are reported on stderr and never stop monitoring.
* `--syslog host[:port]` (UDP, default port 514) or `--syslog /dev/log`. The message is `checksum-charlie: <event JSON>`; `high` maps to ERROR, `medium` to WARNING, the rest to INFO.
* `--json` writes one JSON object per line to stdout for log shippers and SIEM agents.

## Files and formats

Default data directory: `%LOCALAPPDATA%\ChecksumCharlie` on Windows, `~/.local/share/checksum-charlie` elsewhere.
Override with `--data-dir` or `CHECKSUM_CHARLIE_HOME`; relocate the key with `--key-file` or `CHECKSUM_CHARLIE_KEY`.

| File | Purpose |
|---|---|
| `ledger.json` | Schema v2. Per file: path, algorithm, hash, size, mtime, mode, baseline time (UTC), reason, history of approved changes. Per watched folder: recursive flag, excludes, algorithm. Carries an `hmac` signature |
| `ledger.json.bak` | Previous ledger copy, refreshed on every write |
| `ledger.key` | 256-bit random key, hex encoded |
| `audit.jsonl` | One JSON object per line: `seq`, `ts`, `event`, `path`, `severity`, `details`, `prev`, `mac` |

Anything inside the data directory, and the key file, is excluded from scanning automatically.

## Trust model and limits

**Detects:** edits to protected files; edits, reordering or removal of ledger entries and mid-log lines without the key; a stripped or swapped ledger; a deleted ledger.

**Does not stop, stated plainly:**

* **Anyone who can read the key can re-sign a forged ledger and log.** By default the key sits next to the data. Put it on separate media with `--key-file`, run Charlie as a different account than the one being monitored, and keep an offline copy.
* **Deleting the whole data directory, key included, resets the monitor.** Forward alerts off the machine with `--webhook` or `--syslog`; an attacker on this host cannot recall them.
* **Removing the last lines of the audit log is invisible to the log itself.** Entries chain forward, so only the tail can be cut silently. Off-box forwarding covers it.
* **`--fast`, and `watch` between full sweeps, trust size+mtime.** An attacker who edits a file and restores its mtime is caught only by the next full hash (`verify` without `--fast`, or `--full-interval`).
* Continuously written files (live logs) cannot be hashed stably; exclude them.
* Symlinks are not followed or tracked while scanning folders; a tracked path that later becomes a symlink is hashed through the link.
* A monitor running as the user it protects can always be killed or bypassed by that user.

## How it compares

Checksum Charlie is deliberately small. This table is an honest positioning aid based on how these projects are generally
described, not a benchmark; check each project's own documentation for current details.

| | **Checksum Charlie** | AIDE | Tripwire (open source) | Wazuh / OSSEC |
|---|---|---|---|---|
| Install | `pip install`, standard library only | Compiled package | Compiled package | Manager plus agents |
| Platforms | Anywhere Python runs | Unix-like | Unix-like | Windows, Linux, macOS agents |
| Baseline integrity | HMAC-signed ledger, fails closed | Protect the database offline or read-only | Signed policy and database | Agent-side database, central server |
| Audit trail | Keyed hash-chained log | Output reports | Reports | Central server and rules |
| Change detection | Scheduled or polling `watch` | Scheduled scans | Scheduled scans | Scheduled plus real-time |
| Real-time events | Not yet (polling with fast path) | No | No | Yes |
| Metadata coverage | Hash, size, mtime, permission bits | Extensive (owner, ACLs, xattrs and more) | Extensive | Extensive |
| Windows registry | No | No | No | Yes |
| Central management | No (forwards alerts via webhook/syslog) | No | Commercial edition | Yes |
| Rule language | Folder roots with glob excludes | Rich rule language | Policy language | Rich rule language |
| Learning curve | Minutes | Config file | Policy and key setup | A deployment project |

**Choose Charlie when** you want something you can read in an afternoon, run on a laptop, server or CI runner, and trust to
refuse to run on a doctored ledger. **Choose something larger when** you need real-time kernel-level events, registry
monitoring, owner/ACL/xattr coverage, or fleet-wide central management.

## Roadmap

Not built yet, in rough order: optional real-time backends (inotify and `ReadDirectoryChangesW`) with the periodic full sweep kept as the authority;
owner, ACL and extended-attribute checks; Windows Event Log output; signed releases and a published package.

## FAQ

**Why did my change show up again on every scheduled run?** `verify` has no memory between runs. Fix the file or `approve` it. `watch` deduplicates.

**I edited a file on purpose. What now?** `checksum-charlie approve PATH --reason "why"`. The old hash and your reason stay in the ledger history and the audit log.

**What if I lose the key?** The ledger can no longer be verified and Charlie refuses to guess. Restore the key from your offline copy, or start a new data directory and baseline again.

**Can I watch a folder and ignore build output?** Yes: `baseline ~/project --exclude node_modules --exclude "*.pyc"`. Patterns match the entry name and the path relative to the folder.

**Does it follow symlinks?** Not when scanning folders. See the limits above.

## Development

```bash
pip install -e ".[dev]"
python -m pytest -q
```

The suite covers hashing, ledger signing and tamper detection, audit-chain verification, the alert state machine, scanning, the CLI
exit codes, and the webhook and syslog sinks. CI is defined in `.github/workflows/ci.yml` for Linux, Windows and macOS on Python 3.9 and 3.12.

<p align="center">
  <sub><i>"Trust is good, but verification with a paper trail is better."</i> — Charlie</sub>
</p>
