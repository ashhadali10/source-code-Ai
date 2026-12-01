# Offline installers

Build both on a Linux x86_64 machine with internet (takes about 2 minutes; downloads are cached):

```bash
bash installer/build_installers.sh
```

Output in `dist/`:

| File | Target | Install |
|---|---|---|
| `setup_linux.sh` (~1.4 GB) | Ubuntu 22.04+ / any x86_64 Linux with glibc 2.34+ | `bash setup_linux.sh` |
| `SecScanner-Windows.zip` (~1.3 GB) | Windows 10/11 64-bit | unzip, double-click `setup.bat` |

Each one contains a portable Python 3.12, all pip wheels, semgrep, trivy, gitleaks, hadolint, the Trivy
vulnerability DB + Java DB + Dockerfile checks, the CFR decompiler with a Java runtime, and the scanner. The target machine needs no internet, no admin/sudo
and no Python of its own.

- Linux installs to `~/.local/share/secscanner`, command `secscanner` (in `~/.local/bin`).
- Windows installs to `%LOCALAPPDATA%\SecScanner`, command `secscanner` (added to the user PATH).
- Another folder: `bash setup_linux.sh /opt/secscanner` or `setup.bat D:\Tools\SecScanner`.
- Running the installer again upgrades in place and keeps `config.yaml`, the database, cache and reports.

## Updating an existing installation (offline)

`dist/update_secscanner.sh` (~1.2 GB) updates a scanner that is already installed - by `setup_linux.sh` or as a
copied folder that uses the system Python / tools:

```bash
cd ~/.local/share/secscanner/app        # or your scanner folder (the one with main.py)
bash /path/to/update_secscanner.sh
```

It backs up the code and config (`.update_backups/`), installs the new code and rules, `tools/` (CFR decompiler,
Java runtime, trivy / gitleaks / hadolint), the Trivy vulnerability DB, Java DB and Dockerfile checks, adds the new
settings to your `config.yaml` (everything else is kept), then runs a self-test scan with planted issues
(`installer/selftest/project`). If the self-test fails, everything is restored and `update_selftest.log` explains why.
The database, cache and reports are never touched.

## Not included

- **Ollama + model** (AI review). Without it scans work as with `--no-ai`. Install Ollama separately
  and `ollama pull <model from config.yaml>`.
- **Maven `~/.m2`** for Java projects whose versions come from a BOM: run `mvn dependency:resolve` on a
  machine with Maven access (see the SCA warning in the scan output).

## Keeping the vulnerability DB fresh

The installed scanner always uses the bundled Trivy DB (`trivy.skip_db_update: true`), so new CVEs only
arrive when you refresh it. `secscanner doctor` shows its age.

- Offline machine: rebuild the installer and run it again. Your config.yaml, database, cache and reports are kept.
- Machine with internet: run
  `TRIVY_CACHE_DIR=~/.local/share/secscanner/trivy-cache ~/.local/share/secscanner/bin/trivy image --download-db-only`
  (Windows: `set TRIVY_CACHE_DIR=%LOCALAPPDATA%\SecScanner\trivy-cache` then `%LOCALAPPDATA%\SecScanner\bin\trivy.exe image --download-db-only`).
