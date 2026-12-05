# PC Deep Audit

A Windows 10/11 read-only diagnostic collector using PowerShell + Python. Current development version: **1.5.0**.

## Confirmed design
- Terminal interface
- Maximum practical diagnostic depth without stress testing
- Detailed PDF report + raw JSON evidence
- No repair, cleanup, optimization, driver installation, registry writes, or system configuration changes
- No network upload or telemetry

## Requirements
- Windows 10/11
- Windows PowerShell 5.1 or PowerShell 7+
- Python 3.10+
- Python package: `reportlab`

## Run
1. Extract the repository to a local folder.
2. Open Command Prompt or PowerShell in the folder.
3. Install the dependency: `py -m pip install -r requirements.txt`
4. Run `run_audit.bat`, or execute `./run_audit.ps1` from PowerShell.
5. Timestamped JSON evidence and PDF reports are written under `output/`.

If the PDF dependency is unavailable, the collector still produces JSON evidence. Install ReportLab and generate the PDF with:
```powershell
py -m pip install -r requirements.txt
py engine/generate_report.py --input output/PC_DEEP_AUDIT_DATA_<timestamp>.json --output-dir output
```

## Elevation
Run normally first. Some protected security, storage, or event-log details may be unavailable without Administrator privileges. The program does not automatically elevate itself. Re-run from an elevated terminal only when broader read-only visibility is desired.

## Read-only boundary
The collector reads system inventory and diagnostic metadata. It does not run stress tests, `sfc /scannow`, DISM repair commands, disk repair, malware removal, cleanup, or configuration changes.

The only intended writes are the tool's own JSON evidence and PDF report files.

## Privacy
Reports may contain device names, installed application names, local network configuration, event-log messages, and hardware inventory. Keep them private before sharing. The tool does not collect passwords, Wi-Fi keys, browser history, document contents, or personal files, and it does not upload anything.

## Finding classifications
- `PASS`: check completed and no issue was detected by that check.
- `WARNING`: a condition may merit review; not necessarily a fault.
- `CRITICAL`: strong evidence of a potentially serious issue.
- `INFO`: inventory/context only.
- `NOT TESTED`: provider unavailable or access denied.

A universal health score is intentionally not used as a substitute for diagnosis. Coverage limits are disclosed.

## Collection coverage
- Provider-level CIM query results are recorded as `SUCCESS`, `SUCCESS_EMPTY`, or `FAILED` in the JSON evidence.
- A successful empty query is not treated as a provider failure. Failed queries retain their error message for diagnosis.
- Older evidence files without provider-level coverage metadata are explicitly marked `NOT TESTED`; their empty sections are not assumed healthy.

## Reliability and health interpretation
- Event records are grouped by log, provider, event ID and level to surface repeated patterns; recurrence is a review clue, not proof of a fault.
- Battery health percentage is calculated only when matched positive design and full-charge capacity values are returned by optional `root/wmi` providers. Missing values remain NOT TESTED.
- Storage temperatures at or above 70°C are flagged for validation; sensor units and vendor thresholds may differ.

## Known limitations
- CPU/GPU temperatures and SSD wear may be unavailable through standard Windows providers.
- Driver freshness is not inferred from version numbers alone.
- Windows Update history and event logs are limited to recent records to keep reports manageable.
- WMI/CIM providers vary by Windows build and hardware vendor.
- Battery runtime values reported as unknown by Win32_Battery are normalized to “Not reported”.
- Event-log counts are capped at the 250 most recent matching records per log and may be sample-limited.
- Plug and Play Code 22 is reported as a disabled device (informational), not automatically treated as a hardware fault; other known problem codes receive contextual descriptions.


## Resource, startup & boot diagnostics (v1.5.0)
- Physical memory usage is a point-in-time snapshot from Windows total-visible and free-physical-memory counters; high usage is not proof of sustained pressure.
- Windows-reported last boot time and elapsed uptime at collection start are included when available.
- Boot reliability evidence samples System event IDs 41 (unexpected power-loss clue), 6008 (unexpected shutdown) and 1074 (planned shutdown) for the last 30 days. Planned shutdowns are kept separate; event evidence does not establish root cause.
- Startup entries are inventoried for manual review. Missing or unresolved paths are informational clues only and are not malware classifications. No startup entry is disabled.
