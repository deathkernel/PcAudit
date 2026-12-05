from __future__ import annotations

import argparse
import json
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether
except ImportError:
    raise SystemExit("ReportLab is required. Install it with: py -m pip install -r requirements.txt")

APP_VERSION = "1.5.0"

def safe(value, default="Not available"):
    return default if value is None or value == "" else str(value)

def bytes_gb(value):
    try:
        return f"{int(value) / (1024 ** 3):.2f} GB"
    except (TypeError, ValueError):
        return "Not available"

def as_list(value):
    return value if isinstance(value, list) else ([] if value is None else [value])

def battery_runtime_display(value):
    try:
        minutes = int(value)
        if minutes == 71582788 or minutes < 0:
            return "Not reported"
        return f"{minutes} min"
    except (TypeError, ValueError):
        return "Not reported"

def summarize_event_patterns(events):
    """Group sampled Windows events by log, provider, event ID and level."""
    groups = {}
    for event in as_list(events):
        key = (safe(event.get("Log"), "Unknown log"), safe(event.get("ProviderName"), "Unknown provider"), safe(event.get("Id"), "Unknown ID"), safe(event.get("LevelDisplayName"), "Unknown level"))
        item = groups.setdefault(key, {"Log": key[0], "Provider": key[1], "EventID": key[2], "Level": key[3], "Count": 0, "Latest": None})
        item["Count"] += 1
        stamp = event.get("TimeCreated")
        if stamp and (item["Latest"] is None or str(stamp) > str(item["Latest"])): item["Latest"] = stamp
    return sorted(groups.values(), key=lambda x: (-x["Count"], x["Log"], x["Provider"]))[:30]

def battery_health_metrics(metrics):
    results = []
    for item in as_list(metrics):
        try:
            design, full = float(item.get("DesignedCapacity")), float(item.get("FullChargeCapacity"))
            if design > 0 and full > 0: results.append({"InstanceName": item.get("InstanceName"), "DesignedCapacity": design, "FullChargeCapacity": full, "HealthPercent": round(full / design * 100, 1)})
        except (TypeError, ValueError): pass
    return results


def memory_usage_metrics(snapshot):
    """Validate Windows memory counters and derive a point-in-time usage ratio."""
    if not isinstance(snapshot, dict):
        return None
    try:
        total = int(snapshot.get("TotalVisibleMemoryKB"))
        available = int(snapshot.get("AvailablePhysicalMemoryKB"))
        if total <= 0 or available < 0 or available > total:
            return None
        used = total - available
        return {"TotalKB": total, "AvailableKB": available, "UsedKB": used,
                "UsedPercent": round(used / total * 100, 1)}
    except (TypeError, ValueError):
        return None

def classify_boot_events(events):
    """Summarize selected Windows shutdown events without treating planned shutdowns as failures."""
    records = [e for e in as_list(events) if isinstance(e, dict) and not e.get("CollectionError")]
    counts = {"unexpected_shutdown": 0, "unexpected_power_loss": 0, "planned_shutdown": 0}
    for event in records:
        try:
            event_id = int(event.get("Id"))
        except (TypeError, ValueError):
            continue
        if event_id == 41:
            counts["unexpected_power_loss"] += 1
        elif event_id == 6008:
            counts["unexpected_shutdown"] += 1
        elif event_id == 1074:
            counts["planned_shutdown"] += 1
    return {"counts": counts, "events": records, "collection_error": next((e.get("CollectionError") for e in as_list(events) if isinstance(e, dict) and e.get("CollectionError")), None)}

def classify_startup_items(items):
    """Classify available startup metadata; never infer malware from names or paths."""
    results = []
    for item in as_list(items):
        if not isinstance(item, dict):
            continue
        path = str(item.get("ExecutablePath") or item.get("CommandPath") or "").strip().strip('"')
        status = item.get("PathStatus")
        if not path:
            status = status or "Path not resolved"
        elif status is None:
            status = "Not checked"
        results.append({**item, "ExecutablePath": path or None, "PathStatus": status})
    return results

def analyze(data):
    findings, checks = [], []

    def add(section, severity, title, detail, evidence=None, recommendation=None):
        findings.append({
            "id": f"F-{len(findings)+1:03d}", "section": section, "severity": severity,
            "title": title, "detail": detail,
            "evidence": evidence or "No additional evidence returned.",
            "recommendation": recommendation or "Review manually; no automatic action is performed."
        })

    audit, system = data.get("audit", {}), data.get("system", {})
    checks.append(("Collector execution", "PASS", "PowerShell collection completed and JSON was parsed."))

    collection_status = as_list(data.get("collection_status"))
    if collection_status:
        succeeded = sum(1 for item in collection_status if item.get("Status") == "SUCCESS")
        empty = sum(1 for item in collection_status if item.get("Status") == "SUCCESS_EMPTY")
        failed = [item for item in collection_status if item.get("Status") == "FAILED"]
        unknown = [item for item in collection_status if item.get("Status") not in ("SUCCESS", "SUCCESS_EMPTY", "FAILED")]
        checks.append(("Provider collection coverage", "PASS" if not failed and not unknown else "NOT TESTED",
                       f"{len(collection_status)} provider queries recorded: {succeeded} returned records, {empty} succeeded with zero records, {len(failed)} failed, {len(unknown)} had unknown status."))
        if failed:
            add("Audit coverage", "NOT TESTED",
                f"{len(failed)} diagnostic provider query/queries failed",
                "A failed query is different from a successful query that returned no records. Review the provider errors before interpreting affected sections.",
                json.dumps(failed[:30], ensure_ascii=False, default=str),
                "Check provider availability, permissions and Windows edition; rerun the read-only audit if needed.")
        if unknown:
            add("Audit coverage", "NOT TESTED",
                f"{len(unknown)} provider query/queries have unrecognized status",
                "The collector returned a status value this report version does not recognize.",
                json.dumps(unknown[:30], ensure_ascii=False, default=str))
    else:
        checks.append(("Provider collection coverage", "NOT TESTED",
                       "This evidence file has no provider-level collection_status metadata; empty sections cannot be distinguished from failed queries."))

    if not audit.get("is_admin", False):
        add("Audit coverage", "WARNING", "Audit ran without Administrator elevation",
            "Some protected security, storage, and event-log details may be unavailable.",
            "audit.is_admin = false",
            "Rerun from an elevated terminal only if broader read-only visibility is needed.")
    else:
        checks.append(("Privileges", "INFO", "Collector ran with Administrator privileges."))

    cpu = as_list(data.get("cpu"))
    if cpu:
        checks.append(("CPU inventory", "PASS", f"{len(cpu)} processor record(s) returned."))
        for item in cpu:
            try:
                load = float(item.get("LoadPercentage"))
                if load >= 90:
                    add("Performance snapshot", "WARNING", "High CPU utilization at collection time",
                        "This is a point-in-time sample, not proof of a persistent bottleneck.",
                        f"LoadPercentage = {load}%",
                        "Compare another sample during normal use and inspect the process list.")
            except (TypeError, ValueError):
                pass
    else:
        add("Hardware", "WARNING", "CPU inventory unavailable", "No Win32_Processor record was returned.")

    try:
        mem_gb = int(system.get("total_physical_memory_bytes")) / (1024 ** 3)
        checks.append(("Installed memory", "PASS", f"{mem_gb:.2f} GB reported by Windows."))
        if mem_gb < 8:
            add("Hardware", "WARNING", "Low installed memory capacity",
                "Windows reports less than 8 GB of physical memory.",
                f"Total physical memory = {mem_gb:.2f} GB")
    except (TypeError, ValueError):
        add("Hardware", "WARNING", "Installed memory capacity unavailable",
            "Windows did not return a usable total physical memory value.")


    memory_snapshot = memory_usage_metrics(data.get("memory_usage"))
    if memory_snapshot:
        checks.append(("Memory usage snapshot", "PASS", f"{memory_snapshot['UsedPercent']:.1f}% physical memory in use at collection time."))
        if memory_snapshot["UsedPercent"] >= 90:
            add("Performance snapshot", "WARNING", "High physical memory use at collection time",
                "This single snapshot does not establish sustained memory pressure or a memory leak.",
                json.dumps(memory_snapshot), "Compare multiple samples during normal workloads and inspect application usage.")
    else:
        add("Performance snapshot", "NOT TESTED", "Physical memory usage snapshot unavailable",
            "Windows did not return a valid total/available physical memory counter pair.")

    boot = classify_boot_events(data.get("boot_reliability_events"))
    if boot["collection_error"]:
        add("Reliability", "NOT TESTED", "Boot reliability event query unavailable",
            "The selected System event query could not be completed.", boot["collection_error"])
    elif data.get("boot_reliability_events") is None:
        add("Reliability", "NOT TESTED", "Boot reliability event evidence unavailable",
            "This evidence file does not contain the selected boot/shutdown event sample.")
    else:
        checks.append(("Boot reliability evidence", "PASS", "Selected System event IDs were queried for the last 30 days; planned shutdowns are separated from unexpected events."))
        unexpected = boot["counts"]["unexpected_shutdown"] + boot["counts"]["unexpected_power_loss"]
        if unexpected:
            add("Reliability", "WARNING", f"{unexpected} unexpected shutdown/power event(s) sampled",
                "Event IDs 41 and 6008 indicate an unexpected shutdown or power-loss clue. They do not identify the root cause by themselves.",
                json.dumps(boot["counts"]), "Correlate timestamps with power, thermal, driver and user-reported symptoms.")

    startup_classified = classify_startup_items(data.get("startup_items"))
    unresolved = [x for x in startup_classified if x.get("PathStatus") in ("Missing", "Path not resolved")]
    if unresolved:
        add("Startup", "INFO", f"{len(unresolved)} startup entry path(s) need review",
            "A missing or unresolved executable path is a maintenance clue only; it is not evidence of malware.",
            json.dumps(unresolved[:30], ensure_ascii=False, default=str),
            "Verify each entry with its publisher and installation context. No startup item is disabled.")

    pnp_issues = as_list(data.get("pnp_devices_with_problems"))
    if pnp_issues:
        code_messages = {
            10: "Windows could not start this device.",
            14: "The device requires a restart.",
            19: "The device configuration is incomplete or damaged.",
            28: "No compatible driver is installed.",
            31: "Windows could not load the required driver.",
            39: "The driver may be missing or damaged.",
            43: "Windows stopped the device after it reported a problem.",
            52: "Windows could not verify the device driver's digital signature.",
        }
        disabled, actionable = [], []
        for device in pnp_issues:
            try:
                code = int(device.get("ConfigManagerErrorCode"))
            except (TypeError, ValueError):
                code = None
            device["ProblemCodeMeaning"] = (
                "Device is disabled in Windows; this can be intentional." if code == 22
                else code_messages.get(code, "Windows reported a device status/problem code requiring review.")
            )
            (disabled if code == 22 else actionable).append(device)

        if actionable:
            add("Drivers & devices", "WARNING",
                f"{len(actionable)} device(s) report a driver or hardware problem",
                "Configuration Manager codes are interpreted as diagnostic clues, not proof of hardware failure.",
                json.dumps(actionable[:20], ensure_ascii=False, default=str),
                "Check the exact device and code in Device Manager. Do not uninstall or update drivers until the device is identified.")
        if disabled:
            add("Drivers & devices", "INFO",
                f"{len(disabled)} device(s) are disabled",
                "Code 22 means Windows has disabled the device. It may have been intentionally disabled and is not automatically treated as a fault.",
                json.dumps(disabled[:20], ensure_ascii=False, default=str),
                "Confirm whether the device is expected to be enabled before taking any action.")
    else:
        checks.append(("Plug and Play device status", "PASS", "No device problem records were returned."))

    disks = as_list(data.get("disks"))
    if not disks:
        add("Storage", "WARNING", "Physical disk inventory unavailable", "No Win32_DiskDrive records were returned.")
    for disk in disks:
        st = str(disk.get("Status") or "").upper()
        if st and st not in ("OK", "UNKNOWN"):
            add("Storage", "CRITICAL" if st in ("PRED FAIL", "ERROR") else "WARNING",
                f"Physical disk status: {st}", "The Windows disk provider returned a non-OK status.",
                json.dumps(disk, ensure_ascii=False, default=str),
                "Back up important data and investigate using the device manufacturer's diagnostic utility.")

    reliability = as_list(data.get("storage_reliability_counters"))
    for counter in reliability:
        try:
            if counter.get("Wear") is not None and float(counter["Wear"]) >= 90:
                add("Storage", "WARNING", "High SSD wear counter reported",
                    "The provider reported wear >= 90; validate vendor-specific counter semantics.",
                    json.dumps(counter, ensure_ascii=False, default=str),
                    "Check the manufacturer's utility and maintain a current backup.")
        except (TypeError, ValueError):
            pass
        for key in ("ReadErrorsUncorrected", "WriteErrorsUncorrected"):
            try:
                if counter.get(key) is not None and int(counter[key]) > 0:
                    add("Storage", "CRITICAL", f"Uncorrected storage errors reported ({key})",
                        "The storage reliability provider returned a non-zero uncorrected error count.",
                        json.dumps(counter, ensure_ascii=False, default=str),
                        "Back up important data and investigate the drive.")
            except (TypeError, ValueError):
                pass

    for counter in reliability:
        try:
            temperature = counter.get("Temperature")
            if temperature is not None and float(temperature) >= 70:
                add("Storage", "WARNING", "Elevated storage temperature reported", "Provider reports temperature at or above 70°C; validate sensor units and vendor thresholds.", json.dumps(counter, ensure_ascii=False, default=str))
        except (TypeError, ValueError): pass

    for volume in as_list(data.get("logical_disks")):
        if str(volume.get("DriveType")) == "3":
            try:
                size, free = int(volume.get("Size") or 0), int(volume.get("FreeSpace") or 0)
                if size > 0 and free / size * 100 < 10:
                    pct = free / size * 100
                    add("Storage", "WARNING", f"Low free space on {volume.get('DeviceID')}",
                        f"Only {pct:.1f}% of the local volume is free.",
                        f"Size={bytes_gb(size)}; Free={bytes_gb(free)}",
                        "Review storage usage manually. No files are deleted.")
            except (TypeError, ValueError):
                pass

    security = data.get("security", {})
    defender = security.get("defender")
    if isinstance(defender, dict):
        if defender.get("AntivirusEnabled") is False:
            add("Security", "CRITICAL", "Microsoft Defender antivirus reports disabled",
                "The Defender provider reports AntivirusEnabled=false.", json.dumps(defender, default=str),
                "Verify the active endpoint protection product and Windows Security status.")
        elif defender.get("RealTimeProtectionEnabled") is False:
            add("Security", "WARNING", "Defender real-time protection reports disabled",
                "Real-time protection is not reported as enabled.", json.dumps(defender, default=str),
                "Verify whether another security product manages protection.")
        else:
            checks.append(("Defender status", "PASS", "Defender provider reports antivirus enabled or no negative state."))
    else:
        add("Security", "NOT TESTED", "Defender status unavailable",
            "The Defender cmdlet/provider did not return data. This does not prove protection is absent.")

    firewall = as_list(security.get("firewall_profiles"))
    if firewall:
        disabled = [p for p in firewall if p.get("Enabled") is False or p.get("Enabled") == 0 or str(p.get("Enabled")).strip().lower() in ("false", "disabled")]
        if disabled:
            add("Security", "WARNING", "One or more firewall profiles are disabled",
                "Windows Firewall reports a disabled profile.", json.dumps(disabled, default=str),
                "Confirm whether a trusted third-party firewall manages network protection.")
        else:
            checks.append(("Windows Firewall", "PASS", "Returned firewall profiles are enabled."))
    else:
        add("Security", "NOT TESTED", "Firewall profile status unavailable",
            "The NetSecurity provider did not return firewall profiles.")

    if security.get("secure_boot") is False:
        add("Security", "WARNING", "Secure Boot reports disabled",
            "This may be intentional on some configurations.", "security.secure_boot = false",
            "Review firmware configuration and security requirements before changing anything.")
    elif security.get("secure_boot") is None:
        add("Security", "NOT TESTED", "Secure Boot status unavailable",
            "Query may be unsupported, blocked, or the device may use a non-UEFI boot mode.")

    tpm = security.get("tpm")
    if isinstance(tpm, dict) and tpm.get("TpmPresent") is False:
        add("Security", "WARNING", "TPM not detected", "Windows reports no TPM present.",
            json.dumps(tpm, default=str), "Check firmware and Windows security requirements; no setting is changed.")
    elif not isinstance(tpm, dict) or tpm.get("TpmPresent") is None:
        add("Security", "NOT TESTED", "TPM status unavailable",
            "The TPM provider returned no usable TpmPresent value; null fields are not treated as a healthy TPM.")

    for vol in as_list(security.get("bitlocker_volumes")):
        if str(vol.get("ProtectionStatus", "")).lower() in ("off", "0"):
            add("Security", "INFO", f"BitLocker protection reported off for {vol.get('MountPoint')}",
                "Informational observation; not automatically a security fault.",
                json.dumps(vol, default=str), "Decide whether device encryption is required for your threat model.")

    if not reliability:
        add("Storage", "NOT TESTED", "SSD reliability counters unavailable",
            "The Windows provider did not return wear, temperature, power-on hours, or error counters.")

    if not as_list(data.get("network", {}).get("adapters")):
        add("Network", "NOT TESTED", "Network adapter inventory unavailable",
            "Get-NetAdapter did not return data.")

    startup = as_list(data.get("startup_items"))
    if len(startup) > 15:
        add("Performance", "INFO", "Large startup inventory",
            f"{len(startup)} startup entries enumerated; count alone does not prove a performance problem.",
            f"Startup item count = {len(startup)}",
            "Review recognizable entries manually. No startup item is disabled.")

    for summary in as_list(data.get("event_log_summary")):
        if summary.get("Error"):
            add("Reliability", "NOT TESTED", f"{summary.get('Log')} event log could not be queried",
                "The event provider returned an error.", str(summary.get("Error")))
        else:
            critical, errors = summary.get("CriticalCount") or 0, summary.get("ErrorCount") or 0
            sample_note = " Counts are limited to the 250 most recent matching records." if summary.get("SampleCapped") else ""
            if critical:
                add("Reliability", "WARNING", f"{critical} critical {summary.get('Log')} event(s) in last 7 days",
                    "Critical records may include expected application or driver events; inspect individual entries." + sample_note,
                    json.dumps(summary, default=str),
                    "Correlate event IDs, providers, timestamps and recurrence with symptoms.")
            elif errors:
                add("Reliability", "INFO", f"{errors} error-level {summary.get('Log')} event(s) in last 7 days",
                    "A count alone does not establish a system fault." + sample_note, json.dumps(summary, default=str),
                    "Review repeated events and correlate them with symptoms.")

    event_patterns = summarize_event_patterns(data.get("event_log_details"))
    for pattern in event_patterns:
        if pattern["Count"] >= 5:
            add("Reliability", "INFO", f"Repeated event pattern: {pattern['Provider']} / ID {pattern['EventID']}",
                f"{pattern['Count']} sampled {pattern['Level']} events share the same log, provider and event ID. Recurrence is a review clue, not proof of failure.",
                json.dumps(pattern, ensure_ascii=False, default=str), "Correlate timestamps with symptoms and inspect raw event messages.")
    capacity_metrics = battery_health_metrics(data.get("battery_capacity_metrics"))
    for metric in capacity_metrics:
        health = metric["HealthPercent"]
        if health < 60:
            add("Battery", "WARNING", "Battery full-charge capacity is substantially below design capacity", "Optional Windows provider reports less than 60% of design capacity; this is not a runtime prediction.", json.dumps(metric, default=str))
        elif health < 80:
            add("Battery", "INFO", "Battery capacity is below 80% of design capacity", "Capacity degradation is reported; this alone does not establish a fault.", json.dumps(metric, default=str))
    if not capacity_metrics:
        add("Battery", "NOT TESTED", "Battery design/full-charge capacity unavailable", "Optional root/wmi providers did not return a matched positive capacity pair; battery health was not calculated.")
    severity_order = {"CRITICAL": 0, "WARNING": 1, "NOT TESTED": 2, "INFO": 3}
    findings.sort(key=lambda f: severity_order.get(f["severity"], 9))
    counts = {s: sum(1 for f in findings if f["severity"] == s)
              for s in ("CRITICAL", "WARNING", "NOT TESTED", "INFO")}
    return findings, checks, counts

def make_styles():
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="CoverTitleX", parent=styles["Title"], fontName="Helvetica-Bold",
                              fontSize=25, leading=30, alignment=0, textColor=colors.HexColor("#152238"), spaceAfter=10))
    styles.add(ParagraphStyle(name="SectionX", parent=styles["Heading1"], fontSize=15, leading=19,
                              textColor=colors.HexColor("#15304B"), spaceBefore=10, spaceAfter=7))
    styles.add(ParagraphStyle(name="SubX", parent=styles["Heading2"], fontSize=10.5, leading=14,
                              textColor=colors.HexColor("#28445F"), spaceBefore=8, spaceAfter=4))
    styles.add(ParagraphStyle(name="BodyX", parent=styles["BodyText"], fontSize=8.4, leading=11.5, spaceAfter=4))
    styles.add(ParagraphStyle(name="SmallX", parent=styles["BodyText"], fontSize=7.1, leading=9))
    styles.add(ParagraphStyle(name="CellX", parent=styles["BodyText"], fontSize=7.2, leading=9))
    styles.add(ParagraphStyle(name="CellBoldX", parent=styles["BodyText"], fontSize=7.2, leading=9, fontName="Helvetica-Bold"))
    return styles

def para(text, style):
    return Paragraph(escape(str(text)).replace("\n", "<br/>"), style)

def make_table(rows, widths=None, header=True):
    item = Table(rows, colWidths=widths, repeatRows=1 if header else 0, hAlign="LEFT")
    commands = [
        ("GRID", (0,0), (-1,-1), 0.35, colors.HexColor("#D4DCE5")),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("LEFTPADDING", (0,0), (-1,-1), 5),
        ("RIGHTPADDING", (0,0), (-1,-1), 5),
        ("TOPPADDING", (0,0), (-1,-1), 4),
        ("BOTTOMPADDING", (0,0), (-1,-1), 4),
    ]
    if header:
        commands.extend([("BACKGROUND", (0,0), (-1,0), colors.HexColor("#EAF0F6")),
                         ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold")])
    item.setStyle(TableStyle(commands))
    return item

def json_preview(value, limit=3500):
    raw = json.dumps(value, indent=2, ensure_ascii=False, default=str)
    return raw if len(raw) <= limit else raw[:limit] + "\n... [truncated in PDF; complete evidence is in JSON]"

def build_pdf(data, input_path, output_path):
    styles = make_styles()
    findings, checks, counts = analyze(data)
    audit, system = data.get("audit", {}), data.get("system", {})
    story = [Spacer(1, 15*mm), para("PC DEEP AUDIT", styles["CoverTitleX"]),
             para("Comprehensive Windows system diagnostic report", styles["Heading2"]),
             Spacer(1, 5*mm), para("READ-ONLY • NO REPAIR • NO OPTIMIZATION • NO DATA UPLOAD", styles["BodyX"]),
             Spacer(1, 8*mm)]

    cover = [[para("Device manufacturer / model", styles["CellBoldX"]), para(f"{safe(system.get('manufacturer'))} / {safe(system.get('model'))}", styles["CellX"])],
             [para("Operating system", styles["CellBoldX"]), para(f"{safe(system.get('os_caption'))} — {safe(system.get('os_build'))}", styles["CellX"])],
             [para("Architecture", styles["CellBoldX"]), para(safe(system.get("os_architecture")), styles["CellX"])],
             [para("Audit started", styles["CellBoldX"]), para(safe(audit.get("started_at")), styles["CellX"])],
             [para("Audit completed", styles["CellBoldX"]), para(safe(audit.get("completed_at")), styles["CellX"])],
             [para("Administrator context", styles["CellBoldX"]), para(safe(audit.get("is_admin")), styles["CellX"])],
             [para("Collector version", styles["CellBoldX"]), para(safe(audit.get("collector_version")), styles["CellX"])],
             [para("Evidence file", styles["CellBoldX"]), para(Path(input_path).name, styles["CellX"])]]
    story.append(make_table(cover, [55*mm, 115*mm], header=False))
    story += [Spacer(1, 8*mm), para("Finding overview", styles["SectionX"])]
    summary = [[para(x, styles["CellBoldX"]) for x in ("Critical", "Warnings", "Not tested", "Informational")],
               [para(counts[x], styles["CellX"]) for x in ("CRITICAL", "WARNING", "NOT TESTED", "INFO")]]
    story.append(make_table(summary, [42.5*mm]*4))
    story += [Spacer(1, 4*mm), para("These counts summarize generated findings, not a universal health score. Missing telemetry is reported as NOT TESTED rather than assumed healthy.", styles["BodyX"]), PageBreak()]

    story.append(para("1. Executive Summary", styles["SectionX"]))
    story.append(para(f"The collector completed with {len(checks)} completed/context checks and {len(findings)} findings. This is a diagnostic snapshot, not certification that the computer is free of faults or malware.", styles["BodyX"]))
    story.append(para("Highest-priority findings", styles["SubX"]))
    if findings:
        rows = [[para(x, styles["CellBoldX"]) for x in ("ID", "Severity", "Section", "Finding")]]
        for f in findings[:30]:
            rows.append([para(f["id"], styles["CellX"]), para(f["severity"], styles["CellX"]),
                         para(f["section"], styles["CellX"]), para(f["title"], styles["CellX"])])
        story.append(make_table(rows, [15*mm, 25*mm, 35*mm, 95*mm]))
    else:
        story.append(para("No rule-based findings generated. This does not mean every subsystem was fully tested.", styles["BodyX"]))

    story.append(para("2. Audit Coverage & Limitations", styles["SectionX"]))
    rows = [[para(x, styles["CellBoldX"]) for x in ("Check", "Status", "Detail")]]
    rows.extend([[para(a, styles["CellX"]), para(b, styles["CellX"]), para(c, styles["CellX"])] for a,b,c in checks])
    story.append(make_table(rows, [42*mm, 25*mm, 103*mm]))
    for note in as_list(data.get("collection_notes")):
        story.append(para("• " + str(note), styles["SmallX"]))

    def add_section(title, rows, widths=None):
        story.append(para(title, styles["SectionX"]))
        story.append(make_table(rows, widths) if rows else para("No records returned by the relevant Windows provider.", styles["BodyX"]))

    story.append(PageBreak())
    rows = [[para("Property", styles["CellBoldX"]), para("Value", styles["CellBoldX"])]]
    rows.extend([[para(k.replace("_", " ").title(), styles["CellX"]), para(safe(v), styles["CellX"])] for k,v in system.items()])
    add_section("3. System & Windows Inventory", rows, [55*mm, 115*mm])

    rows = [[para(x, styles["CellBoldX"]) for x in ("CPU", "Cores / Threads", "Max / Current MHz", "Load %")]]
    for c in as_list(data.get("cpu")):
        rows.append([para(safe(c.get("Name")), styles["CellX"]),
                     para(f"{safe(c.get('NumberOfCores'))} / {safe(c.get('NumberOfLogicalProcessors'))}", styles["CellX"]),
                     para(f"{safe(c.get('MaxClockSpeed'))} / {safe(c.get('CurrentClockSpeed'))}", styles["CellX"]),
                     para(safe(c.get("LoadPercentage")), styles["CellX"])])
    add_section("4. Processor Inventory", rows, [75*mm, 30*mm, 40*mm, 25*mm])

    rows = [[para(x, styles["CellBoldX"]) for x in ("Adapter", "VRAM bytes", "Driver version / date", "Resolution")]]
    for g in as_list(data.get("gpu")):
        rows.append([para(safe(g.get("Name")), styles["CellX"]), para(safe(g.get("AdapterRAM")), styles["CellX"]),
                     para(f"{safe(g.get('DriverVersion'))} / {safe(g.get('DriverDate'))}", styles["CellX"]),
                     para(f"{safe(g.get('CurrentHorizontalResolution'))} x {safe(g.get('CurrentVerticalResolution'))}", styles["CellX"])])
    add_section("5. Graphics Inventory", rows, [65*mm, 28*mm, 48*mm, 29*mm])

    mem = memory_usage_metrics(data.get("memory_usage"))
    if mem:
        add_section("6. Memory Usage Snapshot", [
            [para("Metric", styles["CellBoldX"]), para("Value", styles["CellBoldX"])],
            [para("Total visible memory", styles["CellX"]), para(f"{mem['TotalKB'] / 1024 / 1024:.2f} GB", styles["CellX"])],
            [para("Available physical memory", styles["CellX"]), para(f"{mem['AvailableKB'] / 1024 / 1024:.2f} GB", styles["CellX"])],
            [para("Used physical memory", styles["CellX"]), para(f"{mem['UsedKB'] / 1024 / 1024:.2f} GB ({mem['UsedPercent']:.1f}%)", styles["CellX"])],
        ], [65*mm, 105*mm])
        story.append(para("Point-in-time sample only; it does not establish sustained memory pressure.", styles["SmallX"]))
    else:
        add_section("6. Memory Usage Snapshot", [])

    rows = [[para(x, styles["CellBoldX"]) for x in ("Slot", "Capacity", "Speed / configured", "Manufacturer")]]
    for m in as_list(data.get("memory_modules")):
        rows.append([para(safe(m.get("DeviceLocator")), styles["CellX"]), para(bytes_gb(m.get("Capacity")), styles["CellX"]),
                     para(f"{safe(m.get('Speed'))} / {safe(m.get('ConfiguredClockSpeed'))} MHz", styles["CellX"]),
                     para(safe(m.get("Manufacturer")), styles["CellX"])])
    add_section("6. Memory Modules", rows, [35*mm, 35*mm, 48*mm, 52*mm])

    story.append(PageBreak())
    rows = [[para(x, styles["CellBoldX"]) for x in ("Disk model", "Capacity", "Media / interface", "Status")]]
    for d in as_list(data.get("disks")):
        rows.append([para(safe(d.get("Model")), styles["CellX"]), para(bytes_gb(d.get("Size")), styles["CellX"]),
                     para(f"{safe(d.get('MediaType'))} / {safe(d.get('InterfaceType'))}", styles["CellX"]),
                     para(safe(d.get("Status")), styles["CellX"])])
    add_section("7. Storage & Volumes — Physical Disks", rows, [62*mm, 28*mm, 50*mm, 30*mm])
    rows = [[para(x, styles["CellBoldX"]) for x in ("Volume", "File system", "Capacity", "Free", "Free %")]]
    for v in as_list(data.get("logical_disks")):
        try:
            pct = f"{int(v.get('FreeSpace') or 0)/int(v.get('Size') or 1)*100:.1f}%"
        except Exception:
            pct = "N/A"
        rows.append([para(safe(v.get("DeviceID")), styles["CellX"]), para(safe(v.get("FileSystem")), styles["CellX"]),
                     para(bytes_gb(v.get("Size")), styles["CellX"]), para(bytes_gb(v.get("FreeSpace")), styles["CellX"]),
                     para(pct, styles["CellX"])])
    add_section("Local Volumes", rows, [25*mm, 30*mm, 38*mm, 38*mm, 39*mm])
    story += [para("Storage reliability counters", styles["SubX"]),
              para(json_preview(data.get("storage_reliability_counters", []), 2200), styles["SmallX"])]

    rows = [[para(x, styles["CellBoldX"]) for x in ("Battery", "Status", "Charge", "Estimated runtime")]]
    for b in as_list(data.get("batteries")):
        rows.append([para(safe(b.get("Name")), styles["CellX"]), para(safe(b.get("Status")), styles["CellX"]),
                     para(safe(b.get("EstimatedChargeRemaining")), styles["CellX"]), para(battery_runtime_display(b.get("EstimatedRunTime")), styles["CellX"])])
    add_section("8. Battery Diagnostics", rows, [65*mm, 35*mm, 30*mm, 40*mm])
    story.append(para("Battery capacity health is calculated only when matched positive design and full-charge capacity values are returned by optional Windows providers. Otherwise it is marked NOT TESTED.", styles["SmallX"]))

    story.append(para("9. Firmware & Motherboard", styles["SectionX"]))
    story.append(para("Motherboard: " + json_preview(data.get("motherboard", []), 1200), styles["SmallX"]))
    story.append(para("BIOS: " + json_preview(data.get("bios", []), 1200), styles["SmallX"]))

    story.append(PageBreak())
    story.append(para("10. Security Posture", styles["SectionX"]))
    for label, value in [("Microsoft Defender", security_value(data, "defender")),
                         ("Firewall profiles", security_value(data, "firewall_profiles")),
                         ("TPM", security_value(data, "tpm")),
                         ("Secure Boot", security_value(data, "secure_boot")),
                         ("BitLocker volumes", security_value(data, "bitlocker_volumes"))]:
        story += [para(label, styles["SubX"]), para(json_preview(value, 1800), styles["SmallX"])]

    network = data.get("network", {})
    for label, value, limit in [
        ("Network adapters", network.get("adapters", []), 2500),
        ("Network configuration", network.get("configurations", []), 2500),
        ("Bluetooth devices", network.get("bluetooth_devices", []), 1800)]:
        story += [para(label, styles["SubX"]), para(json_preview(value, limit), styles["SmallX"])]

    story.append(PageBreak())
    story.append(para("11. Drivers & Device Health", styles["SectionX"]))
    story += [para("Devices with non-OK status / problem code", styles["SubX"]),
              para(json_preview(data.get("pnp_devices_with_problems", []), 4500), styles["SmallX"]),
              para("Signed driver inventory (first 80 entries)", styles["SubX"]),
              para(json_preview(as_list(data.get("signed_drivers"))[:80], 5000), styles["SmallX"])]

    apps = as_list(data.get("installed_applications"))
    rows = [[para(x, styles["CellBoldX"]) for x in ("Application", "Version", "Publisher")]]
    rows.extend([[para(safe(a.get("Name")), styles["CellX"]), para(safe(a.get("Version")), styles["CellX"]),
                  para(safe(a.get("Publisher")), styles["CellX"])] for a in apps[:150]])
    add_section("12. Software Inventory", rows, [75*mm, 35*mm, 60*mm])
    if len(apps) > 150:
        story.append(para(f"PDF shows first 150 of {len(apps)} applications; complete inventory is in JSON.", styles["SmallX"]))

    story.append(PageBreak())
    story.append(para("13. Startup, Processes & Services", styles["SectionX"]))
    for label, value, limit in [
        ("Startup entries — source, executable path and path status", classify_startup_items(data.get("startup_items")), 4500),
        ("Process summary", data.get("processes_summary", {}), 2500),
        ("Service summary", data.get("services_summary", {}), 1200)]:
        story += [para(label, styles["SubX"]), para(json_preview(value, limit), styles["SmallX"])]

    boot = classify_boot_events(data.get("boot_reliability_events"))
    story.append(para("14. Boot & Shutdown Reliability", styles["SectionX"]))
    story.append(para("Last boot reported by Windows: " + safe(system.get("last_boot_time")), styles["BodyX"]))
    try:
        uptime = int(system.get("uptime_seconds"))
        story.append(para(f"Uptime at collection start: {uptime // 86400} days, {(uptime % 86400) // 3600} hours, {(uptime % 3600) // 60} minutes", styles["BodyX"]))
    except (TypeError, ValueError):
        story.append(para("Uptime duration: Not available", styles["BodyX"]))
    story.append(para("Selected event counts (last 30 days): " + json_preview(boot["counts"], 1000), styles["BodyX"]))
    story.append(para("Event ID 41 = Kernel-Power unexpected power-loss clue; 6008 = previous shutdown was unexpected; 1074 = planned process/user initiated shutdown. Counts are sampled evidence, not a root-cause diagnosis.", styles["SmallX"]))
    story.append(para("Selected boot event records", styles["SubX"]))
    story.append(para(json_preview(boot["events"][:100], 3000), styles["SmallX"]))

    story.append(para("15. Windows Update & Reliability", styles["SectionX"]))
    for label, value, limit in [
        ("Recent installed hotfixes", data.get("windows_updates", []), 3000),
        ("Event log summary — System/Application, last 7 days", data.get("event_log_summary", []), 2000),
        ("Repeated event patterns — grouped sample", summarize_event_patterns(data.get("event_log_details")), 2500),
        ("Selected event details", as_list(data.get("event_log_details"))[:50], 5000)]:
        story += [para(label, styles["SubX"]), para(json_preview(value, limit), styles["SmallX"])]
    if len(as_list(data.get("event_log_details"))) > 50:
        story.append(para("Only first 50 event details shown in PDF; JSON retains all returned records.", styles["SmallX"]))

    story.append(PageBreak())
    story.append(para("16. Detailed Findings & Recommendations", styles["SectionX"]))
    if not findings:
        story.append(para("No rule-based findings generated. Review coverage and raw JSON; standard providers cannot verify every subsystem.", styles["BodyX"]))
    for f in findings:
        story.append(KeepTogether([
            para(f"{f['id']} — {f['severity']} — {f['section']}", styles["SubX"]),
            para(f["title"], styles["BodyX"]),
            para("Details: " + f["detail"], styles["BodyX"]),
            para("Evidence: " + f["evidence"], styles["SmallX"]),
            para("Suggested investigation: " + f["recommendation"], styles["BodyX"])
        ]))

    story += [para("17. Raw Evidence & Methodology", styles["SectionX"]),
              para("The companion JSON file is the authoritative machine-readable record. The PDF may abbreviate long inventories and event messages for readability. Event-log queries are capped at 250 matching records per log, so counts can be sample-limited. Findings are heuristic flags requiring human validation.", styles["BodyX"]),
              para("Source JSON: " + Path(input_path).name, styles["BodyX"]),
              para("Report generator version: " + APP_VERSION, styles["BodyX"])]

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setStrokeColor(colors.HexColor("#D7DFE8"))
        canvas.line(18*mm, 15*mm, 192*mm, 15*mm)
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#607080"))
        canvas.drawString(18*mm, 10*mm, "PC Deep Audit • Read-only diagnostic report")
        canvas.drawRightString(192*mm, 10*mm, f"Page {doc.page}")
        canvas.restoreState()

    document = SimpleDocTemplate(str(output_path), pagesize=A4, rightMargin=18*mm, leftMargin=18*mm,
                                 topMargin=17*mm, bottomMargin=22*mm, title="PC Deep Audit Report",
                                 author="PC Deep Audit")
    document.build(story, onFirstPage=footer, onLaterPages=footer)
    return findings, counts

def security_value(data, key):
    return data.get("security", {}).get(key)

def main():
    parser = argparse.ArgumentParser(description="Generate a detailed PDF from PC Deep Audit JSON evidence.")
    parser.add_argument("--input", required=True, help="Path to collector JSON")
    parser.add_argument("--output-dir", required=True, help="Directory for generated PDF")
    args = parser.parse_args()
    input_path = Path(args.input).resolve()
    output_dir = Path(args.output_dir).resolve()
    if not input_path.is_file():
        raise SystemExit(f"Input JSON not found: {input_path}")
    output_dir.mkdir(parents=True, exist_ok=True)
    with input_path.open("r", encoding="utf-8-sig") as handle:
        data = json.load(handle)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_path = output_dir / f"PC_DEEP_AUDIT_REPORT_{stamp}.pdf"
    findings, counts = build_pdf(data, input_path, output_path)
    print(f"PDF report created: {output_path}")
    print(f"Findings: Critical={counts['CRITICAL']}, Warning={counts['WARNING']}, Not tested={counts['NOT TESTED']}, Info={counts['INFO']}")
    print("Raw JSON evidence was not modified.")

if __name__ == "__main__":
    main()
