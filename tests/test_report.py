import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "engine" / "generate_report.py"
SPEC = importlib.util.spec_from_file_location("pc_audit_report", MODULE_PATH)
REPORT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REPORT)


def sample_data():
    return {
        "schema_version": "1.4.0",
        "collection_status": [
            {"Provider": "CIM", "Source": "root/cimv2/Win32_Processor", "Status": "SUCCESS", "RecordCount": 1, "Error": None},
            {"Provider": "CIM", "Source": "root/cimv2/Win32_BIOS", "Status": "SUCCESS_EMPTY", "RecordCount": 0, "Error": None},
        ],
        "audit": {
            "started_at": "2026-12-05T12:00:00+05:30",
            "completed_at": "2026-12-05T12:01:00+05:30",
            "is_admin": True,
            "collector_version": "1.4.0",
        },
        "system": {
            "manufacturer": "Test Vendor",
            "model": "Test PC",
            "os_caption": "Microsoft Windows 11",
            "os_build": "26200",
            "os_architecture": "64-bit",
            "total_physical_memory_bytes": 16 * 1024**3,
        },
        "cpu": [{
            "Name": "Test CPU", "NumberOfCores": 6,
            "NumberOfLogicalProcessors": 12, "MaxClockSpeed": 4000,
            "CurrentClockSpeed": 2500, "LoadPercentage": 12,
        }],
        "gpu": [{
            "Name": "Test GPU", "AdapterRAM": 4 * 1024**3,
            "DriverVersion": "1.0", "DriverDate": "20260101",
            "CurrentHorizontalResolution": 1920,
            "CurrentVerticalResolution": 1080,
        }],
        "memory_usage": {"TotalVisibleMemoryKB": 16000000, "AvailablePhysicalMemoryKB": 8000000, "UsedPhysicalMemoryKB": 8000000, "UsedPercent": 50.0},
        "boot_reliability_events": [],
        "memory_modules": [{
            "DeviceLocator": "DIMM 0", "Capacity": 8 * 1024**3,
            "Speed": 3200, "ConfiguredClockSpeed": 3200,
            "Manufacturer": "Test Vendor",
        }],
        "disks": [{
            "Model": "Test SSD", "Size": 512 * 1024**3,
            "MediaType": "Fixed hard disk media",
            "InterfaceType": "NVMe", "Status": "OK",
        }],
        "logical_disks": [{
            "DeviceID": "C:", "FileSystem": "NTFS",
            "Size": 512 * 1024**3, "FreeSpace": 200 * 1024**3,
            "DriveType": 3,
        }],
        "pnp_devices_with_problems": [],
        "storage_reliability_counters": [],
        "security": {
            "defender": {
                "AntivirusEnabled": True,
                "RealTimeProtectionEnabled": True,
            },
            "firewall_profiles": [{"Name": "Domain", "Enabled": True}],
            "tpm": {"TpmPresent": True},
            "secure_boot": True,
            "bitlocker_volumes": [],
        },
        "network": {"adapters": [], "configurations": [], "bluetooth_devices": []},
        "event_log_summary": [],
        "event_log_details": [],
        "battery_capacity_metrics": [],
        "installed_applications": [],
        "startup_items": [],
        "windows_updates": [],
        "collection_notes": ["Synthetic test fixture; not a real device."],
    }


class AnalyzerTests(unittest.TestCase):
    def test_memory_usage_math_and_invalid_values(self):
        metrics = REPORT.memory_usage_metrics({"TotalVisibleMemoryKB": 1000, "AvailablePhysicalMemoryKB": 250})
        self.assertEqual(metrics["UsedPercent"], 75.0)
        self.assertIsNone(REPORT.memory_usage_metrics({"TotalVisibleMemoryKB": 0, "AvailablePhysicalMemoryKB": 0}))
        self.assertIsNone(REPORT.memory_usage_metrics({"TotalVisibleMemoryKB": 100, "AvailablePhysicalMemoryKB": 101}))

    def test_boot_events_separate_unexpected_and_planned_shutdowns(self):
        result = REPORT.classify_boot_events([{"Id": 41}, {"Id": 6008}, {"Id": 1074}])
        self.assertEqual(result["counts"]["unexpected_power_loss"], 1)
        self.assertEqual(result["counts"]["unexpected_shutdown"], 1)
        self.assertEqual(result["counts"]["planned_shutdown"], 1)

    def test_missing_startup_path_is_informational_only(self):
        data = sample_data()
        data["startup_items"] = [{"Name": "Old app", "CommandPath": "", "PathStatus": "Path not resolved"}]
        findings, _, _ = REPORT.analyze(data)
        finding = next(f for f in findings if "startup entry path" in f["title"])
        self.assertEqual(finding["severity"], "INFO")
        self.assertIn("not evidence of malware", finding["detail"])

    def test_startup_classification_does_not_infer_malware(self):
        result = REPORT.classify_startup_items([{"Name": "App", "CommandPath": "", "PathStatus": "Path not resolved"}])
        self.assertEqual(result[0]["PathStatus"], "Path not resolved")
        self.assertNotIn("malware", json.dumps(result).lower())

    def test_healthy_sample_does_not_create_critical_finding(self):
        findings, checks, counts = REPORT.analyze(sample_data())
        self.assertEqual(counts["CRITICAL"], 0)
        self.assertTrue(checks)
        self.assertFalse(any(f["severity"] == "CRITICAL" for f in findings))

    def test_disabled_defender_is_critical(self):
        data = sample_data()
        data["security"]["defender"]["AntivirusEnabled"] = False
        findings, _, counts = REPORT.analyze(data)
        self.assertEqual(counts["CRITICAL"], 1)
        self.assertTrue(any("Defender antivirus" in f["title"] for f in findings))

    def test_low_free_space_is_flagged(self):
        data = sample_data()
        data["logical_disks"][0]["FreeSpace"] = 10 * 1024**3
        findings, _, counts = REPORT.analyze(data)
        self.assertGreaterEqual(counts["WARNING"], 1)
        self.assertTrue(any("Low free space" in f["title"] for f in findings))

    def test_missing_telemetry_is_not_tested_not_healthy(self):
        data = sample_data()
        data["security"]["defender"] = None
        data["storage_reliability_counters"] = []
        findings, _, counts = REPORT.analyze(data)
        self.assertGreaterEqual(counts["NOT TESTED"], 1)
        self.assertTrue(any(f["severity"] == "NOT TESTED" for f in findings))

    def test_failed_provider_is_reported_separately_from_empty_result(self):
        data = sample_data()
        data["collection_status"] = [
            {"Provider": "CIM", "Source": "root/cimv2/Win32_BIOS", "Status": "FAILED",
             "RecordCount": 0, "Error": "Access denied"},
            {"Provider": "CIM", "Source": "root/cimv2/Win32_Processor", "Status": "SUCCESS_EMPTY",
             "RecordCount": 0, "Error": None},
        ]
        findings, checks, counts = REPORT.analyze(data)
        coverage = next(item for item in checks if item[0] == "Provider collection coverage")
        self.assertEqual(coverage[1], "NOT TESTED")
        self.assertTrue(any("provider query" in item["title"] for item in findings))
        failed = next(item for item in findings if "provider query" in item["title"])
        self.assertIn("Access denied", failed["evidence"])
        self.assertEqual(counts["NOT TESTED"] >= 1, True)

    def test_successful_empty_provider_is_not_reported_as_query_failure(self):
        data = sample_data()
        data["collection_status"] = [
            {"Provider": "CIM", "Source": "root/cimv2/Win32_BIOS", "Status": "SUCCESS_EMPTY",
             "RecordCount": 0, "Error": None},
        ]
        findings, checks, _ = REPORT.analyze(data)
        coverage = next(item for item in checks if item[0] == "Provider collection coverage")
        self.assertIn("1 succeeded with zero records", coverage[2])
        self.assertFalse(any("provider query" in item["title"] for item in findings))

    def test_legacy_evidence_without_coverage_metadata_is_explicitly_not_tested(self):
        data = sample_data()
        data.pop("collection_status", None)
        findings, checks, _ = REPORT.analyze(data)
        coverage = next(item for item in checks if item[0] == "Provider collection coverage")
        self.assertEqual(coverage[1], "NOT TESTED")
        self.assertIn("cannot be distinguished", coverage[2])


class PdfGenerationTests(unittest.TestCase):
    def test_disabled_pnp_device_is_informational_not_a_fault(self):
        data = sample_data()
        data["pnp_devices_with_problems"] = [{
            "Name": "Test platform controller", "Status": "Error",
            "ConfigManagerErrorCode": 22
        }]
        findings, _, counts = REPORT.analyze(data)
        self.assertEqual(counts["WARNING"], 0)
        self.assertTrue(any(f["severity"] == "INFO" and "disabled" in f["title"] for f in findings))
        self.assertIn("intentionally", next(f["detail"] for f in findings if "disabled" in f["title"]))

    def test_device_start_failure_remains_a_warning(self):
        data = sample_data()
        data["pnp_devices_with_problems"] = [{
            "Name": "Test network adapter", "Status": "Error",
            "ConfigManagerErrorCode": 10
        }]
        findings, _, counts = REPORT.analyze(data)
        self.assertGreaterEqual(counts["WARNING"], 1)
        self.assertIn("could not start", next(f["evidence"] for f in findings if "driver or hardware problem" in f["title"]))

    def test_numeric_zero_firewall_state_is_flagged_disabled(self):
        data = sample_data()
        data["security"]["firewall_profiles"] = [{"Name": "Public", "Enabled": 0}]
        findings, _, counts = REPORT.analyze(data)
        self.assertGreaterEqual(counts["WARNING"], 1)
        self.assertTrue(any("firewall profiles are disabled" in f["title"] for f in findings))

    def test_null_tpm_fields_are_not_tested(self):
        data = sample_data()
        data["security"]["tpm"] = {"TpmPresent": None, "TpmReady": None}
        findings, _, counts = REPORT.analyze(data)
        self.assertTrue(any(f["title"] == "TPM status unavailable" for f in findings))
        self.assertGreaterEqual(counts["NOT TESTED"], 1)

    def test_high_memory_snapshot_is_a_point_in_time_warning(self):
        data = sample_data()
        data["memory_usage"] = {"TotalVisibleMemoryKB": 1000, "AvailablePhysicalMemoryKB": 50}
        findings, _, _ = REPORT.analyze(data)
        finding = next(f for f in findings if "High physical memory" in f["title"])
        self.assertIn("single snapshot", finding["detail"])

    def test_event_pattern_grouping(self):
        events = [{"Log":"System","ProviderName":"Disk","Id":7,"LevelDisplayName":"Error"} for _ in range(5)]
        self.assertEqual(REPORT.summarize_event_patterns(events)[0]["Count"], 5)

    def test_battery_health_capacity_ratio(self):
        result = REPORT.battery_health_metrics([{"DesignedCapacity":50000,"FullChargeCapacity":30000}])
        self.assertEqual(result[0]["HealthPercent"], 60.0)

    def test_invalid_battery_capacity_is_not_calculated(self):
        self.assertEqual(REPORT.battery_health_metrics([{"DesignedCapacity":0,"FullChargeCapacity":100}]), [])

    def test_wmi_unknown_battery_runtime_is_not_displayed_as_minutes(self):
        self.assertEqual(REPORT.battery_runtime_display(71582788), "Not reported")
        self.assertEqual(REPORT.battery_runtime_display(None), "Not reported")
        self.assertEqual(REPORT.battery_runtime_display(120), "120 min")

    def test_generates_nonempty_pdf_from_json_evidence(self):
        data = sample_data()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            input_path = root / "evidence.json"
            output_path = root / "report.pdf"
            input_path.write_text(json.dumps(data), encoding="utf-8")
            loaded = json.loads(input_path.read_text(encoding="utf-8"))
            REPORT.build_pdf(loaded, input_path, output_path)
            self.assertTrue(output_path.is_file())
            self.assertGreater(output_path.stat().st_size, 1000)
            self.assertEqual(output_path.read_bytes()[:5], b"%PDF-")


if __name__ == "__main__":
    unittest.main()
