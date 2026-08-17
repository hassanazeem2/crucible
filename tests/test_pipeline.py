from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from dtm.gui import recording_state
from dtm.io import read_jsonl, write_jsonl
from dtm.pipeline import replay, run_demo, validate_recording
from dtm.report import build_attack_heatmap
from dtm.scenario import Scenario


ROOT = Path(__file__).resolve().parents[1]


class PipelineTest(unittest.TestCase):
    def test_demo_produces_complete_recording(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "recording"
            metrics = run_demo(ROOT, output)

            self.assertEqual(metrics["coverage_percent"], 100.0)
            self.assertEqual(metrics["false_positive_count"], 0)
            self.assertGreaterEqual(metrics["alert_count"], 3)
            self.assertIsNotNone(metrics["time_to_detect_seconds"])
            validate_recording(output)

            events = list(read_jsonl(output / "ocsf-events.jsonl"))
            self.assertEqual({event["class_uid"] for event in events}, {1007, 3002, 4001, 4002})
            report = (output / "report.html").read_text()
            self.assertTrue(report.startswith("<!doctype html>"))
            self.assertIn("Run ATT&amp;CK technique detection", report)
            self.assertIn("T1110.001", report)

    def test_recording_can_be_replayed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            recording = Path(directory) / "recording"
            replay_output = Path(directory) / "replay"
            run_demo(ROOT, recording)
            metrics = replay(ROOT, recording, replay_output)

            self.assertEqual(metrics["coverage_percent"], 100.0)
            self.assertTrue((replay_output / "alerts.jsonl").exists())

    def test_metrics_file_is_machine_readable(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "recording"
            run_demo(ROOT, output)
            metrics = json.loads((output / "metrics.json").read_text())
            self.assertEqual(metrics["missed_rules"], [])

    def test_gui_state_summarizes_recording(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "recording"
            run_demo(ROOT, output)
            state = recording_state(ROOT, output)

            self.assertTrue(state["has_recording"])
            self.assertEqual(state["metrics"]["coverage_percent"], 100.0)
            self.assertEqual(state["counts"]["alerts"], state["metrics"]["alert_count"])
            self.assertGreaterEqual(len(state["timeline"]), state["counts"]["alerts"])
            self.assertEqual(state["report_url"], "/report")
            self.assertEqual(
                {item["status"] for item in state["attack_heatmap"]},
                {"detected"},
            )

    def test_attack_heatmap_is_scoped_to_recorded_scenario(self) -> None:
        scenario = Scenario(
            id="run-1",
            name="Scoped run",
            description="Test scenario",
            expected_rules=[],
            steps=[
                {"technique_id": "T1110.001"},
                {"technique_id": "T1078"},
                {"technique_id": "T1059.004"},
            ],
        )
        with tempfile.TemporaryDirectory() as directory:
            artifact_dir = Path(directory)
            raw_dir = artifact_dir / "raw"
            write_jsonl(
                raw_dir / "actions.jsonl",
                [
                    {
                        "scenario_id": "run-1",
                        "technique_id": "T1110.001",
                        "action": "password_guess",
                    },
                    {
                        "scenario_id": "run-1",
                        "technique_id": "T1078",
                        "action": "valid_account_login",
                    },
                ],
            )
            alert_path = artifact_dir / "alerts.jsonl"
            write_jsonl(
                alert_path,
                [
                    {"scenario_id": "run-1", "tags": ["attack.t1110.001"]},
                    {"scenario_id": "another-run", "tags": ["attack.t1078"]},
                ],
            )

            heatmap = build_attack_heatmap(raw_dir, alert_path, scenario)

            self.assertEqual(
                [(item["technique_id"], item["status"]) for item in heatmap],
                [
                    ("T1110.001", "detected"),
                    ("T1078", "missed"),
                    ("T1059.004", "not_exercised"),
                ],
            )


if __name__ == "__main__":
    unittest.main()

