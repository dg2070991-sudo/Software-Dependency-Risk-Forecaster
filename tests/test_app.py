import io
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import app as app_module
import risk_analyser


FAKE_ANALYSIS = {
    "score_model": "split-v1",
    "total_dependencies": 1,
    "vulnerable_dependencies": 1,
    "outdated_dependencies": 1,
    "overall_update_risk_score": 35,
    "overall_update_risk_level": "Medium",
    "overall_security_risk_score": 100,
    "overall_security_risk_level": "Critical",
    "overall_risk_score": 35,
    "overall_risk_level": "Medium",
    "dependencies": [
        {
            "package_name": "requests",
            "current_version": "2.19.0",
            "latest_version": "2.32.5",
            "is_outdated": True,
            "update_type": "major",
            "vulnerability_count": 2,
            "vulnerabilities": [],
            "recommended_fixed_version": "2.32.5",
            "update_risk_score": 35,
            "update_risk_level": "Medium",
            "security_risk_score": 100,
            "security_risk_level": "Critical",
            "risk_score": 35,
            "risk_level": "Medium",
            "analysis_status": "verified",
            "pypi_status": "verified",
            "osv_status": "verified",
            "recommendation": "Upgrade requests and review the release notes.",
            "score_model": "split-v1",
        }
    ],
}


class ParseRequirementsTests(unittest.TestCase):
    def test_comments_ranges_and_exact_pins(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "requirements.txt")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(
                    "# application dependencies\n"
                    "Flask==3.1.3\n"
                    "requests>=2.0\n"
                    "-r extra-requirements.txt\n"
                    "not a valid requirement@@\n"
                )

            dependencies = app_module.parse_requirements(path)

        self.assertEqual(
            dependencies,
            [
                {"package_name": "Flask", "current_version": "3.1.3"},
                {"package_name": "requests", "current_version": "Not specified"},
            ],
        )

    def test_utf16_pins_are_supported(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "requirements.txt")
            with open(path, "w", encoding="utf-16") as handle:
                handle.write("requests==2.19.0\n")

            dependencies = app_module.parse_requirements(path)

        self.assertEqual(
            dependencies,
            [{"package_name": "requests", "current_version": "2.19.0"}],
        )


class RouteTests(unittest.TestCase):
    def setUp(self):
        app_module.app.config.update(TESTING=True)
        self.client = app_module.app.test_client()

    def test_pages_and_health(self):
        for path in ("/", "/history", "/history?scan_id=1"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200, path)
            self.assertIn("DepRisk", response.get_data(as_text=True), path)

        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        payload = health.get_json()
        self.assertEqual(payload["status"], "healthy")
        self.assertEqual(payload["database"], "connected")

    def test_database_connection_is_healthy(self):
        self.assertTrue(app_module.check_connection())

    def test_history_endpoints(self):
        history = self.client.get("/api/history")
        self.assertEqual(history.status_code, 200)
        self.assertIn("scans", history.get_json())

        detail = self.client.get("/api/history/1")
        self.assertEqual(detail.status_code, 200)
        self.assertIn("dependencies", detail.get_json())


class UploadTests(unittest.TestCase):
    def setUp(self):
        app_module.app.config.update(TESTING=True)
        self.client = app_module.app.test_client()
        self.upload_dir = tempfile.TemporaryDirectory()
        self.original_upload_folder = app_module.app.config["UPLOAD_FOLDER"]
        app_module.app.config["UPLOAD_FOLDER"] = self.upload_dir.name

    def tearDown(self):
        app_module.app.config["UPLOAD_FOLDER"] = self.original_upload_folder
        self.upload_dir.cleanup()

    def post_file(self, content, filename="requirements.txt"):
        return self.client.post(
            "/api/upload",
            data={"file": (io.BytesIO(content), filename)},
            content_type="multipart/form-data",
        )

    def test_valid_upload_runs_analysis_and_saves_scan(self):
        with mock.patch.object(
            app_module, "analyze_dependencies", return_value=FAKE_ANALYSIS
        ), mock.patch.object(app_module, "save_scan", return_value=999) as save_scan:
            response = self.post_file(b"requests==2.19.0\n")

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["scan_id"], 999)
        self.assertEqual(payload["total_dependencies"], 1)
        self.assertEqual(payload["overall_security_risk_level"], "Critical")
        save_scan.assert_called_once()

    def test_invalid_extension_is_rejected(self):
        response = self.post_file(b"requests==2.19.0\n", "requirements.exe")
        self.assertEqual(response.status_code, 400)
        self.assertIn("requirements.txt", response.get_json()["error"])

    def test_empty_requirements_file_is_rejected(self):
        response = self.post_file(b"# no dependencies here\n")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "No valid dependencies found")

    def test_missing_file_is_rejected(self):
        response = self.client.post("/api/upload", data={}, content_type="multipart/form-data")
        self.assertEqual(response.status_code, 400)
        self.assertIn("No file", response.get_json()["error"])

    def test_oversized_upload_returns_json_413(self):
        original_limit = app_module.app.config["MAX_CONTENT_LENGTH"]
        app_module.app.config["MAX_CONTENT_LENGTH"] = 10
        try:
            response = self.post_file(b"requests==2.19.0\n")
        finally:
            app_module.app.config["MAX_CONTENT_LENGTH"] = original_limit

        self.assertEqual(response.status_code, 413)
        self.assertIn("too large", response.get_json()["error"].lower())


class NetworkFailureTests(unittest.TestCase):
    def test_unavailable_pypi_and_osv_are_handled(self):
        with mock.patch.object(
            risk_analyser, "get_latest_version", return_value=(None, "unavailable")
        ), mock.patch.object(
            risk_analyser, "check_vulnerabilities", return_value=([], "unavailable")
        ):
            analysis = risk_analyser.analyze_dependencies(
                [{"package_name": "requests", "current_version": "2.19.0"}]
            )

        dependency = analysis["dependencies"][0]
        self.assertEqual(dependency["analysis_status"], "unverified")
        self.assertIsNone(dependency["update_risk_score"])
        self.assertIsNone(dependency["security_risk_score"])
        self.assertIn("retry", dependency["recommendation"].lower())


class ScoringTests(unittest.TestCase):
    def test_version_distance_and_score_bands(self):
        outdated, update_type = risk_analyser.compare_versions("1.0.0", "2.0.0")
        self.assertTrue(outdated)
        self.assertEqual(update_type, "major")

        score, level, outdated, update_type = risk_analyser.calculate_update_risk(
            "1.0.0", "2.0.0"
        )
        self.assertEqual(score, 65)
        self.assertEqual(level, "High")
        self.assertTrue(outdated)
        self.assertEqual(update_type, "major")

        self.assertEqual(risk_analyser.score_level(10), "Low")
        self.assertEqual(risk_analyser.score_level(35), "Medium")
        self.assertEqual(risk_analyser.score_level(55), "High")
        self.assertEqual(risk_analyser.score_level(100), "Critical")

    def test_zero_impact_severity_does_not_break_scoring(self):
        with mock.patch.object(
            risk_analyser, "get_severity", return_value="NONE"
        ):
            score, level = risk_analyser.calculate_security_risk([{}])

        self.assertEqual(score, 0)
        self.assertEqual(level, "Low")

    def test_unexpected_severity_falls_back_to_unknown_weight(self):
        with mock.patch.object(
            risk_analyser, "get_severity", return_value="UNRECOGNISED"
        ):
            score, level = risk_analyser.calculate_security_risk([{}])

        self.assertEqual(score, 15)
        self.assertEqual(level, "Low")


if __name__ == "__main__":
    unittest.main()
