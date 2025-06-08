# Placeholder for unit tests for the AlertingSystem
import unittest
import os
import sys
import json

# Add project root to sys.path to allow importing alerting_system
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
sys.path.append(PROJECT_ROOT)

from alerting_system.alerter import AlertingSystem, ALERT_LOG_FILE

class TestAlertingSystem(unittest.TestCase):

    def setUp(self):
        """Set up for test methods."""
        self.alerter = AlertingSystem(alert_threshold=0.7, high_priority_threshold=0.9)
        # Ensure a clean log file for some tests if needed, or use a separate test log
        if os.path.exists(ALERT_LOG_FILE):
            # For testing, you might want to redirect logs or check specific log entries
            pass

    def test_initialization(self):
        """Test that the alerter initializes with correct thresholds."""
        self.assertEqual(self.alerter.alert_threshold, 0.7)
        self.assertEqual(self.alerter.high_priority_threshold, 0.9)

    def test_no_alert_below_threshold(self):
        """Test that no alert is generated for scores below the threshold."""
        detection_result = {"prediction": "normal", "normalized_anomaly_score": 0.5}
        data_packet = {"info": "benign_activity_1"}
        alert = self.alerter.generate_alert(detection_result, data_packet)
        self.assertIsNone(alert, "Alert should not be generated for low scores.")

    def test_medium_priority_alert(self):
        """Test medium priority alert generation."""
        detection_result = {"prediction": "anomaly", "normalized_anomaly_score": 0.8}
        data_packet = {"info": "suspicious_activity_1"}
        alert = self.alerter.generate_alert(detection_result, data_packet)
        self.assertIsNotNone(alert, "Alert should be generated.")
        self.assertEqual(alert['priority'], "Medium")
        self.assertEqual(alert['detection_engine_output'], detection_result)
        self.assertEqual(alert['triggering_data'], data_packet)

    def test_high_priority_alert(self):
        """Test high priority alert generation."""
        detection_result = {"prediction": "anomaly", "normalized_anomaly_score": 0.95}
        data_packet = {"info": "critical_activity_1"}
        alert = self.alerter.generate_alert(detection_result, data_packet)
        self.assertIsNotNone(alert, "Alert should be generated.")
        self.assertEqual(alert['priority'], "High")

    def test_alert_logging(self):
        """Test that alerts are logged (basic check: log file exists and is not empty after an alert)."""
        # Clear or use a dedicated test log file if possible
        # For simplicity, we're checking the main log file here.
        # This test is basic; more advanced tests would parse log content.

        initial_log_size = 0
        if os.path.exists(ALERT_LOG_FILE):
            initial_log_size = os.path.getsize(ALERT_LOG_FILE)

        detection_result = {"prediction": "anomaly", "normalized_anomaly_score": 0.75}
        data_packet = {"info": "logged_activity_1"}
        self.alerter.generate_alert(detection_result, data_packet)

        if not os.path.exists(ALERT_LOG_FILE):
            self.fail(f"{ALERT_LOG_FILE} was not created.")

        # Check that log file size has increased (a simplistic way to check for new logs)
        # More robust: mock the logger or read and verify the last log entry.
        self.assertTrue(os.path.getsize(ALERT_LOG_FILE) > initial_log_size, "Log file size should increase after logging an alert.")

        # Cleanup: Optional - remove test log entries or the test log file
        # For now, we leave it as is.

if __name__ == '__main__':
    unittest.main()
