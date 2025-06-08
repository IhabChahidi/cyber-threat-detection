# Placeholder for the Alerting System
import json
import datetime
import os
import logging

# Configure basic logging for alerts
LOG_DIR = "./logs"
if not os.path.exists(LOG_DIR):
    os.makedirs(LOG_DIR)
ALERT_LOG_FILE = os.path.join(LOG_DIR, "alerts.log")

# Set up a specific logger for alerts
alert_logger = logging.getLogger('alert_system')
alert_logger.setLevel(logging.INFO)
# Prevent logs from propagating to the root logger if not desired
# alert_logger.propagate = False

# File handler for logging alerts to a file
file_handler = logging.FileHandler(ALERT_LOG_FILE)
file_formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
file_handler.setFormatter(file_formatter)
alert_logger.addHandler(file_handler)

# Console handler for printing alerts (optional, good for immediate visibility)
console_handler = logging.StreamHandler()
console_formatter = logging.Formatter('%(asctime)s - ALERT - %(message)s')
console_handler.setFormatter(console_formatter)
alert_logger.addHandler(console_handler)


class AlertingSystem:
    def __init__(self, alert_threshold=0.75, high_priority_threshold=0.9):
        """
        Initializes the AlertingSystem.
        :param alert_threshold: Score above which an alert is generated.
        :param high_priority_threshold: Score above which an alert is considered high priority.
        """
        self.alert_threshold = alert_threshold
        self.high_priority_threshold = high_priority_threshold
        print(f"Alerting System initialized. Alert threshold: {self.alert_threshold}, High priority threshold: {self.high_priority_threshold}")

    def generate_alert(self, detection_result, data_packet):
        """
        Generates and logs an alert if the detection score exceeds the threshold.

        :param detection_result: A dictionary from the RealTimeDetectionEngine,
                                 e.g., {"prediction": "anomaly", "raw_score": -0.2, "normalized_anomaly_score": 0.8}
                                 or {"prediction": 1, "anomaly_score": 0.9} (for classifier)
        :param data_packet: The raw data packet that triggered the detection.
        :return: alert_info dictionary if an alert was generated, else None.
        """

        is_anomaly = False
        score = 0.0
        message_prefix = "Potential Threat Detected"

        if 'normalized_anomaly_score' in detection_result and detection_result['normalized_anomaly_score'] is not None:
            score = detection_result['normalized_anomaly_score']
            is_anomaly = score >= self.alert_threshold
            message_prefix = f"Anomaly Detected (Score: {score:.4f})"
        elif 'anomaly_score' in detection_result and detection_result['anomaly_score'] is not None:
            # This might be from a classifier's probability for the positive class
            score = detection_result['anomaly_score']
            is_anomaly = score >= self.alert_threshold
            message_prefix = f"High Probability Event (Score: {score:.4f})"
        elif detection_result.get('prediction') in ['anomaly', 1, '1']: # Check prediction if score is ambiguous
            # If prediction is 'anomaly' but score was not usable, generate a generic alert.
            is_anomaly = True
            score = self.alert_threshold # Assign threshold score for logging
            message_prefix = "Anomaly Predicted (No specific score)"


        if is_anomaly:
            priority = "High" if score >= self.high_priority_threshold else "Medium"
            if score < self.alert_threshold : # Should not happen if is_anomaly is true due to score
                 priority = "Low" # Or some other logic

            alert_id = f"ALERT-{datetime.datetime.now().strftime('%Y%m%d%H%M%S%f')}"

            alert_info = {
                "alert_id": alert_id,
                "timestamp": datetime.datetime.now().isoformat(),
                "priority": priority,
                "score": float(score) if score is not None else None,
                "message_prefix": message_prefix,
                "details": f"{message_prefix}. Review recommended.",
                "detection_engine_output": detection_result,
                "triggering_data": data_packet
            }

            # Log the alert (structured logging is good here)
            # Using json.dumps for structured log message content
            alert_logger.info(json.dumps(alert_info))

            # Placeholder for sending alerts via other channels (email, Slack, SIEM)
            self.send_alert_notifications(alert_info)

            return alert_info
        return None

    def send_alert_notifications(self, alert_info):
        """
        Placeholder for sending alerts to external systems (email, Slack, SIEM).
        """
        print(f"NOTIFICATION (Placeholder): Alert '{alert_info['alert_id']}' (Priority: {alert_info['priority']}) would be sent here.")
        # Example:
        # if alert_info['priority'] == "High":
        #    send_email("soc@example.com", f"High Priority Alert: {alert_info['alert_id']}", json.dumps(alert_info, indent=2))
        #    send_to_slack_channel("#security_alerts", f"🚨 High Priority Alert: {alert_info['alert_id']} - {alert_info['details']}")
        # send_to_siem(alert_info)
        pass

if __name__ == "__main__":
    print("Alerting System Script Placeholder")
    alerter = AlertingSystem(alert_threshold=0.7, high_priority_threshold=0.9)

    # Example detection results
    high_score_detection = {"prediction": "anomaly", "raw_score": -0.3, "normalized_anomaly_score": 0.95}
    medium_score_detection = {"prediction": "anomaly", "raw_score": -0.1, "normalized_anomaly_score": 0.75}
    low_score_detection = {"prediction": "normal", "raw_score": 0.2, "normalized_anomaly_score": 0.4} # Below threshold
    classifier_high_detection = {"prediction": 1, "anomaly_score": 0.92} # Classifier outputting class 1 (malicious)

    sample_data_packet = {"src_ip": "10.0.0.5", "dst_ip": "192.168.1.10", "port": 80, "payload_bytes": 1200}

    print("\n--- Testing High Score Anomaly Alert ---")
    alert1 = alerter.generate_alert(high_score_detection, sample_data_packet)
    if alert1:
        print(f"Alert generated: {alert1['alert_id']}, Priority: {alert1['priority']}")

    print("\n--- Testing Medium Score Anomaly Alert ---")
    alert2 = alerter.generate_alert(medium_score_detection, sample_data_packet)
    if alert2:
        print(f"Alert generated: {alert2['alert_id']}, Priority: {alert2['priority']}")

    print("\n--- Testing Low Score (No Alert) ---")
    alert3 = alerter.generate_alert(low_score_detection, sample_data_packet)
    if not alert3:
        print("No alert generated, as expected (score below threshold).")

    print("\n--- Testing Classifier High Detection Alert ---")
    alert4 = alerter.generate_alert(classifier_high_detection, sample_data_packet.copy()) # Use copy for mutable dict
    if alert4:
        print(f"Alert generated: {alert4['alert_id']}, Priority: {alert4['priority']}")

    print(f"\nAlerts are logged to: {ALERT_LOG_FILE}")
    print("Review the log file for structured alert details.")
