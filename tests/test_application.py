import os
import unittest
import sqlite3
import joblib
from database_manager import DatabaseManager
from preprocessing import clean_email_text, preprocess_for_training
from feature_extraction import extract_features, get_suspicious_indicators

class TestPhishingDetector(unittest.TestCase):
    def setUp(self):
        # Use a temporary database for testing
        self.test_db_path = "test_phishing_results.db"
        self.db = DatabaseManager(self.test_db_path)

    def tearDown(self):
        # Clean up temporary database
        if os.path.exists(self.test_db_path):
            try:
                os.remove(self.test_db_path)
            except OSError:
                pass

    def test_preprocessing_clean_email_text(self):
        raw_text = "<b>URGENT!</b> Check out http://example.com and verify your password!"
        cleaned = clean_email_text(raw_text)
        # Check lowercase, HTML strip, URL strip, special char removal
        self.assertNotIn("<b>", cleaned)
        self.assertNotIn("http", cleaned)
        self.assertIn("urgent", cleaned)
        self.assertIn("verify", cleaned)
        self.assertIn("password", cleaned)

    def test_feature_extraction(self):
        text = "URGENT! Reset your password immediately at http://secure-login.com !"
        features = extract_features(text)
        self.assertEqual(features["url_count"], 1)
        self.assertEqual(features["exclamation_count"], 2)
        self.assertTrue(features["has_password_words"])
        self.assertTrue(features["has_urgent_language"])
        
        indicators = get_suspicious_indicators(text)
        self.assertIn("Suspicious URL detected", indicators)
        self.assertIn("Urgent language detected", indicators)
        self.assertIn("Password-related term detected", indicators)

    def test_database_manager(self):
        # Save dummy result
        result = {
            "email_text": "Buy cheap watches now!",
            "prediction": "Phishing Email",
            "confidence_score": 95.5,
            "email_length": 22,
            "url_count": 0,
            "suspicious_word_count": 2,
            "exclamation_count": 1,
            "has_html": False,
            "has_financial_words": False,
            "has_password_words": False,
            "has_urgent_language": False
        }
        
        row_id = self.db.save_result(result)
        self.assertIsNotNone(row_id)
        
        recent = self.db.get_recent_results(1)
        self.assertEqual(len(recent), 1)
        self.assertEqual(recent[0]["prediction"], "Phishing Email")
        self.assertEqual(recent[0]["confidence_score"], 95.5)

        stats = self.db.get_statistics()
        self.assertEqual(stats["total"], 1)
        self.assertEqual(stats["phishing_count"], 1)
        self.assertEqual(stats["phishing_percentage"], 100.0)

if __name__ == "__main__":
    unittest.main()
