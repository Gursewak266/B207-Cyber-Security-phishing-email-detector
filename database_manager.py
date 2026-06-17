import os
import sqlite3
from datetime import datetime
from typing import Dict, List, Optional

# Default path (relative to project root)
DEFAULT_DB_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "database", "phishing_results.db"
)

# SQL for table creation
CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS analysis_results (
    analysis_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    email_text           TEXT    NOT NULL,
    prediction           TEXT    NOT NULL,
    confidence_score     REAL    NOT NULL,
    email_length         INTEGER,
    url_count            INTEGER,
    suspicious_word_count INTEGER,
    exclamation_count    INTEGER,
    has_html             INTEGER,
    has_financial_words  INTEGER,
    has_password_words   INTEGER,
    has_urgent_language  INTEGER,
    analysed_at          TEXT    NOT NULL
);
"""


class DatabaseManager:
    """Thin wrapper around SQLite for storing analysis results."""

    def __init__(self, db_path: str = DEFAULT_DB_PATH):
        """
        Initialise the database connection and ensure the table exists.

        Parameters
        ----------
        db_path : str
            Absolute or relative path to the SQLite database file.
        """
        # Make sure the directory exists (guard against bare filenames)
        db_dir = os.path.dirname(db_path)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
        self.db_path = db_path
        self._create_table()

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _get_connection(self) -> sqlite3.Connection:
        """Return a new connection with Row factory enabled."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _create_table(self) -> None:
        """Create the analysis_results table if it does not exist."""
        conn = self._get_connection()
        try:
            conn.execute(CREATE_TABLE_SQL)
            conn.commit()
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def save_result(self, result: Dict) -> int:
        """
        Insert an analysis result into the database.

        Parameters
        ----------
        result : dict
            Must contain keys: email_text, prediction, confidence_score,
            email_length, url_count, suspicious_word_count,
            exclamation_count, has_html, has_financial_words,
            has_password_words, has_urgent_language.

        Returns
        -------
        int
            The ``analysis_id`` of the newly inserted row.
        """
        conn = self._get_connection()
        try:
            cursor = conn.execute(
                """
                INSERT INTO analysis_results (
                    email_text, prediction, confidence_score,
                    email_length, url_count, suspicious_word_count,
                    exclamation_count, has_html, has_financial_words,
                    has_password_words, has_urgent_language, analysed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result["email_text"],
                    result["prediction"],
                    result["confidence_score"],
                    result["email_length"],
                    result["url_count"],
                    result["suspicious_word_count"],
                    result["exclamation_count"],
                    int(result["has_html"]),
                    int(result["has_financial_words"]),
                    int(result["has_password_words"]),
                    int(result["has_urgent_language"]),
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                ),
            )
            conn.commit()
            return cursor.lastrowid
        finally:
            conn.close()

    def get_recent_results(self, limit: int = 10) -> List[Dict]:
        """Return the most recent *limit* analysis results."""
        conn = self._get_connection()
        try:
            rows = conn.execute(
                "SELECT * FROM analysis_results ORDER BY analysis_id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def get_phishing_results(self, limit: int = 20) -> List[Dict]:
        """Return results classified as phishing."""
        conn = self._get_connection()
        try:
            rows = conn.execute(
                """SELECT * FROM analysis_results
                   WHERE prediction = 'Phishing Email'
                   ORDER BY analysis_id DESC LIMIT ?""",
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def get_statistics(self) -> Dict:
        """
        Return aggregate statistics for report generation.

        Returns
        -------
        dict
            total, phishing_count, safe_count, phishing_percentage,
            avg_confidence, avg_confidence_phishing, avg_confidence_safe,
            indicator counts.
        """
        conn = self._get_connection()
        try:
            total = conn.execute(
                "SELECT COUNT(*) FROM analysis_results"
            ).fetchone()[0]

            if total == 0:
                return {
                    "total": 0,
                    "phishing_count": 0,
                    "safe_count": 0,
                    "phishing_percentage": 0.0,
                    "avg_confidence": 0.0,
                    "avg_confidence_phishing": 0.0,
                    "avg_confidence_safe": 0.0,
                    "urgent_count": 0,
                    "url_indicator_count": 0,
                    "password_indicator_count": 0,
                    "financial_indicator_count": 0,
                }

            phishing = conn.execute(
                "SELECT COUNT(*) FROM analysis_results WHERE prediction='Phishing Email'"
            ).fetchone()[0]

            safe = total - phishing

            avg_conf = conn.execute(
                "SELECT AVG(confidence_score) FROM analysis_results"
            ).fetchone()[0] or 0.0

            avg_conf_phishing = conn.execute(
                "SELECT AVG(confidence_score) FROM analysis_results WHERE prediction='Phishing Email'"
            ).fetchone()[0] or 0.0

            avg_conf_safe = conn.execute(
                "SELECT AVG(confidence_score) FROM analysis_results WHERE prediction='Safe Email'"
            ).fetchone()[0] or 0.0

            urgent = conn.execute(
                "SELECT COUNT(*) FROM analysis_results WHERE has_urgent_language = 1"
            ).fetchone()[0]

            url_ind = conn.execute(
                "SELECT COUNT(*) FROM analysis_results WHERE url_count > 0"
            ).fetchone()[0]

            pw_ind = conn.execute(
                "SELECT COUNT(*) FROM analysis_results WHERE has_password_words = 1"
            ).fetchone()[0]

            fin_ind = conn.execute(
                "SELECT COUNT(*) FROM analysis_results WHERE has_financial_words = 1"
            ).fetchone()[0]

            return {
                "total": total,
                "phishing_count": phishing,
                "safe_count": safe,
                "phishing_percentage": round(phishing / total * 100, 2) if total else 0.0,
                "avg_confidence": round(avg_conf, 2),
                "avg_confidence_phishing": round(avg_conf_phishing, 2),
                "avg_confidence_safe": round(avg_conf_safe, 2),
                "urgent_count": urgent,
                "url_indicator_count": url_ind,
                "password_indicator_count": pw_ind,
                "financial_indicator_count": fin_ind,
            }
        finally:
            conn.close()

    def get_all_results_count(self) -> int:
        """Return total number of stored results."""
        conn = self._get_connection()
        try:
            return conn.execute(
                "SELECT COUNT(*) FROM analysis_results"
            ).fetchone()[0]
        finally:
            conn.close()
