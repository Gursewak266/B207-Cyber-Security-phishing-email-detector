import os
from datetime import datetime
from typing import Dict, List

from database_manager import DatabaseManager

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORT_DIR = os.path.join(BASE_DIR, "reports")
REPORT_PATH = os.path.join(REPORT_DIR, "analysis_report.txt")


def generate_report(db: DatabaseManager) -> str:
    """
    Build a plain-text summary report and save it to disk.

    Parameters
    ----------
    db : DatabaseManager
        An initialised database manager instance.

    Returns
    -------
    str
        The full report text.
    """
    stats = db.get_statistics()
    recent = db.get_recent_results(limit=10)

    now = datetime.now().strftime("%d %B %Y, %H:%M:%S")

    lines: List[str] = []
    sep = "=" * 55

    lines.append(sep)
    lines.append("   PHISHING EMAIL DETECTION – SUMMARY REPORT")
    lines.append(sep)
    lines.append(f"   Report generated: {now}")
    lines.append(sep)
    lines.append("")

    # --- Overview ---
    lines.append("OVERVIEW")
    lines.append("-" * 40)
    lines.append(f"  Total emails analysed      : {stats['total']}")
    lines.append(f"  Phishing emails detected   : {stats['phishing_count']}")
    lines.append(f"  Safe emails detected        : {stats['safe_count']}")
    lines.append(f"  Phishing percentage         : {stats['phishing_percentage']:.2f}%")
    lines.append("")

    # --- Confidence ---
    lines.append("CONFIDENCE SCORES")
    lines.append("-" * 40)
    lines.append(f"  Average confidence (all)    : {stats['avg_confidence']:.2f}%")
    lines.append(f"  Average confidence (phish)  : {stats['avg_confidence_phishing']:.2f}%")
    lines.append(f"  Average confidence (safe)   : {stats['avg_confidence_safe']:.2f}%")
    lines.append("")

    # --- Indicators ---
    lines.append("MOST COMMON INDICATORS")
    lines.append("-" * 40)
    lines.append(f"  Urgent language             : {stats['urgent_count']}")
    lines.append(f"  Suspicious URLs             : {stats['url_indicator_count']}")
    lines.append(f"  Password-related words      : {stats['password_indicator_count']}")
    lines.append(f"  Financial terms             : {stats['financial_indicator_count']}")
    lines.append("")

    # --- Recent results ---
    lines.append("RECENT ANALYSIS RESULTS (last 10)")
    lines.append("-" * 40)
    if recent:
        for r in recent:
            lines.append(f"  ID: {r['analysis_id']}")
            lines.append(f"    Prediction : {r['prediction']}")
            lines.append(f"    Confidence : {r['confidence_score']:.2f}%")
            lines.append(f"    URLs       : {r['url_count']}")
            lines.append(f"    Suspicious : {r['suspicious_word_count']}")
            lines.append(f"    Date       : {r['analysed_at']}")
            lines.append("")
    else:
        lines.append("  No analysis results found.")
        lines.append("")

    lines.append(sep)
    lines.append("   End of Report")
    lines.append(sep)

    report_text = "\n".join(lines)

    # Save to file
    os.makedirs(REPORT_DIR, exist_ok=True)
    with open(REPORT_PATH, "w", encoding="utf-8") as f:
        f.write(report_text)

    return report_text


def display_summary(db: DatabaseManager) -> None:
    """
    Print a quick on-screen summary (without saving to file).
    """
    stats = db.get_statistics()

    print()
    
    print("   QUICK SUMMARY")
    
    print(f"  Total analysed      : {stats['total']}")
    print(f"  Phishing detected   : {stats['phishing_count']}")
    print(f"  Safe detected       : {stats['safe_count']}")
    if stats["total"] > 0:
        print(f"  Phishing rate       : {stats['phishing_percentage']:.2f}%")
        print(f"  Avg confidence      : {stats['avg_confidence']:.2f}%")
    
    print()
