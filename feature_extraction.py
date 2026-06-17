import re
from typing import Dict

# ---------------------------------------------------------------------------
# Curated word / phrase lists
# ---------------------------------------------------------------------------

SUSPICIOUS_WORDS = [
    "urgent", "verify", "password", "account", "suspended", "click",
    "winner", "prize", "bank", "login", "confirm", "payment",
    "update", "expire", "security", "alert", "immediately",
    "free", "offer", "limited", "congratulations", "selected",
    "claim", "reward", "act now", "risk", "unauthorized",
]

FINANCIAL_WORDS = [
    "bank", "credit", "debit", "transaction", "transfer", "payment",
    "invoice", "balance", "fund", "wire", "paypal", "bitcoin",
    "investment", "loan", "mortgage", "refund", "tax",
]

PASSWORD_WORDS = [
    "password", "passwd", "passcode", "credential", "login",
    "username", "authentication", "sign in", "log in", "reset",
    "verify your", "confirm your",
]

URGENT_PHRASES = [
    "act now", "immediately", "urgent", "hurry", "limited time",
    "expire", "suspended", "your account", "within 24",
    "action required", "response required", "important notice",
    "final warning", "last chance",
]


def extract_features(text: str) -> Dict[str, object]:
    """
    Extract interpretable features from raw email text.

    Parameters
    ----------
    text : str
        The *original* (uncleaned) email text.

    Returns
    -------
    dict
        Dictionary with the feature names as keys.
    """
    if not isinstance(text, str):
        text = ""

    lower_text = text.lower()

    # URL count
    urls = re.findall(r"https?://\S+|www\.\S+", lower_text)
    url_count = len(urls)

    # Exclamation marks
    exclamation_count = text.count("!")

    # Suspicious-word matches
    suspicious_word_count = sum(
        1 for word in SUSPICIOUS_WORDS if word in lower_text
    )

    # HTML presence
    has_html = bool(re.search(r"<[^>]+>", text))

    # Financial words
    has_financial_words = any(w in lower_text for w in FINANCIAL_WORDS)

    # Password-related words
    has_password_words = any(w in lower_text for w in PASSWORD_WORDS)

    # Urgent language
    has_urgent_language = any(p in lower_text for p in URGENT_PHRASES)

    return {
        "email_length": len(text),
        "url_count": url_count,
        "exclamation_count": exclamation_count,
        "suspicious_word_count": suspicious_word_count,
        "has_html": has_html,
        "has_financial_words": has_financial_words,
        "has_password_words": has_password_words,
        "has_urgent_language": has_urgent_language,
    }


def get_suspicious_indicators(text: str) -> list:
    """
    Return a human-readable list of suspicious indicators found
    in the email text.  Used for CLI output.

    Parameters
    ----------
    text : str
        Original email text.

    Returns
    -------
    list[str]
        E.g. ``['Suspicious URL detected', 'Urgent language detected']``
    """
    if not isinstance(text, str):
        return []

    lower_text = text.lower()
    indicators = []

    if re.search(r"https?://\S+|www\.\S+", lower_text):
        indicators.append("Suspicious URL detected")

    if any(p in lower_text for p in URGENT_PHRASES):
        indicators.append("Urgent language detected")

    if any(w in lower_text for w in PASSWORD_WORDS):
        indicators.append("Password-related term detected")

    if any(w in lower_text for w in FINANCIAL_WORDS):
        indicators.append("Financial term detected")

    if bool(re.search(r"<[^>]+>", text)):
        indicators.append("HTML content detected")

    if text.count("!") > 3:
        indicators.append("Excessive exclamation marks")

    # Check for known phishing phrases
    phishing_phrases = [
        "verify your account", "confirm your identity",
        "click here", "act now", "you have won",
        "congratulations", "selected as a winner",
        "account has been suspended", "unauthorized access",
    ]
    for phrase in phishing_phrases:
        if phrase in lower_text:
            indicators.append(f"Phishing phrase detected: '{phrase}'")

    return indicators
