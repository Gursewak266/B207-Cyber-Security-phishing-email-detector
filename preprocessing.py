import re


def clean_email_text(text: str) -> str:
    """
    Full preprocessing pipeline for a single email string.

    Parameters
    ----------
    text : str
        Raw email body text.

    Returns
    -------
    str
        Cleaned text ready for TF-IDF vectorisation.
    """
    if not isinstance(text, str) or not text.strip():
        return ""

    # 1. Lowercase
    text = text.lower()

    # 2. Remove HTML tags  (e.g. <br>, <a href="...">, etc.)
    text = re.sub(r"<[^>]+>", " ", text)

    # 3. Remove URLs (http / https / www)
    text = re.sub(r"https?://\S+|www\.\S+", " ", text)

    # 4. Remove email addresses
    text = re.sub(r"\S+@\S+", " ", text)

    # 5. Remove special characters – keep only letters, digits, spaces
    text = re.sub(r"[^a-zA-Z0-9\s]", " ", text)

    # 6. Remove standalone single characters (artefacts)
    text = re.sub(r"\b[a-zA-Z]\b", " ", text)

    # 7. Collapse multiple spaces into one
    text = re.sub(r"\s+", " ", text).strip()

    return text


def preprocess_for_training(text: str) -> str:
    """
    Light preprocessing applied to the training dataset before
    TF-IDF vectorisation.  Keeps more information than
    ``clean_email_text`` so the vectoriser learns richer features.

    Parameters
    ----------
    text : str
        Raw email body from the CSV.

    Returns
    -------
    str
        Lightly cleaned text.
    """
    if not isinstance(text, str) or not text.strip():
        return ""

    text = text.lower()
    text = re.sub(r"<[^>]+>", " ", text)   # strip HTML
    text = re.sub(r"\s+", " ", text).strip()
    return text
