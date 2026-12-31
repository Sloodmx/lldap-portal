"""Supported languages and active default/mail locales."""

SUPPORTED_LANGS = ("en", "fr", "it")

_default_lang = "en"
_mail_lang = ""


def set_default_language(code: str):
    global _default_lang
    _default_lang = code if code in SUPPORTED_LANGS else "en"


def get_lang() -> str:
    return _default_lang


def set_mail_language(code: str):
    global _mail_lang
    _mail_lang = code if code in SUPPORTED_LANGS else ""


def get_mail_lang() -> str:
    return _mail_lang if _mail_lang in SUPPORTED_LANGS else _default_lang


def N_(text: str) -> str:
    """Mark a string for extraction when it is translated later with _(variable)."""
    return text
