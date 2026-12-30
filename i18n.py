"""Supported languages and active default locale."""

SUPPORTED_LANGS = ("en", "fr")

_default_lang = "en"


def set_default_language(code: str):
    global _default_lang
    _default_lang = code if code in SUPPORTED_LANGS else "en"


def get_lang() -> str:
    return _default_lang
