"""Input and password policy checks."""


from flask_babel import gettext as _

from portal.constants import (
    CONTROL_CHARS_RE, DISPLAY_NAME_RE, EMAIL_RE, MAX_PASSWORD_LEN, MIN_PASSWORD_LEN,
    USERNAME_RE)

def _identity_problem(username: str, display_name: str, email: str):
    if not USERNAME_RE.fullmatch(username):
        return _("Invalid username: 3 to 32 characters, lowercase letters, digits, "
                 "dot, hyphen or underscore.")
    if not DISPLAY_NAME_RE.fullmatch(display_name):
        return _("Invalid display name: 1 to 80 characters.")
    if (len(email) > 254 or CONTROL_CHARS_RE.search(email)
            or not EMAIL_RE.fullmatch(email)):
        return _("Invalid email address.")
    return None


def password_policy_problem(password: str):
    if len(password) < MIN_PASSWORD_LEN:
        return _("Password must be at least %(n)s characters.", n=MIN_PASSWORD_LEN)
    if not any(c.isupper() for c in password):
        return _("Password must contain at least one uppercase letter.")
    if not any(c.isdigit() for c in password):
        return _("Password must contain at least one digit.")
    if not any(not c.isalnum() and not c.isspace() for c in password):
        return _("Password must contain at least one special character (e.g. ! ? # -).")
    return None


def _signup_problem(username: str, email: str, password: str, confirm: str):
    """First problem in the signup form as (field, message, audit reason)."""
    if not USERNAME_RE.fullmatch(username):
        return ("username", _("Invalid username: 3 to 32 characters, lowercase letters, "
                              "digits, dot, hyphen or underscore."), "username")
    if (len(email) > 254 or CONTROL_CHARS_RE.search(email)
            or not EMAIL_RE.fullmatch(email)):
        return "email", _("Invalid email address."), "email"
    if not password:
        return "password", _("Password is required."), "password_missing"
    policy = password_policy_problem(password)
    if policy:
        return "password", policy, "password_policy"
    if len(password) > MAX_PASSWORD_LEN or CONTROL_CHARS_RE.search(password):
        return "password", _("Invalid password."), "password_invalid"
    if password != confirm:
        return "confirm", _("The two passwords do not match."), "password_mismatch"
    return None


def _reset_password_problem(password: str, confirm: str):
    if not password:
        return "password", _("Password is required.")
    policy = password_policy_problem(password)
    if policy:
        return "password", policy
    if len(password) > MAX_PASSWORD_LEN or CONTROL_CHARS_RE.search(password):
        return "password", _("Invalid password.")
    if password != confirm:
        return "confirm", _("The two passwords do not match.")
    return None


def mask_email(email: str) -> str:
    local, _, domain = (email or "").partition("@")
    if not domain:
        return email
    shown = local[:1] if len(local) <= 3 else local[:2]
    return f"{shown}{'•' * 3}@{domain}"
