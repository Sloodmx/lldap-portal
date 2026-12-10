"""Validation patterns and signup limits shared by the public flows."""

import re
import string

USERNAME_RE = re.compile(r"[a-z0-9][a-z0-9._-]{2,31}")
DISPLAY_NAME_RE = re.compile(r"[^\x00-\x1f\x7f]{1,80}")
EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
INVITE_CODE_LEN = 10
INVITE_CODE_ALPHABET = string.ascii_letters + string.digits
INVITE_CODE_RE = re.compile(r"[A-Za-z0-9]{%d}" % INVITE_CODE_LEN)
SIGNUP_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{20,128}")
INVITE_ID_RE = re.compile(r"[0-9a-f]{12}")
CODE_RE = re.compile(r"[0-9]{6}")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")

SIGNUP_COOKIE = "invite_signup"
SIGNUP_TTL = 30 * 60
CODE_TTL = 10 * 60
CODE_RESEND_SECONDS = 60
CODE_MAX_ATTEMPTS = 5
MAX_CODES_PER_INVITE = 20
MAX_CODES_PER_ADDRESS_HOUR = 3
CONFLICT_MSG = "This username or email cannot be used."
MIN_PASSWORD_LEN = 10
MAX_PASSWORD_LEN = 256
