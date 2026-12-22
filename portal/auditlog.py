"""Audit log (text or JSON lines) and startup data folder checks."""

import json
import logging
import os
from logging.handlers import RotatingFileHandler

from portal.settings import (
    DATA_DIR, SETTINGS_PATH, _apply_settings, _data_dir_hint, _data_dir_writable, _settings,
    data_files_status, load_settings)
from portal.constants import CONTROL_CHARS_RE
from portal._lazy import LazyModule

_conf = LazyModule("portal.settings")

audit_logger = logging.getLogger("audit")
audit_logger.setLevel(logging.INFO)
audit_logger.propagate = False

AUDIT_TIME_FORMAT = "%Y-%m-%dT%H:%M:%S%z"


class _TextAuditFormatter(logging.Formatter):
    def __init__(self):
        super().__init__("%(asctime)s [AUDIT] [%(levelname)s] %(message)s",
                         datefmt=AUDIT_TIME_FORMAT)


class _JsonAuditFormatter(logging.Formatter):
    def format(self, record):
        data = {"time": self.formatTime(record, AUDIT_TIME_FORMAT),
                "level": record.levelname, "source": "lldap-portal"}
        data.update(getattr(record, "audit", None) or {"message": record.getMessage()})
        return json.dumps(data, ensure_ascii=False, default=str)


_audit_fmt = _TextAuditFormatter()
_audit_stream = logging.StreamHandler()
_audit_stream.setFormatter(_audit_fmt)
audit_logger.addHandler(_audit_stream)

_audit_file_handler = None


def _audit_apply_format():
    global _audit_fmt
    _audit_fmt = _JsonAuditFormatter() if _conf.AUDIT_LOG_FORMAT == "json" else _TextAuditFormatter()
    for handler in audit_logger.handlers:
        handler.setFormatter(_audit_fmt)


_initial_settings = load_settings()
_apply_settings(_initial_settings)
_settings.clear()
_settings.update(_initial_settings)



def _audit_set_file(path: str):
    global _audit_file_handler
    old = _audit_file_handler
    handler = None
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        handler = RotatingFileHandler(
            path, maxBytes=5 * 1024 * 1024, backupCount=10, encoding="utf-8"
        )
        handler.setFormatter(_audit_fmt)
    except OSError as e:
        logging.getLogger("app").error("audit log unavailable (%s): %s", path, e)
    _audit_file_handler = handler
    if handler is not None:
        audit_logger.addHandler(handler)
    if old is not None:
        audit_logger.removeHandler(old)
        old.close()


_audit_set_file(_conf.AUDIT_LOG_PATH)


def _log_data_dir_state():
    logger = logging.getLogger("app")
    if _data_dir_writable():
        logger.info("data folder writable: %s", DATA_DIR)
    else:
        logger.error("data folder NOT writable: %s: %s",
                     DATA_DIR, _data_dir_hint())
    logger.info("files present in %s: %s", DATA_DIR,
                ", ".join(label for label, _p, ok in data_files_status() if ok)
                or "none")
    logger.info("expected files still missing: %s",
                ", ".join(label for label, _p, ok in data_files_status() if not ok)
                or "none")


WARNING_RESULTS = {
    "origin_rejected", "invalid_invite", "wrong_code", "locked", "failed",
    "ip_denied", "address_limited",
    "taken", "cooldown", "rate_limited", "invite_exhausted",
    "not_configured", "not_in_group", "no_valid_email", "invalid_format",
    "invalid_token", "invalid_password", "empty_input", "invalid_input",
}
ERROR_RESULTS = {"ldap_failed", "mail_failed", "rollback_failed", "error"}


def _audit_pair(key: str, value) -> str:
    text = CONTROL_CHARS_RE.sub("?", str(value))[:120].replace('"', "'")
    return f'{key}="{text}"' if any(c.isspace() for c in text) else f"{key}={text}"


def audit(event: str, result: str, ip: str, **fields):
    if result in ERROR_RESULTS:
        level = logging.ERROR
    elif result in WARNING_RESULTS:
        level = logging.WARNING
    else:
        level = logging.INFO
    extra = " ".join(_audit_pair(k, v) for k, v in fields.items() if v is not None)
    structured = {"event": event, "result": result, "ip": ip}
    structured.update({k: CONTROL_CHARS_RE.sub("?", str(v))[:300]
                       for k, v in fields.items() if v is not None})
    audit_logger.log(level, f"{event} result={result} ip={ip} {extra}".rstrip(),
                     extra={"audit": structured})


logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")


class _OneLineFilter(logging.Filter):
    """Flattens CR/LF in every record so no value can forge an extra log line
    (CrowdSec reads this container's stdout)."""

    def filter(self, record):
        msg = record.getMessage()
        if "\n" in msg or "\r" in msg:
            record.msg, record.args = msg.replace("\r", "\\r").replace("\n", "\\n"), None
        return True


for _h in logging.getLogger().handlers:
    _h.addFilter(_OneLineFilter())

for _p in (SETTINGS_PATH, _conf.INVITES_PATH, _conf.AUDIT_LOG_PATH):
    if os.path.exists(_p):
        try:
            os.chmod(_p, 0o600)
        except OSError:
            pass

_log_data_dir_state()
