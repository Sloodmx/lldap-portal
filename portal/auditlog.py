"""Audit log (text or JSON lines) and startup data folder checks."""

import json
import logging
import os
from logging.handlers import RotatingFileHandler

from portal.settings import (
    ACCOUNTS_PATH, DATA_DIR, SETTINGS_PATH, _apply_settings, _data_dir_hint, _data_dir_writable,
    _settings, data_files_status, load_settings)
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
_line_filter = None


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
        if _line_filter is not None:
            handler.addFilter(_line_filter)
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


def _clean(value, limit: int = 120) -> str:
    return CONTROL_CHARS_RE.sub("?", str(value))[:limit]


def audit(event: str, result: str, ip: str, **fields):
    if result in ERROR_RESULTS:
        level = logging.ERROR
    elif result in WARNING_RESULTS:
        level = logging.WARNING
    else:
        level = logging.INFO
    clean_event = _clean(event, 80)
    clean_result = _clean(result, 80)
    clean_ip = _clean(ip, 64)
    extra = " ".join(_audit_pair(k, v) for k, v in fields.items() if v is not None)
    structured = {"event": clean_event, "result": clean_result, "ip": clean_ip}
    structured.update({k: _clean(v, 300)
                       for k, v in fields.items() if v is not None})
    audit_logger.log(level, f"{clean_event} result={clean_result} ip={clean_ip} {extra}".rstrip(),
                     extra={"audit": structured})


logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")


def _flatten(text: str) -> str:
    return (text.replace("\r", "\\r").replace("\n", "\\n")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
            .replace("\x85", "\\x85"))


class _OneLineFilter(logging.Filter):
    """Flattens CR/LF in every record (message, traceback, stack) so no value can
    forge an extra log line when logs are read by CrowdSec."""

    def filter(self, record):
        msg = record.getMessage()
        if any(ch in msg for ch in "\r\n\u2028\u2029\x85"):
            record.msg, record.args = _flatten(msg), None
        if record.exc_info and not record.exc_text:
            try:
                record.exc_text = logging.Formatter().formatException(record.exc_info)
            except Exception:
                record.exc_text = None
        if record.exc_text:
            record.exc_text = _flatten(record.exc_text)
        if record.stack_info:
            record.stack_info = _flatten(record.stack_info)
        return True


_line_filter = _OneLineFilter()
for _h in list(logging.getLogger().handlers) + list(audit_logger.handlers):
    _h.addFilter(_line_filter)

for _p in (SETTINGS_PATH, _conf.INVITES_PATH, ACCOUNTS_PATH, _conf.AUDIT_LOG_PATH,
           os.path.join(DATA_DIR, ".secret_key"),
           *[f"{_conf.AUDIT_LOG_PATH}.{i}" for i in range(1, 11)]):
    if os.path.exists(_p):
        try:
            os.chmod(_p, 0o600)
        except OSError:
            pass

_log_data_dir_state()
