"""SMTP sending, error hints and mail templates."""

import html
import smtplib
import socket
import ssl
import time
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr

from contextlib import nullcontext

from flask import has_app_context
from flask_babel import force_locale, gettext as _, lazy_gettext as _l
from i18n import SUPPORTED_LANGS, get_mail_lang

from portal.constants import CONTROL_CHARS_RE, EMAIL_RE
from portal._lazy import LazyModule

_conf = LazyModule("portal.settings")


def _mail_ctx():
    if has_app_context():
        return nullcontext()
    from portal.webapp import app
    return app.app_context()


def _with_mail_ctx(fn):
    def wrapper(*args, **kwargs):
        req_lang = kwargs.get("lang")
        target = req_lang if req_lang in SUPPORTED_LANGS else get_mail_lang()
        with _mail_ctx(), force_locale(target):
            return fn(*args, **kwargs)
    return wrapper


_SMTP_CODE_HINTS = {
    454: _l("Temporary authentication failure on the server side: try again, and check that the account is not locked."),
    530: _l("The server requires authentication before sending: fill in the SMTP user and password."),
    534: _l("The server refuses the authentication method offered: it requires an app password (or a stronger mechanism)."),
    535: _l("Credentials refused: the SMTP user or password is incorrect. Gmail, Outlook and Yahoo usually require an app password (16 characters, copied without spaces), not the account password."),
    538: _l("The server refused the encrypted credentials: enable STARTTLS (port 587) or SSL (port 465)."),
    550: _l("The server refuses the sender address: it must belong to the domain of the SMTP account."),
}

_SMTP_TLS_HINT = _l(
    "Encrypted connection refused: check the chosen security (STARTTLS on port 587, SSL on 465). Choosing SSL on a plain port causes exactly this message."
)


def _smtp_error_hint(exc: BaseException, code) -> str:
    if code in _SMTP_CODE_HINTS:
        return str(_SMTP_CODE_HINTS[code])
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return str(_SMTP_CODE_HINTS[535])
    if isinstance(exc, smtplib.SMTPNotSupportedError):
        text = str(exc).lower()
        if "starttls" in text:
            return _("The server does not offer STARTTLS: switch security to SSL (port 465), or to none if it is a local relay.")
        if "auth" in text:
            return _("The server does not advertise authentication (AUTH): leave the SMTP user empty, or check that the security matches the port (STARTTLS 587, SSL 465).")
        return _("The server does not support the requested feature: check the chosen security (STARTTLS 587, SSL 465).")
    if isinstance(exc, smtplib.SMTPServerDisconnected):
        return _("The server closed the connection: the port or security (STARTTLS/SSL) probably does not match.")
    if isinstance(exc, smtplib.SMTPConnectError):
        return _("Connection refused: check the SMTP host and port, and the firewall.")
    if isinstance(exc, smtplib.SMTPSenderRefused):
        return _("The server refuses the sender address: use an address from the domain of the SMTP account.")
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return _("The server refuses the recipient address.")
    if isinstance(exc, smtplib.SMTPHeloError):
        return _("The server rejected the EHLO greeting: check the SMTP host.")
    if isinstance(exc, smtplib.SMTPDataError):
        return _("The server rejected the message content.")
    if isinstance(exc, smtplib.SMTPException):
        return _("SMTP failure: check the host, port, security and credentials.")
    if isinstance(exc, ssl.SSLCertVerificationError):
        return _("The server certificate could not be verified: the host name does not match the certificate presented.")
    if isinstance(exc, ssl.SSLError):
        return str(_SMTP_TLS_HINT)
    if isinstance(exc, socket.gaierror):
        return _("SMTP host name not found: check the SMTP host (DNS name as seen from the container).")
    if isinstance(exc, ConnectionRefusedError):
        return _("Connection refused: nothing is listening on this host and port.")
    if isinstance(exc, TimeoutError):
        return _("Timeout: the SMTP host may not resolve from the container, or the port is filtered by a firewall.")
    if isinstance(exc, OSError):
        return _("Network error: check the host, port and firewall.")
    return ""


def _smtp_error_detail(exc: BaseException) -> str:
    raw = getattr(exc, "smtp_error", None)
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", "replace")
    server_msg = " ".join(str(raw).split()) if raw else ""
    code = getattr(exc, "smtp_code", None)

    parts = []
    if server_msg and code:
        parts.append(_('server response (code %(code)s): "%(msg)s"', code=code, msg=server_msg))
    elif server_msg:
        parts.append(_('server response: "%(msg)s"', msg=server_msg))
    elif code:
        parts.append(_("server code: %(code)s", code=code))
    hint = _smtp_error_hint(exc, code)
    if hint:
        parts.append(hint)
        if code in (534, 535) or isinstance(exc, smtplib.SMTPAuthenticationError):
            parts.append(_("Also check that the password has no extra space or line break (copy and paste)."))
    if not parts:
        text = " ".join(str(exc).split())
        parts.append(text or type(exc).__name__)
    return " ".join(parts)


def _smtp_send(to_email: str, msg_str: str):
    ctx = ssl.create_default_context()
    if not _conf.SMTP_HOST:
        raise RuntimeError(_("SMTP is not configured (see Configuration)."))
    security = _conf.SMTP_SECURITY if _conf.SMTP_SECURITY in ("starttls", "ssl", "none") else "starttls"
    if _conf.SMTP_USER and security == "none":
        raise RuntimeError(_("Authentication refused without encryption: choose STARTTLS or SSL."))
    if security == "ssl":
        server = smtplib.SMTP_SSL(_conf.SMTP_HOST, _conf.SMTP_PORT, timeout=_conf.SMTP_TIMEOUT, context=ctx)
    else:
        server = smtplib.SMTP(_conf.SMTP_HOST, _conf.SMTP_PORT, timeout=_conf.SMTP_TIMEOUT)
    try:
        if security == "starttls":
            server.ehlo()
            server.starttls(context=ctx)
            server.ehlo()
        if _conf.SMTP_USER:
            server.login(_conf.SMTP_USER, _conf.SMTP_PASS)
        server.sendmail(_conf.SMTP_FROM or _conf.SMTP_USER, to_email, msg_str)
    finally:
        try:
            server.quit()
        except Exception:
            server.close()


def _logo_block(safe_app: str) -> str:
    if not _conf.LOGO_URL:
        return ""
    return (f'<tr><td align="center" style="padding:30px 40px 20px 40px;">'
            f'<img src="{html.escape(_conf.LOGO_URL, quote=True)}" alt="{safe_app}" width="180" '
            f'style="display:block;max-width:180px;height:auto;"></td></tr>')


def _mail_fill(template: str, **values) -> str:
    out = template
    for key, value in values.items():
        out = out.replace("{" + key + "}", str(value))
    return out


def _mail_html_text(template: str, **values) -> str:
    escaped = {k: html.escape(str(v), quote=True) for k, v in values.items()}
    body = html.escape(template, quote=False)
    for key, value in escaped.items():
        body = body.replace("{" + key + "}", value)
    return body.replace("\n", "<br>")


@_with_mail_ctx
def send_code_email(to_email: str, display_name: str, code: str, lang: str = None):
    to_email = to_email.strip()
    if not EMAIL_RE.fullmatch(to_email) or CONTROL_CHARS_RE.search(to_email):
        raise ValueError(_("Invalid email address."))

    doc_lang = lang if lang in SUPPORTED_LANGS else get_mail_lang()
    safe_name = html.escape(display_name)
    safe_app = html.escape(_conf.APP_NAME)
    safe_code = html.escape(code)
    custom_body = _conf.MAIL_TEMPLATES.get("code_body", "")
    custom_subject = _conf.MAIL_TEMPLATES.get("code_subject", "")
    title = _("Verification code")
    if custom_body:
        greeting = _mail_html_text(custom_body, name=display_name, app=_conf.APP_NAME, code=code)
    else:
        greeting = _('Hello <strong style="color:%(tcolor)s;">%(name)s</strong>, here is your verification code for <span style="color:%(tcolor)s;">%(app)s</span>:', name=safe_name, app=safe_app, tcolor=_conf.MAIL_COLORS["text"])
    validity = _("This code is valid for <strong>10 minutes</strong>. If you did not request this account, you can ignore this email.")
    c = _conf.MAIL_COLORS

    html_body = f"""<!DOCTYPE html>
<html lang="{doc_lang}">
<head><meta charset="UTF-8"><title>{title}</title></head>
<body style="margin:0;padding:0;background-color:{c['outer']};font-family:'Segoe UI',Arial,sans-serif;color:{c['text']};">
<table border="0" cellpadding="0" cellspacing="0" width="100%" style="background-color:{c['outer']};padding:40px 0;">
<tr><td align="center">
<table border="0" cellpadding="0" cellspacing="0" width="500" style="background-color:{c['background']};border:1px solid {c['accent']};border-radius:12px;">
{_logo_block(safe_app)}
<tr><td style="padding:10px 40px 30px 40px;">
<h2 style="color:{c['text']};font-size:20px;font-weight:bold;margin:0 0 15px 0;text-transform:uppercase;letter-spacing:1px;">{title}</h2>
<p style="color:{c['text']};font-size:15px;line-height:1.5;margin:0 0 20px 0;">{greeting}</p>
<p style="text-align:center;margin:0 0 20px 0;"><span style="background-color:{c['accent']};border:1px solid {c['accent']};border-radius:6px;color:{c['text']};display:inline-block;font-family:monospace,Arial,sans-serif;font-size:24px;font-weight:bold;letter-spacing:4px;padding:12px 28px;">{safe_code}</span></p>
<p style="color:#888888;font-size:13px;line-height:1.5;margin:0 0 15px 0;">{validity}</p>
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>
"""
    if custom_body:
        text_body = _mail_fill(custom_body, name=display_name, app=_conf.APP_NAME, code=code)
    else:
        text_body = _("Hello %(name)s,\n\nYour %(app)s verification code is: %(code)s\n\nIt is valid for 10 minutes.\n\nIf you did not request an account, you can ignore this email.", name=display_name, app=_conf.APP_NAME, code=code)

    msg = MIMEMultipart("alternative")
    if custom_subject:
        msg["Subject"] = _mail_fill(custom_subject, app=_conf.APP_NAME, name=display_name, code=code)
    else:
        msg["Subject"] = _("[%(app)s] Verification code", app=_conf.APP_NAME)
    msg["From"] = formataddr((_conf.APP_NAME, _conf.SMTP_FROM or _conf.SMTP_USER))
    msg["To"] = to_email
    msg.attach(MIMEText(text_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))
    _smtp_send(to_email, msg.as_string())


@_with_mail_ctx
def send_test_email(to_email: str):
    msg = MIMEMultipart("alternative")
    msg["Subject"] = _("[%(app)s] SMTP configuration test", app=_conf.APP_NAME)
    msg["From"] = formataddr((_conf.APP_NAME, _conf.SMTP_FROM or _conf.SMTP_USER))
    msg["To"] = to_email
    msg.attach(MIMEText(
        _("This is a test email sent from the configuration page of %(app)s.\n\nIf you receive this message, the SMTP settings are correct.", app=_conf.APP_NAME),
        "plain", "utf-8"))
    _smtp_send(to_email, msg.as_string())


@_with_mail_ctx
def send_reset_email(to_email: str, username: str, reset_url: str, lang: str = None):
    to_email = to_email.strip()
    if not EMAIL_RE.fullmatch(to_email) or CONTROL_CHARS_RE.search(to_email):
        raise ValueError(_("Invalid email address."))

    doc_lang = lang if lang in SUPPORTED_LANGS else get_mail_lang()
    safe_name = html.escape(username)
    safe_app = html.escape(_conf.APP_NAME)
    safe_url = html.escape(reset_url, quote=True)
    custom_body = _conf.MAIL_TEMPLATES.get("reset_body", "")
    custom_subject = _conf.MAIL_TEMPLATES.get("reset_subject", "")
    title = _("Password reset")
    if custom_body:
        intro = _mail_html_text(custom_body, name=username, app=_conf.APP_NAME, url=reset_url)
    else:
        intro = _('Hello <strong style="color:%(tcolor)s;">%(name)s</strong>, you asked to reset your %(app)s password. Click the button below:', name=safe_name, app=safe_app, tcolor=_conf.MAIL_COLORS["text"])
    button = _("Reset my password")
    validity = _("This link is valid for <strong>24 hours</strong> and can only be used once. If you did not make this request, you can ignore this email.")
    fallback = _("If the button does not work, copy this link:")
    c = _conf.MAIL_COLORS

    html_body = f"""<!DOCTYPE html>
<html lang="{doc_lang}">
<head><meta charset="UTF-8"><title>{title}</title></head>
<body style="margin:0;padding:0;background-color:{c['outer']};font-family:'Segoe UI',Arial,sans-serif;color:{c['text']};">
<table border="0" cellpadding="0" cellspacing="0" width="100%" style="background-color:{c['outer']};padding:40px 0;">
<tr><td align="center">
<table border="0" cellpadding="0" cellspacing="0" width="500" style="background-color:{c['background']};border:1px solid {c['accent']};border-radius:12px;">
{_logo_block(safe_app)}
<tr><td style="padding:10px 40px 30px 40px;">
<h2 style="color:{c['text']};font-size:20px;font-weight:bold;margin:0 0 15px 0;text-transform:uppercase;letter-spacing:1px;">{title}</h2>
<p style="color:{c['text']};font-size:15px;line-height:1.5;margin:0 0 20px 0;">{intro}</p>
<p style="text-align:center;margin:0 0 20px 0;"><a href="{safe_url}" target="_blank" style="background-color:{c['accent']};border:1px solid {c['accent']};border-radius:6px;color:{c['text']};display:inline-block;font-family:Arial,sans-serif;font-size:15px;font-weight:bold;padding:12px 28px;text-decoration:none;">{button}</a></p>
<p style="color:#888888;font-size:13px;line-height:1.5;margin:0 0 15px 0;">{validity}</p>
<p style="color:#555555;font-size:11px;margin:0;word-break:break-all;">{fallback} <a href="{safe_url}" style="color:{c['accent']};">{safe_url}</a></p>
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>
"""
    if custom_body:
        text_body = _mail_fill(custom_body, name=username, app=_conf.APP_NAME, url=reset_url)
    else:
        text_body = _("Hello %(name)s,\n\nReset your %(app)s password by clicking this link:\n%(url)s\n\nThis link is valid for 24 hours and can only be used once.\n\nIf you did not make this request, you can ignore this email.", name=username, app=_conf.APP_NAME, url=reset_url)
    msg = MIMEMultipart("alternative")
    if custom_subject:
        msg["Subject"] = _mail_fill(custom_subject, app=_conf.APP_NAME, name=username)
    else:
        msg["Subject"] = _("[%(app)s] Reset your password", app=_conf.APP_NAME)
    msg["From"] = formataddr((_conf.APP_NAME, _conf.SMTP_FROM or _conf.SMTP_USER))
    msg["To"] = to_email
    msg.attach(MIMEText(text_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))
    _smtp_send(to_email, msg.as_string())


@_with_mail_ctx
def send_password_changed_email(to_email: str, username: str, ip: str, lang: str = None):
    to_email = to_email.strip()
    if not EMAIL_RE.fullmatch(to_email) or CONTROL_CHARS_RE.search(to_email):
        raise ValueError(_("Invalid email address."))
    doc_lang = lang if lang in SUPPORTED_LANGS else get_mail_lang()
    when = time.strftime("%Y-%m-%d %H:%M %Z", time.localtime())
    reset_url = f"{_conf.APP_URL}/password-reset" if _conf.APP_URL else ""
    safe_app = html.escape(_conf.APP_NAME)
    c = _conf.MAIL_COLORS
    title = _("Password changed")
    intro = _('Hello <strong style="color:%(tcolor)s;">%(name)s</strong>, the password of your %(app)s account was just changed.', name=html.escape(username), app=safe_app, tcolor=c["text"])
    details = _("Date: <strong>%(when)s</strong><br>IP address: <strong>%(ip)s</strong>", when=html.escape(when), ip=html.escape(ip))
    warning = _("If you made this change, you have nothing to do. <strong>If it was not you</strong>, request a new reset link right away and contact the administrator.")
    button = ""
    if reset_url:
        safe_url = html.escape(reset_url, quote=True)
        button = (f'<p style="text-align:center;margin:0 0 20px 0;"><a href="{safe_url}" target="_blank" '
                  f'style="background-color:{c["accent"]};border:1px solid {c["accent"]};border-radius:6px;'
                  f'color:{c["text"]};display:inline-block;font-family:Arial,sans-serif;font-size:15px;'
                  f'font-weight:bold;padding:12px 28px;text-decoration:none;">'
                  f'{_("It was not me")}</a></p>')
    html_body = f"""<!DOCTYPE html>
<html lang="{doc_lang}">
<head><meta charset="UTF-8"><title>{title}</title></head>
<body style="margin:0;padding:0;background-color:{c['outer']};font-family:'Segoe UI',Arial,sans-serif;color:{c['text']};">
<table border="0" cellpadding="0" cellspacing="0" width="100%" style="background-color:{c['outer']};padding:40px 0;">
<tr><td align="center">
<table border="0" cellpadding="0" cellspacing="0" width="500" style="background-color:{c['background']};border:1px solid {c['accent']};border-radius:12px;">
{_logo_block(safe_app)}
<tr><td style="padding:10px 40px 30px 40px;">
<h2 style="color:{c['text']};font-size:20px;font-weight:bold;margin:0 0 15px 0;text-transform:uppercase;letter-spacing:1px;">{title}</h2>
<p style="color:{c['text']};font-size:15px;line-height:1.5;margin:0 0 15px 0;">{intro}</p>
<p style="color:{c['text']};font-size:14px;line-height:1.6;margin:0 0 20px 0;">{details}</p>
{button}
<p style="color:#888888;font-size:13px;line-height:1.5;margin:0;">{warning}</p>
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>
"""
    text_body = _("Hello %(name)s,\n\nThe password of your %(app)s account was just changed.\n\nDate: %(when)s\nIP address: %(ip)s\n\nIf it was not you, request a new reset link right away and contact the administrator.", name=username, app=_conf.APP_NAME, when=when, ip=ip)
    if reset_url:
        text_body += "\n" + reset_url
    msg = MIMEMultipart("alternative")
    msg["Subject"] = _("[%(app)s] Your password was changed", app=_conf.APP_NAME)
    msg["From"] = formataddr((_conf.APP_NAME, _conf.SMTP_FROM or _conf.SMTP_USER))
    msg["To"] = to_email
    msg.attach(MIMEText(text_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))
    _smtp_send(to_email, msg.as_string())


@_with_mail_ctx
def send_welcome_email(to_email: str, username: str, service_links: list,
                       login_url: str = "", lang: str = None):
    to_email = to_email.strip()
    if not EMAIL_RE.fullmatch(to_email) or CONTROL_CHARS_RE.search(to_email):
        raise ValueError(_("Invalid email address."))
    doc_lang = lang if lang in SUPPORTED_LANGS else get_mail_lang()
    safe_app = html.escape(_conf.APP_NAME)
    safe_name = html.escape(username)
    c = _conf.MAIL_COLORS

    clean_links = []
    for item in service_links or []:
        url = (item.get("url") or "").strip()
        if not url.startswith(("https://", "http://")):
            continue
        label = (item.get("label") or "").strip()
        clean_links.append({"label": label, "url": url})

    if not clean_links and login_url and login_url.strip().startswith(("https://", "http://")):
        clean_links.append({"label": "", "url": login_url.strip(), "is_login": True})

    if not clean_links:
        return

    custom_body = _conf.MAIL_TEMPLATES.get("welcome_body", "")
    custom_subject = _conf.MAIL_TEMPLATES.get("welcome_subject", "")
    title = _("Welcome to %(app)s", app=_conf.APP_NAME)
    if custom_body:
        intro = _mail_html_text(custom_body, name=username, app=_conf.APP_NAME)
    else:
        intro = _(
            'Hello <strong style="color:%(tcolor)s;">%(name)s</strong>, your %(app)s account is ready. Keep this email handy to access the services available to you:', name=safe_name, app=safe_app, tcolor=c["text"])
    hint = _("Sign in with your username <strong>%(name)s</strong> and the password you chose.", name=safe_name)

    buttons_html = []
    plain_lines = []
    for item in clean_links:
        url = item["url"]
        safe_url = html.escape(url, quote=True)
        if item.get("is_login"):
            btn_text = _("Sign in")
        elif item["label"]:
            btn_text = _("Open %(name)s", name=item["label"])
        else:
            btn_text = url
        safe_btn = html.escape(btn_text)
        buttons_html.append(
            f'<p style="text-align:center;margin:0 0 12px 0;">'
            f'<a href="{safe_url}" target="_blank" '
            f'style="background-color:{c["accent"]};border:1px solid {c["accent"]};'
            f'border-radius:6px;color:{c["text"]};display:inline-block;'
            f'font-family:Arial,sans-serif;font-size:15px;font-weight:bold;'
            f'padding:12px 28px;text-decoration:none;">{safe_btn}</a></p>'
        )
        if item.get("is_login"):
            plain_lines.append(f"- {_('Sign in')}: {url}")
        elif item["label"]:
            plain_lines.append(f"- {item['label']}: {url}")
        else:
            plain_lines.append(f"- {url}")

    links_html = "\n".join(buttons_html)
    links_text = "\n".join(plain_lines)

    html_body = f"""<!DOCTYPE html>
<html lang="{doc_lang}">
<head><meta charset="UTF-8"><title>{html.escape(title)}</title></head>
<body style="margin:0;padding:0;background-color:{c['outer']};font-family:'Segoe UI',Arial,sans-serif;color:{c['text']};">
<table border="0" cellpadding="0" cellspacing="0" width="100%" style="background-color:{c['outer']};padding:40px 0;">
<tr><td align="center">
<table border="0" cellpadding="0" cellspacing="0" width="500" style="background-color:{c['background']};border:1px solid {c['accent']};border-radius:12px;">
{_logo_block(safe_app)}
<tr><td style="padding:10px 40px 30px 40px;">
<h2 style="color:{c['text']};font-size:20px;font-weight:bold;margin:0 0 15px 0;text-transform:uppercase;letter-spacing:1px;">{html.escape(title)}</h2>
<p style="color:{c['text']};font-size:15px;line-height:1.5;margin:0 0 20px 0;">{intro}</p>
{links_html}
<p style="color:#888888;font-size:13px;line-height:1.5;margin:18px 0 0 0;">{hint}</p>
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>
"""
    if custom_body:
        text_body = _mail_fill(custom_body, name=username, app=_conf.APP_NAME) + f"\n\n{links_text}\n\n" + _(
            "Sign in with your username %(name)s and the password you chose.", name=username)
    else:
        text_body = _(
            "Hello %(name)s,\n\nYour %(app)s account is ready. Keep this email handy to access the services available to you:\n\n%(links)s\n\nSign in with your username %(name)s and the password you chose.", name=username, app=_conf.APP_NAME, links=links_text)
    msg = MIMEMultipart("alternative")
    if custom_subject:
        msg["Subject"] = _mail_fill(custom_subject, app=_conf.APP_NAME, name=username)
    else:
        msg["Subject"] = _("[%(app)s] Your account is ready", app=_conf.APP_NAME)
    msg["From"] = formataddr((_conf.APP_NAME, _conf.SMTP_FROM or _conf.SMTP_USER))
    msg["To"] = to_email
    msg.attach(MIMEText(text_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))
    _smtp_send(to_email, msg.as_string())


@_with_mail_ctx
def send_access_change_email(to_email: str, username: str, changes: dict,
                             current_links: list = None):
    """Send a summary email when a user's groups or service links change."""
    to_email = (to_email or "").strip()
    if not EMAIL_RE.fullmatch(to_email) or CONTROL_CHARS_RE.search(to_email):
        raise ValueError(_("Invalid email address."))

    added_links = changes.get("added") or []
    updated_links = changes.get("updated") or []
    removed_links = changes.get("removed") or []
    groups_added = changes.get("groups_added") or []
    groups_removed = changes.get("groups_removed") or []

    if not (added_links or updated_links or removed_links or groups_added or groups_removed):
        return

    doc_lang = get_mail_lang()
    safe_app = html.escape(_conf.APP_NAME)
    safe_name = html.escape(username)
    c = _conf.MAIL_COLORS

    sections_html = []
    plain_sections = []

    def _fmt_link_label(item):
        return item.get("label") or item.get("url") or ""

    if groups_added:
        items_html = []
        items_plain = []
        for g in groups_added:
            gname = g.get("name") or ""
            glinks = g.get("links") or []
            if glinks:
                sub = ", ".join(
                    f"{html.escape(l['label'])} ({html.escape(l['url'])})" if l.get("label") else html.escape(l["url"])
                    for l in glinks
                )
                items_html.append(f"<li><strong>{html.escape(gname)}</strong>: {sub}</li>")
                sub_p = ", ".join(
                    f"{l['label']} ({l['url']})" if l.get("label") else l["url"]
                    for l in glinks
                )
                items_plain.append(f"  - {gname}: {sub_p}")
            else:
                items_html.append(f"<li><strong>{html.escape(gname)}</strong></li>")
                items_plain.append(f"  - {gname}")
        heading = _("New access granted")
        sections_html.append(
            f'<h3 style="color:{c["text"]};font-size:14px;margin:16px 0 6px 0;">{html.escape(heading)}</h3>'
            f'<ul style="margin:0 0 8px 0;padding-left:20px;font-size:14px;line-height:1.5;">{"".join(items_html)}</ul>'
        )
        plain_sections.append(heading + "\n" + "\n".join(items_plain))

    if groups_removed:
        items_html = [f"<li>{html.escape(g)}</li>" for g in groups_removed]
        items_plain = [f"  - {g}" for g in groups_removed]
        heading = _("Access removed")
        sections_html.append(
            f'<h3 style="color:{c["text"]};font-size:14px;margin:16px 0 6px 0;">{html.escape(heading)}</h3>'
            f'<ul style="margin:0 0 8px 0;padding-left:20px;font-size:14px;line-height:1.5;">{"".join(items_html)}</ul>'
        )
        plain_sections.append(heading + "\n" + "\n".join(items_plain))

    if added_links:
        items_html = [
            f'<li><strong>{html.escape(_fmt_link_label(i))}</strong> — '
            f'<a href="{html.escape(i["url"], quote=True)}" style="color:{c["accent"]};">{html.escape(i["url"])}</a></li>'
            for i in added_links
        ]
        items_plain = [f"  - {_fmt_link_label(i)}: {i['url']}" for i in added_links]
        heading = _("Services added")
        sections_html.append(
            f'<h3 style="color:{c["text"]};font-size:14px;margin:16px 0 6px 0;">{html.escape(heading)}</h3>'
            f'<ul style="margin:0 0 8px 0;padding-left:20px;font-size:14px;line-height:1.5;">{"".join(items_html)}</ul>'
        )
        plain_sections.append(heading + "\n" + "\n".join(items_plain))

    if updated_links:
        items_html = []
        items_plain = []
        for i in updated_links:
            old_lbl = i.get("old_label") or i.get("old_url") or ""
            new_lbl = i.get("new_label") or i.get("new_url") or ""
            old_url = i.get("old_url") or ""
            new_url = i.get("new_url") or ""
            if old_lbl != new_lbl and old_url != new_url:
                items_html.append(
                    f'<li><strong>{html.escape(new_lbl)}</strong> '
                    f'({html.escape(_("was %(old)s", old=old_lbl))})<br>'
                    f'<span style="color:#888888;">{html.escape(old_url)} &rarr; </span>'
                    f'<a href="{html.escape(new_url, quote=True)}" style="color:{c["accent"]};">{html.escape(new_url)}</a></li>'
                )
                items_plain.append(f"  - {new_lbl} ({_('was %(old)s', old=old_lbl)}): {old_url} -> {new_url}")
            elif old_lbl != new_lbl:
                items_html.append(
                    f'<li><strong>{html.escape(new_lbl)}</strong> '
                    f'({html.escape(_("renamed from %(old)s", old=old_lbl))}) — '
                    f'<a href="{html.escape(new_url, quote=True)}" style="color:{c["accent"]};">{html.escape(new_url)}</a></li>'
                )
                items_plain.append(f"  - {new_lbl} ({_('renamed from %(old)s', old=old_lbl)}): {new_url}")
            else:
                items_html.append(
                    f'<li><strong>{html.escape(new_lbl)}</strong><br>'
                    f'<span style="color:#888888;">{html.escape(old_url)} &rarr; </span>'
                    f'<a href="{html.escape(new_url, quote=True)}" style="color:{c["accent"]};">{html.escape(new_url)}</a></li>'
                )
                items_plain.append(f"  - {new_lbl}: {old_url} -> {new_url}")
        heading = _("Services updated")
        sections_html.append(
            f'<h3 style="color:{c["text"]};font-size:14px;margin:16px 0 6px 0;">{html.escape(heading)}</h3>'
            f'<ul style="margin:0 0 8px 0;padding-left:20px;font-size:14px;line-height:1.5;">{"".join(items_html)}</ul>'
        )
        plain_sections.append(heading + "\n" + "\n".join(items_plain))

    if removed_links:
        items_html = [
            f'<li>{html.escape(_fmt_link_label(i))} — <span style="color:#888888;">{html.escape(i["url"])}</span></li>'
            for i in removed_links
        ]
        items_plain = [f"  - {_fmt_link_label(i)}: {i['url']}" for i in removed_links]
        heading = _("Services removed")
        sections_html.append(
            f'<h3 style="color:{c["text"]};font-size:14px;margin:16px 0 6px 0;">{html.escape(heading)}</h3>'
            f'<ul style="margin:0 0 8px 0;padding-left:20px;font-size:14px;line-height:1.5;">{"".join(items_html)}</ul>'
        )
        plain_sections.append(heading + "\n" + "\n".join(items_plain))

    buttons_html = []
    current_plain = []
    for item in current_links or []:
        url = (item.get("url") or "").strip()
        if not url.startswith(("https://", "http://")):
            continue
        lbl = (item.get("label") or "").strip()
        btn_text = _("Open %(name)s", name=lbl) if lbl else url
        buttons_html.append(
            f'<p style="text-align:center;margin:0 0 10px 0;">'
            f'<a href="{html.escape(url, quote=True)}" target="_blank" '
            f'style="background-color:{c["accent"]};border:1px solid {c["accent"]};'
            f'border-radius:6px;color:{c["text"]};display:inline-block;'
            f'font-family:Arial,sans-serif;font-size:14px;font-weight:bold;'
            f'padding:10px 24px;text-decoration:none;">{html.escape(btn_text)}</a></p>'
        )
        current_plain.append(f"  - {lbl}: {url}" if lbl else f"  - {url}")

    current_html = ""
    if buttons_html:
        current_heading = _("Your current services")
        current_html = (
            f'<h3 style="color:{c["text"]};font-size:14px;margin:20px 0 10px 0;">{html.escape(current_heading)}</h3>'
            + "\n".join(buttons_html)
        )
        plain_sections.append(current_heading + "\n" + "\n".join(current_plain))

    active_types = []
    if groups_added:
        active_types.append("groups_added")
    if groups_removed:
        active_types.append("groups_removed")
    if added_links:
        active_types.append("links_added")
    if updated_links:
        active_types.append("links_updated")
    if removed_links:
        active_types.append("links_removed")

    if len(active_types) == 1:
        kind = active_types[0]
        custom_body = _conf.MAIL_TEMPLATES.get(f"{kind}_body", "")
        custom_subject = _conf.MAIL_TEMPLATES.get(f"{kind}_subject", "")
        if kind == "groups_added":
            default_subject = _("[%(app)s] You were granted new access", app=_conf.APP_NAME)
            default_html_intro = _(
                'Hello <strong style="color:%(tcolor)s;">%(name)s</strong>, you were granted new access on %(app)s:',
                name=safe_name, app=safe_app, tcolor=c["text"],
            )
            default_text_intro = _("Hello %(name)s,\n\nYou were granted new access on %(app)s:", name=username, app=_conf.APP_NAME)
        elif kind == "groups_removed":
            default_subject = _("[%(app)s] Some of your access was removed", app=_conf.APP_NAME)
            default_html_intro = _(
                'Hello <strong style="color:%(tcolor)s;">%(name)s</strong>, some of your access on %(app)s was removed:',
                name=safe_name, app=safe_app, tcolor=c["text"],
            )
            default_text_intro = _("Hello %(name)s,\n\nSome of your access on %(app)s was removed:", name=username, app=_conf.APP_NAME)
        elif kind == "links_added":
            default_subject = _("[%(app)s] New services are available", app=_conf.APP_NAME)
            default_html_intro = _(
                'Hello <strong style="color:%(tcolor)s;">%(name)s</strong>, new services are now available to you on %(app)s:',
                name=safe_name, app=safe_app, tcolor=c["text"],
            )
            default_text_intro = _("Hello %(name)s,\n\nNew services are now available to you on %(app)s:", name=username, app=_conf.APP_NAME)
        elif kind == "links_updated":
            default_subject = _("[%(app)s] Your service links were updated", app=_conf.APP_NAME)
            default_html_intro = _(
                'Hello <strong style="color:%(tcolor)s;">%(name)s</strong>, some of your service links on %(app)s were updated:',
                name=safe_name, app=safe_app, tcolor=c["text"],
            )
            default_text_intro = _("Hello %(name)s,\n\nSome of your service links on %(app)s were updated:", name=username, app=_conf.APP_NAME)
        else:
            default_subject = _("[%(app)s] Some services were removed", app=_conf.APP_NAME)
            default_html_intro = _(
                'Hello <strong style="color:%(tcolor)s;">%(name)s</strong>, some services on %(app)s were removed:',
                name=safe_name, app=safe_app, tcolor=c["text"],
            )
            default_text_intro = _("Hello %(name)s,\n\nSome services on %(app)s were removed:", name=username, app=_conf.APP_NAME)
    else:
        custom_body = _conf.MAIL_TEMPLATES.get("access_change_body", "")
        custom_subject = _conf.MAIL_TEMPLATES.get("access_change_subject", "")
        default_subject = _("[%(app)s] Your access has changed", app=_conf.APP_NAME)
        default_html_intro = _(
            'Hello <strong style="color:%(tcolor)s;">%(name)s</strong>, your access or service links on %(app)s have changed:',
            name=safe_name, app=safe_app, tcolor=c["text"],
        )
        default_text_intro = _("Hello %(name)s,\n\nYour access or service links on %(app)s have changed:", name=username, app=_conf.APP_NAME)

    title = _("Your access has changed")
    if custom_body:
        intro = _mail_html_text(custom_body, name=username, app=_conf.APP_NAME)
    else:
        intro = default_html_intro
    hint = _(
        "Sign in with your username <strong>%(name)s</strong> and your existing password.",
        name=safe_name,
    )

    html_body = f"""<!DOCTYPE html>
<html lang="{doc_lang}">
<head><meta charset="UTF-8"><title>{html.escape(title)}</title></head>
<body style="margin:0;padding:0;background-color:{c['outer']};font-family:'Segoe UI',Arial,sans-serif;color:{c['text']};">
<table border="0" cellpadding="0" cellspacing="0" width="100%" style="background-color:{c['outer']};padding:40px 0;">
<tr><td align="center">
<table border="0" cellpadding="0" cellspacing="0" width="500" style="background-color:{c['background']};border:1px solid {c['accent']};border-radius:12px;">
{_logo_block(safe_app)}
<tr><td style="padding:10px 40px 30px 40px;">
<h2 style="color:{c['text']};font-size:20px;font-weight:bold;margin:0 0 15px 0;text-transform:uppercase;letter-spacing:1px;">{html.escape(title)}</h2>
<p style="color:{c['text']};font-size:15px;line-height:1.5;margin:0 0 10px 0;">{intro}</p>
{"".join(sections_html)}
{current_html}
<p style="color:#888888;font-size:13px;line-height:1.5;margin:18px 0 0 0;">{hint}</p>
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>
"""
    if custom_body:
        text_intro = _mail_fill(custom_body, name=username, app=_conf.APP_NAME)
    else:
        text_intro = default_text_intro
    text_body = (
        text_intro
        + "\n\n"
        + "\n\n".join(plain_sections)
        + "\n\n"
        + _("Sign in with your username %(name)s and your existing password.", name=username)
    )
    msg = MIMEMultipart("alternative")
    if custom_subject:
        msg["Subject"] = _mail_fill(custom_subject, app=_conf.APP_NAME, name=username)
    else:
        msg["Subject"] = default_subject
    msg["From"] = formataddr((_conf.APP_NAME, _conf.SMTP_FROM or _conf.SMTP_USER))
    msg["To"] = to_email
    msg.attach(MIMEText(text_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))
    _smtp_send(to_email, msg.as_string())
