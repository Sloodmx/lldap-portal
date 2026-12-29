"""SMTP sending, error hints and mail templates."""

import html
import smtplib
import socket
import ssl
import time
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr

from i18n import SUPPORTED_LANGS, get_lang, t

from portal.constants import CONTROL_CHARS_RE, EMAIL_RE
from portal._lazy import LazyModule

_conf = LazyModule("portal.settings")

_SMTP_CODE_HINTS = {
    454: "Temporary authentication failure on the server side: try again, and check that the account is not locked.",
    530: "The server requires authentication before sending: fill in the SMTP user and password.",
    534: "The server refuses the authentication method offered: it requires an app password (or a stronger mechanism).",
    535: "Credentials refused: the SMTP user or password is incorrect. Gmail, Outlook and Yahoo usually require an app password (16 characters, copied without spaces), not the account password.",
    538: "The server refused the encrypted credentials: enable STARTTLS (port 587) or SSL (port 465).",
    550: "The server refuses the sender address: it must belong to the domain of the SMTP account.",
}

_SMTP_TLS_HINT = (
    "Encrypted connection refused: check the chosen security (STARTTLS on port 587, SSL on 465). Choosing SSL on a plain port causes exactly this message."
)


def _smtp_error_hint(exc: BaseException, code, lang: str = None) -> str:
    if code in _SMTP_CODE_HINTS:
        return t(_SMTP_CODE_HINTS[code], lang=lang)
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return t(_SMTP_CODE_HINTS[535], lang=lang)
    if isinstance(exc, smtplib.SMTPNotSupportedError):
        text = str(exc).lower()
        if "starttls" in text:
            return t("The server does not offer STARTTLS: switch security to SSL (port 465), or to none if it is a local relay.", lang=lang)
        if "auth" in text:
            return t("The server does not advertise authentication (AUTH): leave the SMTP user empty, or check that the security matches the port (STARTTLS 587, SSL 465).", lang=lang)
        return t("The server does not support the requested feature: check the chosen security (STARTTLS 587, SSL 465).", lang=lang)
    if isinstance(exc, smtplib.SMTPServerDisconnected):
        return t("The server closed the connection: the port or security (STARTTLS/SSL) probably does not match.", lang=lang)
    if isinstance(exc, smtplib.SMTPConnectError):
        return t("Connection refused: check the SMTP host and port, and the firewall.", lang=lang)
    if isinstance(exc, smtplib.SMTPSenderRefused):
        return t("The server refuses the sender address: use an address from the domain of the SMTP account.", lang=lang)
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return t("The server refuses the recipient address.", lang=lang)
    if isinstance(exc, smtplib.SMTPHeloError):
        return t("The server rejected the EHLO greeting: check the SMTP host.", lang=lang)
    if isinstance(exc, smtplib.SMTPDataError):
        return t("The server rejected the message content.", lang=lang)
    if isinstance(exc, smtplib.SMTPException):
        return t("SMTP failure: check the host, port, security and credentials.", lang=lang)
    if isinstance(exc, ssl.SSLCertVerificationError):
        return t("The server certificate could not be verified: the host name does not match the certificate presented.", lang=lang)
    if isinstance(exc, ssl.SSLError):
        return t(_SMTP_TLS_HINT, lang=lang)
    if isinstance(exc, socket.gaierror):
        return t("SMTP host name not found: check the SMTP host (DNS name as seen from the container).", lang=lang)
    if isinstance(exc, ConnectionRefusedError):
        return t("Connection refused: nothing is listening on this host and port.", lang=lang)
    if isinstance(exc, TimeoutError):
        return t("Timeout: the SMTP host may not resolve from the container, or the port is filtered by a firewall.", lang=lang)
    if isinstance(exc, OSError):
        return t("Network error: check the host, port and firewall.", lang=lang)
    return ""


def _smtp_error_detail(exc: BaseException, lang: str = None) -> str:
    raw = getattr(exc, "smtp_error", None)
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", "replace")
    server_msg = " ".join(str(raw).split()) if raw else ""
    code = getattr(exc, "smtp_code", None)

    parts = []
    if server_msg and code:
        parts.append(t('server response (code {code}): "{msg}"', lang=lang, code=code, msg=server_msg))
    elif server_msg:
        parts.append(t('server response: "{msg}"', lang=lang, msg=server_msg))
    elif code:
        parts.append(t("server code: {code}", lang=lang, code=code))
    hint = _smtp_error_hint(exc, code, lang=lang)
    if hint:
        parts.append(hint)
        if code in (534, 535) or isinstance(exc, smtplib.SMTPAuthenticationError):
            parts.append(t("Also check that the password has no extra space or line break (copy and paste).", lang=lang))
    if not parts:
        text = " ".join(str(exc).split())
        parts.append(text or type(exc).__name__)
    return " ".join(parts)


def _smtp_send(to_email: str, msg_str: str):
    ctx = ssl.create_default_context()
    if not _conf.SMTP_HOST:
        raise RuntimeError(t("SMTP is not configured (see Configuration)."))
    security = _conf.SMTP_SECURITY if _conf.SMTP_SECURITY in ("starttls", "ssl", "none") else "starttls"
    if _conf.SMTP_USER and security == "none":
        raise RuntimeError(t("Authentication refused without encryption: choose STARTTLS or SSL."))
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


def send_code_email(to_email: str, display_name: str, code: str, lang: str = None):
    to_email = to_email.strip()
    if not EMAIL_RE.fullmatch(to_email) or CONTROL_CHARS_RE.search(to_email):
        raise ValueError(t("Invalid email address.", lang=lang))

    doc_lang = lang if lang in SUPPORTED_LANGS else get_lang()
    safe_name = html.escape(display_name)
    safe_app = html.escape(_conf.APP_NAME)
    safe_code = html.escape(code)
    custom_body = _conf.MAIL_TEMPLATES.get("code_body", "")
    custom_subject = _conf.MAIL_TEMPLATES.get("code_subject", "")
    title = t("Verification code", lang=doc_lang)
    if custom_body:
        greeting = _mail_html_text(custom_body, name=display_name, app=_conf.APP_NAME, code=code)
    else:
        greeting = t('Hello <strong style="color:{tcolor};">{name}</strong>, here is your verification code for <span style="color:{tcolor};">{app}</span>:',
                     lang=doc_lang, name=safe_name, app=safe_app, tcolor=_conf.MAIL_COLORS["text"])
    validity = t("This code is valid for <strong>10 minutes</strong>. If you did not request this account, you can ignore this email.", lang=doc_lang)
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
        text_body = t("Hello {name},\n\nYour {app} verification code is: {code}\n\nIt is valid for 10 minutes.\n\nIf you did not request an account, you can ignore this email.",
                      lang=doc_lang, name=display_name, app=_conf.APP_NAME, code=code)

    msg = MIMEMultipart("alternative")
    if custom_subject:
        msg["Subject"] = _mail_fill(custom_subject, app=_conf.APP_NAME, name=display_name, code=code)
    else:
        msg["Subject"] = t("[{app}] Verification code", lang=doc_lang, app=_conf.APP_NAME)
    msg["From"] = formataddr((_conf.APP_NAME, _conf.SMTP_FROM or _conf.SMTP_USER))
    msg["To"] = to_email
    msg.attach(MIMEText(text_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))
    _smtp_send(to_email, msg.as_string())


def send_test_email(to_email: str):
    msg = MIMEMultipart("alternative")
    msg["Subject"] = t("[{app}] SMTP configuration test", app=_conf.APP_NAME)
    msg["From"] = formataddr((_conf.APP_NAME, _conf.SMTP_FROM or _conf.SMTP_USER))
    msg["To"] = to_email
    msg.attach(MIMEText(
        t("This is a test email sent from the configuration page of {app}.\n\nIf you receive this message, the SMTP settings are correct.", app=_conf.APP_NAME),
        "plain", "utf-8"))
    _smtp_send(to_email, msg.as_string())


def send_reset_email(to_email: str, username: str, reset_url: str, lang: str = None):
    to_email = to_email.strip()
    if not EMAIL_RE.fullmatch(to_email) or CONTROL_CHARS_RE.search(to_email):
        raise ValueError(t("Invalid email address.", lang=lang))

    doc_lang = lang if lang in SUPPORTED_LANGS else get_lang()
    safe_name = html.escape(username)
    safe_app = html.escape(_conf.APP_NAME)
    safe_url = html.escape(reset_url, quote=True)
    custom_body = _conf.MAIL_TEMPLATES.get("reset_body", "")
    custom_subject = _conf.MAIL_TEMPLATES.get("reset_subject", "")
    title = t("Password reset", lang=doc_lang)
    if custom_body:
        intro = _mail_html_text(custom_body, name=username, app=_conf.APP_NAME, url=reset_url)
    else:
        intro = t('Hello <strong style="color:{tcolor};">{name}</strong>, you asked to reset your {app} password. Click the button below:',
                  lang=doc_lang, name=safe_name, app=safe_app, tcolor=_conf.MAIL_COLORS["text"])
    button = t("Reset my password", lang=doc_lang)
    validity = t("This link is valid for <strong>24 hours</strong> and can only be used once. If you did not make this request, you can ignore this email.", lang=doc_lang)
    fallback = t("If the button does not work, copy this link:", lang=doc_lang)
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
        text_body = t("Hello {name},\n\nReset your {app} password by clicking this link:\n{url}\n\nThis link is valid for 24 hours and can only be used once.\n\nIf you did not make this request, you can ignore this email.",
                      lang=doc_lang, name=username, app=_conf.APP_NAME, url=reset_url)
    msg = MIMEMultipart("alternative")
    if custom_subject:
        msg["Subject"] = _mail_fill(custom_subject, app=_conf.APP_NAME, name=username)
    else:
        msg["Subject"] = t("[{app}] Reset your password", lang=doc_lang, app=_conf.APP_NAME)
    msg["From"] = formataddr((_conf.APP_NAME, _conf.SMTP_FROM or _conf.SMTP_USER))
    msg["To"] = to_email
    msg.attach(MIMEText(text_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))
    _smtp_send(to_email, msg.as_string())


def send_password_changed_email(to_email: str, username: str, ip: str, lang: str = None):
    to_email = to_email.strip()
    if not EMAIL_RE.fullmatch(to_email) or CONTROL_CHARS_RE.search(to_email):
        raise ValueError(t("Invalid email address.", lang=lang))
    doc_lang = lang if lang in SUPPORTED_LANGS else get_lang()
    when = time.strftime("%Y-%m-%d %H:%M %Z", time.localtime())
    reset_url = f"{_conf.APP_URL}/password-reset" if _conf.APP_URL else ""
    safe_app = html.escape(_conf.APP_NAME)
    c = _conf.MAIL_COLORS
    title = t("Password changed", lang=doc_lang)
    intro = t('Hello <strong style="color:{tcolor};">{name}</strong>, the password of your {app} account was just changed.',
              lang=doc_lang, name=html.escape(username), app=safe_app, tcolor=c["text"])
    details = t("Date: <strong>{when}</strong><br>IP address: <strong>{ip}</strong>",
                lang=doc_lang, when=html.escape(when), ip=html.escape(ip))
    warning = t("If you made this change, you have nothing to do. <strong>If it was not you</strong>, request a new reset link right away and contact the administrator.",
                lang=doc_lang)
    button = ""
    if reset_url:
        safe_url = html.escape(reset_url, quote=True)
        button = (f'<p style="text-align:center;margin:0 0 20px 0;"><a href="{safe_url}" target="_blank" '
                  f'style="background-color:{c["accent"]};border:1px solid {c["accent"]};border-radius:6px;'
                  f'color:{c["text"]};display:inline-block;font-family:Arial,sans-serif;font-size:15px;'
                  f'font-weight:bold;padding:12px 28px;text-decoration:none;">'
                  f'{t("It was not me", lang=doc_lang)}</a></p>')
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
    text_body = t("Hello {name},\n\nThe password of your {app} account was just changed.\n\nDate: {when}\nIP address: {ip}\n\nIf it was not you, request a new reset link right away and contact the administrator.",
                  lang=doc_lang, name=username, app=_conf.APP_NAME, when=when, ip=ip)
    if reset_url:
        text_body += "\n" + reset_url
    msg = MIMEMultipart("alternative")
    msg["Subject"] = t("[{app}] Your password was changed", lang=doc_lang, app=_conf.APP_NAME)
    msg["From"] = formataddr((_conf.APP_NAME, _conf.SMTP_FROM or _conf.SMTP_USER))
    msg["To"] = to_email
    msg.attach(MIMEText(text_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))
    _smtp_send(to_email, msg.as_string())


def send_welcome_email(to_email: str, username: str, service_links: list,
                       login_url: str = "", lang: str = None):
    to_email = to_email.strip()
    if not EMAIL_RE.fullmatch(to_email) or CONTROL_CHARS_RE.search(to_email):
        raise ValueError(t("Invalid email address.", lang=lang))
    doc_lang = lang if lang in SUPPORTED_LANGS else get_lang()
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

    title = t("Welcome to {app}", lang=doc_lang, app=_conf.APP_NAME)
    intro = t(
        'Hello <strong style="color:{tcolor};">{name}</strong>, your {app} account is ready. Keep this email handy to access the services available to you:',
        lang=doc_lang, name=safe_name, app=safe_app, tcolor=c["text"])
    hint = t("Sign in with your username <strong>{name}</strong> and the password you chose.",
             lang=doc_lang, name=safe_name)

    buttons_html = []
    plain_lines = []
    for item in clean_links:
        url = item["url"]
        safe_url = html.escape(url, quote=True)
        if item.get("is_login"):
            btn_text = t("Sign in", lang=doc_lang)
        elif item["label"]:
            btn_text = t("Open {name}", lang=doc_lang, name=item["label"])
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
            plain_lines.append(f"- {t('Sign in', lang=doc_lang)}: {url}")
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
    text_body = t(
        "Hello {name},\n\nYour {app} account is ready. Keep this email handy to access the services available to you:\n\n{links}\n\nSign in with your username {name} and the password you chose.",
        lang=doc_lang, name=username, app=_conf.APP_NAME, links=links_text)
    msg = MIMEMultipart("alternative")
    msg["Subject"] = t("[{app}] Your account is ready", lang=doc_lang, app=_conf.APP_NAME)
    msg["From"] = formataddr((_conf.APP_NAME, _conf.SMTP_FROM or _conf.SMTP_USER))
    msg["To"] = to_email
    msg.attach(MIMEText(text_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))
    _smtp_send(to_email, msg.as_string())
