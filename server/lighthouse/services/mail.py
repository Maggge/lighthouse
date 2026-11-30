"""Sending mail (job ``mail.send`` in lighthouse-worker; SMTP settings from the environment)."""

from __future__ import annotations

import smtplib
import ssl
from collections.abc import Callable
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from sqlmodel import Session

from ..config import get_settings
from ..worker.queue import enqueue
from ..worker.registry import JobContext, PermanentError, task

# tests replace this to capture messages instead of talking SMTP
deliver: Callable[[EmailMessage], None] | None = None


def configured() -> bool:
    return bool(get_settings().smtp_host)


def build(to: list[str], subject: str, text: str, html: str | None = None) -> EmailMessage:
    settings = get_settings()
    msg = EmailMessage()
    msg["From"] = settings.mail_from
    msg["To"] = ", ".join(to)
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=settings.mail_from.rpartition("@")[2] or "lighthouse")
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content(text)
    if html:
        msg.add_alternative(html, subtype="html")
    return msg


def send_now(msg: EmailMessage) -> None:
    """Send via SMTP (raises on errors)."""
    if deliver is not None:
        deliver(msg)
        return
    s = get_settings()
    if not s.smtp_host:
        raise RuntimeError("Kein SMTP-Server konfiguriert (LIGHTHOUSE_SMTP_HOST)")
    context = ssl.create_default_context()
    if s.smtp_security == "ssl":
        smtp = smtplib.SMTP_SSL(s.smtp_host, s.smtp_port, timeout=s.smtp_timeout, context=context)
    else:
        smtp = smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=s.smtp_timeout)
    with smtp:
        if s.smtp_security == "starttls":
            smtp.starttls(context=context)
        if s.smtp_user:
            smtp.login(s.smtp_user, s.smtp_password)
        smtp.send_message(msg)


def queue_mail(session: Session, to: list[str], subject: str, text: str, html: str | None = None) -> None:
    """Send in the background (part of the caller's transaction)."""
    enqueue(session, "mail.send", {"to": to, "subject": subject, "text": text, "html": html},
            priority=60, max_attempts=6)


@task("mail.send")
def mail_send(ctx: JobContext) -> None:
    p = ctx.payload
    if not p.get("to"):
        raise PermanentError("Keine Empfänger")
    if not configured() and deliver is None:
        raise PermanentError("Kein SMTP-Server konfiguriert (LIGHTHOUSE_SMTP_HOST)")
    send_now(build(p["to"], p["subject"], p["text"], p.get("html")))
    ctx.progress(f"an {', '.join(p['to'])}")
