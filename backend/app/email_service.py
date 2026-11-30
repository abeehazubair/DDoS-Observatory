import smtplib
import ssl
from email.message import EmailMessage
from urllib.parse import quote

from .security import hash_token, in_minutes, new_token


class MailDeliveryError(Exception):
    pass


def send_email(settings, recipient, subject, body):
    sender = settings.smtp_from or settings.smtp_username
    if not settings.smtp_host or not sender:
        raise MailDeliveryError("SMTP host and sender address must be configured.")

    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = subject
    message.set_content(body)

    try:
        smtp_class = smtplib.SMTP_SSL if settings.smtp_ssl else smtplib.SMTP
        with smtp_class(settings.smtp_host, settings.smtp_port, timeout=15) as server:
            server.ehlo()
            if settings.smtp_starttls and not settings.smtp_ssl:
                server.starttls(context=ssl.create_default_context())
                server.ehlo()
            if settings.smtp_username:
                server.login(settings.smtp_username, settings.smtp_password)
            server.send_message(message)
    except (OSError, smtplib.SMTPException) as exc:
        raise MailDeliveryError("SMTP delivery failed.") from exc


def send_verification_email(ctx, user):
    token = new_token()
    ctx.repo.create_auth_token(user["id"], hash_token(token), "verify_email", in_minutes(24 * 60))
    link = f"{ctx.settings.auth_web_url.rstrip('/')}/#/verify?token={quote(token, safe='')}"
    send_email(
        ctx.settings,
        user["email"],
        "Verify your DDoS Observatory account",
        f"Hello {user['username']},\n\n"
        f"Verify your email address to activate your DDoS Observatory account:\n{link}\n\n"
        "This link expires in 24 hours. If you did not expect this message, you can ignore it.",
    )


def send_password_reset_email(ctx, user):
    token = new_token()
    ctx.repo.create_auth_token(user["id"], hash_token(token), "password_reset", in_minutes(60))
    link = f"{ctx.settings.auth_web_url.rstrip('/')}/#/reset-password?token={quote(token, safe='')}"
    send_email(
        ctx.settings,
        user["email"],
        "Reset your DDoS Observatory password",
        f"Hello {user['username']},\n\n"
        f"Use this link to choose a new DDoS Observatory password:\n{link}\n\n"
        "This link expires in 60 minutes. If you did not request a reset, you can ignore this message.",
    )
