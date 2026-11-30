from types import SimpleNamespace

from app.email_service import send_email


def test_smtp_delivery_uses_starttls_credentials_and_configured_sender(monkeypatch):
    calls = []

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            calls.append(("connect", host, port, timeout))

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def ehlo(self):
            calls.append(("ehlo",))

        def starttls(self, context):
            calls.append(("starttls", context))

        def login(self, username, password):
            calls.append(("login", username, password))

        def send_message(self, message):
            calls.append(("send", message))

    monkeypatch.setattr("app.email_service.smtplib.SMTP", FakeSMTP)
    settings = SimpleNamespace(
        smtp_host="smtp.example.test", smtp_port=587, smtp_from="observatory@example.test",
        smtp_username="smtp-user", smtp_password="smtp-secret", smtp_ssl=False, smtp_starttls=True,
    )

    send_email(settings, "user@example.test", "Test message", "Plain-text content.")

    assert calls[0] == ("connect", "smtp.example.test", 587, 15)
    assert calls[1] == ("ehlo",)
    assert calls[2][0] == "starttls"
    assert calls[3] == ("ehlo",)
    assert calls[4] == ("login", "smtp-user", "smtp-secret")
    message = calls[5][1]
    assert message["From"] == "observatory@example.test"
    assert message["To"] == "user@example.test"
    assert message.get_content() == "Plain-text content.\n"
