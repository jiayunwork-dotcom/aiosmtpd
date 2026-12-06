# Copyright 2014-2024 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

"""Replay-safe SMTP client.

Sends one message tagged with an XREPLAY identifier.  If the connection dies
before the final DATA reply is received, the whole transaction is retried with
the SAME identifier, envelope sender, recipient sequence and message bytes.
The server stores at most one copy.

Run alongside examples/replay_safe/server.py:
    python -m examples.replay_safe.client /path/to/message.eml
"""
import hashlib
import smtplib
import sys
import uuid


def make_identifier() -> str:
    """Return a fresh 32-hex-character XREPLAY identifier."""
    return uuid.uuid4().hex


def send_replay_safe(
    host: str,
    port: int,
    username: str,
    password: str,
    sender: str,
    recipients: list,
    message_bytes: bytes,
    identifier: str,
) -> None:
    """Send one message, retrying the whole transaction idempotently."""
    attempts = 0
    while True:
        attempts += 1
        client = smtplib.SMTP(host, port)
        try:
            client.ehlo()
            client.login(username, password)
            # The identifier travels on MAIL FROM.  Keep it stable across
            # retries for the same logical message.
            mail_code, mail_reply = client.docmd(
                f"MAIL FROM:<{sender}> XREPLAY={identifier}"
            )
            if mail_code != 250:
                raise smtplib.SMTPSenderRefused(
                    mail_code, mail_reply, sender
                )
            for recipient in recipients:
                client.rcpt(recipient)
            data_code, data_reply = client.data(message_bytes)
            print(
                f"attempt {attempts}: DATA -> {data_code} {data_reply!r}"
            )
            if data_code == 250:
                return
            if data_code == 550:
                # The identifier was already used with a different envelope;
                # retrying identically cannot help -- fix the caller's bug.
                raise smtplib.SMTPDataError(data_code, data_reply)
            if data_code == 451:
                # Local storage failure; the server stored nothing, retry.
                continue
            raise smtplib.SMTPDataError(data_code, data_reply)
        except (smtplib.SMTPServerDisconnected, OSError) as error:
            # No final reply received: delivery state is unknown.  Reconnect
            # and resend the identical transaction; the server deduplicates.
            print(f"attempt {attempts}: connection lost ({error!r}), retrying")
            if attempts >= 5:
                raise
        finally:
            try:
                client.quit()
            except smtplib.SMTPServerDisconnected:
                client.close()


def main() -> None:
    if len(sys.argv) != 2:
        print("usage: python -m examples.replay_safe.client <message-file>")
        raise SystemExit(2)
    with open(sys.argv[1], "rb") as fh:
        message_bytes = fh.read()
    sender = "anne@example.com"
    recipients = ["bart@example.com"]
    # Derive a stable identifier per logical message, or use uuid4().hex.
    identifier = hashlib.sha256(message_bytes).hexdigest()
    send_replay_safe(
        host="localhost",
        port=8025,
        username="anne",
        password="secret",
        sender=sender,
        recipients=recipients,
        message_bytes=message_bytes,
        identifier=identifier,
    )


if __name__ == "__main__":
    main()
