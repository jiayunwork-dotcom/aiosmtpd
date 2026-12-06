# Copyright 2014-2024 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

"""Replay-safe SMTP server.

Run with:  python -m examples.replay_safe.server /path/to/maildir

The server advertises the XREPLAY extension.  Clients authenticate and tag a
message with a 32-hex-character identifier on the MAIL command; resending the
same identifier with an identical envelope and content never creates a second
copy in the Maildir.
"""
import asyncio
import logging
import sys

from aiosmtpd.controller import Controller
from aiosmtpd.handlers import Mailbox


def auth_callback(mechanism, login, password):
    # Replace with a real credential check (e.g. against a user database).
    return login == b"anne" and password == b"secret"


async def amain(mail_dir):
    handler = Mailbox(mail_dir, replay_safe=True)
    controller = Controller(
        handler,
        hostname="",
        port=8025,
        auth_callback=auth_callback,
        # AUTH over plaintext is shown for local testing only; in production
        # front the service with TLS (see the starttls / smtps examples).
        auth_require_tls=False,
    )
    controller.start()
    print(
        f"Replay-safe SMTP server listening on {controller.hostname}:"
        f"{controller.port}, Maildir at {mail_dir}"
    )
    try:
        await asyncio.Event().wait()
    finally:
        controller.stop()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    if len(sys.argv) != 2:
        print("usage: python -m examples.replay_safe.server <maildir>")
        raise SystemExit(2)
    try:
        asyncio.run(amain(sys.argv[1]))
    except KeyboardInterrupt:
        print("User abort indicated")
