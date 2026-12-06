# Copyright 2026 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

"""TLS client for the ``examples/tls_rotation`` servers.

Sends one short message either over implicit SMTPS (``--mode smtps``, TLS
from the TCP connect) or over STARTTLS (``--mode starttls``, upgrade after
EHLO).  The certificate presented by the server is printed so you can see
which generation is active before/after a rotation.

Examples (run from the repository root)::

    python -m examples.tls_rotation.client --mode smtps --port 8465
    python -m examples.tls_rotation.client --mode smtps --port 8465 \\
        --ca aiosmtpd/tests/certs/server_alt.crt
    python -m examples.tls_rotation.client --mode starttls --port 8587
"""

from __future__ import annotations

import argparse
import contextlib
import ssl
from email.message import EmailMessage
from pathlib import Path

from smtplib import SMTP, SMTP_SSL

from .common import DEFAULT_CERT


def build_client_context(ca_cert: Path | None) -> ssl.SSLContext:
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    # The bundled example certificates are self-signed with CN=aes and are
    # used only on localhost; hostname checking is disabled for the demo.
    context.check_hostname = False
    if ca_cert is not None:
        context.load_verify_locations(cafile=str(ca_cert))
    else:  # noqa: DUO122 - demo client against the bundled test certs
        context.verify_mode = ssl.CERT_NONE
    return context


def make_message(sender: str, recipient: str) -> EmailMessage:
    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = "TLS rotation example"
    message.set_content(
        "This message was sent through a hot-rotating TLS server.\r\n"
    )
    return message


def print_peer_cert(client: SMTP) -> None:
    sock = getattr(client, "sock", None)
    if sock is None:
        return
    cert = sock.getpeercert()
    if cert:
        subject = dict(x[0] for x in cert.get("subject", []))
        issuer = dict(x[0] for x in cert.get("issuer", []))
        print(
            f"  negotiated TLS: {sock.version()}; "
            f"cert CN={subject.get('commonName')!r} "
            f"locality={subject.get('localityName')!r} "
            f"issuer locality={issuer.get('localityName')!r}"
        )
    else:
        # Verification disabled: show the DER fingerprint-less identity via
        # the binary certificate length instead.
        der = sock.getpeercert(binary_form=True)
        print(f"  negotiated TLS: {sock.version()}; presented DER bytes={len(der)}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="TLS rotation example client")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--mode", choices=("smtps", "starttls"), required=True)
    parser.add_argument(
        "--ca",
        type=Path,
        default=DEFAULT_CERT,
        help="PEM file to trust (defaults to server.crt).",
    )
    parser.add_argument("--sender", default="sender@example.com")
    parser.add_argument("--recipient", default="rcpt@example.com")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    context = build_client_context(args.ca)
    message = make_message(args.sender, args.recipient)

    if args.mode == "smtps":
        print(f"Connecting implicit SMTPS to {args.host}:{args.port} ...")
        client: SMTP = SMTP_SSL(args.host, args.port, context=context, timeout=15)
        try:
            code, _ = client.ehlo("example.com")
            assert code == 250
            print_peer_cert(client)
            client.send_message(message)
            print("  message accepted by SMTPS server")
        finally:
            with contextlib.suppress(Exception):
                client.quit()
            client.close()
    else:
        print(f"Connecting plaintext SMTP to {args.host}:{args.port} ...")
        client = SMTP(args.host, args.port, timeout=15)
        try:
            code, _ = client.ehlo("example.com")
            assert code == 250
            assert "starttls" in client.esmtp_features
            print("  EHLO advertises STARTTLS; upgrading ...")
            client.starttls(context=context)
            print_peer_cert(client)
            # STARTTLS resets the SMTP session; EHLO again over TLS.
            code, _ = client.ehlo("example.com")
            assert code == 250
            client.send_message(message)
            print("  message accepted over STARTTLS")
        finally:
            with contextlib.suppress(Exception):
                client.quit()
            client.close()


if __name__ == "__main__":
    main()
