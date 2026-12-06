# Copyright 2026 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

"""Shared helpers for the TLS hot-rotation examples."""

import ssl
from pathlib import Path
from typing import Optional

from aiosmtpd.controller import Controller
from aiosmtpd.smtp import Envelope, Session, SMTP

# The repository ships a second, distinct certificate pair specifically for
# demonstrating rotation.  Production deployments would point these at the
# real certificate/key files (and at renewed files after a rotation).
_REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CERT = _REPO_ROOT / "aiosmtpd" / "tests" / "certs" / "server.crt"
DEFAULT_KEY = _REPO_ROOT / "aiosmtpd" / "tests" / "certs" / "server.key"
DEFAULT_ALT_CERT = _REPO_ROOT / "aiosmtpd" / "tests" / "certs" / "server_alt.crt"
DEFAULT_ALT_KEY = _REPO_ROOT / "aiosmtpd" / "tests" / "certs" / "server_alt.key"


def build_server_context(certfile: Path, keyfile: Path) -> ssl.SSLContext:
    """Build a fully configured server-side TLS context.

    The caller (i.e. your certificate-management code) is responsible for
    loading the certificate chain and private key.  The Controller never
    modifies the context after it is handed over.
    """
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.check_hostname = False
    context.load_cert_chain(certfile=str(certfile), keyfile=str(keyfile))
    return context


class PrintingHandler:
    """Minimal handler that prints every delivered message."""

    async def handle_DATA(
        self, server: SMTP, session: Session, envelope: Envelope
    ) -> str:
        print(
            f"[handler] delivered message from={envelope.mail_from!r} "
            f"to={envelope.rcpt_tos!r} ({len(envelope.content or b'')} bytes)"
        )
        return "250 OK"


def rotate_controller_context(
    controller: Controller,
    certfile: Path,
    keyfile: Path,
    label: str = "new",
) -> Optional[ssl.SSLContext]:
    """Load a fresh context from *certfile*/*keyfile* and hot-swap it."""
    try:
        new_context = build_server_context(certfile, keyfile)
        controller.replace_tls_context(new_context)
    except (ValueError, RuntimeError) as exc:
        print(f"[rotation] {label} context rejected, keeping old setting: {exc}")
        return None
    print(f"[rotation] active TLS context swapped to {label} ({certfile})")
    return new_context
