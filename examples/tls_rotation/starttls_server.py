# Copyright 2026 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

"""Hot-rotating **STARTTLS** server.

The listener starts as plaintext SMTP, advertises ``STARTTLS`` in EHLO and
refuses non-whitelisted commands until the upgrade succeeds.  The server
starts with ``server.crt``/``server.key`` (generation 1) and swaps in
``server_alt.crt``/``server_alt.key`` (generation 2) on ``SIGUSR1`` or after
``--rotate-after`` seconds.  The generation for a STARTTLS handshake is
chosen when the ``STARTTLS`` command is handled, even if the plaintext
connection was established long before the swap.

Run from the repository root::

    python -m examples.tls_rotation.starttls_server --port 8587
    python -m examples.tls_rotation.client --mode starttls --port 8587
    kill -USR1 <server-pid>
    python -m examples.tls_rotation.client --mode starttls --port 8587 \\
        --ca aiosmtpd/tests/certs/server_alt.crt
"""

from __future__ import annotations

import argparse
import logging
import signal
import threading
from pathlib import Path

from aiosmtpd.controller import Controller

from .common import (
    DEFAULT_ALT_CERT,
    DEFAULT_ALT_KEY,
    DEFAULT_CERT,
    DEFAULT_KEY,
    PrintingHandler,
    build_server_context,
    rotate_controller_context,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Hot-rotating STARTTLS example")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8587)
    parser.add_argument("--cert", type=Path, default=DEFAULT_CERT)
    parser.add_argument("--key", type=Path, default=DEFAULT_KEY)
    parser.add_argument("--alt-cert", type=Path, default=DEFAULT_ALT_CERT)
    parser.add_argument("--alt-key", type=Path, default=DEFAULT_ALT_KEY)
    parser.add_argument(
        "--require-starttls",
        action="store_true",
        help="Refuse all commands except EHLO/NOOP/STARTTLS/QUIT before TLS.",
    )
    parser.add_argument(
        "--rotate-after",
        type=float,
        default=0.0,
        help="Rotate to the alt context this many seconds after startup "
             "(0 disables the automatic rotation; SIGUSR1 still works).",
    )
    return parser.parse_args()


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    args = parse_args()

    # Generation 1: passed as the SMTP-level tls_context.  With
    # rotate_tls=True this is the one and only TLS context.
    initial_context = build_server_context(args.cert, args.key)
    controller = Controller(
        PrintingHandler(),
        hostname=args.host,
        port=args.port,
        tls_context=initial_context,
        rotate_tls=True,
        require_starttls=args.require_starttls,
    )
    controller.start()
    print(f"STARTTLS server (rotate_tls=True) listening on {args.host}:{args.port}")
    print(f"  generation 1 cert: {args.cert}")
    print(f"  rotation target:   {args.alt_cert}")
    print("  send SIGUSR1 to rotate; Ctrl-C to stop")

    def rotate_to_alt() -> None:
        rotate_controller_context(
            controller, args.alt_cert, args.alt_key, label="generation-2"
        )

    signal.signal(signal.SIGUSR1, lambda signum, frame: rotate_to_alt())

    timer: threading.Timer | None = None
    if args.rotate_after > 0:
        timer = threading.Timer(args.rotate_after, rotate_to_alt)
        timer.daemon = True
        timer.start()
        print(f"  automatic rotation scheduled after {args.rotate_after}s")

    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\nShutting down ...")
    finally:
        if timer is not None:
            timer.cancel()
        controller.stop()


if __name__ == "__main__":
    main()
