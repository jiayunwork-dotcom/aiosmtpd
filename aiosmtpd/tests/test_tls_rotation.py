# Copyright 2026 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

"""
Tests for hot TLS context rotation on the threaded TCP ``Controller``.

A controller constructed with ``rotate_tls=True`` accepts exactly one server
TLS context at construction time:

* ``ssl_context=...``  -> implicit SMTPS (TLS starts at TCP connect);
* ``tls_context=...``   -> STARTTLS (TLS starts when the command is issued).

``Controller.replace_tls_context(ctx)`` (callable from any non-service
thread) installs a new generation without restarting the listener or
disturbing established sessions.  These tests exercise the validation
rules, the generation semantics, the concurrency ordering and both usage
modes end-to-end with the bundled ``server.crt`` / ``server_alt.crt`` pairs.
"""

import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from pathlib import Path
from smtplib import SMTP, SMTP_SSL
from typing import Optional, Tuple

import pytest

from aiosmtpd.controller import Controller, _TLSContextHolder
from aiosmtpd.handlers import Sink
from aiosmtpd.testing.helpers import ReceivingHandler

CERTS_DIR = Path(__file__).parent / "certs"
SERVER_CRT = CERTS_DIR / "server.crt"
SERVER_KEY = CERTS_DIR / "server.key"
ALT_CRT = CERTS_DIR / "server_alt.crt"
ALT_KEY = CERTS_DIR / "server_alt.key"

# Rotation tests deliberately create short-lived raw/TLS sockets and some
# of them keep a connection idle across a replacement; GC of those sockets
# may surface as an unraisable warning under pytest's strict config.
pytestmark = pytest.mark.filterwarnings(
    "ignore::pytest.PytestUnraisableExceptionWarning",
)


# region #### Helpers & Fixtures ######################################################


def make_server_context(
    crt: Path = SERVER_CRT, key: Path = SERVER_KEY
) -> ssl.SSLContext:
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.check_hostname = False
    context.load_cert_chain(str(crt), str(key))
    return context


def make_client_context(
    trust: Optional[Path] = SERVER_CRT, *, verify: bool = True
) -> ssl.SSLContext:
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    context.check_hostname = False
    if verify and trust is not None:
        context.load_verify_locations(str(trust))
    else:  # noqa: DUO122
        context.verify_mode = ssl.CERT_NONE
    return context


def cert_der(crt_path: Path) -> bytes:
    return ssl.PEM_cert_to_DER_cert(crt_path.read_text())


SERVER_CERT_DER = cert_der(SERVER_CRT)
ALT_CERT_DER = cert_der(ALT_CRT)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def build_controller(handler=None, **kwargs) -> Tuple[Controller, int]:
    port = kwargs.pop("port", free_port())
    controller = Controller(
        handler if handler is not None else ReceivingHandler(),
        hostname="127.0.0.1",
        port=port,
        **kwargs,
    )
    controller.start()
    return controller, port


def stop_controller(controller: Controller) -> None:
    with suppress(AssertionError):
        controller.stop()


def tls_cert_presented(
    port: int, context: ssl.SSLContext, *, timeout: float = 5.0
) -> bytes:
    """Perform a TLS handshake on a fresh TCP connection and return the leaf
    certificate in DER form."""
    raw = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        tls = context.wrap_socket(raw, server_hostname="aes")
        try:
            return tls.getpeercert(binary_form=True)
        finally:
            tls.close()
    except Exception:
        raw.close()
        raise


def read_smtp_line(sock: socket.socket, buffer: bytearray) -> Tuple[bytes, bytearray]:
    while b"\r\n" not in buffer:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("socket closed while reading SMTP line")
        buffer.extend(chunk)
    line, _, rest = bytes(buffer).partition(b"\r\n")
    buffer[:] = rest
    return line, buffer


def read_smtp_response(
    sock: socket.socket, buffer: bytearray
) -> Tuple[bytes, bytearray]:
    """Read a complete SMTP response, consuming any ``nnn-`` continuation
    lines and returning the final ``nnn `` line."""
    line, buffer = read_smtp_line(sock, buffer)
    while len(line) >= 4 and line[3:4] == b"-":
        line, buffer = read_smtp_line(sock, buffer)
    return line, buffer


@pytest.fixture
def smtps_rot() -> Tuple[Controller, int, ssl.SSLContext, ssl.SSLContext]:
    ctx1 = make_server_context(SERVER_CRT, SERVER_KEY)
    ctx2 = make_server_context(ALT_CRT, ALT_KEY)
    controller, port = build_controller(
        ssl_context=ctx1, rotate_tls=True
    )
    try:
        yield controller, port, ctx1, ctx2
    finally:
        stop_controller(controller)


@pytest.fixture
def starttls_rot() -> Tuple[Controller, int, ssl.SSLContext, ssl.SSLContext]:
    ctx1 = make_server_context(SERVER_CRT, SERVER_KEY)
    ctx2 = make_server_context(ALT_CRT, ALT_KEY)
    controller, port = build_controller(
        tls_context=ctx1, rotate_tls=True
    )
    try:
        yield controller, port, ctx1, ctx2
    finally:
        stop_controller(controller)


def send_test_message(client: SMTP, marker: str = "rotation-marker") -> None:
    message = (
        b"From: sender@example.com\r\n"
        b"To: rcpt@example.com\r\n"
        b"Subject: rotation test\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        + f"Hello {marker}\r\n".encode()
    )
    client.sendmail("sender@example.com", ["rcpt@example.com"], message)


# endregion


# region #### Construction & validation ################################################


class TestConstruction:
    def test_rotate_requires_exactly_one_context_neither(self):
        with pytest.raises(ValueError, match="exactly one"):
            Controller(
                Sink(), hostname="127.0.0.1", port=free_port(),
                rotate_tls=True,
            )

    def test_rotate_rejects_both_contexts(self):
        ctx = make_server_context()
        with pytest.raises(ValueError, match="exactly one"):
            Controller(
                Sink(), hostname="127.0.0.1", port=free_port(),
                rotate_tls=True, ssl_context=ctx, tls_context=ctx,
            )

    @pytest.mark.parametrize("bad_context", [object(), "not-a-context", 12345])
    def test_rotate_rejects_non_ssl_context(self, bad_context):
        with pytest.raises(ValueError, match="SSLContext"):
            Controller(
                Sink(), hostname="127.0.0.1", port=free_port(),
                rotate_tls=True, ssl_context=bad_context,
            )
        with pytest.raises(ValueError, match="SSLContext"):
            Controller(
                Sink(), hostname="127.0.0.1", port=free_port(),
                rotate_tls=True, tls_context=bad_context,
            )

    def test_rotate_rejects_client_protocol_context(self):
        client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        with pytest.raises(ValueError, match="PROTOCOL_TLS_SERVER"):
            Controller(
                Sink(), hostname="127.0.0.1", port=free_port(),
                rotate_tls=True, ssl_context=client_ctx,
            )

    def test_rotate_rejects_generic_protocol_context(self):
        import warnings

        with warnings.catch_warnings():
            # ssl.PROTOCOL_TLS is a deprecated alias in 3.11; the point of
            # the test is that its protocol is not PROTOCOL_TLS_SERVER.
            warnings.simplefilter("ignore", DeprecationWarning)
            generic_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS)
        with pytest.raises(ValueError, match="PROTOCOL_TLS_SERVER"):
            Controller(
                Sink(), hostname="127.0.0.1", port=free_port(),
                rotate_tls=True, tls_context=generic_ctx,
            )

    def test_rotate_accepts_server_contexts_in_both_modes(self):
        ctx = make_server_context()
        smtps = Controller(
            Sink(), hostname="127.0.0.1", port=free_port(),
            rotate_tls=True, ssl_context=ctx,
        )
        assert smtps._tls_mode == "smtps"
        assert smtps._tls_holder is not None
        assert smtps._tls_holder.current() is ctx
        assert isinstance(smtps._tls_rotating_context, ssl.SSLContext)
        assert smtps._tls_rotating_context.protocol == ssl.PROTOCOL_TLS_SERVER

        starttls = Controller(
            Sink(), hostname="127.0.0.1", port=free_port(),
            rotate_tls=True, tls_context=ctx,
        )
        assert starttls._tls_mode == "starttls"
        # Every SMTP instance receives the delegating proxy, not a fixed ctx.
        assert starttls.SMTP_kwargs["tls_context"] is (
            starttls._tls_rotating_context
        )

    def test_switch_off_keeps_legacy_behavior(self):
        ctx = make_server_context()
        # No rotate_tls at all: no validation, both knobs may coexist.
        controller = Controller(
            ReceivingHandler(), hostname="127.0.0.1", port=free_port(),
            ssl_context=ctx, tls_context=ctx,
        )
        controller.start()
        try:
            assert controller._rotate_tls_enabled is False
            with pytest.raises(RuntimeError, match="not enabled"):
                controller.replace_tls_context(ctx)
        finally:
            stop_controller(controller)

        # Explicit rotate_tls=False is identical to omitting the switch.
        plain = Controller(
            ReceivingHandler(), hostname="127.0.0.1", port=free_port(),
            rotate_tls=False,
        )
        plain.start()
        try:
            with pytest.raises(RuntimeError, match="not enabled"):
                plain.replace_tls_context(ctx)
        finally:
            stop_controller(plain)


# endregion


# region #### replace_tls_context state machine ########################################


class TestReplaceState:
    def test_replace_before_start_raises_runtime_error(self):
        ctx = make_server_context()
        controller = Controller(
            Sink(), hostname="127.0.0.1", port=free_port(),
            rotate_tls=True, ssl_context=ctx,
        )
        with pytest.raises(RuntimeError, match="not running"):
            controller.replace_tls_context(make_server_context(ALT_CRT, ALT_KEY))
        # Original setting untouched.
        assert controller._tls_holder.current() is ctx

    def test_replace_after_stop_raises_runtime_error(self, smtps_rot):
        controller, port, ctx1, ctx2 = smtps_rot
        stop_controller(controller)
        with pytest.raises(RuntimeError, match="not running"):
            controller.replace_tls_context(ctx2)
        assert controller._tls_holder.current() is ctx1

    def test_invalid_context_keeps_original_setting(self, smtps_rot):
        controller, port, ctx1, ctx2 = smtps_rot
        with pytest.raises(ValueError, match="SSLContext"):
            controller.replace_tls_context(object())
        with pytest.raises(ValueError, match="PROTOCOL_TLS_SERVER"):
            controller.replace_tls_context(
                ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            )
        assert controller._tls_holder.current() is ctx1
        assert controller._tls_holder.version == 0
        assert controller.ssl_context is ctx1
        # The server still presents the original certificate.
        assert tls_cert_presented(port, make_client_context(SERVER_CRT)) == (
            SERVER_CERT_DER
        )

    def test_successful_replace_returns_none_and_swaps(self, smtps_rot):
        controller, port, ctx1, ctx2 = smtps_rot
        result = controller.replace_tls_context(ctx2)
        assert result is None
        assert controller._tls_holder.current() is ctx2
        assert controller._tls_holder.version == 1
        assert controller.ssl_context is ctx2
        assert tls_cert_presented(port, make_client_context(ALT_CRT)) == (
            ALT_CERT_DER
        )


# endregion


# region #### SMTPS usage #############################################################


class TestSMTPSRotation:
    def test_new_connections_pick_up_new_certificate(self, smtps_rot):
        controller, port, ctx1, ctx2 = smtps_rot

        # Generation 1: the bundled server cert is trusted.
        client = SMTP_SSL("127.0.0.1", port, context=make_client_context(SERVER_CRT),
                          timeout=10)
        try:
            code, _ = client.ehlo("example.com")
            assert code == 250
            assert client.sock.getpeercert(binary_form=True) == SERVER_CERT_DER
        finally:
            client.quit()
            client.close()

        assert controller.replace_tls_context(ctx2) is None

        # Generation 2: the alternate cert is now served and trusted.
        client = SMTP_SSL("127.0.0.1", port, context=make_client_context(ALT_CRT),
                          timeout=10)
        try:
            code, _ = client.ehlo("example.com")
            assert code == 250
            assert client.sock.getpeercert(binary_form=True) == ALT_CERT_DER
        finally:
            client.quit()
            client.close()

        # A client trusting only the old CA/cert can no longer handshake.
        with pytest.raises(ssl.SSLCertVerificationError):
            SMTP_SSL(
                "127.0.0.1", port, context=make_client_context(SERVER_CRT),
                timeout=10,
            )

    def test_established_session_continues_with_state_preserved(self, smtps_rot):
        controller, port, ctx1, ctx2 = smtps_rot
        handler = controller.handler
        assert isinstance(handler, ReceivingHandler)

        client = SMTP_SSL("127.0.0.1", port, context=make_client_context(SERVER_CRT),
                          timeout=10)
        try:
            client.ehlo("example.com")
            send_test_message(client, marker="before-rotation")
            assert len(handler.box) == 1

            # Rotate while the session is idle; the live TLS connection must
            # keep its pinned generation and its SMTP session state.
            controller.replace_tls_context(ctx2)
            assert client.sock.getpeercert(binary_form=True) == SERVER_CERT_DER
            code, _ = client.noop()
            assert code == 250

            send_test_message(client, marker="after-rotation-on-same-session")
            assert len(handler.box) == 2
            assert handler.box[0].mail_from == "sender@example.com"
            assert handler.box[1].mail_from == "sender@example.com"
        finally:
            client.quit()
            client.close()

    def test_slow_client_without_clienthello_does_not_block_rotation(
        self, smtps_rot
    ):
        controller, port, ctx1, ctx2 = smtps_rot

        slow = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            finished = threading.Event()

            def rotate() -> None:
                controller.replace_tls_context(ctx2)
                finished.set()

            worker = threading.Thread(target=rotate)
            worker.start()
            assert finished.wait(5.0), "replace_tls_context blocked by idle client"
            worker.join(5.0)
            assert not worker.is_alive()

            # An SMTPS server sends no SMTP greeting before the handshake.
            slow.settimeout(0.3)
            with suppress(socket.timeout):
                data = slow.recv(64)
                assert data == b""

            # Completing the delayed handshake is allowed to use either
            # generation that was effective during the overlap window.
            tls = make_client_context(verify=False).wrap_socket(
                slow, server_hostname="aes"
            )
            try:
                cert = tls.getpeercert(binary_form=True)
                assert cert in (SERVER_CERT_DER, ALT_CERT_DER)
                # The greeting arrives only after the handshake succeeded.
                tls.settimeout(5.0)
                line = tls.recv(256)
                assert line.startswith(b"220 ")
            finally:
                tls.close()
        finally:
            with suppress(OSError):
                slow.close()

        # The listener keeps serving new connections after the episode.
        assert tls_cert_presented(port, make_client_context(ALT_CRT)) == (
            ALT_CERT_DER
        )

    def test_listener_keeps_accepting_during_replacement_storm(self, smtps_rot):
        controller, port, ctx1, ctx2 = smtps_rot
        stop = threading.Event()
        errors = []

        def storm() -> None:
            try:
                i = 0
                while not stop.is_set():
                    controller.replace_tls_context(ctx1 if i % 2 == 0 else ctx2)
                    i += 1
            except Exception as exc:  # pragma: no cover - recorded below
                errors.append(exc)

        storm_thread = threading.Thread(target=storm)
        storm_thread.start()
        try:
            insecure = make_client_context(verify=False)
            for _ in range(8):
                client = SMTP_SSL(
                    "127.0.0.1", port, context=insecure, timeout=10
                )
                try:
                    code, _ = client.noop()
                    assert code == 250
                    cert = client.sock.getpeercert(binary_form=True)
                    assert cert in (SERVER_CERT_DER, ALT_CERT_DER)
                finally:
                    client.quit()
                    client.close()
        finally:
            stop.set()
            storm_thread.join(5.0)
        assert errors == []


# endregion


# region #### STARTTLS usage ############################################################


class TestSTARTTLSRotation:
    def test_rotate_before_starttls_on_long_plaintext_connection(
        self, starttls_rot
    ):
        controller, port, ctx1, ctx2 = starttls_rot

        client = SMTP("127.0.0.1", port, timeout=10)
        try:
            code, _ = client.ehlo("example.com")
            assert code == 250
            assert "starttls" in client.esmtp_features

            # The plaintext connection has been open since before the swap;
            # the STARTTLS epoch is the command, so gen2 must be used.
            controller.replace_tls_context(ctx2)
            client.starttls(context=make_client_context(ALT_CRT))
            assert client.sock.getpeercert(binary_form=True) == ALT_CERT_DER

            # A successful STARTTLS resets the SMTP session; re-EHLO.
            code, _ = client.ehlo("example.com")
            assert code == 250
            send_test_message(client, marker="starttls-after-rotate")
        finally:
            client.quit()
            client.close()

        handler = controller.handler
        assert isinstance(handler, ReceivingHandler)
        assert len(handler.box) == 1
        assert b"starttls-after-rotate" in handler.box[0].content

    def test_existing_starttls_session_survives_rotation(self, starttls_rot):
        controller, port, ctx1, ctx2 = starttls_rot
        handler = controller.handler
        assert isinstance(handler, ReceivingHandler)

        client = SMTP("127.0.0.1", port, timeout=10)
        try:
            client.ehlo("example.com")
            client.starttls(context=make_client_context(SERVER_CRT))
            client.ehlo("example.com")
            send_test_message(client, marker="starttls-old-session-1")
            assert len(handler.box) == 1

            controller.replace_tls_context(ctx2)
            # The already-handshaked connection keeps gen1 and its state.
            assert client.sock.getpeercert(binary_form=True) == SERVER_CERT_DER
            code, _ = client.noop()
            assert code == 250
            send_test_message(client, marker="starttls-old-session-2")
            assert len(handler.box) == 2
        finally:
            client.quit()
            client.close()

        # A brand-new STARTTLS handshake now negotiates gen2.
        fresh = SMTP("127.0.0.1", port, timeout=10)
        try:
            fresh.ehlo("example.com")
            fresh.starttls(context=make_client_context(ALT_CRT))
            assert fresh.sock.getpeercert(binary_form=True) == ALT_CERT_DER
        finally:
            fresh.quit()
            fresh.close()

    def test_starttls_overlap_window_uses_one_consistent_generation(
        self, starttls_rot
    ):
        controller, port, ctx1, ctx2 = starttls_rot
        raw = socket.create_connection(("127.0.0.1", port), timeout=5)
        buffer = bytearray()
        tls_sock = None
        try:
            # Consume the initial 220 greeting.
            greeting, buffer = read_smtp_response(raw, buffer)
            assert greeting.startswith(b"220 ")

            # Plaintext EHLO, then issue STARTTLS and wait for its 220.
            raw.sendall(b"EHLO example.com\r\n")
            ehlo_final, buffer = read_smtp_response(raw, buffer)
            assert ehlo_final.startswith(b"250 ")

            raw.sendall(b"STARTTLS\r\n")
            ready, buffer = read_smtp_response(raw, buffer)
            assert ready == b"220 Ready to start TLS"

            # Swap while the STARTTLS handshake window is open (the client
            # has not sent its ClientHello yet).  Either generation that is
            # active during the overlap is acceptable.
            controller.replace_tls_context(ctx2)

            tls_sock = make_client_context(verify=False).wrap_socket(
                raw, server_hostname="aes"
            )
            cert = tls_sock.getpeercert(binary_form=True)
            assert cert in (SERVER_CERT_DER, ALT_CERT_DER)
            # All handshake material comes from the single chosen context:
            # the negotiated protocol must be a TLS server protocol.
            assert tls_sock.version() in {
                "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"
            }
            tls_sock.sendall(b"EHLO example.com\r\n")
            tls_sock.settimeout(5.0)
            reply = tls_sock.recv(256)
            assert reply.startswith(b"250")
            tls_sock.sendall(b"QUIT\r\n")
        finally:
            if tls_sock is not None:
                with suppress(OSError):
                    tls_sock.close()
            else:
                with suppress(OSError):
                    raw.close()

    def test_require_starttls_and_restriction_still_work_after_rotation(self):
        ctx1 = make_server_context()
        ctx2 = make_server_context(ALT_CRT, ALT_KEY)
        controller, port = build_controller(
            tls_context=ctx1, rotate_tls=True, require_starttls=True
        )
        try:
            client = SMTP("127.0.0.1", port, timeout=10)
            try:
                code, _ = client.ehlo("example.com")
                assert code == 250
                assert "starttls" in client.esmtp_features
                code, _ = client.mail("sender@example.com")
                assert code == 530  # Must issue STARTTLS first.

                controller.replace_tls_context(ctx2)
                client.starttls(context=make_client_context(ALT_CRT))
                client.ehlo("example.com")
                code, _ = client.mail("sender@example.com")
                assert code == 250
            finally:
                client.quit()
                client.close()
        finally:
            stop_controller(controller)


# endregion


# region #### Concurrency & in-flight delivery ########################################


class TestConcurrencyAndDelivery:
    def test_concurrent_replacements_are_serialized(self, smtps_rot):
        controller, port, ctx1, ctx2 = smtps_rot

        def replace_many(seed: int) -> None:
            for i in range(25):
                context = ctx1 if (seed + i) % 2 == 0 else ctx2
                assert controller.replace_tls_context(context) is None

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(replace_many, range(8)))

        # The holder always references one fully installed context.
        assert controller._tls_holder.current() in (ctx1, ctx2)
        # Settle on gen1 and confirm service is fully functional.
        assert controller.replace_tls_context(ctx1) is None
        assert tls_cert_presented(port, make_client_context(SERVER_CRT)) == (
            SERVER_CERT_DER
        )

    def test_concurrent_valid_and_invalid_replacements_preserve_service(
        self, smtps_rot
    ):
        controller, port, ctx1, ctx2 = smtps_rot
        errors = []
        barrier = threading.Barrier(8)

        def worker(index: int) -> None:
            barrier.wait()
            try:
                for i in range(20):
                    if (index + i) % 3 == 0:
                        try:
                            controller.replace_tls_context(object())
                        except ValueError:
                            pass
                        else:  # pragma: no cover
                            errors.append("invalid context accepted")
                    else:
                        controller.replace_tls_context(
                            ctx1 if i % 2 == 0 else ctx2
                        )
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10.0)
            assert not thread.is_alive()
        assert errors == []
        assert controller._tls_holder.current() in (ctx1, ctx2)
        # Service still accepts and handshakes.
        cert = tls_cert_presented(port, make_client_context(verify=False))
        assert cert in (SERVER_CERT_DER, ALT_CERT_DER)

    def test_holder_never_exposes_torn_generation(self):
        holder = _TLSContextHolder("gen0")
        observed = []
        stop = threading.Event()

        def reader() -> None:
            while not stop.is_set():
                observed.append(holder.current())

        readers = [threading.Thread(target=reader) for _ in range(4)]
        for thread in readers:
            thread.start()
        for i in range(200):
            holder.replace(f"gen{i + 1}")
        stop.set()
        for thread in readers:
            thread.join(5.0)
        assert holder.version == 200
        # Every observed reference is one of the installed generations.
        assert all(
            isinstance(value, str) and value.startswith("gen")
            for value in observed
        )

    @pytest.mark.parametrize("mode", ["smtps", "starttls"])
    def test_large_message_completes_while_rotating(self, mode):
        ctx1 = make_server_context()
        ctx2 = make_server_context(ALT_CRT, ALT_KEY)
        handler = ReceivingHandler()
        if mode == "smtps":
            controller, port = build_controller(
                handler, ssl_context=ctx1, rotate_tls=True
            )
        else:
            controller, port = build_controller(
                handler, tls_context=ctx1, rotate_tls=True, decode_data=False
            )
        try:
            if mode == "smtps":
                client = SMTP_SSL(
                    "127.0.0.1", port, context=make_client_context(SERVER_CRT),
                    timeout=30,
                )
                client.ehlo("example.com")
            else:
                client = SMTP("127.0.0.1", port, timeout=30)
                client.ehlo("example.com")
                client.starttls(context=make_client_context(SERVER_CRT))
                client.ehlo("example.com")

            # Real SMTP DATA is CRLF-framed and each line is bounded by
            # SMTP.line_length_limit; build a ~2 MiB message from 900-byte
            # lines so the transfer genuinely overlaps the rotations.
            line_payload = b"Z" * 900 + b"\r\n"
            repetitions = (2 * 1024 * 1024) // len(line_payload) + 1
            body = line_payload * repetitions
            message = (
                b"From: sender@example.com\r\n"
                b"To: rcpt@example.com\r\n"
                b"Subject: big rotation message\r\n\r\n" + body
            )
            send_error = []

            def send_big() -> None:
                try:
                    client.sendmail(
                        "sender@example.com", ["rcpt@example.com"], message
                    )
                except Exception as exc:  # pragma: no cover - asserted below
                    send_error.append(exc)

            sender = threading.Thread(target=send_big)
            sender.start()
            # Rotate repeatedly while the large transfer is in flight.
            time.sleep(0.05)
            controller.replace_tls_context(ctx2)
            time.sleep(0.05)
            controller.replace_tls_context(ctx1)
            sender.join(30.0)
            assert not sender.is_alive()
            assert send_error == []
            client.quit()
            client.close()

            assert len(handler.box) == 1
            content = handler.box[0].content
            assert isinstance(content, bytes)
            assert len(content) >= len(body)
        finally:
            stop_controller(controller)


# endregion
