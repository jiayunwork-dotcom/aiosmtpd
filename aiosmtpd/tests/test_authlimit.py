# Copyright 2014-2021 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

"""Tests for the optional per-source-IP AUTH rate limiting of TCP controllers."""

import asyncio
import socket
import threading
import time
from base64 import b64encode
from contextlib import contextmanager, suppress
from ipaddress import IPv4Address
from smtplib import SMTP as SMTPClient
from typing import Generator, List, Tuple

import pytest

from aiosmtpd.controller import Controller, UnthreadedController
from aiosmtpd.handlers import Sink
from aiosmtpd.proxy_protocol import V2_SIGNATURE
from aiosmtpd.smtp import AuthRateLimiter, AuthLease
from aiosmtpd.smtp import AuthResult
from aiosmtpd.smtp import SMTP as Server
from aiosmtpd.testing.helpers import catchup_delay
from aiosmtpd.testing.statuscodes import SMTP_STATUS_CODES as S

from .conftest import Global

BAD_CRED = b64encode(b"\0badlogin\0badpasswd").decode()
GOOD_CRED = b64encode(b"\0goodlogin\0goodpasswd").decode()

PROXY_V1 = "PROXY TCP4 {src} 10.0.0.2 {sport} 8025\r\n"


# region #### Test Helpers ############################################################


def bad_auth(mechanism, login, password) -> bool:
    return False


def good_or_bad_auth(mechanism, login, password) -> bool:
    return login == b"goodlogin"


def auth_plain_bad(client: SMTPClient) -> Tuple[int, bytes]:
    """Performs an AUTH PLAIN attempt with invalid credentials"""
    return client.docmd("AUTH PLAIN " + BAD_CRED)


def auth_plain_good(client: SMTPClient) -> Tuple[int, bytes]:
    """Performs an AUTH PLAIN attempt with valid credentials"""
    return client.docmd("AUTH PLAIN " + GOOD_CRED)


@contextmanager
def smtp_client() -> Generator[SMTPClient, None, None]:
    """
    Connects to Global.SrvAddr, performs EHLO, and closes (without QUIT) at
    the end. Closing without QUIT is intentional: some tests leave stray
    replies in the read buffer, which would make QUIT return non-221.
    """
    client = SMTPClient(*Global.SrvAddr)
    try:
        code, _ = client.ehlo("example.com")
        assert code == 250
        yield client
    finally:
        client.close()


def proxy_v2_handshake(src_ip: str, src_port: int) -> bytes:
    """Builds a PROXYv2 handshake (INET/STREAM) with the given source"""
    payload = (
        IPv4Address(src_ip).packed
        + IPv4Address("10.0.0.2").packed
        + src_port.to_bytes(2, "big")
        + (8025).to_bytes(2, "big")
    )
    return (
        V2_SIGNATURE
        + b"\x21"  # version 2, command PROXY
        + b"\x11"  # family INET, protocol STREAM
        + len(payload).to_bytes(2, "big")
        + payload
    )


# endregion


# region #### Special-Purpose Handlers ################################################


class CountingMechHandler:
    """Counts how often its (overriding) PLAIN mechanism is invoked"""

    def __init__(self):
        self.auth_calls = 0

    async def auth_PLAIN(self, server, args):
        self.auth_calls += 1
        return False  # -> 535


class CountingAuthHookHandler:
    """Counts how often the handle_AUTH hook is invoked; always fails"""

    def __init__(self):
        self.hook_calls = 0

    async def handle_AUTH(self, server, session, envelope, args):
        self.hook_calls += 1
        return "535 5.7.8 Authentication credentials invalid"


class BlockingAuthHandler:
    """
    Provides a BLOCKED mechanism that parks the AUTH attempt (holding its
    rate-limit slot) until released by the test.
    """

    def __init__(self):
        self.entered = threading.Event()
        self.release = threading.Event()
        self.calls = 0

    async def auth_BLOCKED(self, server, args):
        self.calls += 1
        self.entered.set()
        while not self.release.is_set():
            await asyncio.sleep(0.02)
        return False  # -> 535


class SelfPush535Handler:
    """Its mechanism pushes the final 535 reply itself"""

    def __init__(self):
        self.calls = 0

    async def auth_SELFPUSH(self, server, args):
        self.calls += 1
        await server.push("535 5.7.8 Authentication credentials invalid")
        return None  # handled; smtp_AUTH sends nothing more


class DoublePush535Handler:
    """Its mechanism pushes two 535 replies within a single attempt"""

    def __init__(self):
        self.calls = 0

    async def auth_DOUBLEPUSH(self, server, args):
        self.calls += 1
        await server.push("535 5.7.8 Authentication credentials invalid")
        await server.push("535 5.7.8 Authentication credentials invalid")
        return None


class ExplodingAuthHandler:
    """Its mechanism raises before any reply is sent"""

    async def auth_BOOM(self, server, args):
        raise RuntimeError("auth mechanism exploded")


class LatePushHandler:
    """
    Its mechanism ends the attempt with a non-535 final reply, but schedules
    a stray 535 push *after* the attempt has ended.
    """

    def __init__(self):
        self.calls = 0

    async def auth_LATEPUSH(self, server, args):
        self.calls += 1

        async def stray_push():
            await asyncio.sleep(0.3)
            with suppress(Exception):
                await server.push("535 5.7.8 Too late to matter")

        server.loop.create_task(stray_push())
        return AuthResult(
            success=False, handled=False, message="501 5.5.2 Mechanism gave up"
        )


class ProxyAcceptHandler:
    """Accepts every PROXY handshake; records the proxy data"""

    def __init__(self):
        self.proxy_datas: List = []

    async def handle_PROXY(self, server, session, envelope, proxy_data):
        self.proxy_datas.append(proxy_data)
        return True


# endregion


# region #### Fixtures ################################################################


@pytest.fixture
def start_ratelimit_controller(get_controller):
    """
    Returns a function that starts a Controller with
    ``auth_rate_limit=(n, w)`` and always-failing AUTH (overridable);
    all started controllers are stopped at the end of the test.
    """
    controllers = []

    def starter(handler, n=2, w=60, **kwargs) -> Controller:
        kwargs.setdefault("auth_require_tls", False)
        kwargs.setdefault("auth_callback", bad_auth)
        kwargs["auth_rate_limit"] = (n, w)
        controller = get_controller(handler, **kwargs)
        controller.start()
        Global.set_addr_from(controller)
        controllers.append(controller)
        return controller

    yield starter

    for controller in controllers:
        with suppress(AssertionError):
            controller.stop()


# endregion


class FakeClock:
    def __init__(self, start: float = 1000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float):
        self.now += seconds


class TestAuthRateLimiterUnit:
    """Unit tests for the limiter itself, using a fake clock"""

    @pytest.mark.parametrize(
        "args",
        [(0, 60), (-1, 60), (1.5, 60), (2, 0), (2, -1), (2, 0.5)],
        ids=[
            "n_zero", "n_negative", "n_float",
            "w_zero", "w_negative", "w_float",
        ],
    )
    def test_invalid_constructor_args(self, args):
        with pytest.raises(ValueError, match="positive integer"):
            AuthRateLimiter(*args)

    def test_acquire_up_to_max(self):
        limiter = AuthRateLimiter(2, 60)
        lease1 = limiter.acquire("1.2.3.4")
        lease2 = limiter.acquire("1.2.3.4")
        assert isinstance(lease1, AuthLease)
        assert isinstance(lease2, AuthLease)
        assert limiter.acquire("1.2.3.4") is None
        # A different source has its own slots
        assert limiter.acquire("5.6.7.8") is not None

    def test_clean_finish_releases(self):
        limiter = AuthRateLimiter(1, 60)
        lease = limiter.acquire("k")
        assert lease is not None
        lease.finish()
        assert lease.finished
        assert limiter.occupied("k") == 0
        assert limiter.acquire("k") is not None

    def test_failure_window_boundary(self):
        """The slot is usable again at *exactly* window seconds"""
        clock = FakeClock()
        limiter = AuthRateLimiter(1, 10, clock=clock)
        lease = limiter.acquire("k")
        assert lease is not None
        lease.note_reply(b"535 5.7.8 Authentication credentials invalid")
        lease.finish()
        assert limiter.acquire("k") is None
        clock.advance(9.9)
        assert limiter.acquire("k") is None
        # Exactly 10 seconds after the 535 was recorded
        clock.advance(0.1)
        assert limiter.acquire("k") is not None

    def test_failure_clock_starts_at_reply(self):
        """The window starts when the 535 is sent, not when the attempt ends"""
        clock = FakeClock()
        limiter = AuthRateLimiter(1, 10, clock=clock)
        lease = limiter.acquire("k")
        assert lease is not None
        clock.advance(2.0)
        lease.note_reply(b"535 5.7.8 Authentication credentials invalid")
        # The attempt lingers for 3 more seconds before ending
        clock.advance(3.0)
        lease.finish()
        # 10 s after the *reply* (not after finish()), the slot is free
        clock.advance(7.0)
        assert limiter.acquire("k") is not None

    def test_non535_final_reply_releases(self):
        limiter = AuthRateLimiter(1, 10)
        lease = limiter.acquire("k")
        assert lease is not None
        lease.note_reply(b"535 5.7.8 Authentication credentials invalid")
        # ... but the attempt's final reply is something else
        lease.note_reply(b"501 5.7.0 Auth aborted")
        lease.finish()
        assert limiter.occupied("k") == 0

    def test_one_lease_one_failure(self):
        limiter = AuthRateLimiter(3, 60)
        lease = limiter.acquire("k")
        assert lease is not None
        lease.note_reply(b"535 first")
        lease.note_reply(b"535 second")
        lease.finish()
        assert limiter.occupied("k") == 1

    def test_finished_lease_is_inert(self):
        limiter = AuthRateLimiter(1, 60)
        lease = limiter.acquire("k")
        assert lease is not None
        lease.finish()
        # Late replies and repeated finishes must not deduct quota again
        lease.note_reply(b"535 too late")
        lease.finish()
        assert limiter.occupied("k") == 0

    def test_in_progress_and_failures_sum(self):
        limiter = AuthRateLimiter(2, 60)
        lease1 = limiter.acquire("k")
        assert lease1 is not None
        lease1.note_reply(b"535 5.7.8 Authentication credentials invalid")
        lease1.finish()
        lease2 = limiter.acquire("k")
        assert lease2 is not None
        # 1 unexpired failure + 1 in-progress attempt = 2 = max
        assert limiter.acquire("k") is None

    def test_in_progress_counted_individually(self):
        limiter = AuthRateLimiter(2, 60)
        lease1 = limiter.acquire("k")
        lease2 = limiter.acquire("k")
        assert lease1 is not None
        assert lease2 is not None
        assert limiter.acquire("k") is None
        # Finishing one of two in-progress attempts frees exactly one slot
        lease1.finish()
        assert limiter.occupied("k") == 1
        lease3 = limiter.acquire("k")
        assert lease3 is not None
        assert limiter.acquire("k") is None

    def test_rate_limit_source_from_peer(self):
        """Direct connections use the peer IP; non-INET peers have no key"""
        source = Server._rate_limit_source
        assert source(("1.2.3.4", 2525)) == "1.2.3.4"
        assert source(("::1", 2525, 0, 0)) == "::1"
        assert source(None) is None
        assert source("/run/aiosmtpd.sock") is None


class TestConfigValidation:
    @pytest.mark.parametrize(
        "value",
        [
            (0, 60), (2, 0), (-1, 60), (2, -1), (1.5, 60), (2, 0.5),
            ("2", 60), (2, "60"), (2,), (2, 60, 3), "x", 5,
        ],
        ids=[
            "n_zero", "w_zero", "n_negative", "w_negative",
            "n_float", "w_float", "n_str", "w_str",
            "too_short", "too_long", "string", "int",
        ],
    )
    def test_invalid(self, value):
        with pytest.raises(ValueError, match="auth_rate_limit"):
            Controller(Sink(), auth_rate_limit=value)

    def test_valid(self):
        controller = Controller(Sink(), auth_rate_limit=(2, 60))
        assert controller._auth_rate_limit == (2, 60)
        # The limiter itself is only created when listening starts
        assert controller._auth_limiter is None

    def test_disabled_by_default(self):
        controller = Controller(Sink())
        assert controller._auth_rate_limit is None
        assert controller._auth_limiter is None


class TestEnforcement:
    def test_no_limit_when_not_configured(self, get_controller):
        """Without auth_rate_limit, AUTH behavior is unchanged"""
        controller = get_controller(
            Sink(), auth_require_tls=False, auth_callback=bad_auth
        )
        controller.start()
        Global.set_addr_from(controller)
        try:
            with smtp_client() as client:
                for _ in range(0, 4):
                    assert auth_plain_bad(client) == S.S535_AUTH_INVALID
        finally:
            controller.stop()

    def test_failures_exhaust_quota(self, start_ratelimit_controller):
        start_ratelimit_controller(Sink(), n=2, w=60)
        with smtp_client() as c1, smtp_client() as c2, smtp_client() as c3:
            assert auth_plain_bad(c1) == S.S535_AUTH_INVALID
            assert auth_plain_bad(c2) == S.S535_AUTH_INVALID
            # Both slots are now held by unexpired failures
            assert auth_plain_bad(c3) == S.S454_TOO_MANY_AUTH
            # The original pre-checks still run *before* the limiter:
            # an unknown mechanism gets 504 even with the quota exhausted
            assert c3.docmd("AUTH NOSUCHMECH") == S.S504_AUTH_UNRECOG

    def test_mechanism_not_run_when_limited(self, start_ratelimit_controller):
        handler = CountingMechHandler()
        start_ratelimit_controller(handler, n=1, w=60)
        with smtp_client() as c1, smtp_client() as c2:
            assert auth_plain_bad(c1) == S.S535_AUTH_INVALID
            assert handler.auth_calls == 1
            assert auth_plain_bad(c2) == S.S454_TOO_MANY_AUTH
            # The mechanism was NOT invoked for the rejected attempt
            assert handler.auth_calls == 1

    def test_auth_hook_not_run_when_limited(self, start_ratelimit_controller):
        handler = CountingAuthHookHandler()
        start_ratelimit_controller(handler, n=1, w=60)
        with smtp_client() as c1, smtp_client() as c2:
            assert auth_plain_bad(c1) == S.S535_AUTH_INVALID
            assert handler.hook_calls == 1
            assert auth_plain_bad(c2) == S.S454_TOO_MANY_AUTH
            # The handle_AUTH hook was NOT invoked for the rejected attempt
            assert handler.hook_calls == 1

    def test_window_expiry(self, start_ratelimit_controller):
        start_ratelimit_controller(Sink(), n=1, w=1)
        with smtp_client() as client:
            assert auth_plain_bad(client) == S.S535_AUTH_INVALID
            assert auth_plain_bad(client) == S.S454_TOO_MANY_AUTH
            time.sleep(1.1)
            # The window has elapsed: the slot is usable again
            assert auth_plain_bad(client) == S.S535_AUTH_INVALID

    def test_success_releases_but_keeps_failures(
        self, start_ratelimit_controller
    ):
        start_ratelimit_controller(
            Sink(), n=2, w=60, auth_callback=good_or_bad_auth
        )
        with (
            smtp_client() as c1, smtp_client() as c2,
            smtp_client() as c3, smtp_client() as c4
        ):
            assert auth_plain_bad(c1) == S.S535_AUTH_INVALID
            # Success releases its slot immediately ...
            assert auth_plain_good(c2) == S.S235_AUTH_SUCCESS
            # ... (re-authenticating on that session is a pre-check matter)
            assert auth_plain_good(c2) == S.S503_ALREADY_AUTH
            # ... so this attempt still gets through and fails ...
            assert auth_plain_bad(c3) == S.S535_AUTH_INVALID
            # ... and now two failures are held: the earlier success did NOT
            # clear the first failure.
            assert auth_plain_bad(c4) == S.S454_TOO_MANY_AUTH

    def test_other_final_reply_releases(self, start_ratelimit_controller):
        """An AUTH aborted with '*' (final reply 501) frees the slot"""
        start_ratelimit_controller(Sink(), n=1, w=60)
        with smtp_client() as client:
            assert client.docmd("AUTH LOGIN") == S.S334_AUTH_USERNAME
            assert client.docmd("*") == S.S501_AUTH_ABORTED
            # The slot was released; a new attempt starts normally
            assert client.docmd("AUTH LOGIN") == S.S334_AUTH_USERNAME
            assert client.docmd(b64encode(b"bad").decode()) == (
                S.S334_AUTH_PASSWORD)
            assert client.docmd(b64encode(b"bad").decode()) == (
                S.S535_AUTH_INVALID)
            # Now the failure holds the only slot
            assert client.docmd("AUTH LOGIN") == S.S454_TOO_MANY_AUTH

    def test_concurrent_attempt_occupies_slot(
        self, start_ratelimit_controller
    ):
        handler = BlockingAuthHandler()
        start_ratelimit_controller(handler, n=1, w=60)
        with smtp_client() as c1, smtp_client() as c2:
            outcome = {}

            def slow_attempt():
                outcome["resp"] = c1.docmd("AUTH BLOCKED")

            worker = threading.Thread(target=slow_attempt)
            worker.start()
            try:
                # Wait until the server is inside the BLOCKED mechanism
                assert handler.entered.wait(5.0)
                # The in-progress attempt holds the only slot
                assert c2.docmd("AUTH BLOCKED") == S.S454_TOO_MANY_AUTH
                assert handler.calls == 1
            finally:
                handler.release.set()
                worker.join(5.0)
            assert outcome["resp"] == S.S535_AUTH_INVALID
            # The finished attempt now holds the slot as a failure
            assert auth_plain_bad(c2) == S.S454_TOO_MANY_AUTH

    def test_in_progress_plus_failure_exhausts(
        self, start_ratelimit_controller
    ):
        """In-progress attempts and unexpired failures share the N slots"""
        handler = BlockingAuthHandler()
        start_ratelimit_controller(handler, n=2, w=60)
        with smtp_client() as c1, smtp_client() as c2, smtp_client() as c3:
            # One failure held ...
            assert auth_plain_bad(c1) == S.S535_AUTH_INVALID
            outcome = {}

            def slow_attempt():
                outcome["resp"] = c2.docmd("AUTH BLOCKED")

            worker = threading.Thread(target=slow_attempt)
            worker.start()
            try:
                assert handler.entered.wait(5.0)
                # ... plus one attempt in progress = 2 slots taken
                assert auth_plain_bad(c3) == S.S454_TOO_MANY_AUTH
            finally:
                handler.release.set()
                worker.join(5.0)
            assert outcome["resp"] == S.S535_AUTH_INVALID

    def test_disconnect_mid_attempt_releases(
        self, start_ratelimit_controller
    ):
        handler = BlockingAuthHandler()
        start_ratelimit_controller(handler, n=1, w=60)
        c1 = SMTPClient(*Global.SrvAddr)
        try:
            c1.ehlo("example.com")
            outcome = {}

            def attempt():
                try:
                    outcome["resp"] = c1.docmd("AUTH BLOCKED")
                except Exception as err:  # noqa: PIE786
                    outcome["error"] = err

            worker = threading.Thread(target=attempt)
            worker.start()
            assert handler.entered.wait(5.0)
            # The client vanishes in the middle of the AUTH attempt. (A bare
            # close() would deadlock against the worker thread's blocked
            # readline(); shutdown() sends FIN and wakes it up with EOF.)
            assert c1.sock is not None
            c1.sock.shutdown(socket.SHUT_RDWR)
            worker.join(5.0)
            assert not worker.is_alive()
            catchup_delay(0.3)
        finally:
            c1.close()
        # The interrupted attempt returned its slot
        with smtp_client() as c2:
            assert auth_plain_bad(c2) == S.S535_AUTH_INVALID

    def test_exception_mid_attempt_releases(self, start_ratelimit_controller):
        start_ratelimit_controller(ExplodingAuthHandler(), n=1, w=60)
        with smtp_client() as client:
            code, _ = client.docmd("AUTH BOOM")
            assert code == 500
            # The crashed attempt returned its slot
            assert auth_plain_bad(client) == S.S535_AUTH_INVALID

    def test_timeout_mid_attempt_releases(self, get_controller):
        controller = get_controller(
            Sink(),
            auth_require_tls=False,
            auth_callback=bad_auth,
            auth_rate_limit=(1, 60),
            timeout=1,
        )
        controller.start()
        Global.set_addr_from(controller)
        try:
            c1 = SMTPClient(*Global.SrvAddr)
            try:
                c1.ehlo("example.com")
                assert c1.docmd("AUTH LOGIN") == S.S334_AUTH_USERNAME
                # Stay silent; the server times the connection out
                time.sleep(1.5)
            finally:
                c1.close()
            with smtp_client() as c2:
                # The timed-out attempt returned its slot
                assert c2.docmd("AUTH LOGIN") == S.S334_AUTH_USERNAME
        finally:
            controller.stop()

    def test_self_pushed_535_counts(self, start_ratelimit_controller):
        """A final 535 pushed by the handler itself follows the same rule"""
        handler = SelfPush535Handler()
        start_ratelimit_controller(handler, n=1, w=60)
        with smtp_client() as c1, smtp_client() as c2:
            assert c1.docmd("AUTH SELFPUSH") == S.S535_AUTH_INVALID
            assert handler.calls == 1
            assert c2.docmd("AUTH SELFPUSH") == S.S454_TOO_MANY_AUTH
            assert handler.calls == 1

    def test_one_attempt_records_one_failure(self, start_ratelimit_controller):
        handler = DoublePush535Handler()
        start_ratelimit_controller(handler, n=2, w=60)
        with smtp_client() as c1, smtp_client() as c2, smtp_client() as c3:
            assert c1.docmd("AUTH DOUBLEPUSH") == S.S535_AUTH_INVALID
            # The mechanism pushed a second 535; read it off so it does not
            # confuse the reply of the next command
            assert c1.file is not None
            stray = c1.file.readline()
            assert stray.startswith(b"535")
            # Only ONE failure may have been recorded for that attempt,
            # so one slot is still free:
            assert auth_plain_bad(c2) == S.S535_AUTH_INVALID
            # Now both slots are held by failures:
            assert auth_plain_bad(c3) == S.S454_TOO_MANY_AUTH

    def test_late_result_after_finish_ignored(self, start_ratelimit_controller):
        handler = LatePushHandler()
        start_ratelimit_controller(handler, n=1, w=60)
        with smtp_client() as c1:
            resp = c1.docmd("AUTH LATEPUSH")
            assert resp == (501, b"5.5.2 Mechanism gave up")
            # The attempt has ended (final reply 501, slot released). The
            # mechanism's stray 535 push happens 0.3 s later, after the
            # attempt is over.
            time.sleep(0.6)
        # The late 535 must not have consumed the slot:
        with smtp_client() as c2:
            assert auth_plain_bad(c2) == S.S535_AUTH_INVALID

    def test_restart_resets_quota(self, temp_event_loop):
        """
        A restarted listener starts from zero. (The threaded Controller cannot
        be restarted after stop() -- its loop is closed on stop -- so this
        uses the UnthreadedController, whose loop is managed by the caller.)
        """
        loop = temp_event_loop
        controller = UnthreadedController(
            Sink(),
            loop=loop,
            auth_require_tls=False,
            auth_callback=bad_auth,
            auth_rate_limit=(1, 60),
        )
        controller.begin()
        Global.set_addr_from(controller)
        runner = threading.Thread(target=loop.run_forever, daemon=True)
        runner.start()
        try:
            with smtp_client() as client:
                assert auth_plain_bad(client) == S.S535_AUTH_INVALID
                assert auth_plain_bad(client) == S.S454_TOO_MANY_AUTH
            catchup_delay(0.3)
            # Stop the loop so the listener can be ended and restarted
            loop.call_soon_threadsafe(loop.stop)
            runner.join(5.0)
            controller.end()
            # Restart the listener on the same (still open) loop
            controller.begin()
            runner = threading.Thread(target=loop.run_forever, daemon=True)
            runner.start()
            with smtp_client() as client:
                # The quota starts from zero: 535 again, not 454
                assert auth_plain_bad(client) == S.S535_AUTH_INVALID
            catchup_delay(0.3)
        finally:
            if loop.is_running():
                loop.call_soon_threadsafe(loop.stop)
                runner.join(5.0)
            if controller.server is not None:
                controller.end()

    def test_controllers_have_separate_quotas(self, get_controller):
        controller1 = get_controller(
            Sink(),
            port=8025,
            auth_require_tls=False,
            auth_callback=bad_auth,
            auth_rate_limit=(1, 60),
        )
        controller2 = get_controller(
            Sink(),
            port=8026,
            auth_require_tls=False,
            auth_callback=bad_auth,
            auth_rate_limit=(1, 60),
        )
        controller1.start()
        controller2.start()
        try:
            client1 = SMTPClient(controller1.hostname, controller1.port)
            client2 = SMTPClient(controller2.hostname, controller2.port)
            try:
                client1.ehlo("example.com")
                client2.ehlo("example.com")
                assert auth_plain_bad(client1) == S.S535_AUTH_INVALID
                # Same source IP, but a different controller: own quota
                assert auth_plain_bad(client2) == S.S535_AUTH_INVALID
                # ... while controller1's quota is now exhausted
                assert auth_plain_bad(client1) == S.S454_TOO_MANY_AUTH
            finally:
                client1.close()
                client2.close()
        finally:
            controller1.stop()
            controller2.stop()


class TestStartTLSKeepsSource:
    def test_starttls_does_not_change_source(
        self, get_controller, ssl_context_server
    ):
        controller = get_controller(
            Sink(),
            tls_context=ssl_context_server,
            auth_require_tls=True,
            auth_callback=bad_auth,
            auth_rate_limit=(1, 60),
        )
        controller.start()
        Global.set_addr_from(controller)
        try:
            with smtp_client() as c1:
                assert c1.starttls() == S.S220_READY_TLS
                code, _ = c1.ehlo("example.com")
                assert code == 250
                assert auth_plain_bad(c1) == S.S535_AUTH_INVALID
                # Neither RSET nor EHLO may change the chosen source
                assert c1.docmd("RSET") == S.S250_OK
                code, _ = c1.ehlo("example.com")
                assert code == 250
                assert auth_plain_bad(c1) == S.S454_TOO_MANY_AUTH
            with smtp_client() as c2:
                assert c2.starttls() == S.S220_READY_TLS
                code, _ = c2.ehlo("example.com")
                assert code == 250
                # The failure recorded above applies to this fresh
                # connection, too: the source survived the STARTTLS
                # session resets.
                assert auth_plain_bad(c2) == S.S454_TOO_MANY_AUTH
        finally:
            controller.stop()


class TestProxyProtocolSource:
    @staticmethod
    def _proxied_auth(handshake: bytes) -> Tuple[int, bytes]:
        """
        Connects, performs the PROXY handshake, does EHLO, and attempts
        one AUTH PLAIN with bad credentials.
        """
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.connect(Global.SrvAddr)
            sock.sendall(handshake)
            resp = sock.makefile("rb").readline()
            assert resp.startswith(b"220 ")
            client = SMTPClient()
            try:
                client.sock = sock
                code, _ = client.ehlo("example.org")
                assert code == 250
                return auth_plain_bad(client)
            finally:
                client.close()

    @pytest.fixture
    def proxy_controller(self, get_controller):
        handler = ProxyAcceptHandler()
        controller = get_controller(
            handler,
            proxy_protocol_timeout=0.3,
            auth_require_tls=False,
            auth_callback=bad_auth,
            auth_rate_limit=(1, 60),
        )
        controller.start()
        Global.set_addr_from(controller)
        yield handler
        controller.stop()

    def test_proxy_source_ip_used(self, proxy_controller):
        handler = proxy_controller
        # Fail once from 1.2.3.4 ...
        assert self._proxied_auth(
            PROXY_V1.format(src="1.2.3.4", sport=1111).encode("ascii")
        ) == S.S535_AUTH_INVALID
        # ... same IP, different source port: the port does NOT open a
        # separate quota
        assert self._proxied_auth(
            PROXY_V1.format(src="1.2.3.4", sport=2222).encode("ascii")
        ) == S.S454_TOO_MANY_AUTH
        # A different source IP has its own quota
        assert self._proxied_auth(
            PROXY_V1.format(src="5.6.7.8", sport=3333).encode("ascii")
        ) == S.S535_AUTH_INVALID
        assert len(handler.proxy_datas) == 3

    def test_proxy_v2_source_ip_used(self, proxy_controller):
        assert self._proxied_auth(
            proxy_v2_handshake("6.7.8.9", 4444)
        ) == S.S535_AUTH_INVALID
        assert self._proxied_auth(
            proxy_v2_handshake("6.7.8.9", 5555)
        ) == S.S454_TOO_MANY_AUTH

    def test_proxy_without_source_falls_back_to_peer(self, proxy_controller):
        # PROXY UNKNOWN carries no source IP, so the socket peer's IP
        # (127.0.0.1) is used as the source
        assert self._proxied_auth(b"PROXY UNKNOWN\r\n") == S.S535_AUTH_INVALID
        assert self._proxied_auth(b"PROXY UNKNOWN\r\n") == S.S454_TOO_MANY_AUTH
        # A handshake that *does* carry a source IP is a different bucket
        assert self._proxied_auth(
            PROXY_V1.format(src="9.9.9.9", sport=6666).encode("ascii")
        ) == S.S535_AUTH_INVALID
