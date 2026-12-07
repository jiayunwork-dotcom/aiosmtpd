# Copyright 2024 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

"""
Graceful controller shutdown tests.

These tests encode the shutdown contract of the two controller families
(threaded :class:`~aiosmtpd.controller.Controller` /
:class:`~aiosmtpd.controller.UnixSocketController` and unthreaded
:class:`~aiosmtpd.controller.UnthreadedController` /
:class:`~aiosmtpd.controller.UnixSocketUnthreadedController`):

* a listening round only owns its own SMTP sessions;
* once a stop request takes effect on the loop, no new sessions /
  ``handle_DATA`` calls start;
* an already-started ``handle_DATA`` runs to completion even though the
  client is disconnected promptly by the shutdown;
* sessions that already disconnected and are finishing cancellation cleanup
  are awaited and never cancelled twice;
* other session tasks are cancelled at most once and all tasks are waited
  for; one raising callback does not skip other sessions' cleanup;
* overlapping stop/end/finalize calls share one finalization and cancelling
  one awaiter does not abort it;
* threaded ``stop()`` returns only after thread + loop are gone, rejects
  being called from the listener thread with ``RuntimeError``, and
  ``stop(no_assert=True)`` after stop is a no-op;
* unthreaded controllers never stop a shared loop or touch other
  controllers' sessions; ``begin()`` after completed finalize works on the
  same loop while ``begin()`` during finalization raises ``RuntimeError``;
* custom ``factory()`` returning an SMTP subclass is covered too.
"""

import asyncio
import socket
import threading
import time
import traceback
from contextlib import suppress
from pathlib import Path
from threading import Event, Thread
from typing import Any, Callable, Dict, Optional, Tuple

import pytest

from aiosmtpd.controller import (
    Controller,
    UnixSocketController,
    UnthreadedController,
    UnixSocketUnthreadedController,
)
from aiosmtpd.handlers import AsyncMessage, Sink
from aiosmtpd.smtp import SMTP


# region #### Helpers ################################################################


def free_tcp_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()
    return port


def build_message(subject: str = "audit-1", msgid: str = "<audit-1@example.com>") -> bytes:
    return (
        f"From: anne@example.com\r\n"
        f"To: bart@example.com\r\n"
        f"Subject: {subject}\r\n"
        f"Message-ID: {msgid}\r\n"
        f"\r\n"
        f"important audit payload\r\n"
        f".\r\n"
    ).encode("ascii")


class RawClientResult:
    def __init__(self) -> None:
        self.done = Event()
        self.error: Optional[BaseException] = None
        self.final: bytes = b""
        self.disconnected: bool = False


def _read_smtp_reply(handle: Any) -> Tuple[bytes, list]:
    lines = []
    while True:
        line = handle.readline()
        if not line:
            return b"", lines
        lines.append(line)
        # A response is complete when the 4th octet is a space (e.g. "250 ").
        if len(line) >= 4 and line[3:4] == b" ":
            return line, lines


def raw_smtp_client(
    endpoint: Tuple[str, str, Optional[int]],
    message: bytes,
    result: RawClientResult,
    timeout: float = 10.0,
) -> None:
    """
    Run a minimal SMTP transaction over TCP or AF_UNIX in the caller thread,
    blocking on the final DATA response.  A clean EOF (server closed the
    connection) is recorded as ``disconnected``.
    """
    sock: Optional[socket.socket] = None
    try:
        kind, host_or_path, port = endpoint
        if kind == "tcp":
            assert port is not None
            sock = socket.create_connection((host_or_path, port), timeout=timeout)
        else:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect(host_or_path)
        sock.settimeout(timeout)
        handle = sock.makefile("rb")
        banner, _ = _read_smtp_reply(handle)
        if not banner.startswith(b"220"):
            raise RuntimeError(f"unexpected banner: {banner!r}")
        sock.sendall(b"EHLO audit.test\r\n")
        _read_smtp_reply(handle)
        sock.sendall(b"MAIL FROM:<anne@example.com>\r\n")
        _read_smtp_reply(handle)
        sock.sendall(b"RCPT TO:<bart@example.com>\r\n")
        _read_smtp_reply(handle)
        sock.sendall(b"DATA\r\n")
        data_reply, _ = _read_smtp_reply(handle)
        if not data_reply.startswith(b"354"):
            raise RuntimeError(f"unexpected DATA reply: {data_reply!r}")
        sock.sendall(message)
        final, _ = _read_smtp_reply(handle)
        result.final = final
        if final == b"":
            result.disconnected = True
    except BaseException as exc:  # noqa: BLE001 - recorded for assertions
        result.error = exc
        result.disconnected = isinstance(exc, (ConnectionError, OSError)) and not isinstance(
            exc, socket.timeout
        )
    finally:
        if sock is not None:
            with suppress(Exception):
                sock.close()
        result.done.set()


def start_raw_client(
    endpoint: Tuple[str, str, Optional[int]], message: bytes
) -> Tuple[Thread, RawClientResult]:
    result = RawClientResult()
    thread = Thread(
        target=raw_smtp_client, args=(endpoint, message, result), daemon=True
    )
    thread.start()
    return thread, result


def wait_for(predicate: Callable[[], bool], timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def probe_endpoint_closed(endpoint: Tuple[str, str, Optional[int]]) -> None:
    kind, host_or_path, port = endpoint
    if kind == "tcp":
        assert port is not None
        with pytest.raises(OSError):
            socket.create_connection((host_or_path, port), timeout=2.0)
    else:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(2.0)
            with pytest.raises(OSError):
                sock.connect(host_or_path)
        finally:
            sock.close()


# region #### Handlers ################################################################


class GateAudit(AsyncMessage):
    """AsyncMessage whose handle_message blocks on a loop-bound Event."""

    def __init__(self, block: bool = True) -> None:
        super().__init__()
        self.block = block
        self.entered = Event()
        self.finished = Event()
        self.messages: list = []
        self.error: Optional[BaseException] = None
        self._gate: Optional[asyncio.Event] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    async def handle_message(self, message: Any) -> None:
        self._loop = asyncio.get_running_loop()
        self._gate = asyncio.Event()
        self.entered.set()
        try:
            if self.block:
                await self._gate.wait()
            self.messages.append(message)
            self.finished.set()
        except BaseException as exc:  # noqa: BLE001 - asserted by tests
            self.error = exc
            raise

    def release(self) -> None:
        loop = self._loop
        gate = self._gate
        if loop is not None and gate is not None and not loop.is_closed():
            loop.call_soon_threadsafe(gate.set)


class MixedOutcomeAudit(AsyncMessage):
    """Two concurrent messages: the first handler call raises, the second succeeds."""

    def __init__(self) -> None:
        super().__init__()
        self._gate: Optional[asyncio.Event] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._counter = 0
        self._lock = threading.Lock()
        self.entered_all = Event()
        self.outcomes: list = []

    async def handle_message(self, message: Any) -> None:
        self._loop = asyncio.get_running_loop()
        if self._gate is None:
            self._gate = asyncio.Event()
        with self._lock:
            self._counter += 1
            index = self._counter
        if self._counter >= 2:
            self.entered_all.set()
        await self._gate.wait()
        if index == 1:
            self.outcomes.append(("raised", RuntimeError("simulated audit failure")))
            raise RuntimeError("simulated audit failure")
        self.outcomes.append(("ok", message["Subject"]))

    def release(self) -> None:
        if (
            self._loop is not None
            and self._gate is not None
            and not self._loop.is_closed()
        ):
            self._loop.call_soon_threadsafe(self._gate.set)


class StopFromListenerThreadAudit(AsyncMessage):
    """Calls controller.stop() from inside handle_DATA (i.e. the loop thread)."""

    def __init__(self) -> None:
        super().__init__()
        self.controller: Any = None
        self.entered = Event()
        self.finished = Event()
        self.stop_error: Optional[BaseException] = None

    async def handle_message(self, message: Any) -> None:
        self.entered.set()
        try:
            assert self.controller is not None
            self.controller.stop()
        except RuntimeError as exc:
            self.stop_error = exc
        except BaseException as exc:  # noqa: BLE001
            self.stop_error = exc
        else:
            self.stop_error = AssertionError("stop() from listener thread did not raise")
        self.finished.set()


class CustomSMTP(SMTP):
    """Marker subclass proving custom factory products are tracked."""

    custom_marker = True


class CustomFactoryController(Controller):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.created: list = []

    def factory(self):  # type: ignore[override]
        smtp = CustomSMTP(self.handler, **self.SMTP_kwargs)
        self.created.append(smtp)
        return smtp


class CustomFactoryUnthreaded(UnthreadedController):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.created: list = []

    def factory(self):  # type: ignore[override]
        smtp = CustomSMTP(self.handler, **self.SMTP_kwargs)
        self.created.append(smtp)
        return smtp


# endregion


# region #### Builders ################################################################


def build_threaded(
    kind: str, tmp_path: Path, handler: Any
) -> Tuple[Any, Tuple[str, str, Optional[int]]]:
    if kind == "tcp":
        port = free_tcp_port()
        controller = Controller(
            handler, hostname="127.0.0.1", port=port, ready_timeout=10.0
        )
        endpoint: Tuple[str, str, Optional[int]] = ("tcp", "127.0.0.1", port)
        return controller, endpoint
    socket_path = str(tmp_path / "audit-unix.sock")
    controller = UnixSocketController(
        handler, unix_socket=socket_path, ready_timeout=10.0
    )
    endpoint = ("unix", socket_path, None)
    return controller, endpoint


def build_unthreaded(
    kind: str,
    tmp_path: Path,
    loop: asyncio.AbstractEventLoop,
    handler: Any,
) -> Tuple[Any, Tuple[str, str, Optional[int]]]:
    if kind == "tcp":
        port = free_tcp_port()
        controller = UnthreadedController(
            handler, loop=loop, hostname="127.0.0.1", port=port
        )
        endpoint = ("tcp", "127.0.0.1", port)
        return controller, endpoint
    socket_path = str(tmp_path / "audit-unthreaded.sock")
    controller = UnixSocketUnthreadedController(
        handler, loop=loop, unix_socket=socket_path
    )
    endpoint = ("unix", socket_path, None)
    return controller, endpoint


def run_loop_thread(loop: asyncio.AbstractEventLoop) -> Thread:
    thread = Thread(target=loop.run_forever, daemon=True)
    thread.start()
    return thread


def stop_loop_thread(loop: asyncio.AbstractEventLoop, thread: Thread) -> None:
    if loop.is_running():
        loop.call_soon_threadsafe(loop.stop)
    thread.join(timeout=10.0)
    assert not thread.is_alive(), "event loop thread did not stop"
    if not loop.is_closed():
        loop.close()


# endregion


# region #### Threaded controllers ####################################################


class TestThreadedGracefulShutdown:
    @pytest.mark.parametrize("kind", ["tcp", "unix"])
    def test_stop_waits_for_inflight_data_handler(
        self, tmp_path: Path, kind: str
    ) -> None:
        handler = GateAudit()
        controller, endpoint = build_threaded(kind, tmp_path, handler)
        loop_errors: list = []
        controller.loop.set_exception_handler(
            lambda loop, context: loop_errors.append(context)
        )
        controller.start()
        stop_done = Event()
        stop_out: Dict[str, Any] = {}
        client_thread, client_result = start_raw_client(endpoint, build_message())
        try:
            assert handler.entered.wait(10.0)

            def stop_worker() -> None:
                started = time.monotonic()
                try:
                    controller.stop()
                    stop_out["ok"] = True
                except BaseException:  # noqa: BLE001
                    stop_out["ok"] = False
                    stop_out["tb"] = traceback.format_exc()
                finally:
                    stop_out["elapsed"] = time.monotonic() - started
                    stop_done.set()

            stop_thread = Thread(target=stop_worker, daemon=True)
            stop_thread.start()
            # The single shutdown is scheduled exactly once and is now in
            # flight; stop() must still be blocked on the handler.
            assert wait_for(
                lambda: controller._round is not None
                and controller._round.shutdown_initiated
            )
            assert not stop_done.is_set()

            # The client must observe the disconnect promptly, while the
            # handler has not finished.
            assert client_result.done.wait(10.0)
            assert client_result.disconnected, (
                f"client did not see disconnect: "
                f"error={client_result.error!r} final={client_result.final!r}"
            )
            assert client_result.final == b""
            assert not handler.finished.is_set()
            assert not stop_done.wait(0.5)

            # Let the handed-over mail finish; stop() must then return.
            handler.release()
            assert stop_done.wait(15.0), stop_out
            assert stop_out.get("ok"), stop_out.get("tb")
            stop_thread.join(5.0)
            assert not stop_thread.is_alive()

            assert handler.finished.wait(5.0)
            assert handler.error is None
            assert len(handler.messages) == 1
            assert handler.messages[0]["Subject"] == "audit-1"
            # No 250 reply was written to the closed connection.
            assert client_result.final == b""

            # stop() returned only after round/thread/loop teardown.
            assert controller._thread is None
            assert controller._round is None
            assert controller.server is None
            assert controller.server_coro is None
            assert controller.loop.is_closed()
            probe_endpoint_closed(endpoint)
            assert loop_errors == [], loop_errors
        finally:
            handler.release()
            with suppress(Exception):
                controller.stop(no_assert=True)
            with suppress(Exception):
                client_thread.join(5.0)

    @pytest.mark.parametrize("kind", ["tcp", "unix"])
    def test_overlapping_stop_calls_share_one_shutdown(
        self, tmp_path: Path, kind: str
    ) -> None:
        handler = GateAudit()
        controller, endpoint = build_threaded(kind, tmp_path, handler)
        controller.start()
        scheduled: list = []
        original_schedule = controller._schedule_threaded_shutdown

        def counting_schedule(round_: Any) -> None:
            scheduled.append(round_)
            original_schedule(round_)

        controller._schedule_threaded_shutdown = counting_schedule  # type: ignore[assignment]
        client_thread, client_result = start_raw_client(
            endpoint, build_message(subject="overlap")
        )
        try:
            assert handler.entered.wait(10.0)
            barrier = threading.Barrier(4)
            outcomes: list = []

            def stop_worker(index: int) -> None:
                barrier.wait()
                try:
                    controller.stop()
                    outcomes.append((index, True, None))
                except BaseException as exc:  # noqa: BLE001
                    outcomes.append((index, False, repr(exc)))

            stop_threads = [
                Thread(target=stop_worker, args=(i,), daemon=True) for i in range(3)
            ]
            for th in stop_threads:
                th.start()
            barrier.wait()
            assert wait_for(
                lambda: controller._round is not None
                and controller._round.shutdown_initiated
            )
            # Give all three callers time to pile onto the same shutdown.
            time.sleep(0.2)
            assert all(th.is_alive() for th in stop_threads)
            assert len(scheduled) == 1

            assert client_result.done.wait(10.0)
            assert client_result.disconnected
            handler.release()
            for th in stop_threads:
                th.join(15.0)
            assert all(not th.is_alive() for th in stop_threads)
            assert all(ok for _, ok, _ in outcomes), outcomes
            assert len(outcomes) == 3
            assert handler.finished.wait(5.0)
            assert len(handler.messages) == 1
        finally:
            handler.release()
            with suppress(Exception):
                controller.stop(no_assert=True)
            with suppress(Exception):
                client_thread.join(5.0)

    @pytest.mark.parametrize("kind", ["tcp", "unix"])
    def test_stop_from_listener_thread_raises_runtime_error(
        self, tmp_path: Path, kind: str
    ) -> None:
        handler = StopFromListenerThreadAudit()
        controller, endpoint = build_threaded(kind, tmp_path, handler)
        handler.controller = controller
        controller.start()
        client_thread, client_result = start_raw_client(
            endpoint, build_message(subject="self-stop")
        )
        try:
            assert handler.entered.wait(10.0)
            assert handler.finished.wait(10.0)
            assert isinstance(handler.stop_error, RuntimeError), handler.stop_error
            assert "event-loop" in str(handler.stop_error).lower() or (
                "listener thread" in str(handler.stop_error).lower()
            )
            # The rejected in-thread stop did not tear anything down: the
            # session still got its normal 250 response.
            assert client_result.done.wait(10.0)
            assert client_result.final.startswith(b"250"), client_result.final
            assert controller._thread is not None
            assert controller.loop.is_running()
        finally:
            with suppress(Exception):
                controller.stop()
            with suppress(Exception):
                client_thread.join(5.0)

    def test_second_stop_semantics_and_noassert_noop(self) -> None:
        port = free_tcp_port()
        controller = Controller(
            Sink(), hostname="127.0.0.1", port=port, ready_timeout=10.0
        )
        old_thread: Optional[Thread] = None
        controller.start()
        old_thread = controller._thread
        assert old_thread is not None
        controller.stop()
        assert not old_thread.is_alive()
        assert controller._thread is None
        assert controller.loop.is_closed()
        # Must be a no-op even though the loop is already closed (the old
        # implementation raised RuntimeError from call_soon_threadsafe).
        controller.stop(no_assert=True)
        with pytest.raises(AssertionError, match="SMTP daemon not running"):
            controller.stop()

    @pytest.mark.parametrize("kind", ["tcp", "unix"])
    def test_idle_sessions_cancelled_once_and_raising_callback_isolated(
        self, tmp_path: Path, kind: str
    ) -> None:
        handler = MixedOutcomeAudit()
        controller, endpoint = build_threaded(kind, tmp_path, handler)
        controller.start()
        round_ = controller._round
        assert round_ is not None
        idle_socks: list = []
        idle_files: list = []
        client_threads: list = []
        results: list = []
        try:
            # Two idle sessions that have completed EHLO and then wait.
            for _ in range(2):
                if kind == "tcp":
                    _, host, port = endpoint
                    sock = socket.create_connection((host, port), timeout=5.0)
                else:
                    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    sock.settimeout(5.0)
                    sock.connect(endpoint[1])
                handle = sock.makefile("rb")
                _read_smtp_reply(handle)  # banner
                sock.sendall(b"EHLO idle.test\r\n")
                _read_smtp_reply(handle)  # EHLO final line
                idle_socks.append(sock)
                idle_files.append(handle)

            # Two DATA sessions blocked inside the handler gate.
            for subject in ("mixed-1", "mixed-2"):
                result = RawClientResult()
                results.append(result)
                th = Thread(
                    target=raw_smtp_client,
                    args=(endpoint, build_message(subject=subject, msgid=f"<{subject}@x>"),
                          result),
                    daemon=True,
                )
                th.start()
                client_threads.append(th)
            assert handler.entered_all.wait(10.0)

            stop_done = Event()
            stop_out: Dict[str, Any] = {}

            def stop_worker() -> None:
                try:
                    controller.stop()
                    stop_out["ok"] = True
                except BaseException:  # noqa: BLE001
                    stop_out["ok"] = False
                    stop_out["tb"] = traceback.format_exc()
                finally:
                    stop_done.set()

            stop_thread = Thread(target=stop_worker, daemon=True)
            stop_thread.start()
            assert wait_for(lambda: round_.shutdown_initiated)
            # Give the drain one loop iteration to classify/cancel sessions.
            time.sleep(0.3)

            for result in results:
                assert result.done.wait(10.0)
                assert result.disconnected
            handler.release()
            assert stop_done.wait(15.0), stop_out
            assert stop_out.get("ok"), stop_out.get("tb")
            stop_thread.join(5.0)

            # One handler raised, one succeeded; both sessions were drained.
            assert sorted(outcome[0] for outcome in handler.outcomes) == [
                "ok",
                "raised",
            ]
            # Every session task was cancelled at most once at the Task level.
            for smtp in round_.sessions:
                assert getattr(smtp, "_handler_cancel_count", 0) <= 1, (
                    smtp, getattr(smtp, "_handler_cancel_count", None)
                )
            # The idle sessions ended cancelled; the protected DATA sessions
            # ended normally after their handlers completed.
            idle_smtps = [
                s
                for s in round_.sessions
                if not getattr(s, "_in_data_handler", False)
                and getattr(s, "_handler_cancel_count", 0) == 1
            ]
            assert len(idle_smtps) >= 2
            for smtp in idle_smtps:
                task = smtp._handler_coroutine
                assert task is not None and task.done()
        finally:
            handler.release()
            for handle in idle_files:
                with suppress(Exception):
                    handle.close()
            for sock in idle_socks:
                with suppress(Exception):
                    sock.close()
            for th in client_threads:
                with suppress(Exception):
                    th.join(5.0)
            with suppress(Exception):
                controller.stop(no_assert=True)

    def test_previously_disconnected_session_is_awaited_not_recancelled(
        self,
    ) -> None:
        port = free_tcp_port()
        controller = Controller(
            Sink(), hostname="127.0.0.1", port=port, ready_timeout=10.0
        )
        controller.start()
        round_ = controller._round
        assert round_ is not None
        # A factory product without a session task must not break the drain.
        round_.sessions.add(object())
        client_sock: Optional[socket.socket] = None
        stop_done = Event()
        stop_out: Dict[str, Any] = {}
        try:
            sessions_before = set(round_.sessions)
            # Open a session, finish EHLO, then disconnect the client.
            client_sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
            handle = client_sock.makefile("rb")
            _read_smtp_reply(handle)  # banner
            client_sock.sendall(b"EHLO gone.test\r\n")
            _read_smtp_reply(handle)  # final EHLO line
            handle.close()
            client_sock.close()
            client_sock = None
            # Wait until the server side has processed the disconnect and
            # requested cancellation of that session's task.
            new_sessions: set = set()

            def disconnected_session_found() -> bool:
                nonlocal new_sessions
                new_sessions = round_.sessions - sessions_before
                return any(
                    getattr(smtp, "_handler_cancel_requested", False)
                    for smtp in new_sessions
                )

            assert wait_for(disconnected_session_found, timeout=10.0)
            gone = [
                smtp
                for smtp in new_sessions
                if getattr(smtp, "_handler_cancel_requested", False)
            ]
            assert len(gone) == 1
            gone_smtp = gone[0]
            cancel_count_after_disconnect = gone_smtp._handler_cancel_count
            assert cancel_count_after_disconnect == 1

            # stop() must await the already-cancelling cleanup and must not
            # cancel that task a second time.
            def stop_worker() -> None:
                try:
                    controller.stop()
                    stop_out["ok"] = True
                except BaseException:  # noqa: BLE001
                    stop_out["ok"] = False
                    stop_out["tb"] = traceback.format_exc()
                finally:
                    stop_done.set()

            stop_thread = Thread(target=stop_worker, daemon=True)
            stop_thread.start()
            assert stop_done.wait(15.0), stop_out
            assert stop_out.get("ok"), stop_out.get("tb")
            stop_thread.join(5.0)
            assert gone_smtp._handler_cancel_count == cancel_count_after_disconnect == 1
            assert gone_smtp._handler_coroutine is not None
            assert gone_smtp._handler_coroutine.done()
        finally:
            if client_sock is not None:
                with suppress(Exception):
                    client_sock.close()
            with suppress(Exception):
                controller.stop(no_assert=True)

    def test_custom_factory_smtp_subclass_is_tracked_and_drained(
        self, tmp_path: Path
    ) -> None:
        handler = GateAudit()
        port = free_tcp_port()
        controller = CustomFactoryController(
            handler, hostname="127.0.0.1", port=port, ready_timeout=10.0
        )
        controller.start()
        round_ = controller._round
        assert round_ is not None
        endpoint = ("tcp", "127.0.0.1", port)
        client_thread, client_result = start_raw_client(
            endpoint, build_message(subject="factory")
        )
        try:
            assert handler.entered.wait(10.0)
            stop_thread = Thread(target=controller.stop, daemon=True)
            stop_thread.start()
            assert wait_for(lambda: round_.shutdown_initiated)
            assert client_result.done.wait(10.0)
            assert client_result.disconnected
            handler.release()
            stop_thread.join(15.0)
            assert not stop_thread.is_alive()
            assert handler.finished.wait(5.0)
            assert len(handler.messages) == 1
            # The trigger connection plus the real client connection both
            # used the custom SMTP subclass.
            assert len(round_.sessions) >= 2
            assert all(isinstance(smtp, CustomSMTP) for smtp in round_.sessions)
            assert len(controller.created) >= 2
            assert all(isinstance(smtp, CustomSMTP) for smtp in controller.created)
        finally:
            handler.release()
            with suppress(Exception):
                controller.stop(no_assert=True)
            with suppress(Exception):
                client_thread.join(5.0)


# endregion


# region #### Unthreaded controllers ##################################################


class TestUnthreadedGracefulShutdown:
    @pytest.mark.parametrize("kind", ["tcp", "unix"])
    def test_end_running_loop_drains_inflight_data(
        self, tmp_path: Path, kind: str
    ) -> None:
        loop = asyncio.new_event_loop()
        loop_errors: list = []
        loop.set_exception_handler(
            lambda _loop, context: loop_errors.append(context)
        )
        handler = GateAudit()
        controller, endpoint = build_unthreaded(kind, tmp_path, loop, handler)
        controller.begin()
        thread = run_loop_thread(loop)
        client_thread, client_result = start_raw_client(endpoint, build_message())
        try:
            assert handler.entered.wait(10.0)
            # Documented cross-thread usage: schedule end() on the loop.
            loop.call_soon_threadsafe(controller.end)
            assert wait_for(lambda: controller._lifecycle == "stopping")
            assert not controller.ended.is_set()

            assert client_result.done.wait(10.0)
            assert client_result.disconnected
            assert not handler.finished.is_set()
            assert not controller.ended.wait(0.5)

            handler.release()
            assert controller.ended.wait(15.0)
            assert handler.finished.wait(5.0)
            assert len(handler.messages) == 1
            assert controller._lifecycle == "done"
            # The shared loop is NOT stopped by the controller.
            assert loop.is_running()
            assert loop_errors == [], loop_errors
            # Repeated end()/finalize() after completion are no-ops and do not
            # clear ended or create a second finalization.
            done_task = controller._finalize_task
            loop.call_soon_threadsafe(controller.end)
            loop.call_soon_threadsafe(controller.end)
            assert wait_for(lambda: controller._finalize_task is done_task)
            assert controller.ended.is_set()
            repeat_finalize = asyncio.run_coroutine_threadsafe(
                controller.finalize(), loop
            )
            assert repeat_finalize.result(10.0) is None
            assert controller.ended.is_set()
        finally:
            handler.release()
            with suppress(Exception):
                loop.call_soon_threadsafe(controller.end)
            stop_loop_thread(loop, thread)
            with suppress(Exception):
                client_thread.join(5.0)

    @pytest.mark.parametrize("kind", ["tcp", "unix"])
    def test_overlapping_end_and_finalize_share_one_finalization(
        self, tmp_path: Path, kind: str
    ) -> None:
        loop = asyncio.new_event_loop()
        handler = GateAudit()
        controller, endpoint = build_unthreaded(kind, tmp_path, loop, handler)
        controller.begin()
        thread = run_loop_thread(loop)
        client_thread, client_result = start_raw_client(
            endpoint, build_message(subject="overlap-un")
        )
        try:
            assert handler.entered.wait(10.0)
            loop.call_soon_threadsafe(controller.end)
            loop.call_soon_threadsafe(controller.end)
            assert wait_for(lambda: controller._lifecycle == "stopping")

            async def await_two_finalizers() -> Any:
                first = asyncio.ensure_future(controller.finalize())
                second = asyncio.ensure_future(controller.finalize())
                await asyncio.sleep(0.1)
                first.cancel()  # cancel one waiter only
                await asyncio.sleep(0.1)
                assert not second.done()
                return second

            waiter_future = asyncio.run_coroutine_threadsafe(
                await_two_finalizers(), loop
            )
            second_task = waiter_future.result(10.0)
            # The shared shutdown is still blocked on the handler gate.
            assert not controller.ended.is_set()
            assert client_result.done.wait(10.0)
            assert client_result.disconnected

            handler.release()
            assert controller.ended.wait(15.0)
            assert wait_for(lambda: second_task.done(), timeout=5.0)
            assert second_task.exception() is None
            assert handler.finished.wait(5.0)
            # Exactly one implementation task was ever created.
            assert controller._finalize_task is not None
            assert controller._finalize_task.done()
        finally:
            handler.release()
            with suppress(Exception):
                loop.call_soon_threadsafe(controller.end)
            stop_loop_thread(loop, thread)
            with suppress(Exception):
                client_thread.join(5.0)

    @pytest.mark.parametrize("kind", ["tcp", "unix"])
    def test_finalize_awaitable_from_other_thread(
        self, tmp_path: Path, kind: str
    ) -> None:
        loop = asyncio.new_event_loop()
        handler = GateAudit()
        controller, endpoint = build_unthreaded(kind, tmp_path, loop, handler)
        controller.begin()
        thread = run_loop_thread(loop)
        client_thread, client_result = start_raw_client(
            endpoint, build_message(subject="await-finalize")
        )
        try:
            assert handler.entered.wait(10.0)
            finalized = asyncio.run_coroutine_threadsafe(controller.finalize(), loop)
            assert not finalized.done()
            assert client_result.done.wait(10.0)
            assert client_result.disconnected
            handler.release()
            assert finalized.result(15.0) is None
            assert controller.ended.is_set()
            assert handler.finished.wait(5.0)
        finally:
            handler.release()
            stop_loop_thread(loop, thread)
            with suppress(Exception):
                client_thread.join(5.0)

    def test_end_with_stopped_loop_waits_for_finalization(self) -> None:
        loop = asyncio.new_event_loop()
        port = free_tcp_port()
        controller = UnthreadedController(
            Sink(), loop=loop, hostname="127.0.0.1", port=port
        )
        controller.begin()
        thread = run_loop_thread(loop)
        try:
            time.sleep(0.15)
            # A normal quick session before the loop is externally stopped.
            from smtplib import SMTP as SMTPClient

            with SMTPClient("127.0.0.1", port, timeout=5) as client:
                code, _ = client.helo("example.org")
                assert code == 250
                client.quit()
            loop.call_soon_threadsafe(loop.stop)
            thread.join(10.0)
            assert not thread.is_alive()
            assert not loop.is_running()
            # Loop not running: end() must run finalize to completion itself
            # and only return afterwards.
            controller.end()
            assert controller.ended.is_set()
            assert controller.server is None
            probe_endpoint_closed(("tcp", "127.0.0.1", port))
        finally:
            if not loop.is_closed():
                loop.close()

    def test_begin_after_completed_finalize_restarts_same_loop(self) -> None:
        loop = asyncio.new_event_loop()
        port = free_tcp_port()
        controller = UnthreadedController(
            Sink(), loop=loop, hostname="127.0.0.1", port=port
        )
        controller.begin()
        thread = run_loop_thread(loop)
        try:
            time.sleep(0.1)
            from smtplib import SMTP as SMTPClient

            with SMTPClient("127.0.0.1", port, timeout=5) as client:
                assert client.helo("round-one.example")[0] == 250
                client.quit()
            loop.call_soon_threadsafe(controller.end)
            assert controller.ended.wait(10.0)
            loop.call_soon_threadsafe(loop.stop)
            thread.join(10.0)
            assert not thread.is_alive()
            # New round on the SAME loop object.
            controller.begin()
            assert controller._lifecycle == "running"
            thread = run_loop_thread(loop)
            time.sleep(0.1)
            with SMTPClient("127.0.0.1", port, timeout=5) as client:
                assert client.helo("round-two.example")[0] == 250
                client.sendmail(
                    "a@example.com",
                    ["b@example.com"],
                    build_message(subject="round-two").decode("ascii"),
                )
            loop.call_soon_threadsafe(controller.end)
            assert controller.ended.wait(10.0)
        finally:
            stop_loop_thread(loop, thread)

    def test_begin_twice_without_end_raises_runtime_error(self) -> None:
        loop = asyncio.new_event_loop()
        port = free_tcp_port()
        controller = UnthreadedController(
            Sink(), loop=loop, hostname="127.0.0.1", port=port
        )
        controller.begin()
        try:
            with pytest.raises(RuntimeError, match="already running"):
                controller.begin()
            assert controller._lifecycle == "running"
        finally:
            # Loop is not running; end() runs finalize to completion.
            controller.end()
            assert controller.ended.is_set()
            loop.close()

    def test_begin_while_finalization_in_progress_raises_runtime_error(
        self, tmp_path: Path
    ) -> None:
        loop = asyncio.new_event_loop()
        handler = GateAudit()
        controller, endpoint = build_unthreaded("tcp", tmp_path, loop, handler)
        controller.begin()
        thread = run_loop_thread(loop)
        client_thread, client_result = start_raw_client(endpoint, build_message())
        try:
            assert handler.entered.wait(10.0)
            loop.call_soon_threadsafe(controller.end)
            assert wait_for(lambda: controller._lifecycle == "stopping")
            with pytest.raises(RuntimeError, match="finalization is still in progress"):
                controller.begin()
            handler.release()
            assert controller.ended.wait(15.0)
            assert client_result.done.wait(10.0)
            assert handler.finished.wait(5.0)
            # After completion begin is allowed again on the same loop;
            # begin() drives the loop itself, so stop the runner first.
            loop.call_soon_threadsafe(loop.stop)
            thread.join(10.0)
            assert not thread.is_alive()
            controller.begin()
            assert controller._lifecycle == "running"
            thread = run_loop_thread(loop)
            time.sleep(0.1)
            loop.call_soon_threadsafe(controller.end)
            assert controller.ended.wait(10.0)
        finally:
            handler.release()
            with suppress(Exception):
                loop.call_soon_threadsafe(controller.end)
            stop_loop_thread(loop, thread)
            with suppress(Exception):
                client_thread.join(5.0)

    def test_shared_loop_controllers_are_isolated(self) -> None:
        loop = asyncio.new_event_loop()
        port1, port2 = free_tcp_port(), free_tcp_port()
        slow = GateAudit()
        fast = GateAudit(block=False)
        c1 = UnthreadedController(slow, loop=loop, hostname="127.0.0.1", port=port1)
        c2 = UnthreadedController(fast, loop=loop, hostname="127.0.0.1", port=port2)
        c1.begin()
        c2.begin()
        thread = run_loop_thread(loop)
        idle_sock: Optional[socket.socket] = None
        idle_file = None
        client_thread, client_result = start_raw_client(
            ("tcp", "127.0.0.1", port1), build_message(subject="shared-c1")
        )
        try:
            assert slow.entered.wait(10.0)
            # A long-lived idle session on c2.
            idle_sock = socket.create_connection(("127.0.0.1", port2), timeout=5.0)
            idle_file = idle_sock.makefile("rb")
            _read_smtp_reply(idle_file)
            idle_sock.sendall(b"EHLO c2-idle\r\n")
            _read_smtp_reply(idle_file)

            # c1 starts shutting down while its DATA handler is blocked.
            loop.call_soon_threadsafe(c1.end)
            assert wait_for(lambda: c1._lifecycle == "stopping")
            assert not c1.ended.is_set()
            assert client_result.done.wait(10.0)
            assert client_result.disconnected

            # c2 keeps serving: the idle session can run NOOP and a fresh
            # client can deliver mail.
            idle_sock.sendall(b"NOOP\r\n")
            noop_reply, _ = _read_smtp_reply(idle_file)
            assert noop_reply.startswith(b"250"), noop_reply
            from smtplib import SMTP as SMTPClient

            with SMTPClient("127.0.0.1", port2, timeout=5) as client:
                assert client.helo("c2-still-up.example")[0] == 250
                client.sendmail(
                    "a@example.com",
                    ["b@example.com"],
                    build_message(subject="shared-c2").decode("ascii"),
                )
            assert fast.finished.wait(10.0)
            assert len(fast.messages) == 1

            slow.release()
            assert c1.ended.wait(15.0)
            assert slow.finished.wait(5.0)
            # The shared loop was never stopped by c1.
            assert loop.is_running()
            assert c2._lifecycle == "running"

            # The c2 idle session is still usable after c1 fully ended.
            idle_sock.sendall(b"NOOP\r\n")
            noop_reply2, _ = _read_smtp_reply(idle_file)
            assert noop_reply2.startswith(b"250"), noop_reply2

            loop.call_soon_threadsafe(c2.end)
            assert c2.ended.wait(15.0)
        finally:
            slow.release()
            with suppress(Exception):
                if idle_file is not None:
                    idle_file.close()
            with suppress(Exception):
                if idle_sock is not None:
                    idle_sock.close()
            with suppress(Exception):
                loop.call_soon_threadsafe(c1.end)
                loop.call_soon_threadsafe(c2.end)
            stop_loop_thread(loop, thread)
            with suppress(Exception):
                client_thread.join(5.0)

    def test_custom_factory_unthreaded_subclass(self, tmp_path: Path) -> None:
        loop = asyncio.new_event_loop()
        handler = GateAudit()
        port = free_tcp_port()
        controller = CustomFactoryUnthreaded(
            handler, loop=loop, hostname="127.0.0.1", port=port
        )
        controller.begin()
        thread = run_loop_thread(loop)
        client_thread, client_result = start_raw_client(
            ("tcp", "127.0.0.1", port), build_message(subject="un-factory")
        )
        try:
            assert handler.entered.wait(10.0)
            loop.call_soon_threadsafe(controller.end)
            assert wait_for(lambda: controller._lifecycle == "stopping")
            assert client_result.done.wait(10.0)
            assert client_result.disconnected
            handler.release()
            assert controller.ended.wait(15.0)
            assert handler.finished.wait(5.0)
            assert controller.created, "custom factory was never invoked"
            assert all(isinstance(smtp, CustomSMTP) for smtp in controller.created)
        finally:
            handler.release()
            stop_loop_thread(loop, thread)
            with suppress(Exception):
                client_thread.join(5.0)


# endregion
