# Copyright 2014-2021 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

import asyncio
import errno
import logging
import os
import ssl
import threading
import time
from abc import ABCMeta, abstractmethod
from contextlib import ExitStack, suppress
from pathlib import Path
from socket import AF_INET6, SOCK_STREAM, create_connection, has_ipv6
from socket import socket as makesock
from socket import timeout as socket_timeout

try:
    from socket import AF_UNIX
except ImportError:  # pragma: on-not-win32
    AF_UNIX = None  # type: ignore[assignment]
from typing import Any, Awaitable, Dict, List, Literal, Optional, Set, Union
from warnings import warn

from public import public

from aiosmtpd.smtp import SMTP

DEFAULT_READY_TIMEOUT: float = 5.0

log = logging.getLogger("aiosmtpd.controller")


class _ControllerRound:
    """
    One listening generation ("round") of a controller.

    Every ``start()`` (threaded controllers) or ``begin()`` (unthreaded
    controllers) creates a fresh round.  A round keeps the set of SMTP
    session protocol instances that its own factory created during that
    listening generation.  Shutdown of a round therefore only touches the
    sessions that belong to that round -- never sessions of another
    controller sharing the same event loop, and never tasks from a previous
    (already finished) round.
    """

    def __init__(self, controller: "BaseController", generation: int):
        self.controller = controller
        self.generation = generation
        #: SMTP protocol instances created by this round's factory.
        self.sessions: Set[SMTP] = set()
        #: Set to True (on the loop thread) as soon as shutdown takes effect.
        self.stopping: bool = False
        #: Whether the loop-side shutdown has already been scheduled, so that
        #: overlapping stop()/end() calls share a single finalization.
        self.shutdown_initiated: bool = False
        #: Threading event set when the threaded listener thread has fully
        #: torn down (server closed, loop closed, thread about to exit).
        self.done: threading.Event = threading.Event()
        #: The asyncio task/future driving the loop-side finalization, when
        #: available (mainly for diagnostics).
        self.shutdown_handle: Any = None

    def add_session(self, smtp: SMTP) -> None:
        self.sessions.add(smtp)


@public
class IP6_IS:
    # Apparently errno.E* constants adapts to the OS, so on Windows they will
    # automatically use the WSAE* constants
    NO = {errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT}
    YES = {errno.EADDRINUSE}


def _has_ipv6() -> bool:
    # Helper function to assist in mocking
    return has_ipv6


@public
def get_localhost() -> Literal["::1", "127.0.0.1"]:
    """Returns numeric address to localhost depending on IPv6 availability"""
    # Ref:
    #  - https://github.com/urllib3/urllib3/pull/611#issuecomment-100954017
    #  - https://github.com/python/cpython/blob/ :
    #    - v3.6.13/Lib/test/support/__init__.py#L745-L758
    #    - v3.9.1/Lib/test/support/socket_helper.py#L124-L137
    if not _has_ipv6():
        # socket.has_ipv6 only tells us of current Python's IPv6 support, not the
        # system's. But if the current Python does not support IPv6, it's pointless to
        # explore further.
        return "127.0.0.1"
    try:
        with makesock(AF_INET6, SOCK_STREAM) as sock:
            sock.bind(("::1", 0))
        # If we reach this point, that means we can successfully bind ::1 (on random
        # unused port), so IPv6 is definitely supported
        return "::1"
    except OSError as e:
        if e.errno in IP6_IS.NO:
            return "127.0.0.1"
        if e.errno in IP6_IS.YES:
            # We shouldn't ever get these errors, but if we do, that means IPv6 is
            # supported
            return "::1"
        # Other kinds of errors MUST be raised so we can inspect
        raise


def _server_to_client_ssl_ctx(server_ctx: ssl.SSLContext) -> ssl.SSLContext:
    """
    Given an SSLContext object with TLS_SERVER_PROTOCOL return a client
    context that can connect to the server.
    """
    client_ctx = ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH)
    client_ctx.options = server_ctx.options
    client_ctx.check_hostname = False
    # We do not verify the ssl cert for the server here simply because this
    # is a local connection to poke at the server for it to do its lazy
    # initialization sequence. The only purpose of this client context
    # is to make a connection to the *local* server created using the same
    # code. That is also the reason why we disable cert verification below
    # and the flake8 check for the same.
    client_ctx.verify_mode = ssl.CERT_NONE    # noqa: DUO122
    return client_ctx


class _FakeServer(asyncio.StreamReaderProtocol):
    """
    Returned by _factory_invoker() in lieu of an SMTP instance in case
    factory() failed to instantiate an SMTP instance.
    """

    def __init__(self, loop: asyncio.AbstractEventLoop):
        # Imitate what SMTP does
        super().__init__(
            asyncio.StreamReader(loop=loop),
            client_connected_cb=self._cb_client_connected,
            loop=loop,
        )

    def _cb_client_connected(
            self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        pass


@public
class BaseController(metaclass=ABCMeta):
    smtpd = None
    server: Optional[asyncio.AbstractServer] = None
    server_coro: Optional[Awaitable[asyncio.AbstractServer]] = None
    _thread_exception: Optional[Exception] = None

    def __init__(
        self,
        handler: Any,
        loop: Optional[asyncio.AbstractEventLoop] = None,
        *,
        ssl_context: Optional[ssl.SSLContext] = None,
        # SMTP parameters
        server_hostname: Optional[str] = None,
        **SMTP_parameters,
    ):
        self.handler = handler
        if loop is None:
            self.loop = asyncio.new_event_loop()
        else:
            self.loop = loop
        self.ssl_context = ssl_context
        self.SMTP_kwargs: Dict[str, Any] = {}
        if "server_kwargs" in SMTP_parameters:
            warn(
                "server_kwargs will be removed in version 2.0. "
                "Just specify the keyword arguments to forward to SMTP "
                "as kwargs to this __init__ method.",
                DeprecationWarning,
            )
            self.SMTP_kwargs = SMTP_parameters.pop("server_kwargs")
        self.SMTP_kwargs.update(SMTP_parameters)
        if server_hostname:
            self.SMTP_kwargs["hostname"] = server_hostname
        # Emulate previous behavior of defaulting enable_SMTPUTF8 to True
        # It actually conflicts with SMTP class's default, but the reasoning is
        # discussed in the docs.
        self.SMTP_kwargs.setdefault("enable_SMTPUTF8", True)
        #
        self._factory_invoked = threading.Event()
        # State of the current listening round.  ``_lifecycle_lock`` guards
        # cross-thread transitions of ``_round`` / ``_thread`` (threaded
        # controllers) and of the unthreaded finalize task/state.
        self._lifecycle_lock = threading.RLock()
        self._round: Optional[_ControllerRound] = None
        self._round_generation: int = 0

    def factory(self):
        """Subclasses can override this to customize the handler/server creation."""
        return SMTP(self.handler, **self.SMTP_kwargs)

    def _adopt_session(self, smtp: SMTP) -> None:
        """Register a freshly factory-created SMTP session with this round."""
        assert self._round is not None, "factory invoked outside a listening round"
        self._round.add_session(smtp)

    def _factory_invoker(self) -> Union[SMTP, _FakeServer]:
        """Wraps factory() to catch exceptions during instantiation"""
        try:
            self.smtpd = self.factory()
            if self.smtpd is None:
                raise RuntimeError("factory() returned None")
            # Registration happens at the single choke point through which
            # every accepted connection passes -- including custom factory()
            # overrides that return an SMTP subclass.
            self._adopt_session(self.smtpd)
            return self.smtpd
        except Exception as err:
            self._thread_exception = err
            return _FakeServer(self.loop)
        finally:
            self._factory_invoked.set()

    @abstractmethod
    def _create_server(self) -> Awaitable[asyncio.AbstractServer]:
        """
        Overridden by subclasses to actually perform the async binding to the
        listener endpoint. When overridden, MUST refer the _factory_invoker() method.
        """

    def _cleanup(self):
        """Reset internal variables to prevent contamination"""
        self._thread_exception = None
        self._factory_invoked.clear()
        self.server_coro = None
        self.server = None
        self.smtpd = None

    def cancel_tasks(self, stop_loop: bool = True):
        """
        Convenience method to stop the loop and cancel all tasks.
        Use loop.call_soon_threadsafe() to invoke this.

        .. warning::

            This is a blunt instrument that cancels **every** task on the
            shared loop, including tasks belonging to other controllers.
            Normal shutdown should go through :meth:`BaseThreadedController.stop`
            or :meth:`BaseUnthreadedController.end` / :meth:`finalize`, which
            drain only this controller's own round and wait for in-flight
            ``handle_DATA`` callbacks.
        """
        if stop_loop:  # pragma: nobranch
            self.loop.stop()
        for task in asyncio.all_tasks(self.loop):
            # This needs to be invoked in a thread-safe way
            task.cancel()

    @staticmethod
    def _close_session_transport(smtp: Any) -> None:
        """Close one session's transport, never raising into the drain."""
        transport = getattr(smtp, "transport", None)
        if transport is None:
            return
        try:
            transport.close()
        except Exception:  # pragma: no cover - defensive
            log.debug("Error closing session transport", exc_info=True)

    async def _drain_round_sessions(self, round_: _ControllerRound) -> None:
        """
        Wind down all SMTP sessions owned by ``round_``.

        Runs on the controller's event loop thread.  The policy is:

        * A session whose ``handle_DATA`` callback has already started is
          protected: its client transport is closed immediately so the peer
          sees the disconnect, but the session task is **not** cancelled;
          the callback runs to return (or raise), and no reply is written to
          the closed connection afterwards.
        * Every other session task is cancelled at most once (sessions that
          already disconnected and are finishing their cancellation cleanup
          are only awaited, never cancelled again), and their transports are
          closed.
        * All session tasks are awaited; exceptions from one callback/task
          do not prevent the other sessions from being cleaned up.
        """
        sessions = list(round_.sessions)
        pending_tasks: List[asyncio.Task] = []
        for smtp in sessions:
            try:
                task = getattr(smtp, "_handler_coroutine", None)
                if not isinstance(task, asyncio.Task):
                    self._close_session_transport(smtp)
                    continue
                # Mark the session as controller-driven draining so that
                # push() suppresses replies onto the closing connection and
                # connection_lost() follows the cancellation policy below.
                try:
                    smtp._controller_draining = True
                except Exception:  # pragma: no cover - defensive
                    pass
                data_in_flight = bool(
                    getattr(smtp, "_in_data_handler", False)
                ) and not bool(getattr(smtp, "_handler_cancel_requested", False))
                if data_in_flight:
                    # The mail has already been handed to the handler.  Close
                    # the socket for prompt client disconnect, but keep the
                    # session task (and thus handle_DATA) alive.
                    try:
                        smtp._preserve_handler_task = True
                    except Exception:  # pragma: no cover - defensive
                        pass
                    self._close_session_transport(smtp)
                else:
                    # Idle sessions, sessions still receiving commands/DATA,
                    # and sessions already cancelling from a peer disconnect
                    # are all stopped once; already-requested cancellations
                    # are not repeated.
                    if not task.done():
                        cancel_helper = getattr(
                            smtp, "_request_handler_cancel", None
                        )
                        if callable(cancel_helper):
                            cancel_helper()
                        else:  # pragma: no cover - custom duck-typed protocol
                            task.cancel()
                    self._close_session_transport(smtp)
                pending_tasks.append(task)
            except Exception:  # pragma: no cover - safety net for one session
                # One misbehaving session must not skip the others.
                log.exception(  # pragma: no cover
                    "Error while winding down an SMTP session"
                )
        if pending_tasks:
            # return_exceptions ensures a raising handler/task does not
            # abort the wait for the remaining sessions.
            await asyncio.gather(*pending_tasks, return_exceptions=True)

    async def _shutdown_round(self, round_: _ControllerRound) -> None:
        """
        Close the round's listener and drain its sessions to completion.

        This is the loop-side half of every controller shutdown; it is safe
        to call on either the dedicated threaded loop or a shared loop used
        by an unthreaded controller.  It never stops the event loop itself
        and never touches sessions outside ``round_``.
        """
        round_.stopping = True
        server = self.server
        if server is not None:
            # Closing the listening socket (and unregistering it from the
            # selector) takes effect immediately on the loop thread: no new
            # connection -- hence no new session and no new handle_DATA -- can
            # be started after this point.
            server.close()
        await self._drain_round_sessions(round_)
        if server is not None:
            # Wait for the accepted transports to detach from the server too.
            with suppress(Exception):
                await server.wait_closed()


@public
class BaseThreadedController(BaseController, metaclass=ABCMeta):
    _thread: Optional[threading.Thread] = None

    def __init__(
        self,
        handler: Any,
        loop: Optional[asyncio.AbstractEventLoop] = None,
        *,
        ready_timeout: float = DEFAULT_READY_TIMEOUT,
        ssl_context: Optional[ssl.SSLContext] = None,
        # SMTP parameters
        server_hostname: Optional[str] = None,
        **SMTP_parameters,
    ):
        super().__init__(
            handler,
            loop,
            ssl_context=ssl_context,
            server_hostname=server_hostname,
            **SMTP_parameters,
        )
        self.ready_timeout = float(
            os.getenv("AIOSMTPD_CONTROLLER_TIMEOUT", ready_timeout)
        )

    @abstractmethod
    def _trigger_server(self):
        """
        Overridden by subclasses to trigger asyncio to actually initialize the SMTP
        class (it's lazy initialization, done only on initial connection).
        """

    def _run(self, ready_event: threading.Event) -> None:
        asyncio.set_event_loop(self.loop)
        round_ = self._round
        assert round_ is not None  # start() always creates the round first
        try:
            try:
                self.server_coro = self._create_server()
                self.server = self.loop.run_until_complete(self.server_coro)
            except Exception as error:  # pragma: on-wsl
                # Usually will enter this part only if create_server() cannot bind to the
                # specified host:port.
                #
                # Somehow WSL 1.0 (Windows Subsystem for Linux) allows multiple
                # listeners on one port?!
                # That is why we add "pragma: on-wsl" there, so this block will not affect
                # coverage on WSL 1.0.
                self._thread_exception = error
                return
            self.loop.call_soon(ready_event.set)
            self.loop.run_forever()
            # We reach this point when loop is ended (by stop()'s shutdown
            # coroutine or by external code).  Perform some stoppages to
            # ensure the endpoint is no longer bound and the loop is closed
            # before the listener thread exits.
            assert self.server is not None
            self.server.close()
            self.loop.run_until_complete(self.server.wait_closed())
            self.loop.close()
            self.server = None
        finally:
            # Unblock any stop() caller waiting for this round's complete
            # teardown (connections, tasks, thread and loop).
            round_.done.set()

    def start(self) -> None:
        """
        Start a thread and run the asyncio event loop in that thread
        """
        assert self._thread is None, "SMTP daemon already running"
        self._factory_invoked.clear()
        # A new listening generation owns a fresh session registry.
        self._round_generation += 1
        self._round = _ControllerRound(self, self._round_generation)

        ready_event = threading.Event()
        self._thread = threading.Thread(target=self._run, args=(ready_event,))
        self._thread.daemon = True
        self._thread.start()
        # Wait a while until the server is responding.
        start = time.monotonic()
        if not ready_event.wait(self.ready_timeout):
            # An exception within self._run will also result in ready_event not set
            # So, we first test for that, before raising TimeoutError
            if self._thread_exception is not None:  # pragma: on-wsl
                # See comment about WSL1.0 in the _run() method
                raise self._thread_exception
            else:
                raise TimeoutError(
                    "SMTP server failed to start within allotted time. "
                    "This might happen if the system is too busy. "
                    "Try increasing the `ready_timeout` parameter."
                )
        respond_timeout = self.ready_timeout - (time.monotonic() - start)

        # Apparently create_server invokes factory() "lazily", so exceptions in
        # factory() go undetected. To trigger factory() invocation we need to open
        # a connection to the server and 'exchange' some traffic.
        try:
            self._trigger_server()
        except socket_timeout:
            # We totally don't care of timeout experienced by _testconn,
            pass
        except Exception:
            # Raise other exceptions though
            raise
        if not self._factory_invoked.wait(respond_timeout):
            raise TimeoutError(
                "SMTP server started, but not responding within allotted time. "
                "This might happen if the system is too busy. "
                "Try increasing the `ready_timeout` parameter."
            )
        if self._thread_exception is not None:
            raise self._thread_exception

        # Defensive
        if self.smtpd is None:
            raise RuntimeError("Unknown Error, failed to init SMTP server")

    def _schedule_threaded_shutdown(self, round_: _ControllerRound) -> None:
        """
        Schedule this round's graceful shutdown on the listener loop.

        Must be called from outside the listener thread (via ``stop()``).
        The actual drain coroutine runs on the loop thread; once it has
        finished it stops the loop so that ``_run()`` performs its own
        close/teardown and the thread exits.
        """
        try:
            round_.shutdown_handle = asyncio.run_coroutine_threadsafe(
                self._threaded_shutdown(round_), self.loop
            )
        except RuntimeError:  # pragma: no cover - loop already closed
            # The loop is already closed (or cannot accept callbacks); the
            # listener thread's own _run() teardown is the fallback.
            log.debug(
                "Could not schedule controller shutdown on loop %r",
                self.loop, exc_info=True,
            )

    async def _threaded_shutdown(self, round_: _ControllerRound) -> None:
        """Loop-side graceful shutdown for a threaded controller round."""
        try:
            await self._shutdown_round(round_)
        except Exception:  # pragma: no cover - drain already isolates sessions
            log.exception("Error during threaded controller shutdown")
        finally:
            # Return control to _run()'s run_forever(), which closes the
            # server (again, idempotently), waits for it and closes the loop.
            if not self.loop.is_closed():
                self.loop.stop()

    def stop(self, no_assert: bool = False):
        """
        Stop this controller's listening round and terminate its thread.

        The shutdown is graceful: the listener is closed immediately so no
        new sessions or ``handle_DATA`` calls start, clients with an
        in-flight ``handle_DATA`` receive a disconnect promptly while that
        callback is allowed to finish, and all of this round's session tasks
        are awaited.  This method returns only after the round's connections,
        tasks, listener thread and event loop have all ended.

        Overlapping calls for the same round wait on the same shutdown.
        Calling ``stop()`` from the controller's own listener thread raises
        :class:`RuntimeError` (use the unthreaded controller's
        :meth:`~BaseUnthreadedController.end` / :meth:`~BaseUnthreadedController.finalize`
        API when driving the loop yourself).  After the controller has
        stopped, ``stop(no_assert=True)`` is a no-op.
        """
        assert no_assert or self._thread is not None, "SMTP daemon not running"
        thread = self._thread
        if thread is None:
            # Never started successfully, or a previous stop() already tore
            # the round down completely.  With no_assert=True this is a
            # documented no-op; without it the assert above already raised.
            return
        if threading.current_thread() is thread:
            raise RuntimeError(
                "Controller.stop() cannot be called from the controller's "
                "own event-loop/listener thread, because it would wait for "
                "that same thread to finish. Call stop() from another "
                "thread, or use an UnthreadedController with end()/"
                "finalize() if you run the loop yourself."
            )
        round_ = self._round
        with self._lifecycle_lock:
            if round_ is None or round_.done.is_set():
                # An overlapping stop() call has already completed the round.
                self._thread = None
                self._cleanup()
                return
            if not round_.shutdown_initiated:
                round_.shutdown_initiated = True
                self._schedule_threaded_shutdown(round_)
        # Wait for the listener thread: _run() sets round_.done only after
        # the server and loop have been fully torn down.  Multiple concurrent
        # stop() callers may join the same thread.
        thread.join()
        with self._lifecycle_lock:
            if self._round is round_:
                self._round = None
            if self._thread is thread:
                self._thread = None
            self._cleanup()
        round_.done.set()


@public
class BaseUnthreadedController(BaseController, metaclass=ABCMeta):
    # Lifecycle states for the current listening round.
    _LIFECYCLE_NEW = "new"        # never begun (or fully reset)
    _LIFECYCLE_RUNNING = "running"  # begin() completed, server listening
    _LIFECYCLE_STOPPING = "stopping"  # shared finalization in flight
    _LIFECYCLE_DONE = "done"      # finalization completed; begin() allowed again

    def __init__(
        self,
        handler: Any,
        loop: Optional[asyncio.AbstractEventLoop] = None,
        *,
        ssl_context: Optional[ssl.SSLContext] = None,
        # SMTP parameters
        server_hostname: Optional[str] = None,
        **SMTP_parameters,
    ):
        super().__init__(
            handler,
            loop,
            ssl_context=ssl_context,
            server_hostname=server_hostname,
            **SMTP_parameters,
        )
        #: Set only after the current round's finalization has fully
        #: completed; kept clear while running and while shutting down.
        self.ended = threading.Event()
        self._lifecycle: str = self._LIFECYCLE_NEW
        #: The single loop-side task performing the shared finalization.
        self._finalize_task: Optional[asyncio.Task[None]] = None

    def begin(self):
        """
        Sets up the asyncio server task and inject it into the asyncio event loop.
        Does NOT actually start the event loop itself.

        A controller whose previous round has not finished finalizing raises
        :class:`RuntimeError`.  Once :meth:`end` / :meth:`finalize` has
        completed (``ended`` is set), ``begin()`` may be called again on the
        same loop to start a new listening round.
        """
        asyncio.set_event_loop(self.loop)
        with self._lifecycle_lock:
            if self._lifecycle == self._LIFECYCLE_RUNNING:
                raise RuntimeError(
                    "UnthreadedController.begin() called while the controller "
                    "is already running; call end()/finalize() and wait for "
                    "ended before beginning a new round."
                )
            if self._lifecycle == self._LIFECYCLE_STOPPING:
                raise RuntimeError(
                    "UnthreadedController.begin() called while the previous "
                    "finalization is still in progress; wait for ended first."
                )
            self._round_generation += 1
            self._round = _ControllerRound(self, self._round_generation)
            self._finalize_task = None
            self._lifecycle = self._LIFECYCLE_RUNNING
            # Only a fresh round clears ended; overlapping end() calls never
            # clear it while a finalization is running.
            self.ended.clear()
        self.server_coro = self._create_server()
        self.server = self.loop.run_until_complete(self.server_coro)

    def _on_finalize_task_done(self, task: asyncio.Task[None]) -> None:
        # Retrieve any exception so asyncio does not log "task exception was
        # never retrieved"; the drain itself already isolates session errors.
        if task.cancelled():  # pragma: no cover - shared task is shielded
            log.debug("UnthreadedController finalize task was cancelled")
            return  # pragma: no cover
        exc = task.exception()
        if exc is not None:  # pragma: no cover - drain catches all per session
            log.error("UnthreadedController finalize failed", exc_info=exc)

    def _start_finalize_task(self) -> None:
        """
        Loop-thread callback: create the one shared finalization task.

        Repeated calls (from overlapping ``end()`` invocations) reuse the
        in-flight task; after completion the call is a no-op.
        """
        with self._lifecycle_lock:
            if self._lifecycle in (
                self._LIFECYCLE_NEW,
                self._LIFECYCLE_DONE,
            ):
                return
            if (
                self._finalize_task is not None
                and not self._finalize_task.done()
            ):
                return
            self._lifecycle = self._LIFECYCLE_STOPPING
            task = self.loop.create_task(self._finalize_impl())
            self._finalize_task = task
            task.add_done_callback(self._on_finalize_task_done)

    def _get_finalize_task(self) -> Optional[asyncio.Task[None]]:
        """Return the shared finalize task, creating it when on the loop."""
        with self._lifecycle_lock:
            if self._lifecycle in (
                self._LIFECYCLE_NEW,
                self._LIFECYCLE_DONE,
            ):
                return None
            task = self._finalize_task
            if task is None or task.done():
                # Called from within the running loop via finalize(); create
                # the shared task directly.
                self._lifecycle = self._LIFECYCLE_STOPPING
                task = self.loop.create_task(self._finalize_impl())
                self._finalize_task = task
                task.add_done_callback(self._on_finalize_task_done)
            return task

    async def _finalize_impl(self) -> None:
        """The actual orderly shutdown, executed exactly once per round."""
        round_ = self._round
        assert round_ is not None  # only scheduled for a begun round
        try:
            # Close this round's listener and drain only its own sessions.
            # The shared event loop is deliberately NOT stopped here, and
            # other controllers' connections/tasks are untouched.
            await self._shutdown_round(round_)
            assert self.server_coro is not None
            # TODO: Where does .close() come from...?
            with suppress(Exception):
                self.server_coro.close()  # type: ignore[attr-defined]
            self._cleanup()
        finally:
            # Only now is the round considered finished: ended becomes set
            # and a subsequent begin() is allowed.  The state machine guarantees
            # no newer round can exist while this one is stopping.
            with self._lifecycle_lock:
                self._lifecycle = self._LIFECYCLE_DONE
                self._round = None
            self.ended.set()

    async def finalize(self):
        """
        Perform (or wait for) the orderly closing of this controller's
        listener and sessions.

        All concurrent callers share the same underlying finalization task.
        Awaiting this method only waits for that task; cancelling one waiter
        does **not** cancel the shutdown itself (the shared task is shielded).

        NOTE: This is an async method; await this from an async context running
        on the controller's loop, use
        ``loop.run_coroutine_threadsafe(controller.finalize(), loop)`` if the
        loop runs in another thread, or
        ``loop.run_until_complete(controller.finalize())`` if the loop has
        stopped.
        """
        task = self._get_finalize_task()
        if task is None:
            # Never begun, or finalization already completed: idempotent.
            return
        # shield() ensures that cancellation of this particular awaiter
        # cannot propagate into the shared finalization task.
        await asyncio.shield(task)

    def end(self):
        """
        Convenience method to arrange :meth:`finalize` from synchronous code.

        * If the event loop is running (possibly in another thread), the
          shared finalization is scheduled on the loop and this method
          returns immediately; wait on :attr:`ended` (a :class:`threading.Event`)
          or ``await controller.finalize()`` to observe completion.
        * If the loop is not running, finalization is executed to completion
          via ``loop.run_until_complete()`` before this method returns.

        Overlapping calls share a single finalization; after completion,
        calling ``end()`` again has no effect and a new round may be started
        with :meth:`begin`.
        """
        if self.loop.is_running():
            # Hop onto the loop thread because create_task() is not
            # thread-safe; _start_finalize_task coalesces overlapping calls.
            self.loop.call_soon_threadsafe(self._start_finalize_task)
        else:
            self.loop.run_until_complete(self.finalize())


@public
class InetMixin(BaseController, metaclass=ABCMeta):
    def __init__(
        self,
        handler: Any,
        hostname: Optional[str] = None,
        port: int = 8025,
        loop: Optional[asyncio.AbstractEventLoop] = None,
        **kwargs,
    ):
        super().__init__(
            handler,
            loop,
            **kwargs,
        )
        self._localhost = get_localhost()
        self.hostname = self._localhost if hostname is None else hostname
        self.port = port

    def _create_server(self) -> Awaitable[asyncio.AbstractServer]:
        """
        Creates a 'server task' that listens on an INET host:port.
        Does NOT actually start the protocol object itself;
        _factory_invoker() is only called upon fist connection attempt.
        """
        return self.loop.create_server(
            self._factory_invoker,
            host=self.hostname,
            port=self.port,
            ssl=self.ssl_context,
        )

    def _trigger_server(self):
        """
        Opens a socket connection to the newly launched server, wrapping in an SSL
        Context if necessary, and read some data from it to ensure that factory()
        gets invoked.
        """
        # At this point, if self.hostname is Falsy, it most likely is "" (bind to all
        # addresses). In such case, it should be safe to connect to localhost)
        hostname = self.hostname or self._localhost
        with ExitStack() as stk:
            s = stk.enter_context(create_connection((hostname, self.port), 1.0))
            if self.ssl_context:
                client_ctx = _server_to_client_ssl_ctx(self.ssl_context)
                s = stk.enter_context(client_ctx.wrap_socket(s))
            s.recv(1024)


@public
class UnixSocketMixin(BaseController, metaclass=ABCMeta):  # pragma: no-unixsock
    def __init__(
        self,
        handler: Any,
        unix_socket: Union[str, Path],
        loop: Optional[asyncio.AbstractEventLoop] = None,
        **kwargs,
    ):
        super().__init__(
            handler,
            loop,
            **kwargs,
        )
        self.unix_socket = str(unix_socket)

    def _create_server(self) -> Awaitable[asyncio.AbstractServer]:
        """
        Creates a 'server task' that listens on a Unix Socket file.
        Does NOT actually start the protocol object itself;
        _factory_invoker() is only called upon fist connection attempt.
        """
        return self.loop.create_unix_server(
            self._factory_invoker,
            path=self.unix_socket,
            ssl=self.ssl_context,
        )

    def _trigger_server(self):
        """
        Opens a socket connection to the newly launched server, wrapping in an SSL
        Context if necessary, and read some data from it to ensure that factory()
        gets invoked.
        """
        with ExitStack() as stk:
            s: makesock = stk.enter_context(makesock(AF_UNIX, SOCK_STREAM))
            s.connect(self.unix_socket)
            if self.ssl_context:
                client_ctx = _server_to_client_ssl_ctx(self.ssl_context)
                s = stk.enter_context(client_ctx.wrap_socket(s))
            s.recv(1024)


@public
class Controller(InetMixin, BaseThreadedController):
    """Provides a multithreaded controller that listens on an INET endpoint"""

    def _trigger_server(self):
        # Prevent confusion on which _trigger_server() to invoke.
        # Or so LGTM.com claimed
        InetMixin._trigger_server(self)


@public
class UnixSocketController(  # pragma: no-unixsock
    UnixSocketMixin, BaseThreadedController
):
    """Provides a multithreaded controller that listens on a Unix Socket file"""

    def _trigger_server(self):  # pragma: no-unixsock
        # Prevent confusion on which _trigger_server() to invoke.
        # Or so LGTM.com claimed
        UnixSocketMixin._trigger_server(self)


@public
class UnthreadedController(InetMixin, BaseUnthreadedController):
    """Provides an unthreaded controller that listens on an INET endpoint"""


@public
class UnixSocketUnthreadedController(  # pragma: no-unixsock
    UnixSocketMixin, BaseUnthreadedController
):
    """Provides an unthreaded controller that listens on a Unix Socket file"""
