"""
A wall-clock deadline for blocking socket operations.

Socket timeouts bound each ``recv`` separately and restart whenever a byte
arrives, so they cannot stop a peer that sends its response one byte at a time.
:class:`DeadlineWatchdog` bounds a whole operation instead: at the deadline it
shuts the operation's sockets down, which wakes any read blocked on them.

Every pending deadline in the process is fired by one shared daemon thread (see
:class:`_WatchdogScheduler`), rather than a thread per operation.
"""

import heapq
import itertools
import logging
import math
import os
import socket
import threading
import time
from collections.abc import Callable
from types import TracebackType
from typing import Self


log = logging.getLogger(__name__)


class DeadlineWatchdog:
    """Shut sockets down once a wall-clock deadline passes.

    Create one with the time left, hand it each socket the operation opens with
    :meth:`watch`, and :meth:`cancel` it when the operation ends, however it
    ends: in a ``finally``, or by using the watchdog as a context manager,
    which cancels it on leaving the block. ``cancel()`` reports whether the
    watchdog fired (call it again after a ``with`` block to ask),
    that is, whether it shut the watched sockets down: when it did, an error or
    a short read in the operation was caused by the cut-off. Firing happens on
    the shared thread, so a deadline that has passed but not yet been acted on
    reports ``False``; a caller that needs to know whether its time ran out
    should compare its own clock against its budget. When the watchdog fires,
    both directions are shut down, so a blocked write (a request body still
    being sent) is woken as well as a blocked read.

    The timeout must be a finite number of seconds (``ValueError`` otherwise);
    zero or less fires as soon as the shared thread gets to it. Creating a
    watchdog raises ``RuntimeError`` if the shared thread is not running and
    cannot be started.

    Socket timeouts (and urllib3's ``Timeout``, ``total`` included) apply to
    each ``recv`` separately and restart whenever a byte arrives, so a server
    that drips its response one byte at a time is never timed out by them.
    The shared watchdog thread (:class:`_WatchdogScheduler`) instead calls
    ``shutdown(SHUT_RDWR)`` at the deadline, which wakes any read blocked on
    the socket, TLS-wrapped or not, with EOF.

    It shuts down a ``dup()`` of the socket: ``SSLContext.wrap_socket``
    detaches the socket object it wraps, so shutting that object down fails
    with ``EBADF``. The dup shares the underlying connection, so shutting it
    down ends the connection the TLS socket reads from. Hand :meth:`watch` the
    plain socket, before wrapping it: an ``ssl.SSLSocket`` cannot be dup'd.
    """

    def __init__(self, timeout: float) -> None:
        if not math.isfinite(timeout):
            # A NaN deadline would sit at the top of the shared heap, never
            # fire and keep every later deadline from firing.
            raise ValueError(f"timeout must be a finite number of seconds, not {timeout!r}")
        self._lock = threading.Lock()
        self._socks: list[socket.socket] = []
        self._fired = False
        self._done = False
        self._scheduler = _get_scheduler()
        self._scheduler.schedule(_watchdog_clock() + timeout, self)

    def watch(self, sock: socket.socket) -> None:
        """Shut *sock* down when the watchdog fires.

        If it has already fired, or has been cancelled, *sock* is shut down
        at once: a socket watched after the operation ended has no deadline
        left to run under.
        """
        dup = sock.dup()
        with self._lock:
            if not self._done:
                self._socks.append(dup)
                return
        self._shutdown(dup)

    def _fire(self) -> None:
        with self._lock:
            if self._done:
                return
            self._fired = self._done = True
            socks, self._socks = self._socks, []
        for sock in socks:
            self._shutdown(sock)

    @staticmethod
    def _shutdown(sock: socket.socket) -> None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            # Already disconnected by the peer.
            pass
        finally:
            sock.close()

    def cancel(self) -> bool:
        """Stop the watchdog and return whether it had fired.

        Idempotent: later calls return the same answer.
        """
        with self._lock:
            newly_done = not self._done
            self._done = True
            socks, self._socks = self._socks, []
        for sock in socks:
            sock.close()
        if newly_done:
            self._scheduler.discard()
        return self._fired

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.cancel()


def _make_clock() -> Callable[[], float]:
    # The deadline is computed in the caller's thread and checked in the
    # watchdog thread, so both must read the same real clock even under a test
    # library that fakes time. freezegun replaces time.monotonic, and every
    # module attribute that is it, but returns real time only to callers in
    # threading, so reading it would put deadlines decades away. It leaves
    # time.clock_gettime alone, so read the monotonic clock through that.
    # Where clock_gettime is missing (Windows), hold time.monotonic in a
    # closure, which freezegun does not reach provided this module is imported
    # before time is frozen.
    if hasattr(time, "clock_gettime") and hasattr(time, "CLOCK_MONOTONIC"):
        clock_gettime, clock_id = time.clock_gettime, time.CLOCK_MONOTONIC
        return lambda: clock_gettime(clock_id)
    monotonic = time.monotonic
    return lambda: monotonic()


# The watchdogs' clock: real monotonic time, even where time is faked.
_watchdog_clock = _make_clock()


class _WatchdogScheduler:
    """Fire every pending :class:`DeadlineWatchdog` from one daemon thread.

    A thread per operation would double the threads and context switches of
    a burst of concurrent operations (outbound fetches, a logout fan-out).
    Instead, watchdogs wait in a heap ordered by deadline, and a single
    thread sleeps until the earliest one. The thread starts when a watchdog
    is scheduled and exits once no watchdog has been pending for
    ``_IDLE_SECONDS``, so a process that stops using it goes back to the
    threads it had (until then, a fork in that process warns about forking
    with threads on Python 3.12+). A cancelled watchdog is skipped when it
    reaches the top, and the heap is rebuilt once most of it is cancelled,
    so operations that finish in time don't keep their entries until their
    deadlines.
    """

    # Fewer cancelled entries than this are left for the thread to skip.
    _COMPACT_MIN = 64
    # How long the thread waits for more work before it exits.
    _IDLE_SECONDS = 30.0

    def __init__(self) -> None:
        self._condition = threading.Condition()
        self._heap: list[tuple[float, int, DeadlineWatchdog]] = []
        self._order = itertools.count()
        self._cancelled = 0
        self._thread: threading.Thread | None = None

    def schedule(self, deadline: float, watchdog: DeadlineWatchdog) -> None:
        """Fire *watchdog* at *deadline* (a :func:`_watchdog_clock` value).

        Raises ``RuntimeError`` if the thread is not running and cannot be
        started; *watchdog* is then not scheduled.
        """
        with self._condition:
            if self._thread is None or not self._thread.is_alive():
                thread = threading.Thread(
                    target=self._run, name="oauth2_provider-deadline-watchdog", daemon=True
                )
                thread.start()
                self._thread = thread
            heapq.heappush(self._heap, (deadline, next(self._order), watchdog))
            if self._heap[0][2] is watchdog:
                # A new earliest deadline: wake the thread to sleep less.
                self._condition.notify()

    def discard(self) -> None:
        """Note that a scheduled watchdog was cancelled."""
        with self._condition:
            self._cancelled += 1
            # Rebuild once most of the heap is cancelled: past _COMPACT_MIN
            # entries to bound memory, or when the count covers every entry
            # (it can only overcount), so the thread need not wait out a
            # cancelled deadline before it can go idle.
            if self._cancelled * 2 > len(self._heap) and (
                self._cancelled >= self._COMPACT_MIN or self._cancelled >= len(self._heap)
            ):
                self._heap = [entry for entry in self._heap if not entry[2]._done]
                heapq.heapify(self._heap)
                self._cancelled = 0
                self._condition.notify()

    def _run(self) -> None:
        while True:
            with self._condition:
                while True:
                    while self._heap and self._heap[0][2]._done:
                        heapq.heappop(self._heap)
                    if not self._heap:
                        self._cancelled = 0
                        if not self._condition.wait(self._IDLE_SECONDS) and not self._heap:
                            # Idle: exit; the next schedule() starts a thread.
                            self._thread = None
                            return
                        continue
                    remaining = self._heap[0][0] - _watchdog_clock()
                    if remaining <= 0:
                        break
                    # Capped, since wait() overflows past TIMEOUT_MAX (about
                    # 49.7 days on Windows); the loop waits again if need be.
                    self._condition.wait(min(remaining, threading.TIMEOUT_MAX))
                _deadline, _order, watchdog = heapq.heappop(self._heap)
            try:
                watchdog._fire()
            except Exception:
                # Keep the thread alive: the other pending deadlines depend on it.
                log.exception("Deadline watchdog failed to fire")


# This process's scheduler, created on first use rather than at import, so its
# lock is created after gevent or eventlet has patched threading (a gunicorn
# worker patches after the master imports the app). Stored with the process ID
# that created it, because a forked child must not use its parent's: it has no
# copy of the parent's thread, and the parent may have held the lock as it
# forked. Two threads making first use at once may each create one; both work,
# and the one not kept lets its thread go idle.
_scheduler: tuple[int, _WatchdogScheduler] | None = None


def _forget_scheduler_after_fork() -> None:
    # Drop the inherited scheduler in every forked child, even one that never
    # uses it: otherwise a descendant given a recycled process ID (that of an
    # ancestor which had exited) would take the ancestor's scheduler for its
    # own, lock included. Only clears a reference, so it creates no lock
    # before gevent or eventlet can patch threading.
    global _scheduler
    _scheduler = None


# Missing on Windows, which has no fork; the process ID check below covers
# any other way a process could inherit this module's state.
if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_forget_scheduler_after_fork)


def _get_scheduler() -> _WatchdogScheduler:
    global _scheduler
    pid = os.getpid()
    current = _scheduler
    if current is None or current[0] != pid:
        current = _scheduler = (pid, _WatchdogScheduler())
    return current[1]
