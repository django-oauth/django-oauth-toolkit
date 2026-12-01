"""
Tests for oauth2_provider.core.deadline (the shared wall-clock deadline watchdog).

Most tests call DeadlineWatchdog._fire() directly with a deadline far in the
future, so the real watchdog thread can't fire first and race them; a few run
the real thread end to end with short deadlines.
"""

import os
import socket
import threading
import time
import warnings

import pytest

from oauth2_provider.core import deadline


def test_deadline_watchdog_wakes_a_blocked_read():
    # The real timer, end to end: a read blocked on the socket returns EOF
    # once the deadline passes.
    left, right = socket.socketpair()
    with left, right:
        watchdog = deadline.DeadlineWatchdog(0.2)
        # A pending deadline must not keep the interpreter from exiting.
        assert deadline._get_scheduler()._thread.daemon
        watchdog.watch(left)
        # A regressed watchdog then fails with a timeout instead of hanging.
        left.settimeout(5)
        started = time.monotonic()
        assert left.recv(1) == b""
        assert time.monotonic() - started < 3
        assert watchdog.cancel() is True
        assert watchdog.cancel() is True


# The tests below call _fire() directly with a timer far in the future, so
# the real timer can't fire first and race them.


def test_deadline_watchdog_fire_shuts_down_and_releases_the_watched_socket():
    left, right = socket.socketpair()
    with left, right:
        watchdog = deadline.DeadlineWatchdog(60)
        watchdog.watch(left)
        (dup,) = watchdog._socks
        watchdog._fire()
        assert dup.fileno() == -1
        left.settimeout(5)
        assert left.recv(1) == b""
        assert watchdog.cancel() is True


def test_deadline_watchdog_tolerates_a_connection_the_peer_already_ended():
    # shutdown() fails with ENOTCONN on a socket that is no longer connected
    # (on Linux, after a reset from the peer); firing must not raise.
    with socket.socket() as unconnected:
        watchdog = deadline.DeadlineWatchdog(60)
        watchdog.watch(unconnected)
        (dup,) = watchdog._socks
        watchdog._fire()
        assert dup.fileno() == -1
        assert watchdog.cancel() is True


def test_deadline_watchdog_firing_after_cancel_changes_nothing():
    # The timer can fire just after cancel() (it has finished waiting but not
    # yet seen the cancellation); cancel() must keep its answer and the
    # connection must stay usable.
    left, right = socket.socketpair()
    with left, right:
        watchdog = deadline.DeadlineWatchdog(60)
        watchdog.watch(left)
        assert watchdog.cancel() is False
        watchdog._fire()
        assert watchdog.cancel() is False
        right.sendall(b"x")
        assert left.recv(1) == b"x"


def test_deadline_watchdog_cancelled_before_the_deadline_leaves_the_socket_open():
    left, right = socket.socketpair()
    with left, right:
        watchdog = deadline.DeadlineWatchdog(60)
        watchdog.watch(left)
        (dup,) = watchdog._socks
        assert watchdog.cancel() is False
        # cancel() releases the watchdog's duplicate descriptor ...
        assert dup.fileno() == -1
        # ... and leaves the connection itself usable.
        right.sendall(b"x")
        assert left.recv(1) == b"x"


@pytest.fixture
def scheduler(mocker):
    """A fresh watchdog scheduler, so a test sees only its own watchdogs."""
    scheduler = deadline._WatchdogScheduler()
    mocker.patch.object(deadline, "_scheduler", (os.getpid(), scheduler))
    return scheduler


def test_watchdogs_share_one_thread(scheduler):
    before = threading.active_count()
    watchdogs = [deadline.DeadlineWatchdog(60) for _ in range(50)]
    assert threading.active_count() <= before + 1
    for watchdog in watchdogs:
        watchdog.cancel()


def test_an_earlier_deadline_wakes_the_scheduler(scheduler):
    # The thread is asleep until the first watchdog's distant deadline; a
    # later watchdog with an earlier deadline must still fire on time.
    later = deadline.DeadlineWatchdog(60)
    left, right = socket.socketpair()
    with left, right:
        sooner = deadline.DeadlineWatchdog(0.2)
        sooner.watch(left)
        left.settimeout(5)
        started = time.monotonic()
        assert left.recv(1) == b""
        assert time.monotonic() - started < 3
        assert sooner.cancel() is True
    assert later.cancel() is False


def test_cancelled_watchdogs_do_not_pile_up_in_the_scheduler(scheduler):
    # A burst of fetches that all finish in time must not leave its entries
    # queued until their deadlines.
    watchdogs = [deadline.DeadlineWatchdog(60) for _ in range(200)]
    for watchdog in watchdogs:
        watchdog.cancel()
    assert len(scheduler._heap) < deadline._WatchdogScheduler._COMPACT_MIN


def test_the_scheduler_is_created_on_first_use_per_process(mocker):
    # Nothing is created at import (so gevent or eventlet can patch threading
    # first), and another process ID, as in a forked child, gets its own.
    mocker.patch.object(deadline, "_scheduler", None)
    first = deadline._get_scheduler()
    assert deadline._get_scheduler() is first
    child_pid = os.getpid() + 1
    mocker.patch.object(deadline.os, "getpid", return_value=child_pid)
    child = deadline._get_scheduler()
    assert child is not first
    assert deadline._get_scheduler() is child


def _exit_code_of(pid, timeout=10):
    """Wait for child *pid*; kill it and fail if it is still running after *timeout*."""
    give_up = time.monotonic() + timeout
    while time.monotonic() < give_up:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            return os.waitstatus_to_exitcode(status)
        time.sleep(0.05)
    os.kill(pid, 9)
    os.waitpid(pid, 0)
    pytest.fail(f"forked child still running after {timeout}s")


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork")
def test_a_forked_child_fires_its_watchdogs(scheduler):
    # The parent forks while its watchdog thread runs and while another of
    # its threads holds the scheduler's lock. The child has neither thread, so
    # it must use a scheduler of its own and still fire its deadlines.
    deadline.DeadlineWatchdog(60)
    assert scheduler._thread.is_alive()
    holding, release = threading.Event(), threading.Event()

    def hold_lock():
        with scheduler._condition:
            holding.set()
            release.wait(10)

    holder = threading.Thread(target=hold_lock)
    holder.start()
    holding.wait(5)
    try:
        with warnings.catch_warnings():
            # Python 3.12+ warns about forking a process with threads.
            warnings.simplefilter("ignore", DeprecationWarning)
            pid = os.fork()
        if pid == 0:
            code = 1
            try:
                # Even before first use, the child holds no inherited
                # scheduler (a descendant reusing an ancestor's process ID
                # must not take the ancestor's).
                if deadline._scheduler is not None:
                    os._exit(2)
                left, right = socket.socketpair()
                watchdog = deadline.DeadlineWatchdog(0.1)
                watchdog.watch(left)
                left.settimeout(5)
                code = 0 if left.recv(1) == b"" and watchdog.cancel() else 1
            finally:
                os._exit(code)
    finally:
        release.set()
        holder.join(5)
    assert _exit_code_of(pid) == 0


def test_a_dead_scheduler_thread_is_restarted(scheduler):
    finished = threading.Thread(target=lambda: None)
    finished.start()
    finished.join()
    scheduler._thread = finished
    left, right = socket.socketpair()
    with left, right:
        watchdog = deadline.DeadlineWatchdog(0.1)
        watchdog.watch(left)
        left.settimeout(5)
        assert left.recv(1) == b""
        assert watchdog.cancel() is True
    assert scheduler._thread is not finished


def test_an_idle_scheduler_thread_exits(scheduler, mocker):
    # A process that stops using deadlines goes back to the threads it had,
    # without first waiting out the deadline of a cancelled watchdog, and the
    # next watchdog starts the thread again.
    mocker.patch.object(deadline._WatchdogScheduler, "_IDLE_SECONDS", 0.1)
    pending = deadline.DeadlineWatchdog(60)
    time.sleep(0.2)  # the thread is now asleep until the 60s deadline
    pending.cancel()
    thread = scheduler._thread
    thread.join(5)
    assert not thread.is_alive()
    left, right = socket.socketpair()
    with left, right:
        watchdog = deadline.DeadlineWatchdog(0.1)
        watchdog.watch(left)
        left.settimeout(5)
        assert left.recv(1) == b""
        assert watchdog.cancel() is True


def test_a_failing_watchdog_does_not_stop_the_others(scheduler, mocker):
    broken = deadline.DeadlineWatchdog(0.05)
    mocker.patch.object(broken, "_fire", side_effect=RuntimeError("bug"))
    left, right = socket.socketpair()
    with left, right:
        healthy = deadline.DeadlineWatchdog(0.2)
        healthy.watch(left)
        left.settimeout(5)
        assert left.recv(1) == b""
        assert healthy.cancel() is True
    assert scheduler._thread.is_alive()


def test_a_watchdog_scheduled_as_the_thread_goes_idle_still_fires(scheduler, mocker):
    # Hold the scheduler's lock across the end of the thread's idle wait, and
    # schedule a watchdog while holding it: the thread must see it rather than
    # exit, or a new thread must be started for it.
    mocker.patch.object(deadline._WatchdogScheduler, "_IDLE_SECONDS", 0.1)
    deadline.DeadlineWatchdog(60).cancel()
    time.sleep(0.05)  # the thread is now in its idle wait
    left, right = socket.socketpair()
    with left, right:
        with scheduler._condition:
            time.sleep(0.3)  # the idle wait times out; the thread waits for the lock
            watchdog = deadline.DeadlineWatchdog(0.1)
            watchdog.watch(left)
        left.settimeout(5)
        assert left.recv(1) == b""
        assert watchdog.cancel() is True


def test_a_watchdog_scheduled_while_the_idle_thread_exits_still_fires(scheduler, mocker):
    # The thread has left its loop but has not finished yet: it is still
    # alive, so schedule() must not count on it to fire the new watchdog.
    mocker.patch.object(deadline._WatchdogScheduler, "_IDLE_SECONDS", 0.1)
    run = deadline._WatchdogScheduler._run

    def slow_exit(self):
        run(self)
        time.sleep(1)

    mocker.patch.object(deadline._WatchdogScheduler, "_run", slow_exit)
    deadline.DeadlineWatchdog(60).cancel()
    exiting = scheduler._thread
    time.sleep(0.4)  # past the idle wait: the thread is in slow_exit
    assert exiting.is_alive()
    left, right = socket.socketpair()
    with left, right:
        watchdog = deadline.DeadlineWatchdog(0.1)
        watchdog.watch(left)
        left.settimeout(5)
        assert left.recv(1) == b""
        assert watchdog.cancel() is True


def test_the_watchdog_clock_ignores_a_replaced_time_monotonic(scheduler, mocker):
    # What freezegun does: replace time.monotonic, and every module attribute
    # that is the real one, with a clock frozen at an epoch time.
    real = time.monotonic

    def frozen():
        return 1_704_067_200.0

    mocker.patch.object(time, "monotonic", frozen)
    for name, value in list(vars(deadline).items()):
        if value is real:
            mocker.patch.object(deadline, name, frozen)
    left, right = socket.socketpair()
    with left, right:
        watchdog = deadline.DeadlineWatchdog(0.1)
        watchdog.watch(left)
        left.settimeout(5)
        assert left.recv(1) == b""
        assert watchdog.cancel() is True


def test_watch_after_the_deadline_shuts_the_socket_down_at_once():
    # A connection opened just after the deadline must not escape it.
    left, right = socket.socketpair()
    with left, right:
        watchdog = deadline.DeadlineWatchdog(60)
        watchdog._fire()
        watchdog.watch(left)
        left.settimeout(5)
        assert left.recv(1) == b""
        assert watchdog.cancel() is True


def test_the_deadline_wakes_a_blocked_write():
    # A request body still being sent to a peer that stopped reading.
    left, right = socket.socketpair()
    with left, right:
        watchdog = deadline.DeadlineWatchdog(60)
        watchdog.watch(left)
        left.settimeout(5)
        outcome = {}

        def send():
            started = time.monotonic()
            try:
                left.sendall(b"x" * 64 * 1024 * 1024)
            except OSError as exc:
                outcome["exc"] = exc
            outcome["elapsed"] = time.monotonic() - started

        sender = threading.Thread(target=send)
        sender.start()
        time.sleep(0.2)  # the send buffer is full; sendall is blocked
        watchdog._fire()
        sender.join(10)
        assert not isinstance(outcome.get("exc"), TimeoutError)
        assert isinstance(outcome.get("exc"), OSError)
        assert outcome["elapsed"] < 3
        watchdog.cancel()


@pytest.mark.parametrize("timeout", [float("nan"), float("inf"), float("-inf")])
def test_a_non_finite_timeout_is_refused(scheduler, timeout):
    # A NaN deadline would sit at the top of the shared heap and never fire,
    # holding back every other deadline in the process.
    with pytest.raises(ValueError, match="finite"):
        deadline.DeadlineWatchdog(timeout)
    assert scheduler._heap == []


def test_a_distant_deadline_does_not_stop_the_thread(scheduler):
    # Waiting until a deadline past threading.TIMEOUT_MAX would overflow
    # Condition.wait() and kill the shared thread.
    distant = deadline.DeadlineWatchdog(threading.TIMEOUT_MAX * 2)
    left, right = socket.socketpair()
    with left, right:
        soon = deadline.DeadlineWatchdog(0.1)
        soon.watch(left)
        left.settimeout(5)
        assert left.recv(1) == b""
        assert soon.cancel() is True
    time.sleep(0.2)  # the thread now waits for the distant deadline
    assert scheduler._thread.is_alive()
    assert distant.cancel() is False


@pytest.mark.skipif(not hasattr(time, "clock_gettime"), reason="needs time.clock_gettime")
def test_the_watchdog_clock_ignores_time_faked_before_import(scheduler, mocker):
    # The module may first be imported while freezegun has time frozen; the
    # clock it builds then must still be real.
    def frozen():
        return 1_704_067_200.0

    mocker.patch.object(time, "monotonic", frozen)
    mocker.patch.object(deadline, "_watchdog_clock", deadline._make_clock())
    assert deadline._watchdog_clock() < 1_000_000_000
    left, right = socket.socketpair()
    with left, right:
        watchdog = deadline.DeadlineWatchdog(0.1)
        watchdog.watch(left)
        left.settimeout(5)
        assert left.recv(1) == b""
        assert watchdog.cancel() is True


def test_cancelled_watchdogs_are_compacted_while_others_are_pending(scheduler):
    # One live watchdog keeps the heap from being all cancelled, so only the
    # bound on cancelled entries keeps a burst from accumulating.
    live = deadline.DeadlineWatchdog(60)
    for _ in range(500):
        deadline.DeadlineWatchdog(60).cancel()
    assert len(scheduler._heap) < 2 * deadline._WatchdogScheduler._COMPACT_MIN
    live.cancel()


def test_the_thread_waits_out_its_idle_time_after_a_burst(scheduler, mocker):
    # Cancelling everything wakes the thread, but it stays for _IDLE_SECONDS
    # in case more work follows, rather than exiting at once.
    mocker.patch.object(deadline._WatchdogScheduler, "_IDLE_SECONDS", 1.0)
    deadline.DeadlineWatchdog(60).cancel()
    thread = scheduler._thread
    time.sleep(0.3)
    assert thread.is_alive()
    # A wake-up with nothing to do (a late discard() after the thread already
    # skipped the cancelled entry) must not end the idle wait early.
    with scheduler._condition:
        scheduler._condition.notify()
    time.sleep(0.3)
    assert thread.is_alive()
    thread.join(5)
    assert not thread.is_alive()


def test_the_clock_fallback_ignores_time_faked_after_import(monkeypatch):
    # Where time.clock_gettime is missing (Windows), the clock holds the
    # time.monotonic it found when built, not whatever replaces it later.
    def frozen():
        return 1_704_067_200.0

    monkeypatch.delattr(time, "clock_gettime", raising=False)
    clock = deadline._make_clock()
    monkeypatch.setattr(time, "monotonic", frozen)
    assert clock() < 1_000_000_000


@pytest.mark.skipif(not hasattr(time, "clock_gettime"), reason="needs time.clock_gettime")
def test_the_clock_holds_the_clock_gettime_it_was_built_with(mocker):
    clock = deadline._make_clock()
    mocker.patch.object(time, "clock_gettime", lambda clock_id: 1_704_067_200.0)
    assert clock() < 1_000_000_000


def test_cancellations_among_many_pending_watchdogs_do_not_rebuild_the_heap(scheduler):
    # Rebuilding the heap is O(n) under the scheduler's lock, so it waits
    # until most of the heap is cancelled rather than every _COMPACT_MIN
    # cancellations.
    pending = [deadline.DeadlineWatchdog(60) for _ in range(300)]
    heap = scheduler._heap
    for watchdog in pending[: deadline._WatchdogScheduler._COMPACT_MIN * 2]:
        watchdog.cancel()
    assert scheduler._heap is heap
    for watchdog in pending:
        watchdog.cancel()


def test_the_clock_fallback_survives_freezegun(scheduler, monkeypatch):
    # Without time.clock_gettime (Windows), freezegun's sweep must still miss
    # the clock: it replaces time.monotonic and every module attribute that
    # is the real one, and the deadline would then never arrive.
    monkeypatch.delattr(time, "clock_gettime", raising=False)
    monkeypatch.setattr(deadline, "_watchdog_clock", deadline._make_clock())
    real = time.monotonic

    def frozen():
        return 1_704_067_200.0

    monkeypatch.setattr(time, "monotonic", frozen)
    for name, value in list(vars(deadline).items()):
        if value is real:
            monkeypatch.setattr(deadline, name, frozen)
    left, right = socket.socketpair()
    with left, right:
        watchdog = deadline.DeadlineWatchdog(0.1)
        watchdog.watch(left)
        left.settimeout(5)
        assert left.recv(1) == b""
        assert watchdog.cancel() is True


def test_cancelling_a_watchdog_that_already_fired_is_not_counted(scheduler):
    # Only a cancellation that leaves an entry behind in the heap counts
    # towards compaction.
    others = [deadline.DeadlineWatchdog(60) for _ in range(5)]  # no compaction resets the count
    watchdog = deadline.DeadlineWatchdog(60)
    watchdog._fire()
    before = scheduler._cancelled
    assert watchdog.cancel() is True
    assert scheduler._cancelled == before
    for other in others:
        other.cancel()


def test_a_small_heap_is_not_rebuilt_before_every_entry_is_cancelled(scheduler):
    # Below _COMPACT_MIN cancelled entries the heap is left alone (the thread
    # skips them) until all of it is cancelled; rebuilding whenever most of a
    # small heap is cancelled would cost an O(n) rebuild for nothing.
    pending = [deadline.DeadlineWatchdog(60) for _ in range(10)]
    heap = scheduler._heap
    for watchdog in pending[:6]:
        watchdog.cancel()
    assert scheduler._heap is heap
    for watchdog in pending[6:]:
        watchdog.cancel()


def test_the_cancelled_count_resets_once_the_heap_empties(scheduler):
    # The count only ever overcounts (the thread skips cancelled entries
    # without decrementing it); it starts again from zero once nothing is
    # pending, so a stale count cannot trigger needless rebuilds later.
    first = deadline.DeadlineWatchdog(0.1)
    deadline.DeadlineWatchdog(0.2)
    deadline.DeadlineWatchdog(0.3)
    first.cancel()  # one of three: left in the heap for the thread to skip
    assert scheduler._cancelled == 1
    give_up = time.monotonic() + 5
    while scheduler._heap and time.monotonic() < give_up:
        time.sleep(0.05)
    time.sleep(0.1)
    assert scheduler._cancelled == 0


def test_a_watchdog_used_as_a_context_manager_is_cancelled_on_leaving_the_block(scheduler):
    left, right = socket.socketpair()
    with left, right:
        with deadline.DeadlineWatchdog(60) as watchdog:
            watchdog.watch(left)
            (dup,) = watchdog._socks
        # Cancelled, not fired: the duplicate is released and the
        # connection left usable.
        assert dup.fileno() == -1
        assert watchdog.cancel() is False
        right.sendall(b"x")
        assert left.recv(1) == b"x"


def test_a_watchdog_used_as_a_context_manager_is_cancelled_when_the_block_raises(scheduler):
    with pytest.raises(KeyError):
        with deadline.DeadlineWatchdog(60) as watchdog:
            raise KeyError("the operation failed")
    assert watchdog._done
    assert watchdog.cancel() is False


def test_cancel_after_a_with_block_reports_that_the_watchdog_fired(scheduler):
    left, right = socket.socketpair()
    with left, right:
        with deadline.DeadlineWatchdog(0.1) as watchdog:
            watchdog.watch(left)
            left.settimeout(5)
            assert left.recv(1) == b""
        assert watchdog.cancel() is True
