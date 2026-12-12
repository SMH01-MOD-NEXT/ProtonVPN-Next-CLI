"""Tests for AmneziaWG handshake verification.

Mirrors the Android client's ConnectionVerificationModeTest so both platforms
agree on the log predicates, the deadline and the reconnect behaviour.
"""

import os
import tempfile
import unittest

from pvpn_cli.handshake import (
    DEFAULT_MODE,
    DEFAULT_TIMEOUT_SECONDS,
    HEALTH_PENDING,
    HEALTH_STALLED,
    HEALTH_VERIFIED,
    MAX_TIMEOUT_SECONDS,
    MIN_TIMEOUT_SECONDS,
    MODE_DISABLED,
    MODE_HANDSHAKE,
    HandshakeCounters,
    HandshakeTracker,
    count_handshake_events,
    handshake_succeeded,
    is_handshake_attempt,
    is_handshake_success,
    normalize_mode,
    normalize_timeout,
    nudge_tunnel,
    reset_log,
    wait_for_handshake,
)

SUCCESS_LINE = "DEBUG: (awg0) 2026/08/04 12:30:11 peer(HkvZ…jaQ8) - Received handshake response"
ATTEMPT_LINE = "DEBUG: (awg0) 2026/08/04 12:30:11 peer(HkvZ…jaQ8) - Sending handshake initiation"
WORKER_LINE = "DEBUG: (awg0) 2026/08/04 12:30:11 Routine: handshake worker 7 - started"


class LogPredicateTest(unittest.TestCase):
    def test_success_line_is_detected(self):
        self.assertTrue(is_handshake_success(SUCCESS_LINE))
        self.assertTrue(is_handshake_success("Handshake response received"))

    def test_attempt_line_is_detected(self):
        self.assertTrue(is_handshake_attempt(ATTEMPT_LINE))
        self.assertFalse(is_handshake_success(ATTEMPT_LINE))

    def test_worker_startup_is_not_a_handshake(self):
        self.assertFalse(is_handshake_success(WORKER_LINE))
        self.assertFalse(is_handshake_attempt(WORKER_LINE))

    def test_empty_input_is_safe(self):
        self.assertFalse(is_handshake_success(""))
        self.assertFalse(is_handshake_attempt(None))


class SettingsNormalizationTest(unittest.TestCase):
    def test_only_two_modes_are_supported(self):
        self.assertEqual(normalize_mode("disabled"), MODE_DISABLED)
        self.assertEqual(normalize_mode("handshake"), MODE_HANDSHAKE)

    def test_unknown_mode_falls_back_to_the_default(self):
        self.assertEqual(normalize_mode("aggressive"), DEFAULT_MODE)
        self.assertEqual(normalize_mode(None), DEFAULT_MODE)

    def test_mode_synonyms(self):
        self.assertEqual(normalize_mode("off"), MODE_DISABLED)
        self.assertEqual(normalize_mode("handshake_only"), MODE_HANDSHAKE)

    def test_timeout_defaults_to_five_seconds(self):
        self.assertEqual(DEFAULT_TIMEOUT_SECONDS, 5)
        self.assertEqual(normalize_timeout(None), 5)
        self.assertEqual(normalize_timeout("nonsense"), 5)

    def test_timeout_is_clamped_like_android(self):
        self.assertEqual(normalize_timeout(1), MIN_TIMEOUT_SECONDS)
        self.assertEqual(normalize_timeout(120), MAX_TIMEOUT_SECONDS)
        self.assertEqual(normalize_timeout("8"), 8)


class LogCountingTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.log_path = os.path.join(self.directory.name, "awg.log")

    def write(self, *lines):
        with open(self.log_path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")

    def test_missing_log_yields_zero_counters(self):
        counters = count_handshake_events(os.path.join(self.directory.name, "absent.log"))
        self.assertEqual(counters, HandshakeCounters(0, 0))

    def test_counts_attempts_and_successes(self):
        self.write(WORKER_LINE, ATTEMPT_LINE, SUCCESS_LINE, ATTEMPT_LINE)
        counters = count_handshake_events(self.log_path)
        self.assertEqual(counters.attempts, 2)
        self.assertEqual(counters.successes, 1)
        self.assertTrue(counters.renegotiating)

    def test_success_requires_a_response(self):
        self.write(ATTEMPT_LINE)
        self.assertFalse(handshake_succeeded(self.log_path))
        self.write(ATTEMPT_LINE, SUCCESS_LINE)
        self.assertTrue(handshake_succeeded(self.log_path))

    def test_wait_returns_immediately_on_success(self):
        self.write(ATTEMPT_LINE, SUCCESS_LINE)
        slept = []
        self.assertTrue(
            wait_for_handshake(self.log_path, 5, sleep=slept.append, monotonic=lambda: 0.0)
        )
        self.assertEqual(slept, [])

    def test_wait_times_out_without_a_response(self):
        self.write(ATTEMPT_LINE)
        clock = {"now": 0.0}

        def monotonic():
            return clock["now"]

        def sleep(seconds):
            clock["now"] += seconds

        self.assertFalse(
            wait_for_handshake(self.log_path, 5, sleep=sleep, monotonic=monotonic)
        )
        self.assertGreaterEqual(clock["now"], 5)

    def test_wait_ignores_handshakes_from_a_previous_tunnel(self):
        self.write(ATTEMPT_LINE, SUCCESS_LINE)
        clock = {"now": 0.0}
        self.assertFalse(
            wait_for_handshake(
                self.log_path,
                5,
                baseline_successes=1,
                sleep=lambda seconds: clock.__setitem__("now", clock["now"] + seconds),
                monotonic=lambda: clock["now"],
            )
        )

    def test_wait_accepts_a_truncated_log_as_a_new_tunnel(self):
        self.write(ATTEMPT_LINE, SUCCESS_LINE)
        self.assertTrue(
            wait_for_handshake(
                self.log_path, 5, baseline_successes=7, sleep=lambda _s: None, monotonic=lambda: 0.0
            )
        )

    def test_reset_log_empties_the_engine_log(self):
        self.write(ATTEMPT_LINE, SUCCESS_LINE)
        self.assertTrue(reset_log(self.log_path))
        self.assertEqual(count_handshake_events(self.log_path), HandshakeCounters(0, 0))

    def test_reset_log_reports_a_log_it_cannot_empty(self):
        # A directory stands in for an engine still holding the log on Windows.
        self.assertFalse(reset_log(self.directory.name))

    def test_new_tunnel_answering_one_handshake_is_detected_after_a_reset(self):
        # Regression: the previous tunnel answered exactly one handshake, the
        # engine truncated the log when it started and the new tunnel answered
        # exactly one handshake as well.  A baseline counted from the old log
        # equals the new count and hides the response, which reported a working
        # Windows tunnel as dead, so the log is emptied before connecting.
        self.write(ATTEMPT_LINE, SUCCESS_LINE)
        stale_baseline = count_handshake_events(self.log_path).successes
        self.assertTrue(reset_log(self.log_path))
        self.write(ATTEMPT_LINE, SUCCESS_LINE)
        self.assertFalse(
            wait_for_handshake(
                self.log_path,
                0,
                baseline_successes=stale_baseline,
                sleep=lambda _s: None,
                monotonic=lambda: 0.0,
            )
        )
        self.assertTrue(
            wait_for_handshake(
                self.log_path, 5, baseline_successes=0, sleep=lambda _s: None, monotonic=lambda: 0.0
            )
        )


class HandshakeTrackerTest(unittest.TestCase):
    def test_pending_until_the_first_response(self):
        tracker = HandshakeTracker(5)
        self.assertEqual(tracker.update(HandshakeCounters(1, 0), now=0.0), HEALTH_PENDING)
        self.assertFalse(tracker.verified)

    def test_verified_after_a_response(self):
        tracker = HandshakeTracker(5)
        self.assertEqual(tracker.update(HandshakeCounters(1, 1), now=0.0), HEALTH_VERIFIED)
        self.assertTrue(tracker.verified)

    def test_rekey_does_not_break_a_verified_tunnel(self):
        tracker = HandshakeTracker(5)
        tracker.update(HandshakeCounters(1, 1), now=0.0)
        # AmneziaWG rekeys every two minutes; a brief pending handshake is normal.
        self.assertEqual(tracker.update(HandshakeCounters(2, 1), now=120.0), HEALTH_VERIFIED)
        self.assertEqual(tracker.update(HandshakeCounters(2, 2), now=120.4), HEALTH_VERIFIED)

    def test_unanswered_handshake_stalls_after_the_deadline(self):
        tracker = HandshakeTracker(5)
        tracker.update(HandshakeCounters(1, 1), now=0.0)
        # A DPI reset makes the engine retry a handshake that nobody answers.
        self.assertEqual(tracker.update(HandshakeCounters(2, 1), now=10.0), HEALTH_VERIFIED)
        self.assertEqual(tracker.update(HandshakeCounters(3, 1), now=14.9), HEALTH_VERIFIED)
        self.assertEqual(tracker.update(HandshakeCounters(3, 1), now=15.0), HEALTH_STALLED)

    def test_custom_timeout_is_honoured(self):
        tracker = HandshakeTracker(30)
        tracker.update(HandshakeCounters(1, 1), now=0.0)
        tracker.update(HandshakeCounters(2, 1), now=1.0)
        self.assertEqual(tracker.update(HandshakeCounters(2, 1), now=20.0), HEALTH_VERIFIED)
        self.assertEqual(tracker.update(HandshakeCounters(2, 1), now=31.0), HEALTH_STALLED)

    def test_truncated_log_resets_the_tracker(self):
        tracker = HandshakeTracker(5)
        tracker.update(HandshakeCounters(4, 4), now=0.0)
        self.assertEqual(tracker.update(HandshakeCounters(1, 0), now=1.0), HEALTH_PENDING)
        self.assertFalse(tracker.verified)



class WaitNudgeTest(unittest.TestCase):
    """An idle tunnel (include-mode split tunneling) must still be handed packets."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.log_path = os.path.join(self.directory.name, "awg.log")
        self.write(ATTEMPT_LINE)

    def write(self, *lines):
        with open(self.log_path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")

    def wait(self, nudge, timeout=3):
        clock = {"now": 0.0}
        result = wait_for_handshake(
            self.log_path,
            timeout,
            poll_interval=0.5,
            sleep=lambda seconds: clock.__setitem__("now", clock["now"] + seconds),
            monotonic=lambda: clock["now"],
            nudge=lambda: nudge(clock["now"]),
            nudge_interval=1.0,
        )
        return result

    def test_idle_tunnel_is_nudged_every_interval_until_the_deadline(self):
        nudges = []
        self.assertFalse(self.wait(nudges.append))
        self.assertEqual(nudges, [0.0, 1.0, 2.0])

    def test_answered_handshake_is_not_nudged(self):
        self.write(ATTEMPT_LINE, SUCCESS_LINE)
        nudges = []
        self.assertTrue(self.wait(nudges.append))
        self.assertEqual(nudges, [])

    def test_failing_nudge_does_not_abort_the_wait(self):
        def refuse(_now):
            raise OSError("network is unreachable")

        self.assertFalse(self.wait(refuse, timeout=1))


class TunnelNudgeTest(unittest.TestCase):
    class FakeSocket:
        def __init__(self, refuse_bind=False):
            self.refuse_bind = refuse_bind
            self.options = []
            self.sent = []
            self.closed = False

        def setsockopt(self, level, option, value):
            if self.refuse_bind:
                raise PermissionError("binding refused")
            self.options.append((level, option, value))

        def setblocking(self, flag):
            pass

        def sendto(self, payload, address):
            self.sent.append((payload, address))

        def close(self):
            self.closed = True

    def nudge(self, dns_ips, sock, platform_name="linux"):
        return nudge_tunnel(dns_ips, socket_factory=lambda family, kind: sock, platform_name=platform_name)

    def test_query_goes_to_the_first_ipv4_resolver_through_the_tunnel(self):
        sock = self.FakeSocket()
        self.assertTrue(self.nudge("2606:4700:4700::1111, 10.2.0.1, 1.1.1.1", sock))
        self.assertEqual([address for _payload, address in sock.sent], [("10.2.0.1", 53)])
        self.assertEqual(sock.options[0][2], b"awg0\0")
        self.assertTrue(sock.closed)

    def test_nothing_is_sent_when_the_interface_binding_is_refused(self):
        sock = self.FakeSocket(refuse_bind=True)
        self.assertFalse(self.nudge("10.2.0.1", sock))
        self.assertEqual(sock.sent, [])
        self.assertTrue(sock.closed)

    def test_other_platforms_and_unusable_resolvers_are_skipped(self):
        sock = self.FakeSocket()
        self.assertFalse(self.nudge("10.2.0.1", sock, platform_name="win32"))
        self.assertFalse(self.nudge("2606:4700:4700::1111, bogus", sock))
        self.assertEqual(sock.sent, [])


if __name__ == "__main__":
    unittest.main()
