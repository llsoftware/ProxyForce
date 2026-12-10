"""gui.dpi_guard — the wrapper that stops CustomTkinter rescaling the window to
nothing when Windows cannot report a monitor's DPI (KVM switch, undocking)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from gui import dpi_guard


def _tracker(answers):
    """A stand-in shaped like customtkinter's ScalingTracker: a classmethod that
    returns the next canned answer (or raises it)."""
    class Tracker:
        window_dpi_scaling_dict = {}
        calls = 0

        @classmethod
        def get_window_dpi_scaling(cls, window):
            cls.calls += 1
            value = answers.pop(0)
            if isinstance(value, Exception):
                raise value
            return value
    return Tracker


class GuardTests(unittest.TestCase):

    def test_a_real_scale_passes_straight_through(self):
        t = _tracker([1.5])
        self.assertTrue(dpi_guard.install(t))
        self.assertEqual(t.get_window_dpi_scaling("w"), 1.5)

    def test_zero_keeps_the_last_good_scale(self):
        """The production failure: GetDpiForMonitor fails while the display is
        gone, CustomTkinter returns (0 + 0) / 192 and rescales everything by 0."""
        t = _tracker([0.0])
        dpi_guard.install(t)
        t.window_dpi_scaling_dict["w"] = 1.5
        self.assertEqual(t.get_window_dpi_scaling("w"), 1.5)

    def test_zero_with_no_history_is_one(self):
        """Started with no display attached: the first query seeds the scale."""
        t = _tracker([0.0])
        dpi_guard.install(t)
        self.assertEqual(t.get_window_dpi_scaling("w"), 1.0)

    def test_a_poisoned_history_is_not_reused(self):
        t = _tracker([0.0])
        dpi_guard.install(t)
        t.window_dpi_scaling_dict["w"] = 0.0
        self.assertEqual(t.get_window_dpi_scaling("w"), 1.0)

    def test_nonsense_answers_are_rejected(self):
        for bad in (float("nan"), float("inf"), -1.0, 0.01, 500.0, None, "x"):
            t = _tracker([bad])
            dpi_guard.install(t)
            t.window_dpi_scaling_dict["w"] = 2.0
            self.assertEqual(t.get_window_dpi_scaling("w"), 2.0, bad)

    def test_an_exception_in_the_query_is_survived(self):
        t = _tracker([OSError("no window")])
        dpi_guard.install(t)
        t.window_dpi_scaling_dict["w"] = 1.25
        self.assertEqual(t.get_window_dpi_scaling("w"), 1.25)

    def test_recovers_when_the_monitor_is_back(self):
        t = _tracker([1.5, 0.0, 0.0, 2.0])
        dpi_guard.install(t)
        seen = []
        for _ in range(4):
            value = t.get_window_dpi_scaling("w")
            t.window_dpi_scaling_dict["w"] = value      # what the tracker does
            seen.append(value)
        self.assertEqual(seen, [1.5, 1.5, 1.5, 2.0])

    def test_raw_reports_the_failure_instead_of_hiding_it(self):
        """The window-size memory must know the reading failed, not be told the
        old scale still applies."""
        t = _tracker([0.0, 1.5])
        dpi_guard.install(t)
        t.window_dpi_scaling_dict["w"] = 1.5
        self.assertEqual(dpi_guard.raw(t, "w"), 0.0)
        self.assertEqual(dpi_guard.raw(t, "w"), 1.5)

    def test_installing_twice_does_not_wrap_twice(self):
        t = _tracker([1.5])
        self.assertTrue(dpi_guard.install(t))
        self.assertTrue(dpi_guard.install(t))
        self.assertEqual(t.get_window_dpi_scaling("w"), 1.5)
        self.assertEqual(t.calls, 1)

    def test_an_unexpected_tracker_is_left_alone(self):
        class Odd:
            pass
        self.assertFalse(dpi_guard.install(Odd))


class SingleInstanceNameTests(unittest.TestCase):
    """main.py's mutex name once had its backslash doubled: Windows rejected the
    name, CreateMutexW failed every time and the guard never held."""

    def test_the_mutex_name_has_exactly_one_backslash(self):
        import ast
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "main.py")
        with open(path, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        names = [node.value.value for node in ast.walk(tree)
                 if isinstance(node, ast.Assign)
                 and getattr(node.targets[0], "id", "") == "_SINGLE_INST_NAME"]
        self.assertEqual(len(names), 1)
        self.assertEqual(names[0].count(chr(92)), 1)
        self.assertTrue(names[0].startswith("Global" + chr(92)))


if __name__ == "__main__":
    unittest.main()
