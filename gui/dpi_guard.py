"""Keep CustomTkinter from rescaling the whole window to nothing.

CustomTkinter 5.2.2 works out a window's DPI scale from GetDpiForMonitor and
never checks the result. While a display is gone (a KVM switch pointed at the
other computer, a dock unplugged, an RDP session ending) the call fails, both
DPI values stay 0 and the scale comes back 0.0. Its 100 ms tracker then tells
every widget "your scale is now 0": the window collapses to 0x0 and each
<Configure> event raises ZeroDivisionError until a monitor is back — 1,107 of
them in ten seconds in one production log. The same query seeds the scale when
the window is created, so starting at logon with no display attached would
begin that way.

install() wraps the query: an answer that is not a plausible scale is replaced
by the last good one for that window (1.0 if there never was one), so the
tracker sees "no change" for the duration and rescales normally afterwards.

No CustomTkinter import here — the tracker class is passed in — so this can be
tested without the GUI toolkit.
"""

_MIN_SCALE = 0.5        # Windows never reports under 96 DPI (1.0)
_MAX_SCALE = 10.0

_QUERY_ATTR = "_pf_dpi_query"


def _plausible(value) -> float:
    """`value` as a float if it could be a real scale, else 0.0 (also for NaN)."""
    try:
        value = float(value)
    except (TypeError, ValueError):
        return 0.0
    return value if _MIN_SCALE <= value <= _MAX_SCALE else 0.0


def raw(tracker, window) -> float:
    """What Windows reports for `window` right now; 0.0 when it cannot say."""
    query = getattr(tracker, _QUERY_ATTR, None)
    try:
        if query is not None:
            return _plausible(query(tracker, window))
        return _plausible(tracker.get_window_dpi_scaling(window))
    except Exception:
        return 0.0


def install(tracker) -> bool:
    """Wrap `tracker.get_window_dpi_scaling`. Safe to call twice. Returns False,
    changing nothing, if the tracker does not look the way 5.2.2's does."""
    if getattr(tracker, _QUERY_ATTR, None) is not None:
        return True
    try:
        original = tracker.get_window_dpi_scaling.__func__
    except AttributeError:
        return False

    def safe(cls, window):
        value = raw(cls, window)
        if value:
            return value
        try:
            last = _plausible(cls.window_dpi_scaling_dict.get(window))
        except Exception:
            last = 0.0
        return last or 1.0

    setattr(tracker, _QUERY_ATTR, original)
    tracker.get_window_dpi_scaling = classmethod(safe)
    return True
