"""
ProxyForce - Main GUI Application
Sidebar-navigation UI with light/dark theme support (CustomTkinter v2.0).
"""

import sys
import os
import math
import threading
import queue
import re
import time
from datetime import datetime
import logging
import tkinter as tk
from tkinter import messagebox, filedialog, ttk
from tkinter import font as tkfont

import customtkinter as ctk

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(BASE_DIR, ".."))

from gui import dpi_guard

# Must happen before any window exists: the first DPI query seeds the scale.
dpi_guard.install(ctk.ScalingTracker)

from core.config_store import (
    load_config, save_config, save_autostart, auth_config_warnings,
    rep_config_warnings, consume_legacy_auto_bypass_flag,
    autostart_task_info, AUTOSTART_FIX_COMMAND,
)
from core import reputation as rep
from core import forward_failures
from core.singbox_controller import (
    SingBoxController, SingBoxState, make_proxy_config, normalize_bypass_entry,
    probe_connect, _CONNECT_PROBE_PORTS,
)
from core import updater
from core._version import __version__ as _PF_VERSION

try:
    from PIL import Image
    from gui.icon_renderer import (
        LOGO_ACCENT, LOGO_BG, LOGO_R_CIRCLE, LOGO_R_HEX,
        STATE_COLORS, frame_count, render_logo,
    )
    _HAS_PIL = True
except ImportError:
    _HAS_PIL = False
    LOGO_BG = (13, 15, 26)
    LOGO_ACCENT = (59, 130, 246)
    LOGO_R_CIRCLE = 0.42
    LOGO_R_HEX = 0.34
    STATE_COLORS = {
        "running": (52, 211, 153),
        "starting": (251, 191, 36),
        "stopping": (251, 191, 36),
        "error": (248, 113, 113),
        "stopped": (100, 116, 139),
        "waiting": (100, 116, 139),
    }

try:
    # ImageTk needs Pillow's Tk binding (_imagingtk); used for the canvas + window
    # icons. A separate guard so a missing binding can't also disable the tray.
    from PIL import ImageTk
    _HAS_IMAGETK = True
except Exception:
    _HAS_IMAGETK = False

try:
    import pystray
    _HAS_TRAY = _HAS_PIL          # the tray needs Pillow to render its icon
except ImportError:
    _HAS_TRAY = False

_APP_VERSION = _PF_VERSION
_LOG = logging.getLogger("proxyforce.gui")
DATA_DIR    = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "ProxyForce")
SINGBOX_LOG = os.path.join(DATA_DIR, "singbox", "singbox.log")
_ANSI_RE    = re.compile(r"\x1b\[[0-9;]*m")
_SB_LOG_READ_MAX = 512 * 1024   # engine-log bytes consumed per 2 s poll
ANIM_INTERVAL_MS = 125  # sidebar pulse cadence while a state is animating (8 fps)


# ── Palette ───────────────────────────────────────────────────────────────────
# Every value is a (light_hex, dark_hex) tuple accepted by CTk widgets.
# Raw-tk widgets use cc(key) to get the current-mode hex.
THEME = {
    "bg":         ("#F0F4FF", "#0F1117"),
    "surface":    ("#FFFFFF", "#1A1D27"),
    "sidebar":    ("#E2E8F5", "#0B0D14"),
    "card":       ("#FFFFFF", "#1E2130"),
    "card2":      ("#F4F7FF", "#252840"),
    "border":     ("#DDE3F0", "#2A2F45"),
    "nav_hover":  ("#D4DCF0", "#161924"),
    "nav_act":    ("#C8D2EC", "#1B1E2E"),
    "accent":     ("#2563EB", "#3B82F6"),
    "accent_dk":  ("#1D4ED8", "#2563EB"),
    "stop_bg":    ("#DC2626", "#7F1D1D"),
    "stop_hov":   ("#EF4444", "#F87171"),
    "green":      ("#059669", "#34D399"),
    "red":        ("#DC2626", "#F87171"),
    "yellow":     ("#B45309", "#FBBF24"),
    "text":       ("#1E293B", "#E2E8F0"),
    "muted":      ("#94A3B8", "#64748B"),
    "input_bg":   ("#F8FAFF", "#13151E"),
    # Hero card tints driven by proxy state
    "hero_run":   ("#EDFAF4", "#071C12"),
    "hero_err":   ("#FEF2F2", "#1C0707"),
    "hero_warn":  ("#FFFBEB", "#1C1307"),
}


def cc(key: str) -> str:
    """Return the current-mode hex for a theme key (for raw-tk widgets)."""
    mode = ctk.get_appearance_mode().lower()
    return THEME[key][0 if mode == "light" else 1]


# ── State → UI mapping ────────────────────────────────────────────────────────
# (label, color-key, hero-bg-key)
STATE_UI = {
    "running":  ("ACTIVE",    "green",  "hero_run"),
    "starting": ("STARTING…", "yellow", "hero_warn"),
    "stopping": ("STOPPING…", "yellow", "hero_warn"),
    "error":    ("ERROR",     "red",    "hero_err"),
    "stopped":  ("STOPPED",   "muted",  "card"),
    "waiting":  ("NO HOST",   "muted",  "card"),
}

LOG_COLOR_KEYS = {
    "info":    "text",
    "debug":   "muted",
    "error":   "red",
    "warning": "yellow",
    "success": "green",
}

_AUTH_DISPLAY  = {"none": "None", "basic": "Basic", "ntlm": "NTLM"}
_AUTH_INTERNAL = {v: k for k, v in _AUTH_DISPLAY.items()}

_APPEARANCE_MAP  = {"☀ Light": "light", "🖥 Auto": "system", "🌙 Dark": "dark"}
_APPEARANCE_RMAP = {v: k for k, v in _APPEARANCE_MAP.items()}

# sing-box log verbosity (must match core.singbox_controller._SINGBOX_LOG_LEVELS).
_LOGLEVEL_DISPLAY  = {"info": "Info", "debug": "Debug (verbose)", "warn": "Warnings only"}
_LOGLEVEL_INTERNAL = {v: k for k, v in _LOGLEVEL_DISPLAY.items()}


# ─────────────────────────────────────────────────────────────────────────────
# Sidebar navigation button
# ─────────────────────────────────────────────────────────────────────────────
class _NavBtn:
    """Icon + label sidebar nav item with left accent bar and hover state."""

    def __init__(self, parent, icon: str, label: str, on_click):
        self._active   = False
        self._on_click = on_click

        self.f = ctk.CTkFrame(parent, fg_color="transparent",
                               corner_radius=6, cursor="hand2")
        # 3-px left accent bar (raw tk.Frame so we can color it exactly)
        self._bar = tk.Frame(self.f, width=3, bg=cc("sidebar"))
        self._bar.pack(side="left", fill="y")

        mid = ctk.CTkFrame(self.f, fg_color="transparent")
        mid.pack(side="left", fill="both", expand=True, padx=(10, 8), pady=9)

        self._ico = ctk.CTkLabel(mid, text=icon,
                                  font=ctk.CTkFont("Segoe UI", 15),
                                  text_color=THEME["muted"])
        self._ico.pack(side="left")

        self._lbl = ctk.CTkLabel(mid, text=label,
                                  font=ctk.CTkFont("Segoe UI", 11),
                                  text_color=THEME["muted"])
        self._lbl.pack(side="left", padx=10)

        for w in (self.f, mid, self._ico, self._lbl, self._bar):
            w.bind("<Button-1>", lambda e: self._on_click())
            w.bind("<Enter>",    lambda e: self._hover(True))
            w.bind("<Leave>",    lambda e: self._hover(False))

    def pack(self, **kw):
        self.f.pack(**kw)

    def _hover(self, on: bool):
        if not self._active:
            self.f.configure(fg_color=THEME["nav_hover"] if on else "transparent")

    def set_active(self, v: bool):
        self._active = v
        self.f.configure(fg_color=THEME["nav_act"] if v else "transparent")
        self._bar.configure(bg=cc("accent") if v else cc("sidebar"))
        col    = THEME["text"] if v else THEME["muted"]
        weight = "bold" if v else "normal"
        self._ico.configure(text_color=col)
        self._lbl.configure(text_color=col,
                             font=ctk.CTkFont("Segoe UI", 11, weight=weight))

    def repaint(self):
        self.set_active(self._active)


# ─────────────────────────────────────────────────────────────────────────────
# Stat card
# ─────────────────────────────────────────────────────────────────────────────
class StatCard(ctk.CTkFrame):
    def __init__(self, parent, label: str, initial: str = "0", **kwargs):
        super().__init__(parent, fg_color=THEME["card"],
                         corner_radius=10, border_width=1,
                         border_color=THEME["border"], **kwargs)
        self._accent_bar = tk.Frame(self, bg=cc("accent"), height=3)
        self._accent_bar.pack(fill="x")

        inner = ctk.CTkFrame(self, fg_color="transparent")
        inner.pack(fill="both", expand=True, padx=14, pady=12)

        self._val = ctk.CTkLabel(inner, text=initial,
                                  font=ctk.CTkFont("Segoe UI", 22, weight="bold"),
                                  text_color=THEME["accent"])
        self._val.pack(anchor="w")
        ctk.CTkLabel(inner, text=label.upper(),
                     font=ctk.CTkFont("Segoe UI", 9, weight="bold"),
                     text_color=THEME["muted"]).pack(anchor="w")

    def update_value(self, val: str):
        self._val.configure(text=val)

    def repaint_theme(self):
        self._accent_bar.configure(bg=cc("accent"))


class _CountStrip(ctk.CTkFrame):
    """The same counters a row of StatCards would show, on one line.

    The Scanning tab exists for the table at the bottom of it; these numbers
    are a header for that table, and a row of 70-pixel cards costs more height
    than it is worth once the page also carries the per-source panel."""

    def __init__(self, parent, cells, **kwargs):
        super().__init__(parent, fg_color="transparent", **kwargs)
        self._cells = {}
        for i, (key, text) in enumerate(cells):
            cell = ctk.CTkFrame(self, fg_color="transparent")
            cell.pack(side="left", padx=(0 if i == 0 else 24, 0))
            var = tk.StringVar(value="0")
            value = ctk.CTkLabel(cell, textvariable=var,
                                 font=ctk.CTkFont("Segoe UI", 16, weight="bold"),
                                 text_color=THEME["accent"])
            value.pack(side="left")
            ctk.CTkLabel(cell, text=text.upper(),
                         font=ctk.CTkFont("Segoe UI", 9, weight="bold"),
                         text_color=THEME["muted"]).pack(side="left", padx=(6, 0))
            self._cells[key] = (var, value)

    def set(self, key, value: str, colour_key: str = "accent"):
        var, label = self._cells[key]
        var.set(value)
        label.configure(text_color=THEME[colour_key])


# ─────────────────────────────────────────────────────────────────────────────
# Log panel
# ─────────────────────────────────────────────────────────────────────────────
class LogPanel(ctk.CTkFrame):
    _MAX_LINES = 2000  # keep long sessions from growing the Text widget unbounded

    def __init__(self, parent, title: str = "EVENT LOG", **kwargs):
        super().__init__(parent, fg_color=THEME["card"],
                         corner_radius=10, border_width=1,
                         border_color=THEME["border"], **kwargs)
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.pack(fill="x", padx=14, pady=(10, 4))

        ctk.CTkLabel(hdr, text=title,
                     font=ctk.CTkFont("Consolas", 10, weight="bold"),
                     text_color=THEME["muted"]).pack(side="left")

        clr = ctk.CTkLabel(hdr, text="CLEAR",
                           font=ctk.CTkFont("Consolas", 10, weight="bold"),
                           text_color=THEME["muted"], cursor="hand2")
        clr.pack(side="right")
        clr.bind("<Button-1>", lambda e: self.clear())
        clr.bind("<Enter>",    lambda e: clr.configure(text_color=THEME["accent"]))
        clr.bind("<Leave>",    lambda e: clr.configure(text_color=THEME["muted"]))

        self._wrap = tk.Frame(self, bg=cc("input_bg"))
        self._wrap.pack(fill="both", expand=True, padx=14, pady=(0, 14))

        self._text = tk.Text(
            self._wrap, bg=cc("input_bg"), fg=cc("text"),
            font=("Consolas", 9), relief="flat",
            padx=10, pady=8, state="disabled", wrap="word",
            insertbackground=cc("accent"),
            selectbackground=cc("border"))
        self._sb = tk.Scrollbar(
            self._wrap, command=self._text.yview,
            bg=cc("border"), troughcolor=cc("input_bg"),
            activebackground=cc("muted"))
        self._text.configure(yscrollcommand=self._sb.set)
        self._sb.pack(side="right", fill="y")
        self._text.pack(fill="both", expand=True)
        self._apply_tags()

    def _apply_tags(self):
        for level, key in LOG_COLOR_KEYS.items():
            self._text.tag_config(level, foreground=cc(key))
        self._text.tag_config("ts", foreground=cc("muted"))

    def log(self, msg: str, level: str = "info"):
        ts = time.strftime("%H:%M:%S")
        self._text.configure(state="normal")
        self._text.insert("end", f"[{ts}] ", "ts")
        self._text.insert("end", msg + "\n", level)
        overflow = int(self._text.index("end-1c").split(".")[0]) - self._MAX_LINES
        if overflow > 0:
            self._text.delete("1.0", f"{overflow + 1}.0")
        self._text.see("end")
        self._text.configure(state="disabled")

    def clear(self):
        self._text.configure(state="normal")
        self._text.delete("1.0", "end")
        self._text.configure(state="disabled")

    def repaint_theme(self):
        ib = cc("input_bg")
        self._wrap.configure(bg=ib)
        self._text.configure(bg=ib, fg=cc("text"),
                             insertbackground=cc("accent"),
                             selectbackground=cc("border"))
        self._sb.configure(bg=cc("border"), troughcolor=ib,
                           activebackground=cc("muted"))
        self._apply_tags()


# ─────────────────────────────────────────────────────────────────────────────
# Sites panel  —  what the dashboard shows instead of a scrolling log
# ─────────────────────────────────────────────────────────────────────────────
def _ago(ts: float) -> str:
    """Compact relative time: the Sites and Scanning views update every second,
    so absolute clock times would just be noise."""
    if not ts:
        return "never"
    d = max(0, int(time.time() - ts))
    if d < 5:
        return "just now"
    if d < 60:
        return f"{d}s ago"
    if d < 3600:
        return f"{d // 60}m ago"
    if d < 86400:
        return f"{d // 3600}h ago"
    return f"{d // 86400}d ago"


def _until(ts: float) -> str:
    """The mirror of _ago, for when a daily API budget rolls over."""
    if not ts:
        return "—"
    d = max(0, int(ts - time.time()))
    if d < 60:
        return f"{d}s"
    if d < 3600:
        return f"{d // 60}m"
    h, m = d // 3600, (d % 3600) // 60
    return f"{h}h {m}m" if m else f"{h}h"


# Verdict -> (glyph, theme colour key, sort rank). Flagged sorts to the top so a
# detection is never buried under hundreds of clean rows.
_REP_UI = {
    rep.MALICIOUS: ("⚠ FLAGGED", "red",    0),
    rep.ERROR:     ("— error",   "yellow", 1),
    "pending":     ("… checking", "accent", 2),
    rep.UNKNOWN:   ("? unknown",      "muted",  3),
    rep.CLEAN:     ("✓ clean",   "green",  4),
    # Your decision, not a provider's — and it reads as one, so a row nobody
    # remembers clearing can be traced back to a person rather than a source.
    rep.ALLOWED:   ("★ allowed",  "accent", 5),
    "":            ("—",         "muted",  6),
}


# One column per reputation source, in the order the scan tiers run, so a row
# shows who has already been past this host and who has not got to it yet.
# (column key, provider name, heading)
_CHECK_COLS = (("feeds", "feeds", "Feeds"),
               ("gsb", "safebrowsing", "GSB"),
               ("vt", "virustotal", "VT"))

# What that source said. "·" is the important one: not checked — no key, still
# queued, or a tier that never ran.
_CHECK_GLYPH = {rep.CLEAN: "✓", rep.MALICIOUS: "⚠",
                rep.UNKNOWN: "?", rep.ERROR: "!"}
_CHECK_NONE = "·"
# Sort rank when a source column's heading is clicked: what it flagged first,
# what it has not looked at last.
_CHECK_RANK = {rep.MALICIOUS: 0, rep.ERROR: 1, rep.UNKNOWN: 2, rep.CLEAN: 3}


class ConnectionFeed(ctk.CTkFrame):
    """Live scrolling view of connections as sing-box makes them.

    This is the dashboard's whole job: watch what is actually going out, in
    order, as it happens, and notice anything that looks wrong. It is a feed
    rather than a table on purpose — the sequence and timing are the signal.
    Diagnostics do not belong here; they stay on the Log tab.
    """

    _MAX_LINES = 2000

    def __init__(self, parent, **kwargs):
        super().__init__(parent, fg_color=THEME["card"], corner_radius=10,
                         border_width=1, border_color=THEME["border"], **kwargs)
        self._paused = False
        self._count = 0

        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.pack(fill="x", padx=14, pady=(10, 4))
        ctk.CTkLabel(hdr, text="LIVE CONNECTIONS",
                     font=ctk.CTkFont("Consolas", 10, weight="bold"),
                     text_color=THEME["muted"]).pack(side="left")
        self._count_var = tk.StringVar(value="")
        ctk.CTkLabel(hdr, textvariable=self._count_var,
                     font=ctk.CTkFont("Consolas", 10),
                     text_color=THEME["muted"]).pack(side="left", padx=(10, 0))

        clr = ctk.CTkLabel(hdr, text="CLEAR",
                           font=ctk.CTkFont("Consolas", 10, weight="bold"),
                           text_color=THEME["muted"], cursor="hand2")
        clr.pack(side="right")
        clr.bind("<Button-1>", lambda e: self.clear())
        clr.bind("<Enter>", lambda e: clr.configure(text_color=THEME["accent"]))
        clr.bind("<Leave>", lambda e: clr.configure(text_color=THEME["muted"]))

        # Pausing matters on a busy machine: without it the view scrolls away
        # from whatever the user just spotted and wanted to read.
        self._pause_lbl = ctk.CTkLabel(
            hdr, text="PAUSE", font=ctk.CTkFont("Consolas", 10, weight="bold"),
            text_color=THEME["muted"], cursor="hand2")
        self._pause_lbl.pack(side="right", padx=(0, 14))
        self._pause_lbl.bind("<Button-1>", lambda e: self.toggle_pause())

        self._wrap = tk.Frame(self, bg=cc("input_bg"))
        self._wrap.pack(fill="both", expand=True, padx=14, pady=(0, 14))
        self._text = tk.Text(self._wrap, bg=cc("input_bg"), fg=cc("text"),
                             font=("Consolas", 9), relief="flat",
                             padx=10, pady=8, state="disabled", wrap="none",
                             insertbackground=cc("accent"),
                             selectbackground=cc("border"))
        self._sb = tk.Scrollbar(self._wrap, command=self._text.yview)
        self._text.configure(yscrollcommand=self._sb.set)
        self._sb.pack(side="right", fill="y")
        self._text.pack(fill="both", expand=True)
        self._apply_tags()

    def _apply_tags(self):
        self._text.tag_config("ts", foreground=cc("muted"))
        self._text.tag_config("host", foreground=cc("text"))
        self._text.tag_config("proxy", foreground=cc("green"))
        self._text.tag_config("direct", foreground=cc("yellow"))
        self._text.tag_config("other", foreground=cc("muted"))
        self._text.tag_config("clean", foreground=cc("muted"))
        self._text.tag_config("pending", foreground=cc("accent"))
        self._text.tag_config("allow", foreground=cc("accent"))
        self._text.tag_config("bad", foreground=cc("red"))
        self._text.tag_config("alert", foreground=cc("red"))

    def toggle_pause(self):
        self._paused = not self._paused
        self._pause_lbl.configure(
            text="RESUME" if self._paused else "PAUSE",
            text_color=THEME["yellow"] if self._paused else THEME["muted"])

    def add(self, host, port, route, status):
        """One line per connection, in the order they are made."""
        self._count += 1
        self._count_var.set(f"{self._count:,} this session"
                            + ("  ·  PAUSED" if self._paused else ""))
        if self._paused:
            return
        dest = f"{host}:{port}" if port else str(host)
        route_tag = route if route in ("proxy", "direct") else "other"
        glyph, rep_tag = {
            rep.MALICIOUS: ("⚠ FLAGGED", "bad"),
            rep.CLEAN:     ("✓", "clean"),
            rep.ALLOWED:   ("★ allowed", "allow"),
            "pending":     ("…", "pending"),
        }.get(status, ("", "other"))

        self._text.configure(state="normal")
        self._text.insert("end", time.strftime("%H:%M:%S") + "  ", "ts")
        self._text.insert("end", f"{dest:<38.38}", "bad" if rep_tag == "bad"
                          else "host")
        self._text.insert("end", f"{route:<8.8}", route_tag)
        self._text.insert("end", glyph + "\n", rep_tag)
        self._trim()
        self._text.see("end")
        self._text.configure(state="disabled")

    def alert(self, host, detail):
        """A verdict that arrived after the connection was already made. The
        line above it has scrolled on, so the detection needs its own entry."""
        self._text.configure(state="normal")
        self._text.insert("end", time.strftime("%H:%M:%S") + "  ", "ts")
        self._text.insert("end", f"⚠ FLAGGED  {host}  —  {detail}\n",
                          "alert")
        self._trim()
        if not self._paused:
            self._text.see("end")
        self._text.configure(state="disabled")

    def _trim(self):
        overflow = int(self._text.index("end-1c").split(".")[0]) - self._MAX_LINES
        if overflow > 0:
            self._text.delete("1.0", f"{overflow + 1}.0")

    def clear(self):
        self._text.configure(state="normal")
        self._text.delete("1.0", "end")
        self._text.configure(state="disabled")
        self._count = 0
        self._count_var.set("")

    def repaint_theme(self):
        ib = cc("input_bg")
        self._wrap.configure(bg=ib)
        self._text.configure(bg=ib, fg=cc("text"),
                             insertbackground=cc("accent"),
                             selectbackground=cc("border"))
        self._sb.configure(bg=cc("border"), troughcolor=ib,
                           activebackground=cc("muted"))
        self._apply_tags()


class FailuresPanel(ctk.CTkFrame):
    """Destinations a connection was attempted to and did NOT get through.

    The answer to "this app says it has no connection — is ProxyForce dropping
    it?". One row per destination, newest first, with the cause in words: the
    proxy refusing it, the proxy not answering, a bypassed host unreachable
    directly. Local-network noise is hidden unless asked for."""

    _ROWS = 5

    def __init__(self, parent, **kwargs):
        super().__init__(parent, fg_color=THEME["card"], corner_radius=10,
                         border_width=1, border_color=THEME["border"], **kwargs)
        self._log = forward_failures.FailureLog()
        self._dirty = False

        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.pack(fill="x", padx=14, pady=(10, 4))
        ctk.CTkLabel(hdr, text="NOT FORWARDED",
                     font=ctk.CTkFont("Consolas", 10, weight="bold"),
                     text_color=THEME["muted"]).pack(side="left")
        self._count_var = tk.StringVar(value="nothing has failed")
        self._count_lbl = ctk.CTkLabel(hdr, textvariable=self._count_var,
                                       font=ctk.CTkFont("Consolas", 10),
                                       text_color=THEME["muted"])
        self._count_lbl.pack(side="left", padx=(10, 0))

        clr = ctk.CTkLabel(hdr, text="CLEAR",
                           font=ctk.CTkFont("Consolas", 10, weight="bold"),
                           text_color=THEME["muted"], cursor="hand2")
        clr.pack(side="right")
        clr.bind("<Button-1>", lambda e: self.clear())
        clr.bind("<Enter>", lambda e: clr.configure(text_color=THEME["accent"]))
        clr.bind("<Leave>", lambda e: clr.configure(text_color=THEME["muted"]))

        self._scope_var = tk.StringVar(value="Internet")
        ctk.CTkSegmentedButton(
            hdr, values=["Internet", "+ Local network"],
            variable=self._scope_var, command=lambda _v: self._render(),
            font=ctk.CTkFont("Segoe UI", 10),
            fg_color=THEME["input_bg"], selected_color=THEME["accent_dk"],
            selected_hover_color=THEME["accent"],
            unselected_color=THEME["input_bg"],
            unselected_hover_color=THEME["nav_hover"],
            height=22).pack(side="right", padx=(0, 14))

        note = ctk.CTkLabel(
            self, anchor="w", justify="left",
            text="Connections ProxyForce handled that failed, and why. An app "
                 "that is missing from the Dashboard feed altogether never "
                 "reached ProxyForce.",
            font=ctk.CTkFont("Consolas", 9), text_color=THEME["muted"])
        note.pack(fill="x", padx=14, pady=(0, 4))
        _wrap_to(note, self, reserve=28)

        self._wrap = tk.Frame(self, bg=cc("input_bg"))
        self._wrap.pack(fill="both", expand=True, padx=14, pady=(0, 14))
        self._font = tkfont.Font(family="Consolas", size=9)
        cols = ("dest", "via", "fails", "why", "seen")
        # Shares SitesPanel's style: one definition of what a table looks like.
        self._tree = ttk.Treeview(self._wrap, columns=cols, show="headings",
                                  style="ProxyForce.Sites.Treeview",
                                  selectmode="browse", height=self._ROWS)
        self._col_chars = {"dest": 34, "via": 8, "fails": 7, "seen": 11}
        for key, text, anchor in (("dest", "Destination", "w"),
                                  ("via", "Via", "w"), ("fails", "Fails", "e"),
                                  ("why", "Why", "w"), ("seen", "Last", "w")):
            self._tree.heading(key, text=text)
            self._tree.column(key, anchor=anchor, minwidth=40, stretch=False)
        self._sb = tk.Scrollbar(self._wrap, command=self._tree.yview)
        self._tree.configure(yscrollcommand=self._sb.set)
        self._wrap.grid_rowconfigure(0, weight=1)
        self._wrap.grid_columnconfigure(0, weight=1)
        self._tree.grid(row=0, column=0, sticky="nsew")
        self._sb.grid(row=0, column=1, sticky="ns")
        self._tree.bind("<Configure>", self._fit_columns, add="+")
        self.repaint_theme()

    def feed(self, line: str):
        """Offer one engine-log line; returns (failure, should_log) or None."""
        hit = self._log.feed(line)
        if hit is not None:
            self._dirty = True
        return hit

    def refresh(self):
        """Repaint if anything changed since the last call (one repaint per
        log poll, however many lines it carried)."""
        if self._dirty:
            self._dirty = False
            self._render()

    def _render(self):
        include_lan = self._scope_var.get() != "Internet"
        rows = self._log.items(include_lan=include_lan)
        self._tree.delete(*self._tree.get_children(""))
        for f in rows[:200]:
            self._tree.insert("", "end", values=(
                f.dest, f.route, f"{f.count:,}", f.reason, _ago(f.last_seen)),
                tags=("lan" if f.lan else "bad",))
        shown, lan = self._log.counts()
        if not shown and not lan:
            text, colour = "nothing has failed", "muted"
        else:
            text = f"{shown:,} destination{'s' if shown != 1 else ''}"
            if lan:
                text += f" · {lan:,} local-network hidden" if not include_lan \
                        else f" · {lan:,} local-network"
            colour = "red" if shown else "muted"
        self._count_var.set(text)
        self._count_lbl.configure(text_color=THEME[colour])

    def _fit_columns(self, _event=None):
        width = self._tree.winfo_width()
        if width <= 1:
            return
        char = max(1, self._font.measure("0"))
        fixed = 0
        for key, chars in self._col_chars.items():
            fixed += chars * char
            self._tree.column(key, width=chars * char)
        self._tree.column("why", width=max(20 * char, width - fixed - 4))

    def clear(self):
        self._log.clear()
        self._dirty = False
        self._render()

    def repaint_theme(self):
        ib = cc("input_bg")
        self._wrap.configure(bg=ib)
        self._tree.tag_configure("bad", foreground=cc("red"))
        self._tree.tag_configure("lan", foreground=cc("muted"))
        self._sb.configure(bg=cc("border"), troughcolor=ib,
                           activebackground=cc("muted"))


class SitesPanel(ctk.CTkFrame):
    """A live, deduplicated table of every host connected to.

    Replaces the dashboard's copy of the event log: the log answers "what is the
    engine doing", which belongs on the Log tab, while the dashboard should
    answer "what am I actually talking to". One row per host, updated in place,
    so repeat connections bump a counter instead of scrolling anything away."""

    _MAX_ROWS = 600     # bound the widget on long sessions; oldest rows evicted

    def __init__(self, parent, on_select=None, on_expand=None,
                 on_override=None, **kwargs):
        super().__init__(parent, fg_color=THEME["card"], corner_radius=10,
                         border_width=1, border_color=THEME["border"], **kwargs)
        self._on_select = on_select
        self._on_override = on_override
        self._rows = {}         # host -> last rendered tuple, for change detection
        self._expand_lbl = None

        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.pack(fill="x", padx=14, pady=(10, 4))
        ctk.CTkLabel(hdr, text="SITES",
                     font=ctk.CTkFont("Consolas", 10, weight="bold"),
                     text_color=THEME["muted"]).pack(side="left")

        self._count_var = tk.StringVar(value="")
        ctk.CTkLabel(hdr, textvariable=self._count_var,
                     font=ctk.CTkFont("Consolas", 10),
                     text_color=THEME["muted"]).pack(side="left", padx=(10, 0))

        # Packed before the filter so it sits at the far right. The list is
        # the reason to be on this tab, and on a laptop screen the summary above
        # it costs more height than it is worth once you are reading rows.
        if on_expand is not None:
            self._expand_lbl = ctk.CTkLabel(
                hdr, text="\u25b2 EXPAND", cursor="hand2",
                font=ctk.CTkFont("Consolas", 10, weight="bold"),
                text_color=THEME["muted"])
            self._expand_lbl.pack(side="right", padx=(12, 0))
            self._expand_lbl.bind("<Button-1>", lambda e: on_expand())
            self._expand_lbl.bind(
                "<Enter>",
                lambda e: self._expand_lbl.configure(text_color=THEME["accent"]))
            self._expand_lbl.bind(
                "<Leave>",
                lambda e: self._expand_lbl.configure(text_color=THEME["muted"]))

        self._filter_var = tk.StringVar(value="All")
        ctk.CTkSegmentedButton(
            hdr, values=["All", "Flagged", "Allowed", "Direct"],
            variable=self._filter_var,
            command=lambda _v: self.refilter(),
            font=ctk.CTkFont("Segoe UI", 10),
            fg_color=THEME["input_bg"], selected_color=THEME["accent_dk"],
            selected_hover_color=THEME["accent"],
            unselected_color=THEME["input_bg"],
            unselected_hover_color=THEME["nav_hover"],
            height=22).pack(side="right")

        # The source columns carry one glyph each; say once what they mean
        # rather than leaving the table to be decoded.
        ctk.CTkLabel(self, anchor="w",
                     text="Feeds / GSB / VT:   ✓ checked   ⚠ flagged   "
                          "? no data   · not checked yet",
                     font=ctk.CTkFont("Consolas", 9),
                     text_color=THEME["muted"]).pack(fill="x", padx=14,
                                                     pady=(0, 4))

        # A wrong verdict is only fixable if the fix is findable. The one place
        # a user looks after being blocked is the row that blocked them.
        if on_override is not None:
            ctk.CTkLabel(self, anchor="w",
                         text="Right-click a site to clear a wrong verdict, "
                              "or to put a cleared one back under the scanner.",
                         font=ctk.CTkFont("Consolas", 9),
                         text_color=THEME["muted"]).pack(fill="x", padx=14,
                                                         pady=(0, 4))

        self._wrap = tk.Frame(self, bg=cc("input_bg"))
        self._wrap.pack(fill="both", expand=True, padx=14, pady=(0, 14))

        # A private style name so theming this tree cannot disturb any other ttk
        # widget CustomTkinter creates internally.
        self._style = ttk.Style()
        self._style_name = "ProxyForce.Sites.Treeview"
        cols = (("host", "conns", "route", "rep")
                + tuple(c for c, _n, _t in _CHECK_COLS) + ("seen",))
        self._tree = ttk.Treeview(self._wrap, columns=cols, show="headings",
                                  style=self._style_name, selectmode="browse")
        # Widths in CHARACTERS of the table font, not pixels: the font is sized
        # in points, so on a 150 % display a pixel width that fitted "Last seen"
        # at 100 % cut it in half.
        self._font = tkfont.Font(family="Consolas", size=9)
        layout = [("host",  "Host",       34, "w"),
                  ("conns", "Conns",       7, "e"),
                  ("route", "Route",       9, "w"),
                  ("rep",   "Reputation", 16, "w")]
        # Narrow on purpose: one glyph each, and the host column is the one
        # worth the width.
        layout += [(c, t, 7, "center") for c, _n, t in _CHECK_COLS]
        layout += [("seen", "Last seen", 12, "w")]
        self._col_chars = {key: chars for key, _t, chars, _a in layout}
        for key, text, _chars, anchor in layout:
            self._tree.heading(key, text=text,
                               command=lambda k=key: self._sort_by(k))
            self._tree.column(key, anchor=anchor, minwidth=40, stretch=False)

        self._sb = tk.Scrollbar(self._wrap, command=self._tree.yview)
        self._hsb = tk.Scrollbar(self._wrap, orient="horizontal",
                                 command=self._tree.xview)
        self._hsb_shown = False
        self._tree.configure(yscrollcommand=self._sb.set,
                             xscrollcommand=self._hscroll)
        self._wrap.grid_rowconfigure(0, weight=1)
        self._wrap.grid_columnconfigure(0, weight=1)
        self._tree.grid(row=0, column=0, sticky="nsew")
        self._sb.grid(row=0, column=1, sticky="ns")
        self._tree.bind("<<TreeviewSelect>>", self._on_tree_select)
        self._tree.bind("<Configure>", self._fit_columns, add="+")

        self._menu = tk.Menu(self, tearoff=0)
        # Button-3 everywhere; Button-2 as well, because a three-button mouse is
        # not a given on the laptops this runs on.
        for seq in ("<Button-3>", "<Button-2>"):
            self._tree.bind(seq, self._popup)

        self._sort_key = "seen"
        self._records = {}      # host -> SiteRecord
        self.repaint_theme()

    # ── layout ───────────────────────────────────────────────────────────────
    def _fit_columns(self, _event=None):
        """Size the columns to the width the table has.

        Every column but Host has a fixed job and a fixed width; Host takes
        what is left. ttk's own `stretch` only ever grows a column — shrink
        the window and the right-hand columns slid out of view with nothing to
        scroll them back — so the arithmetic is done here on every resize."""
        width = self._tree.winfo_width()
        if width <= 1:
            return
        char = max(1, self._font.measure("0"))
        fixed = 0
        for key, chars in self._col_chars.items():
            if key == "host":
                continue
            w = chars * char
            fixed += w
            if self._tree.column(key, "width") != w:
                self._tree.column(key, width=w)
        # 4 px: the tree's own border. Without it the columns are that much
        # wider than the view and the horizontal scrollbar never goes away.
        host = max(14 * char, width - fixed - 4)
        if self._tree.column("host", "width") != host:
            self._tree.column("host", width=host)

    def useful_height(self, rows: int = 6) -> int:
        """Height this panel needs to show `rows` table rows under its header
        — what the Scanning tab reserves for it when space is short."""
        row = self._font.metrics("linespace") + 8
        chrome = self.winfo_reqheight() - self._tree.winfo_reqheight()
        return max(0, chrome) + (rows + 1) * row

    def _hscroll(self, first, last):
        """Show the horizontal scrollbar only while columns are out of view —
        i.e. when the window is too narrow even for the minimum Host width."""
        self._hsb.set(first, last)
        need = float(first) > 0.0 or float(last) < 1.0
        if need != self._hsb_shown:
            self._hsb_shown = need
            if need:
                self._hsb.grid(row=1, column=0, sticky="ew")
            else:
                self._hsb.grid_remove()

    # ── data ─────────────────────────────────────────────────────────────────
    def upsert(self, record):
        """Insert or update one host's row. Cheap enough to call per connection."""
        self._records[record.host] = record
        if not self._passes_filter(record):
            if self._tree.exists(record.host):
                self._tree.delete(record.host)
                self._rows.pop(record.host, None)
            return
        values = self._row_values(record)
        if self._rows.get(record.host) == values:
            return              # nothing visible changed; skip the widget write
        self._rows[record.host] = values
        tag = self._tag_for(record)
        if self._tree.exists(record.host):
            self._tree.item(record.host, values=values, tags=(tag,))
        else:
            self._tree.insert("", 0, iid=record.host, values=values, tags=(tag,))
            self._evict()
        self._count_var.set(self._summary())

    def _row_values(self, record):
        glyph = _REP_UI.get(record.status, _REP_UI[""])[0]
        checks = getattr(record, "checks", None) or {}
        marks = tuple(_CHECK_GLYPH.get(checks.get(name), _CHECK_NONE)
                      for _c, name, _t in _CHECK_COLS)
        return ((record.host, str(record.conns), record.route or "—", glyph)
                + marks + (_ago(record.last_seen),))

    @staticmethod
    def _tag_for(record):
        return {rep.MALICIOUS: "bad", rep.CLEAN: "good",
                rep.ALLOWED: "allow", rep.ERROR: "warn"}.get(record.status,
                                                             "plain")

    # ── the override menu ────────────────────────────────────────────────────
    def _popup(self, event):
        """Offer the one action this table can take on a row. Built per click
        rather than once, because which way the override goes depends on the
        row that was hit."""
        if self._on_override is None:
            return
        iid = self._tree.identify_row(event.y)
        if not iid:
            return
        record = self._records.get(iid)
        if record is None:
            return
        self._tree.selection_set(iid)
        self._menu.delete(0, "end")
        if record.status == rep.ALLOWED:
            self._menu.add_command(
                label=f"Scan {iid} again  (remove your override)",
                command=lambda h=iid: self._on_override(h, False))
        else:
            self._menu.add_command(
                label=f"Allow {iid}  —  wrong verdict, never block or scan it",
                command=lambda h=iid: self._on_override(h, True))
        try:
            self._menu.tk_popup(event.x_root, event.y_root)
        finally:
            self._menu.grab_release()

    def _summary(self):
        total = len(self._records)
        bad = sum(1 for r in self._records.values() if r.status == rep.MALICIOUS)
        shown = len(self._tree.get_children(""))
        base = f"{total:,} host{'s' if total != 1 else ''}"
        if shown != total:
            base += f" · {shown:,} shown"
        if bad:
            base += f" · {bad} flagged"
        return base

    def _evict(self):
        children = self._tree.get_children("")
        if len(children) <= self._MAX_ROWS:
            return
        for iid in children[self._MAX_ROWS:]:
            self._tree.delete(iid)
            self._rows.pop(iid, None)

    # ── filtering / sorting ──────────────────────────────────────────────────
    def _passes_filter(self, record):
        mode = self._filter_var.get()
        if mode == "Flagged":
            return record.status == rep.MALICIOUS
        if mode == "Allowed":
            return record.status == rep.ALLOWED
        if mode == "Direct":
            return record.route == "direct"
        return True

    def refilter(self):
        self._tree.delete(*self._tree.get_children(""))
        self._rows.clear()
        for record in self._sorted_records():
            if not self._passes_filter(record):
                continue
            values = self._row_values(record)
            self._rows[record.host] = values
            self._tree.insert("", "end", iid=record.host, values=values,
                              tags=(self._tag_for(record),))
        self._evict()
        self._count_var.set(self._summary())

    def _sorted_records(self):
        key = self._sort_key

        checked_by = {c: n for c, n, _t in _CHECK_COLS}

        def sort_key(r):
            if key == "host":
                return (r.host,)
            if key == "conns":
                return (-r.conns,)
            if key == "route":
                return (r.route or "",)
            if key == "rep":
                return (_REP_UI.get(r.status, _REP_UI[""])[2], r.host)
            if key in checked_by:
                status = (getattr(r, "checks", None) or {}).get(checked_by[key])
                return (_CHECK_RANK.get(status, 9), r.host)
            return (-r.last_seen,)

        return sorted(self._records.values(), key=sort_key)

    def _sort_by(self, key):
        self._sort_key = key
        self.refilter()

    def _on_tree_select(self, _event=None):
        if not self._on_select:
            return
        sel = self._tree.selection()
        if sel:
            self._on_select(self._records.get(sel[0]))

    def selected_host(self):
        sel = self._tree.selection()
        return sel[0] if sel else None

    def set_expanded(self, expanded: bool):
        """Reflect which way the one-click toggle will move the split."""
        if self._expand_lbl is not None:
            self._expand_lbl.configure(
                text="\u25bc COLLAPSE" if expanded else "\u25b2 EXPAND")

    def tick(self):
        """Refresh the relative 'last seen' column without rebuilding rows."""
        for host in list(self._tree.get_children("")):
            record = self._records.get(host)
            if record is None:
                continue
            values = self._row_values(record)
            if self._rows.get(host) != values:
                self._rows[host] = values
                self._tree.item(host, values=values, tags=(self._tag_for(record),))

    def clear(self):
        self._tree.delete(*self._tree.get_children(""))
        self._rows.clear()
        self._records.clear()
        self._count_var.set("")

    # ── theming ──────────────────────────────────────────────────────────────
    def repaint_theme(self):
        ib, txt, border = cc("input_bg"), cc("text"), cc("border")
        self._wrap.configure(bg=ib)
        # "default" is the only built-in ttk theme that honours fieldbackground
        # on Windows; the native "vista" theme ignores it and would render a
        # white tree in dark mode.
        try:
            self._style.theme_use("default")
        except Exception:
            pass
        self._style.configure(self._style_name, background=ib, fieldbackground=ib,
                              foreground=txt, borderwidth=0,
                              # From the font, so rows are not cramped (or
                              # clipped) at a display scale above 100 %.
                              rowheight=self._font.metrics("linespace") + 8,
                              font=self._font)
        self._style.configure(self._style_name + ".Heading",
                              background=cc("card2"), foreground=cc("muted"),
                              relief="flat", font=("Segoe UI", 9, "bold"))
        self._style.map(self._style_name + ".Heading",
                        background=[("active", cc("nav_hover"))])
        self._style.map(self._style_name,
                        background=[("selected", cc("nav_act"))],
                        foreground=[("selected", txt)])
        self._tree.tag_configure("bad", foreground=cc("red"))
        self._tree.tag_configure("good", foreground=cc("green"))
        self._tree.tag_configure("allow", foreground=cc("accent"))
        self._tree.tag_configure("warn", foreground=cc("yellow"))
        self._tree.tag_configure("plain", foreground=txt)
        self._sb.configure(bg=border, troughcolor=ib, activebackground=cc("muted"))
        self._hsb.configure(bg=border, troughcolor=ib, activebackground=cc("muted"))
        self._menu.configure(bg=cc("card2"), fg=txt, activebackground=cc("accent_dk"),
                             activeforeground=txt, borderwidth=0,
                             activeborderwidth=0, font=("Segoe UI", 9))


# ─────────────────────────────────────────────────────────────────────────────
# Scanning panel  —  scanner + per-provider live status
# ─────────────────────────────────────────────────────────────────────────────
# Provider state -> (theme colour key, label)
_PSTATE_UI = {
    rep.P_OK:      ("green",  "OK"),
    rep.P_IDLE:    ("accent", "READY"),
    rep.P_LIMITED: ("yellow", "LIMITED"),
    rep.P_ERROR:   ("red",    "ERROR"),
    rep.P_OFF:     ("muted",  "OFF"),
}


class _ProviderRow(ctk.CTkFrame):
    """One provider's live status: a beacon, its role, its own metrics, and —
    for the two sources that need a key — how much of that key's daily budget
    today has spent.

    The beacon brightens for one refresh whenever the provider's call count has
    moved since the last tick, which is what makes the panel read as live rather
    than as a static summary."""

    _DOT = 12
    _BAR_W = 96         # quota meter; wide enough that a fifth of it is visible
    _BAR_H = 6

    def __init__(self, parent, **kwargs):
        super().__init__(parent, fg_color="transparent", **kwargs)
        self._calls = 0
        self._flash = False
        self._frac = 0.0
        self._quota_key = "muted"

        self._canvas = tk.Canvas(self, width=self._DOT + 8, height=self._DOT + 8,
                                 highlightthickness=0, bd=0, bg=cc("card"))
        self._canvas.pack(side="left", padx=(0, 10))
        self._dot = self._canvas.create_oval(4, 4, 4 + self._DOT, 4 + self._DOT,
                                             fill=cc("muted"), outline="")

        text = ctk.CTkFrame(self, fg_color="transparent")
        text.pack(side="left", fill="x", expand=True)

        top = ctk.CTkFrame(text, fg_color="transparent")
        top.pack(fill="x")
        self._name_var = tk.StringVar(value="")
        ctk.CTkLabel(top, textvariable=self._name_var, anchor="w",
                     font=ctk.CTkFont("Segoe UI", 12, weight="bold"),
                     text_color=THEME["text"]).pack(side="left")
        self._role_var = tk.StringVar(value="")
        ctk.CTkLabel(top, textvariable=self._role_var, anchor="w",
                     font=ctk.CTkFont("Segoe UI", 10),
                     text_color=THEME["muted"]).pack(side="left", padx=(8, 0))

        self._state_var = tk.StringVar(value="")
        self._state_lbl = ctk.CTkLabel(top, textvariable=self._state_var,
                                       font=ctk.CTkFont("Consolas", 10, weight="bold"),
                                       text_color=THEME["muted"])
        self._state_lbl.pack(side="right")

        bot = ctk.CTkFrame(text, fg_color="transparent")
        bot.pack(fill="x", pady=(1, 0))

        # The daily budget for this provider's API key, right-aligned so the
        # three meters line up as a column. Packed before the detail line so
        # that line takes whatever width is left, and hidden outright for the
        # feed source, which has no key and nothing to ration.
        self._meter = ctk.CTkFrame(bot, fg_color="transparent")
        self._quota_var = tk.StringVar(value="")
        self._quota_lbl = ctk.CTkLabel(
            self._meter, textvariable=self._quota_var, anchor="e",
            font=ctk.CTkFont("Consolas", 10), text_color=THEME["muted"])
        self._quota_lbl.pack(side="right")
        self._bar = tk.Canvas(self._meter, width=self._BAR_W, height=self._BAR_H,
                              highlightthickness=0, bd=0, bg=cc("card"))
        self._bar.pack(side="right", padx=(0, 8))
        self._bar_bg = self._bar.create_rectangle(
            0, 0, self._BAR_W, self._BAR_H, fill=cc("border"), outline="")
        self._bar_fill = self._bar.create_rectangle(
            0, 0, 0, self._BAR_H, fill=cc("green"), outline="", state="hidden")

        self._detail_var = tk.StringVar(value="")
        detail = ctk.CTkLabel(bot, textvariable=self._detail_var, anchor="w",
                              justify="left", font=ctk.CTkFont("Consolas", 10),
                              text_color=THEME["muted"])
        detail.pack(side="left", fill="x", expand=True)
        # Wrap in the room left beside the budget meter rather than running
        # under it and off the edge of the card.
        _wrap_to(detail, bot, reserve=lambda: (
            self._meter.winfo_reqwidth() + 16
            if self._meter.winfo_manager() else 0))

    def update_status(self, st: dict, detail_line: str):
        colour_key, label = _PSTATE_UI.get(st["state"], _PSTATE_UI[rep.P_OFF])
        self._name_var.set(st["label"])
        self._role_var.set("· " + st["role"])
        self._state_var.set(label)
        self._state_lbl.configure(text_color=THEME[colour_key])
        self._detail_var.set(detail_line)
        self._paint_meter((st.get("extra") or {}).get("quota"))
        # Flash on activity since the previous tick.
        self._flash = st["calls"] > self._calls
        self._calls = st["calls"]
        self._paint_dot(colour_key)

    def _paint_dot(self, colour_key):
        colour = cc(colour_key)
        self._canvas.itemconfig(self._dot, fill=colour,
                                outline=cc("text") if self._flash else "",
                                width=2 if self._flash else 0)

    def _paint_meter(self, quota):
        """Show what today has spent of this key's daily budget. A source with
        no key reports no quota at all, and gets no meter — an empty bar would
        read as "nothing used" rather than "nothing to use"."""
        cap = int((quota or {}).get("cap") or 0)
        if cap <= 0:
            self._meter.pack_forget()
            return
        self._meter.pack(side="right", padx=(12, 0))
        used = int(quota.get("used") or 0)
        self._frac = min(1.0, used / float(cap))
        # Amber at four fifths: enough warning to notice before a key stops
        # answering, without crying wolf over a normal day's browsing.
        self._quota_key = ("red" if self._frac >= 1.0 else
                           "yellow" if self._frac >= 0.8 else "green")
        self._quota_var.set(f"{used:,} / {cap:,} today")
        self._quota_lbl.configure(text_color=THEME[self._quota_key])
        self._paint_bar()

    def _paint_bar(self):
        width = int(round(self._BAR_W * self._frac))
        self._bar.itemconfig(self._bar_bg, fill=cc("border"))
        self._bar.coords(self._bar_fill, 0, 0, max(width, 1), self._BAR_H)
        self._bar.itemconfig(self._bar_fill, fill=cc(self._quota_key),
                             state="normal" if width >= 1 else "hidden")

    def repaint_theme(self):
        self._canvas.configure(bg=cc("card"))
        self._bar.configure(bg=cc("card"))
        self._paint_bar()


def _wrap_to(label, container, reserve=0, minimum=160):
    """Keep a CTkLabel's wrap width equal to the room it actually has.

    A label with no wraplength is one long line, and pack simply cuts off
    whatever does not fit — at a narrow window (or a high display scale) the
    end of the sentence was just gone. `reserve` is width, in screen pixels,
    that something else on the same row needs; it may be a callable."""
    def fit(event):
        try:
            taken = reserve() if callable(reserve) else reserve
            scale = label._get_widget_scaling()     # wraplength is pre-scaling
            label.configure(wraplength=max(minimum,
                                           int((event.width - taken) / scale)))
        except Exception:
            pass
    container.bind("<Configure>", fit, add="+")


class _AutoScrollFrame(tk.Frame):
    """A frame that scrolls vertically only when its content does not fit.

    Build into `.body`. With room to spare it behaves like a plain frame — no
    scrollbar, no wasted column. When it is given less height than the content
    needs, a scrollbar appears and the mouse wheel works, instead of the bottom
    of the content being silently clipped out of reach."""

    def __init__(self, parent, bg_key="bg", on_resize=None):
        super().__init__(parent, bg=cc(bg_key))
        self._bg_key = bg_key
        self._on_resize = on_resize
        self._shown = False
        self._need = 0
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)
        self._canvas = tk.Canvas(self, highlightthickness=0, bd=0,
                                 bg=cc(bg_key), height=1)
        self._canvas.grid(row=0, column=0, sticky="nsew")
        self._sb = ctk.CTkScrollbar(self, command=self._canvas.yview, width=12,
                                    fg_color="transparent",
                                    button_color=THEME["border"],
                                    button_hover_color=THEME["muted"])
        self._canvas.configure(yscrollcommand=self._sb.set)
        self.body = tk.Frame(self._canvas, bg=cc(bg_key))
        self._win = self._canvas.create_window(0, 0, anchor="nw",
                                               window=self.body)
        self.body.bind("<Configure>", self._sync)
        self._canvas.bind("<Configure>", self._sync)

    def content_height(self) -> int:
        return self.body.winfo_reqheight()

    def _sync(self, _event=None):
        need = self.body.winfo_reqheight()
        have = self._canvas.winfo_height()
        width = self._canvas.winfo_width()
        self._canvas.itemconfigure(self._win, width=width)
        self._canvas.configure(scrollregion=(0, 0, width, need))
        show = need > have + 2
        if show != self._shown:
            self._shown = show
            if show:
                self._sb.grid(row=0, column=1, sticky="ns")
            else:
                self._sb.grid_remove()
                self._canvas.yview_moveto(0)
        if need != self._need:
            self._need = need
            if self._on_resize:
                self._on_resize()

    def bind_wheel(self):
        """Call once the content is built: the wheel event goes to whichever
        child is under the pointer, so every one of them has to forward it."""
        def wheel(event):
            if self._shown:
                self._canvas.yview_scroll(-1 if event.delta > 0 else 1, "units")

        def walk(widget):
            widget.bind("<MouseWheel>", wheel, add="+")
            for child in widget.winfo_children():
                walk(child)
        walk(self._canvas)

    def repaint_theme(self):
        bg = cc(self._bg_key)
        self.configure(bg=bg)
        self._canvas.configure(bg=bg)
        self.body.configure(bg=bg)


class ScanPanel(ctk.CTkFrame):
    """The Scanning tab: overall state, coverage counters, per-provider health
    and the per-host rollup.

    The summary stack and the sites table share the tab through a draggable
    split. The table is the half that benefits from height, and how much of it
    you want depends on whether you are watching the scanner or reading the
    list — so the divider moves, and EXPAND collapses the summary to its hero
    line in one click."""

    _TOP_MIN = 80       # floor for the summary pane; EXPAND aims at the hero
    _SITES_MIN = 120
    _SITES_SHARE = 0.6  # most of the tab the table may claim when space is short

    def __init__(self, parent, on_apply_blocks=None, on_override=None, **kwargs):
        super().__init__(parent, fg_color=THEME["bg"], corner_radius=0, **kwargs)
        self._on_apply_blocks = on_apply_blocks
        self._expanded = False
        self._user_y = None     # where the user dragged the divider, if they did

        self._split = tk.PanedWindow(self, orient="vertical", bg=cc("bg"),
                                     bd=0, sashwidth=8, sashrelief="flat",
                                     sashpad=0, showhandle=False,
                                     opaqueresize=True)
        self._split.pack(fill="both", expand=True)
        # The summary scrolls when it is given less height than it needs — a
        # small window or a high display scale used to push its lower half,
        # and the table under it, out of the window with no way to reach them.
        self._top = _AutoScrollFrame(self._split, on_resize=self._queue_fit)
        top = self._top.body
        self._bottom = tk.Frame(self._split, bg=cc("bg"))

        # Hero
        self._hero = ctk.CTkFrame(top, fg_color=THEME["card"],
                                  corner_radius=12, border_width=1,
                                  border_color=THEME["border"])
        self._hero.pack(fill="x", padx=20, pady=(12, 8))
        inner = ctk.CTkFrame(self._hero, fg_color="transparent")
        inner.pack(fill="x", padx=24, pady=14)

        self._hero_state = tk.StringVar(value="OFF")
        self._hero_lbl = ctk.CTkLabel(
            inner, textvariable=self._hero_state,
            font=ctk.CTkFont("Segoe UI", 20, weight="bold"),
            text_color=THEME["muted"])
        self._hero_lbl.pack(anchor="w")

        self._hero_detail = tk.StringVar(value="Site scanning is disabled.")
        detail = ctk.CTkLabel(inner, textvariable=self._hero_detail, anchor="w",
                              justify="left", font=ctk.CTkFont("Segoe UI", 11),
                              text_color=THEME["muted"])
        detail.pack(anchor="w", pady=(2, 0))
        _wrap_to(detail, inner)

        self._apply_btn = ctk.CTkButton(
            inner, text="APPLY RULE CHANGES NOW", width=210, height=30,
            font=ctk.CTkFont("Segoe UI", 11, weight="bold"),
            fg_color=THEME["stop_bg"], hover_color=THEME["stop_hov"],
            command=self._apply_clicked)
        # Only shown when changes are pending — see set_pending_rules.

        # Coverage counters
        self._counts = _CountStrip(top, (
            ("sites", "sites seen"), ("good", "known good"),
            ("bad", "flagged"), ("allowed", "overrides"),
            ("queue", "queued")))
        self._counts.pack(fill="x", padx=24, pady=(0, 10))

        # Providers
        box = ctk.CTkFrame(top, fg_color=THEME["card"], corner_radius=10,
                           border_width=1, border_color=THEME["border"])
        box.pack(fill="x", padx=20, pady=(0, 6))
        box_hdr = ctk.CTkFrame(box, fg_color="transparent")
        box_hdr.pack(fill="x", padx=16, pady=(8, 4))
        ctk.CTkLabel(box_hdr, text="SOURCES", anchor="w",
                     font=ctk.CTkFont("Consolas", 10, weight="bold"),
                     text_color=THEME["muted"]).pack(side="left")
        # Captions the meter column on the right of each row.
        ctk.CTkLabel(box_hdr, text="DAILY API BUDGET", anchor="e",
                     font=ctk.CTkFont("Consolas", 10, weight="bold"),
                     text_color=THEME["muted"]).pack(side="right")
        self._rows = []
        for i in range(3):
            if i:
                tk.Frame(box, bg=cc("border"), height=1).pack(fill="x", padx=16)
            row = _ProviderRow(box)
            row.pack(fill="x", padx=16, pady=6)
            self._rows.append(row)

        # Per-host rollup. Supersedes the old recent-detections list: filtered
        # to Flagged it shows the same thing, and the rest of the time it
        # answers "what has this machine talked to, and what came back".
        self._sites = SitesPanel(self._bottom, on_expand=self.toggle_expand,
                                 on_override=on_override)
        self._sites.pack(fill="both", expand=True, padx=20, pady=(0, 12))

        # The summary keeps its natural height; everything the window has spare,
        # and everything the divider gives up, goes to the table.
        self._split.add(self._top, minsize=self._TOP_MIN, stretch="never")
        self._split.add(self._bottom, minsize=self._SITES_MIN, stretch="always")
        self._top.bind_wheel()

        self._fit_job = None
        self._split.bind("<Configure>", lambda e: self._queue_fit(), add="+")
        self._split.bind("<ButtonRelease-1>", self._sash_released, add="+")
        self._split.bind("<Double-Button-1>", self._sash_reset, add="+")

    # ── the split ────────────────────────────────────────────────────
    def _queue_fit(self):
        """Coalesce: a window drag delivers a burst of <Configure> events."""
        if self._fit_job is None:
            self._fit_job = self.after(15, self._fit_split)

    def _fit_split(self):
        """Put the divider where it belongs for the height the tab has NOW.

        tk.PanedWindow only ever moves the divider when the user does. Left
        alone, the summary kept its full height however small the window got,
        and the table — the reason to be on this tab — was squeezed to its
        minimum and then pushed off the bottom edge. So the divider is placed
        on every resize: the summary gets its natural height while there is
        room, the table always keeps a share, and what the summary cannot show
        it scrolls."""
        self._fit_job = None
        try:
            total = self._split.winfo_height()
            if total <= 1:
                return
            if self._expanded:
                want, floor = self._collapsed_y(), self._SITES_MIN
            elif self._user_y is not None:
                want, floor = self._user_y, self._SITES_MIN
            else:
                want = self._top.content_height()
                # Enough for a handful of rows, but never more than its share:
                # at the minimum window size both halves have to give.
                floor = max(self._SITES_MIN,
                            min(int(total * self._SITES_SHARE),
                                self._sites.useful_height() + 12))
            want = max(min(self._TOP_MIN, total // 2), min(want, total - floor))
            if abs(self._split.sash_coord(0)[1] - want) > 1:
                self._split.sash_place(0, 0, want)
        except tk.TclError:
            pass

    def _sash_released(self, _event=None):
        """Remember a divider the user dragged, so resizing the window does not
        undo their choice. Double-click the divider to hand it back."""
        try:
            y = self._split.sash_coord(0)[1]
        except tk.TclError:
            return
        if self._expanded:
            return
        natural = self._top.content_height()
        self._user_y = None if abs(y - natural) <= 4 else y

    def _sash_reset(self, _event=None):
        self._user_y = None
        self._queue_fit()

    def toggle_expand(self):
        """Give the table the whole tab, and put it back. Dragging the divider
        is the fine control; this is the one click that covers the usual case."""
        self._expanded = not self._expanded
        self._sites.set_expanded(self._expanded)
        self._fit_split()

    def _collapsed_y(self) -> int:
        """Where the divider sits when expanded: just below the hero card, so
        the state line and the Apply Blocks button stay reachable."""
        height = self._hero.winfo_height()
        if height <= 1:                 # not laid out yet
            height = self._hero.winfo_reqheight()
        return max(self._TOP_MIN, height + 24)

    def _apply_clicked(self):
        if self._on_apply_blocks:
            self._on_apply_blocks()

    def set_pending_rules(self, count: int):
        """Blocks added AND overrides cleared both wait on the same restart, so
        the button counts rule changes rather than blocks — an unblock the user
        has asked for must not hide behind a label that says BLOCKS."""
        if count > 0:
            self._apply_btn.configure(
                text=f"APPLY {count} RULE CHANGE{'S' if count != 1 else ''} NOW")
            self._apply_btn.pack(anchor="w", pady=(12, 0))
        else:
            self._apply_btn.pack_forget()
        if self._expanded:
            # The hero just changed height; follow it, or the button the user
            # is being asked to press ends up clipped by the divider.
            self.after(20, self._queue_fit)

    def update_view(self, overall, statuses, stats, flags):
        state, headline = overall
        colour_key, _label = _PSTATE_UI.get(state, _PSTATE_UI[rep.P_OFF])
        self._hero_state.set(
            {rep.P_OK: "SCANNING", rep.P_IDLE: "SCANNING",
             rep.P_LIMITED: "RATIONED", rep.P_ERROR: "PROBLEM",
             rep.P_OFF: "OFF"}.get(state, "OFF"))
        self._hero_lbl.configure(text_color=THEME[colour_key])
        self._hero_detail.set(headline)
        self._hero.configure(fg_color=THEME[
            {rep.P_OK: "hero_run", rep.P_ERROR: "hero_err",
             rep.P_LIMITED: "hero_warn"}.get(state, "card")])

        self._counts.set("sites", f"{stats['sites']:,}")
        self._counts.set("good", f"{stats['known_good']:,}", "green")
        # Amber while there is a backlog, red the moment anything is flagged:
        # the counters should be readable at a glance from across a desk.
        self._counts.set("bad", f"{stats['flagged']:,}",
                         "red" if stats["flagged"] else "muted")
        allowed = stats.get("allowed", 0)
        self._counts.set("allowed", f"{allowed:,}",
                         "accent" if allowed else "muted")
        queued = stats["queued"] + stats["inflight"]
        self._counts.set("queue", f"{queued:,}",
                         "yellow" if queued else "muted")

        for row, st in zip(self._rows, statuses):
            row.update_status(st, self._detail_for(st, stats))

        # Keeps the "last seen" column honest while the tab is open; the rows
        # themselves only rewrite when their text actually changes.
        self._sites.tick()

    def upsert_site(self, record):
        self._sites.upsert(record)

    @staticmethod
    def _detail_for(st, stats):
        """The one metrics line under each provider, phrased for that provider's
        actual constraint rather than a generic call counter. What is left of
        the key's budget is the meter to the right of this line; the line says
        what is being spent and when it comes back."""
        extra = st.get("extra") or {}
        quota = extra.get("quota") or {}
        if st["state"] == rep.P_OFF:
            return st["detail"] or "not in use"
        if st["name"] == "feeds":
            entries = extra.get("entries") or 0
            refreshed = extra.get("refreshed") or 0
            errors = extra.get("errors") or {}
            failing = [f"{n}: {errors[n]}" for n in sorted(errors)]
            if not refreshed and failing:
                return " · ".join(failing)
            if not refreshed:
                # Downloaded on the first scan cycle, not at startup — saying
                # "stale" here would read as a fault rather than "not yet".
                return "waiting for the first feed download"
            parts = [f"{entries:,} known-bad hosts",
                     f"refreshed {_ago(refreshed)}"]
            stale = [n for n, _t, is_stale in (extra.get("sources") or [])
                     if is_stale and n not in errors]
            if stale:
                parts.append("stale: " + ", ".join(stale))
            # Which feed is not refreshing, and what its server said.
            parts.extend(failing)
            return " · ".join(parts)
        if st["name"] == "safebrowsing":
            # Hosts, not requests: one request carries a whole batch, so the
            # number that answers "is the key worth it" is the coverage.
            parts = [f"{quota.get('hosts', 0):,} hosts checked today"]
            if extra.get("queued"):
                parts.append(f"{extra['queued']:,} waiting")
            parts.append(f"last reply {_ago(st['last_ok'])}")
            if quota.get("resets_at"):
                parts.append(f"budget resets in {_until(quota['resets_at'])}")
            if st["state"] == rep.P_ERROR and st["last_error"]:
                parts.append(st["last_error"])
            return " · ".join(parts)
        parts = [f"1 every {extra.get('interval', 0):.0f}s"]
        if extra.get("queued"):
            parts.append(f"{extra['queued']:,} queued")
        if quota.get("resets_at"):
            parts.append(f"budget resets in {_until(quota['resets_at'])}")
        if st["state"] == rep.P_ERROR and st["last_error"]:
            parts.append(st["last_error"])
        elif st["state"] == rep.P_LIMITED:
            parts.append(st["detail"])
        return " · ".join(parts)

    def repaint_theme(self):
        for row in self._rows:
            row.repaint_theme()
        self._split.configure(bg=cc("bg"))
        self._top.repaint_theme()
        self._bottom.configure(bg=cc("bg"))
        self._sites.repaint_theme()


# ─────────────────────────────────────────────────────────────────────────────
# Settings panel
# ─────────────────────────────────────────────────────────────────────────────
# Config keys the panel must carry through a load/save round trip even though
# no widget edits them — they are maintained by the scanner at runtime.
# rep_allowlist is NOT one of them: it is the user's own list of overrides, and
# a list you cannot see or edit is not an override mechanism.
_PASSTHROUGH_KEYS = ("rep_blocklist",)


class SettingsPanel(ctk.CTkScrollableFrame):
    def __init__(self, parent, **kwargs):
        super().__init__(parent, fg_color="transparent",
                         scrollbar_button_color=THEME["border"],
                         scrollbar_button_hover_color=THEME["muted"],
                         **kwargs)
        self._vars         = {}
        self._bypass_frame = None
        self._bypass_text  = None
        self._allow_frame  = None
        self._allow_text   = None
        self._passthrough  = {k: [] for k in _PASSTHROUGH_KEYS}
        self._build()

    def _section(self, title: str) -> ctk.CTkFrame:
        wrap = ctk.CTkFrame(self, fg_color=THEME["card"], corner_radius=10,
                            border_width=1, border_color=THEME["border"])
        wrap.pack(fill="x", padx=4, pady=(0, 12))
        hdr = ctk.CTkFrame(wrap, fg_color="transparent")
        hdr.pack(fill="x", padx=16, pady=(14, 6))
        ctk.CTkLabel(hdr, text=title,
                     font=ctk.CTkFont("Segoe UI", 11, weight="bold"),
                     text_color=THEME["accent"]).pack(anchor="w")
        ctk.CTkFrame(wrap, fg_color=THEME["border"],
                     height=1, corner_radius=0).pack(fill="x", padx=16)
        body = ctk.CTkFrame(wrap, fg_color="transparent")
        body.pack(fill="x", padx=16, pady=(8, 16))
        return body

    def _lbl(self, parent, text: str):
        lbl = ctk.CTkLabel(parent, text=text.upper(), justify="left", anchor="w",
                           font=ctk.CTkFont("Segoe UI", 9, weight="bold"),
                           text_color=THEME["muted"])
        lbl.pack(anchor="w", pady=(10, 3))
        # Some of these captions are a full sentence; unwrapped, the end of it
        # was cut off at any window narrower than the sentence.
        _wrap_to(lbl, parent)

    def _entry(self, parent, key: str, show: str = "", placeholder: str = ""):
        var = tk.StringVar()
        self._vars[key] = var
        ctk.CTkEntry(parent, textvariable=var,
                     placeholder_text=placeholder,
                     fg_color=THEME["input_bg"], border_color=THEME["border"],
                     border_width=1, text_color=THEME["text"],
                     placeholder_text_color=THEME["muted"],
                     show=show, corner_radius=6,
                     font=ctk.CTkFont("Segoe UI", 11)).pack(fill="x", ipady=4)
        return var

    def _check(self, parent, key: str, label: str):
        var = tk.BooleanVar()
        self._vars[key] = var
        ctk.CTkCheckBox(parent, text=label, variable=var,
                        fg_color=THEME["accent_dk"], hover_color=THEME["accent"],
                        checkmark_color=THEME["text"], text_color=THEME["text"],
                        font=ctk.CTkFont("Segoe UI", 10),
                        corner_radius=4).pack(anchor="w", pady=4)

    def _build(self):
        ctk.CTkFrame(self, fg_color="transparent", height=4).pack()

        s1 = self._section("PROXY SERVER")
        self._lbl(s1, "Hostname / IP")
        self._entry(s1, "host", placeholder="proxy.company.com")
        self._lbl(s1, "Port")
        self._entry(s1, "port", placeholder="8080")

        s2 = self._section("AUTHENTICATION")
        self._lbl(s2, "Auth Type")
        auth_var = tk.StringVar(value="None")
        self._vars["_auth_display"] = auth_var
        ctk.CTkSegmentedButton(
            s2, values=["None", "Basic", "NTLM"], variable=auth_var,
            fg_color=THEME["card2"], selected_color=THEME["accent_dk"],
            selected_hover_color=THEME["accent"], unselected_color=THEME["card2"],
            unselected_hover_color=THEME["border"], text_color=THEME["text"],
            font=ctk.CTkFont("Segoe UI", 10, weight="bold"),
            corner_radius=6,
        ).pack(anchor="w", pady=6)
        self._lbl(s2, "Username")
        self._entry(s2, "username", placeholder="domain\\user")
        self._lbl(s2, "Password")
        self._entry(s2, "password", show="●", placeholder="●●●●●●●●")
        self._auth_warn_lbl = ctk.CTkLabel(
            s2, text="", justify="left", wraplength=260, anchor="w",
            font=ctk.CTkFont("Segoe UI", 10), text_color=THEME["yellow"])
        self._auth_warn_lbl.pack(anchor="w", pady=(6, 0))
        _wrap_to(self._auth_warn_lbl, s2)
        for k in ("_auth_display", "username", "password"):
            self._vars[k].trace_add("write", lambda *_: self._refresh_auth_warning())
        self._refresh_auth_warning()

        s3 = self._section("TRAFFIC RULES")
        self._check(s3, "exclude_private",
                    "Bypass private IP ranges (RFC1918 / ULA / link-local)")
        self._check(s3, "exclude_loopback", "Bypass loopback (127.x / ::1)")
        self._lbl(s3, "Bypass List  —  one entry per line: hostname, *.hostname, "
                      "or CIDR. No scheme, port or path — routed DIRECT for any "
                      "protocol/port, e.g. mail hosts on 993/465/587.")
        self._bypass_frame = tk.Frame(s3, bg=cc("input_bg"))
        self._bypass_frame.pack(fill="x", pady=(0, 4))
        self._bypass_text = tk.Text(
            self._bypass_frame, bg=cc("input_bg"), fg=cc("text"),
            insertbackground=cc("accent"), selectbackground=cc("border"),
            relief="flat", font=("Consolas", 10), height=4, padx=10, pady=8)
        self._bypass_text.pack(fill="x")

        s3h = self._section("WI-FI HOTSPOT")
        self._check(s3h, "hotspot_share",
                    "Route Wi-Fi hotspot devices through ProxyForce")
        self._check(s3h, "hotspot_autostart",
                    "Turn the Windows mobile hotspot on when ProxyForce connects")
        self._lbl(s3h, "Phones and other devices on the hotspot are captured "
                       "and proxied like this PC (the hotspot restarts once when "
                       "it has to be re-pointed). If the proxy inspects HTTPS, "
                       "each device must also trust the corporate certificate.")

        s3b = self._section("TLS INSPECTION")
        self._check(s3b, "ca_inject",
                    "Trust the corporate TLS-inspection CA (fixes docker / pip / "
                    "npm / git / curl SSL errors)")
        self._lbl(s3b, "Corporate CA certificate  —  leave blank to use the one "
                       "ProxyForce ships with. Base-64 (PEM) .cer/.crt/.pem only.")
        row = ctk.CTkFrame(s3b, fg_color="transparent")
        row.pack(fill="x")
        cert_var = tk.StringVar()
        self._vars["ca_cert_path"] = cert_var
        ctk.CTkEntry(row, textvariable=cert_var,
                     placeholder_text="(shipped certificate)",
                     fg_color=THEME["input_bg"], border_color=THEME["border"],
                     border_width=1, text_color=THEME["text"],
                     placeholder_text_color=THEME["muted"], corner_radius=6,
                     font=ctk.CTkFont("Segoe UI", 11)).pack(
                         side="left", fill="x", expand=True, ipady=4)
        ctk.CTkButton(row, text="Browse…", width=78, corner_radius=6,
                      fg_color=THEME["accent_dk"], hover_color=THEME["accent"],
                      font=ctk.CTkFont("Segoe UI", 10, weight="bold"),
                      command=self._pick_ca_cert).pack(side="left", padx=(6, 0))
        self._ca_status_lbl = ctk.CTkLabel(
            s3b, text="", justify="left", wraplength=260, anchor="w",
            font=ctk.CTkFont("Segoe UI", 10), text_color=THEME["muted"])
        self._ca_status_lbl.pack(anchor="w", pady=(6, 0))
        _wrap_to(self._ca_status_lbl, s3b)
        cert_var.trace_add("write", lambda *_: self._refresh_ca_status())
        self._refresh_ca_status()

        s3c = self._section("SITE SCANNING")
        self._check(s3c, "rep_scan",
                    "Check every site against reputation services (each host is "
                    "looked up once, then remembered)")
        self._check(s3c, "rep_block",
                    "Block sites that come back flagged")
        self._lbl(s3c, "Sources — the free feeds need no key and work offline "
                       "once downloaded.")
        self._check(s3c, "rep_feeds",
                    "Free malware & phishing feeds (URLhaus, OpenPhish)")
        self._lbl(s3c, "Google Safe Browsing API key  —  batched and effectively "
                       "unlimited; the main filter.")
        self._entry(s3c, "rep_gsb_key", show="●",
                    placeholder="(no key — Safe Browsing disabled)")
        self._lbl(s3c, "VirusTotal API key  —  optional second opinion. The free "
                       "tier allows 4 lookups/minute, so it backfills in the "
                       "background rather than checking sites as you visit them.")
        self._entry(s3c, "rep_vt_key", show="●",
                    placeholder="(no key — VirusTotal disabled)")
        self._lbl(s3c, "Allowed sites  —  one hostname per line. A site listed "
                       "here is never blocked and never scanned again, so this "
                       "is where a wrong verdict goes. Covers subdomains too. "
                       "Right-click a row on the Scanning tab to add one; "
                       "delete the line to put the site back under the scanner.")
        self._allow_frame = tk.Frame(s3c, bg=cc("input_bg"))
        self._allow_frame.pack(fill="x", pady=(0, 4))
        self._allow_text = tk.Text(
            self._allow_frame, bg=cc("input_bg"), fg=cc("text"),
            insertbackground=cc("accent"), selectbackground=cc("border"),
            relief="flat", font=("Consolas", 10), height=4, padx=10, pady=8)
        self._allow_text.pack(fill="x")

        self._rep_status_lbl = ctk.CTkLabel(
            s3c, text="", justify="left", wraplength=260, anchor="w",
            font=ctk.CTkFont("Segoe UI", 10), text_color=THEME["yellow"])
        self._rep_status_lbl.pack(anchor="w", pady=(6, 0))
        _wrap_to(self._rep_status_lbl, s3c)
        for k in ("rep_scan", "rep_feeds", "rep_gsb_key", "rep_vt_key",
                  "rep_block"):
            self._vars[k].trace_add("write",
                                    lambda *_: self._refresh_rep_status())
        self._refresh_rep_status()

        s4 = self._section("APP OPTIONS")
        self._check(s4, "autostart",       "Launch & connect at logon  (runs elevated, no prompt)")
        self._check(s4, "start_minimized", "Start minimized to system tray")
        self._lbl(s4, "Engine log level  —  Debug is verbose (larger logs)")
        loglvl_var = tk.StringVar(value=_LOGLEVEL_DISPLAY["info"])
        self._vars["_loglevel_display"] = loglvl_var
        ctk.CTkOptionMenu(
            s4, values=list(_LOGLEVEL_DISPLAY.values()), variable=loglvl_var, width=180,
            fg_color=THEME["input_bg"], button_color=THEME["accent_dk"],
            button_hover_color=THEME["accent"], text_color=THEME["text"],
            font=ctk.CTkFont("Segoe UI", 11), corner_radius=6,
        ).pack(anchor="w", pady=4)

        s5 = self._section("UPDATES")
        self._lbl(s5, "Update Channel")
        chan_var = tk.StringVar(value="Stable")
        self._vars["_channel_display"] = chan_var
        ctk.CTkSegmentedButton(
            s5, values=["Stable", "Development"], variable=chan_var,
            fg_color=THEME["card2"], selected_color=THEME["accent_dk"],
            selected_hover_color=THEME["accent"], unselected_color=THEME["card2"],
            unselected_hover_color=THEME["border"], text_color=THEME["text"],
            font=ctk.CTkFont("Segoe UI", 10, weight="bold"), corner_radius=6,
        ).pack(anchor="w", pady=6)
        self._check(s5, "auto_update_check", "Check for updates nightly (in the background)")
        self._lbl(s5, "Nightly check / install hour (local, 0–23)")
        hour_var = tk.StringVar(value="3")
        self._vars["update_hour"] = hour_var
        ctk.CTkOptionMenu(
            s5, values=[str(h) for h in range(24)], variable=hour_var, width=80,
            fg_color=THEME["input_bg"], button_color=THEME["accent_dk"],
            button_hover_color=THEME["accent"], text_color=THEME["text"],
            font=ctk.CTkFont("Segoe UI", 11), corner_radius=6,
        ).pack(anchor="w", pady=4)
        self._upd_status = ctk.CTkLabel(
            s5, text=f"ProxyForce v{_APP_VERSION}",
            font=ctk.CTkFont("Segoe UI", 10), text_color=THEME["muted"])
        self._upd_status.pack(anchor="w", pady=(12, 2))
        self._upd_progress = ctk.CTkProgressBar(s5, height=8, corner_radius=4,
                                                progress_color=THEME["accent"])
        self._upd_progress.set(0)
        # packed on demand by set_update_progress()

        ctk.CTkFrame(self, fg_color="transparent", height=8).pack()

    def get_values(self) -> dict:
        # Values with no widget of their own still have to survive a Save. The
        # block list is written by the scanner, not typed by the user, and
        # _save_to_file rewrites the whole JSON document — so omitting it here
        # would silently erase it whenever settings were saved on a machine
        # using the ProgramData fallback store.
        d = dict(self._passthrough)
        for k, v in self._vars.items():
            if k == "_auth_display":
                d["auth_type"] = _AUTH_INTERNAL.get(v.get(), "none")
            elif k == "_channel_display":
                d["update_channel"] = "dev" if v.get() == "Development" else "stable"
            elif k == "_loglevel_display":
                d["log_level"] = _LOGLEVEL_INTERNAL.get(v.get(), "info")
            else:
                d[k] = v.get()
        try:
            d["port"] = int(d.get("port", 8080))
        except (ValueError, TypeError):
            d["port"] = 8080
        try:
            d["update_hour"] = max(0, min(23, int(d.get("update_hour", 3))))
        except (ValueError, TypeError):
            d["update_hour"] = 3
        raw = self._bypass_text.get("1.0", "end").strip() if self._bypass_text else ""
        entries = [ln.strip() for ln in raw.splitlines() if ln.strip()]
        # Normalize each line NOW (same rules the engine applies) so the box
        # visibly rewrites to what will actually be used, and junk that could
        # never match (a scheme, a stray :port, "*host" without the dot) is
        # caught at Save time instead of silently doing nothing at runtime.
        normalized = []
        self._bypass_warnings = []
        for entry in entries:
            base, apex_included, err = normalize_bypass_entry(entry)
            if err:
                self._bypass_warnings.append(err)
                continue
            if base is None:
                continue
            normalized.append(base if apex_included or "/" in base else f".{base}")
        if self._bypass_text and normalized != entries:
            self._bypass_text.delete("1.0", "end")
            self._bypass_text.insert("1.0", "\n".join(normalized))
        d["bypass_list"] = normalized

        # Overrides go through the SAME parser as a bypass entry, which is also
        # the one the engine uses to decide what it will refuse to block — so
        # what is typed here, what the scanner skips and what the reject rules
        # leave out can never drift apart on syntax. Always apex-inclusive: an
        # override means this site and everything under it.
        raw = self._allow_text.get("1.0", "end").strip() if self._allow_text else ""
        lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
        allowed, seen = [], set()
        self._allow_warnings = []
        for line in lines:
            base, _apex, err = normalize_bypass_entry(line)
            if err or not base:
                if err:
                    self._allow_warnings.append(err.replace("bypass entry",
                                                            "allowed site"))
                continue
            if "/" in base:
                self._allow_warnings.append(
                    f"allowed site ignored (a CIDR is not a site): {line!r}")
                continue
            if base not in seen:
                seen.add(base)
                allowed.append(base)
        if self._allow_text and allowed != lines:
            self._allow_text.delete("1.0", "end")
            self._allow_text.insert("1.0", "\n".join(allowed))
        d["rep_allowlist"] = allowed
        return d

    def set_values(self, d: dict):
        """Apply values from `d` to the matching widgets. `d` may be PARTIAL (a
        caller updating just one field, e.g. the Bypass List) — a key/pseudo-key
        with nothing in `d` for it MUST be left exactly as the user has it. This
        used to be the bug behind a since-removed feature: the three pseudo-keys
        below read d.get(..., "none"/"stable"/"info") unconditionally, so a
        partial dict silently reset Auth Type/Update Channel/Log Level to their
        defaults on every call — including flipping Basic auth to None while the
        username/password stayed put, so the proxy quietly stopped
        authenticating. Each pseudo-key is now guarded exactly like a plain key."""
        for k, var in self._vars.items():
            if k == "_auth_display":
                if "auth_type" in d:
                    var.set(_AUTH_DISPLAY.get(str(d.get("auth_type", "none")).lower(), "None"))
            elif k == "_channel_display":
                if "update_channel" in d:
                    var.set("Development" if str(d.get("update_channel", "stable")).lower() == "dev"
                            else "Stable")
            elif k == "_loglevel_display":
                if "log_level" in d:
                    var.set(_LOGLEVEL_DISPLAY.get(str(d.get("log_level", "info")).lower(),
                                                  _LOGLEVEL_DISPLAY["info"]))
            elif k in d:
                var.set(d[k])
        if "bypass_list" in d and self._bypass_text:
            self._bypass_text.delete("1.0", "end")
            self._bypass_text.insert("1.0", "\n".join(d["bypass_list"]))
        if "rep_allowlist" in d and self._allow_text:
            self._allow_text.delete("1.0", "end")
            self._allow_text.insert("1.0", "\n".join(d["rep_allowlist"] or []))
        for k in _PASSTHROUGH_KEYS:
            if k in d:
                self._passthrough[k] = d[k]
        self._refresh_auth_warning()
        self._refresh_rep_status()

    def _refresh_rep_status(self):
        """Live feedback on the scanning configuration, same model as
        _refresh_auth_warning: a setting that looks enabled but can produce no
        verdicts is worse than one that is plainly off, because the user
        believes they are covered."""
        lbl = getattr(self, "_rep_status_lbl", None)
        if lbl is None:
            return
        try:
            vals = {k: self._vars[k].get()
                    for k in ("rep_scan", "rep_feeds", "rep_gsb_key",
                              "rep_vt_key", "rep_block")}
        except Exception:
            return
        if not vals["rep_scan"]:
            lbl.configure(text="Scanning is off — no site is checked and nothing "
                               "leaves this machine.",
                          text_color=THEME["muted"])
            return
        warnings = rep_config_warnings(vals)
        if warnings:
            lbl.configure(text="⚠ " + warnings[0], text_color=THEME["yellow"])
            return
        sources = ["feeds"] if vals["rep_feeds"] else []
        if (vals["rep_gsb_key"] or "").strip():
            sources.append("Safe Browsing")
        if (vals["rep_vt_key"] or "").strip():
            sources.append("VirusTotal")
        lbl.configure(text="✓ Active: " + ", ".join(sources) +
                           ". Each host is checked once and remembered.",
                      text_color=THEME["green"])

    def _pick_ca_cert(self):
        path = filedialog.askopenfilename(
            title="Select the corporate CA certificate",
            filetypes=[("Certificates", "*.pem *.crt *.cer"), ("All files", "*.*")])
        if path:
            self._vars["ca_cert_path"].set(path)

    def _refresh_ca_status(self):
        """Live-validate the chosen CA file. Validation happens HERE, at pick time,
        not at connect time: a certificate that does not parse would otherwise fail
        silently in the engine log, long after the user stopped looking at it."""
        lbl = getattr(self, "_ca_status_lbl", None)
        if lbl is None:
            return
        try:
            from core import env_certs
            path = (self._vars["ca_cert_path"].get() or "").strip()
            shipped = not path
            ok, summary = env_certs.describe_cert_file(
                path or env_certs.shipped_corporate_ca())
        except Exception as e:
            lbl.configure(text=f"Could not read the certificate: {e}",
                          text_color=THEME["yellow"])
            return
        prefix = "Shipped certificate — " if shipped else ""
        lbl.configure(text=prefix + summary,
                      text_color=THEME["muted"] if ok else THEME["yellow"])

    def _refresh_auth_warning(self):
        """Live-updates the yellow note under the Auth Type control whenever it,
        the username, or the password changes — see auth_config_warnings for
        the cases covered. No Save needed to see it."""
        lbl = getattr(self, "_auth_warn_lbl", None)
        if lbl is None:
            return
        cfg = {
            "auth_type": _AUTH_INTERNAL.get(self._vars["_auth_display"].get(), "none"),
            "username": self._vars["username"].get(),
            "password": self._vars["password"].get(),
        }
        warnings = auth_config_warnings(cfg)
        lbl.configure(text=("⚠ " + warnings[0]) if warnings else "")

    def set_update_status(self, text: str, color: str = None):
        lbl = getattr(self, "_upd_status", None)
        if lbl:
            lbl.configure(text=text, text_color=color or THEME["muted"])

    def set_update_progress(self, frac):
        """frac in [0,1] shows/updates the bar; None hides it."""
        bar = getattr(self, "_upd_progress", None)
        if not bar:
            return
        if frac is None or frac < 0:
            bar.pack_forget()
        else:
            if not bar.winfo_manager():
                bar.pack(fill="x", pady=(2, 6))
            bar.set(max(0.0, min(1.0, float(frac))))

    def repaint_theme(self):
        ib = cc("input_bg")
        if self._bypass_frame:
            self._bypass_frame.configure(bg=ib)
        if self._bypass_text:
            self._bypass_text.configure(bg=ib, fg=cc("text"),
                                        insertbackground=cc("accent"),
                                        selectbackground=cc("border"))
        if self._allow_frame:
            self._allow_frame.configure(bg=ib)
        if self._allow_text:
            self._allow_text.configure(bg=ib, fg=cc("text"),
                                       insertbackground=cc("accent"),
                                       selectbackground=cc("border"))


# ─────────────────────────────────────────────────────────────────────────────
# Main application window
# ─────────────────────────────────────────────────────────────────────────────
class ProxyForceApp(ctk.CTk):

    def __init__(self, start_minimized: bool = False):
        # Give Windows an explicit app identity so the taskbar shows OUR icon and
        # groups under "ProxyForce" rather than the generic Python host.
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
                "ProxyForce.App")
        except Exception:
            pass

        super().__init__()
        self.title("ProxyForce")
        # Tall enough that the Scanning and Log tables show a useful number of
        # rows without being dragged, but clamped to the screen: this runs on
        # 1366x768 corporate laptops as often as on a desktop.
        self.geometry("%dx%d" % (min(1040, int(self.winfo_screenwidth() * 0.72)),
                                 min(760, int(self.winfo_screenheight() * 0.86))))
        self.minsize(780, 520)
        self.configure(fg_color=THEME["bg"])
        self._pf_size = None        # last trustworthy logical size, see below
        self.bind("<Configure>", self._remember_size, add="+")
        self._set_window_icon()
        # Re-apply shortly after startup — CustomTkinter can reset the icon while
        # it finishes building the window. (A blanket <Map> rebind was tried here
        # previously to also cover tray-restore/un-minimize, but it backfires
        # badly: _set_window_icon()'s wm_iconbitmap() reset perturbs window state
        # enough that the next nested update_idletasks() call — CTk widgets like
        # CTkOptionMenu/CTkScrollbar issue plenty of those while building —
        # re-delivers <Map> and re-enters _set_window_icon(), cascading into
        # ~140 synchronous re-entries during __init__ alone (measured), plus
        # another burst on every later map event. See _tray_show() for the
        # one-shot alternative that actually covers restore-from-tray.)
        self.after(400, self._set_window_icon)

        self._queue      = queue.Queue()
        self._last_state = "stopped"
        self._updates_busy = False
        self._icon_frame = 0
        self._anim_active = False   # True only while the pulse loop is alive
        self._icon_photo_cache = {}
        self._icon_pil_cache = {}
        self._engine: SingBoxController | None = None
        self._running    = True
        self._cur_page   = "dashboard"

        # Site reputation. Created unconditionally: the Sites view is populated
        # from observe() whether or not scanning is switched on, and the scanner
        # itself does no network work until rep_scan is true. Both callbacks fire
        # on worker threads, so they only ever touch the queue — _poll_queue does
        # the widget writes on the Tk thread.
        self._scanner = rep.ReputationScanner(
            load_config,
            on_update=lambda record: self._queue.put(("site", record)),
            on_log=lambda m, l: self._queue.put(("log", m, l)))
        self._scanner.start()
        self._pending_rules = 0      # staged block/unblock changes, see _apply_blocks
        self._flagged_seen = set()   # hosts already alerted on, this session
        self._blocked_hosts = set()  # the saved block list, for _maybe_lift_block
        self._rep_last_scan_on = bool(load_config().get("rep_scan"))
        self._rep_last_block_on = bool(load_config().get("rep_block"))

        try:
            self._sb_log_pos = (os.path.getsize(SINGBOX_LOG)
                                if os.path.exists(SINGBOX_LOG) else 0)
        except Exception:
            self._sb_log_pos = 0

        # Apply saved appearance before widgets are built
        cfg = load_config()
        ctk.set_appearance_mode(cfg.get("appearance", "system"))

        self._build_topbar()
        self._build_body()
        self._load_and_apply_config()
        self._nav("dashboard")

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._poll_queue()
        self._poll_singbox_log()
        self._refresh_scan_view()

        if _HAS_TRAY:
            self._setup_tray()
        self._start_status_animation()

        # Task Scheduler stops a task after 72 hours unless told otherwise, and
        # the autostart task is registered with that default: ProxyForce
        # vanishes three days after every logon. LOOK only (off the UI thread)
        # and say so — changing the task from here is what got v2.6.0
        # quarantined by Defender; see core.config_store.
        threading.Thread(target=self._check_autostart_task, daemon=True).start()

        # Auto-update: nightly background check timer + reconnect after an update swap.
        threading.Thread(target=self._update_timer_loop, daemon=True).start()
        self.after(1200, self._maybe_resume_after_update)
        # Auto-connect on launch when a proxy host is configured (so an unattended
        # box comes up connected without a Start click). Scheduled AFTER the
        # update-resume check so it no-ops if that already started the engine.
        self.after(1500, self._auto_start_if_configured)

        if start_minimized:
            self.withdraw()

    # ── Display changes ───────────────────────────────────────────────────────
    # A KVM switch (or a dock, or RDP) makes Windows drop the monitor and bring
    # it back, usually passing through a display with a different scale. Two
    # things then went wrong. CustomTkinter keeps the window size in "logical"
    # units by dividing the pixel size by the scale it BELIEVES is current —
    # but Windows resizes the window for the new monitor a moment before
    # CustomTkinter notices the scale changed, so that division used the old
    # scale, the logical size came out too big, and re-applying it at the new
    # scale grew the window by the scale factor on every switch until it filled
    # the screen. So the size is recorded here, only while the believed scale
    # and the monitor's real scale agree, and that is what a rescale restores.

    def _remember_size(self, event=None):
        if event is not None and event.widget is not self:
            return
        try:
            if self.state() != "normal":
                return
            believed = self._get_window_scaling()
            # The unguarded reading: "Windows cannot say" (no monitor) is a
            # mid-switch too, not a match with the last known scale.
            actual = dpi_guard.raw(ctk.ScalingTracker, self)
            if actual <= 0 or believed <= 0 or abs(believed - actual) > 0.01:
                return              # mid-switch: these are another scale's pixels
            self._pf_size = (round(self.winfo_width() / believed),
                             round(self.winfo_height() / believed))
        except Exception:
            pass

    def _set_scaling(self, new_widget_scaling, new_window_scaling):
        if not (new_widget_scaling > 0 and new_window_scaling > 0):
            return                  # a scale of 0 is a failed query, never real
        if self._pf_size:
            self._current_width, self._current_height = self._pf_size
        super()._set_scaling(new_widget_scaling, new_window_scaling)
        # After CustomTkinter's own delayed min/max restore (1000 ms).
        self.after(1300, self._fit_to_monitor)

    def _fit_to_monitor(self):
        """Shrink and move the window so all of it is on the monitor it is on.
        The backstop for anything the above misses: a window larger than the
        screen has its resize edges off-screen and cannot be fixed by hand."""
        try:
            if self.state() != "normal":
                return
            import ctypes
            from ctypes import wintypes

            class MONITORINFO(ctypes.Structure):
                _fields_ = [("cbSize", wintypes.DWORD), ("rcMonitor", wintypes.RECT),
                            ("rcWork", wintypes.RECT), ("dwFlags", wintypes.DWORD)]

            user32 = ctypes.windll.user32
            user32.GetParent.restype = wintypes.HWND
            user32.MonitorFromWindow.restype = wintypes.HANDLE
            hwnd = user32.GetParent(wintypes.HWND(self.winfo_id())) or self.winfo_id()
            mon = user32.MonitorFromWindow(wintypes.HWND(hwnd), 2)   # nearest
            info = MONITORINFO()
            info.cbSize = ctypes.sizeof(MONITORINFO)
            if not user32.GetMonitorInfoW(wintypes.HANDLE(mon), ctypes.byref(info)):
                return
            outer = wintypes.RECT()
            user32.GetWindowRect(wintypes.HWND(hwnd), ctypes.byref(outer))
            work = info.rcWork
            work_w, work_h = work.right - work.left, work.bottom - work.top
            out_w, out_h = outer.right - outer.left, outer.bottom - outer.top
            if (out_w <= work_w and out_h <= work_h
                    and outer.left >= work.left - 8 and outer.top >= work.top
                    and outer.right <= work.right + 8
                    and outer.bottom <= work.bottom + 8):
                return                                  # already fully visible
            # Title bar and borders are part of the outer size but not of the
            # size Tk is asked for.
            frame_w = out_w - self.winfo_width()
            frame_h = out_h - self.winfo_height()
            scale = self._get_window_scaling()
            new_w = min(out_w, work_w) - frame_w
            new_h = min(out_h, work_h) - frame_h
            x = max(work.left, min(outer.left, work.right - min(out_w, work_w)))
            y = max(work.top, min(outer.top, work.bottom - min(out_h, work_h)))
            self.geometry("%dx%d+%d+%d" % (int(new_w / scale), int(new_h / scale),
                                           x, y))
        except Exception:
            pass

    def report_callback_exception(self, exc, val, tb):
        """A windowed build has no console: without this an error inside any
        Tk callback is printed to nowhere and the feature just stops working.

        The same error repeating is logged once per 10 s with a count: a fault in
        an event that fires hundreds of times a second otherwise pushes everything
        else out of the rotating log within moments."""
        key = (exc, str(val))
        now = time.monotonic()
        seen = self._cb_errors.get(key)
        if seen is not None and now - seen[0] < 10:
            seen[1] += 1
            return
        skipped = seen[1] if seen is not None else 0
        if len(self._cb_errors) > 64:
            self._cb_errors.clear()
        self._cb_errors[key] = [now, 0]
        note = f" ({skipped} identical one(s) not logged)" if skipped else ""
        _LOG.error("Unhandled error in a UI callback%s", note,
                   exc_info=(exc, val, tb))

    _cb_errors = {}

    # ── Icon helpers ──────────────────────────────────────────────────────────

    def _draw_icon(self, canvas: tk.Canvas, bg_key: str = "sidebar"):
        """Paint the current state frame into the sidebar."""
        canvas.delete("all")
        canvas.configure(bg=cc(bg_key))
        s  = int(canvas["width"])
        cx = cy = s / 2
        if _HAS_IMAGETK:
            frames = self._status_photo_frames(s, self._last_state, transparent=True)
            photo = frames[self._icon_frame % len(frames)]
            canvas.create_image(cx, cy, image=photo)
            return
        # Static vector fallback for an installation missing Pillow's Tk binding.
        # No dark backing disc here either — the canvas bg (set above) already
        # matches the sidebar theme color.
        hr   = s * LOGO_R_HEX
        points = [
            (cx + hr * math.cos(math.radians(60 * i - 90)),
             cy + hr * math.sin(math.radians(60 * i - 90)))
            for i in range(6)
        ]
        flat = [v for point in points for v in point]
        canvas.create_polygon(*flat, fill="#%02x%02x%02x" % LOGO_ACCENT,
                              outline="")
        inner = STATE_COLORS.get(self._last_state, STATE_COLORS["stopped"])
        ri = hr * 0.26
        canvas.create_oval(cx - ri, cy - ri, cx + ri, cy + ri,
                           fill="#%02x%02x%02x" % inner, outline="")

    def _make_tray_image(self):
        """Initial system-tray image; subsequent frames are state-aware."""
        return self._status_pil_frames(64, self._last_state)[0]

    def _status_pil_frames(self, size: int, state: str, transparent: bool = False):
        key = (size, state, transparent)
        frames = self._icon_pil_cache.get(key)
        if frames is None:
            count = frame_count(state)
            frames = [
                render_logo(size, state, i / count, animated=count > 1,
                            bg_circle=not transparent)
                for i in range(count)
            ]
            self._icon_pil_cache[key] = frames
        return frames

    def _status_photo_frames(self, size: int, state: str, transparent: bool = False):
        key = (size, state, transparent)
        frames = self._icon_photo_cache.get(key)
        if frames is None:
            frames = [ImageTk.PhotoImage(img)
                      for img in self._status_pil_frames(size, state, transparent)]
            self._icon_photo_cache[key] = frames
        return frames

    def _animate_status_icon(self):
        """Advance the sidebar mark at a low-cost ~4 fps, self-terminating the
        instant the state stops animating instead of looping forever. The tray
        icon is NOT touched here — pystray re-serializes the image to a temp
        .ico file and round-trips it through Win32 LoadImage on every
        assignment, so doing that repeatedly (even for a static single-frame
        state) was pegging the main thread and made the whole UI feel laggy.
        The tray only updates once per actual state change, via
        _update_tray_icon()."""
        if not (self._running and _HAS_IMAGETK
                and frame_count(self._last_state) > 1):
            self._anim_active = False  # nothing to animate — let the loop die
            return
        self._icon_frame += 1
        self._draw_icon(self._icon_canvas, "sidebar")
        self.after(ANIM_INTERVAL_MS, self._animate_status_icon)

    def _start_status_animation(self):
        """Arm the pulse loop, but only if it isn't already running and the
        current state actually has more than one frame. Idle/static states
        (stopped, waiting) never start a timer at all — previously the
        animation loop rescheduled itself forever even at rest, as a
        perpetual no-op."""
        if self._anim_active:
            return
        if self._running and _HAS_IMAGETK and frame_count(self._last_state) > 1:
            self._anim_active = True
            self._animate_status_icon()

    def _update_tray_icon(self):
        """Push a single static frame for the current state to the tray."""
        tray = getattr(self, "_tray", None)
        if tray is None:
            return
        try:
            tray.icon = self._status_pil_frames(64, self._last_state)[0]
        except Exception:
            pass

    def _set_window_icon(self):
        """Set the titlebar / taskbar icon to the canonical badge.

        Tkinter does NOT inherit the executable's embedded icon for the window —
        without this the window shows the default Tk feather, which is why the
        taskbar icon never matched the tray and Explorer icons. iconphoto with
        several sizes from the canonical renderer guarantees they match.

        CustomTkinter schedules its own titlebar-icon reset shortly after a
        window is created, which silently overwrites iconphoto with CTk's own
        default (blue) mark — the bare wm_iconbitmap() call resets the native
        icon slot so the following iconphoto() sticks. Called once at startup
        plus once more 400ms later (CTk's own reset can land in between), and
        once more on tray-restore via _tray_show(). Deliberately NOT bound to
        <Map> in general: wm_iconbitmap()'s own state change is enough to get
        re-delivered through CTk widgets' internal update_idletasks() calls
        (CTkOptionMenu/CTkScrollbar issue plenty while building), so a <Map>
        binding here cascades into itself — measured at ~140 synchronous
        re-entries during __init__ alone, before the window is even shown.
        The PhotoImage set itself is built once and cached — same six sizes
        every time.
        """
        if not _HAS_IMAGETK:
            return
        try:
            icons = getattr(self, "_win_icons", None)
            if icons is None:
                icons = self._win_icons = [ImageTk.PhotoImage(
                                   render_logo(s, state="neutral", animated=False))
                                   for s in (256, 64, 48, 32, 20, 16)]
            self.wm_iconbitmap()
            self.iconphoto(True, *self._win_icons)
        except Exception:
            pass

    # ── Top bar ───────────────────────────────────────────────────────────────

    def _build_topbar(self):
        bar = ctk.CTkFrame(self, fg_color=THEME["surface"],
                           corner_radius=0, height=52)
        bar.pack(fill="x")
        bar.pack_propagate(False)

        # Left: current page title
        self._page_title = ctk.CTkLabel(
            bar, text="Dashboard",
            font=ctk.CTkFont("Segoe UI", 14, weight="bold"),
            text_color=THEME["text"])
        self._page_title.pack(side="left", padx=20)

        # Right: start/stop + theme toggle
        ctrl = ctk.CTkFrame(bar, fg_color="transparent")
        ctrl.pack(side="right", padx=16)

        self._toggle_btn = ctk.CTkButton(
            ctrl, text="▶  START",
            command=self._toggle,
            fg_color=THEME["accent_dk"], hover_color=THEME["accent"],
            text_color=("#FFFFFF", "#FFFFFF"),
            font=ctk.CTkFont("Segoe UI", 11, weight="bold"),
            corner_radius=8, width=140, height=36)
        self._toggle_btn.pack(side="right", padx=(8, 0))

        cur_mode  = ctk.get_appearance_mode().lower()
        cur_label = _APPEARANCE_RMAP.get(cur_mode, "🖥 Auto")
        self._theme_var = tk.StringVar(value=cur_label)
        ctk.CTkSegmentedButton(
            ctrl,
            values=list(_APPEARANCE_MAP.keys()),
            variable=self._theme_var,
            command=self._on_theme_change,
            fg_color=THEME["card2"],
            selected_color=THEME["accent_dk"],
            selected_hover_color=THEME["accent"],
            unselected_color=THEME["card2"],
            unselected_hover_color=THEME["border"],
            text_color=THEME["text"],
            font=ctk.CTkFont("Segoe UI", 10),
            corner_radius=8, height=32,
        ).pack(side="right")

        # Center-right: textual status; the animated mark lives in the sidebar.
        status_f = ctk.CTkFrame(bar, fg_color="transparent")
        status_f.pack(side="right", padx=28)

        self._status_lbl = ctk.CTkLabel(
            status_f, text="STOPPED",
            font=ctk.CTkFont("Segoe UI", 10, weight="bold"),
            text_color=THEME["muted"])
        self._status_lbl.pack(side="left", padx=6)

    # ── Body = sidebar + content ──────────────────────────────────────────────

    def _build_body(self):
        body = ctk.CTkFrame(self, fg_color="transparent", corner_radius=0)
        body.pack(fill="both", expand=True)
        self._build_sidebar(body)
        self._build_content(body)

    def _build_sidebar(self, body):
        sb = ctk.CTkFrame(body, fg_color=THEME["sidebar"],
                          width=148, corner_radius=0)
        sb.pack(side="left", fill="y")
        sb.pack_propagate(False)
        self._sidebar = sb

        # Logo
        logo_f = ctk.CTkFrame(sb, fg_color="transparent")
        logo_f.pack(fill="x", padx=14, pady=(18, 4))

        self._icon_canvas = tk.Canvas(logo_f, width=46, height=46,
                                      bg=cc("sidebar"), highlightthickness=0)
        self._icon_canvas.pack(side="left")
        self._draw_icon(self._icon_canvas, "sidebar")

        ctk.CTkLabel(logo_f, text="ProxyForce",
                     font=ctk.CTkFont("Segoe UI", 12, weight="bold"),
                     text_color=THEME["text"]).pack(side="left", padx=7)

        ctk.CTkLabel(sb, text=f"v{_APP_VERSION}",
                     font=ctk.CTkFont("Segoe UI", 8),
                     text_color=THEME["muted"]).pack(anchor="w", padx=14, pady=(0, 10))

        # Divider
        ctk.CTkFrame(sb, fg_color=THEME["border"],
                     height=1, corner_radius=0).pack(fill="x")
        ctk.CTkFrame(sb, fg_color="transparent", height=6).pack()

        # Nav buttons
        self._nav_btns = {}
        for key, icon, label in [
            ("dashboard", "⬡", "Dashboard"),
            ("scan",      "◎", "Scanning"),
            ("settings",  "⚙", "Settings"),
            ("log",       "☰", "Log"),
        ]:
            btn = _NavBtn(sb, icon, label, lambda k=key: self._nav(k))
            btn.pack(fill="x", padx=8, pady=2)
            self._nav_btns[key] = btn

    def _build_content(self, body):
        self._content = ctk.CTkFrame(body, fg_color=THEME["bg"], corner_radius=0)
        self._content.pack(side="left", fill="both", expand=True)

        self._pg_dashboard = ctk.CTkFrame(self._content,
                                          fg_color=THEME["bg"], corner_radius=0)
        self._pg_settings  = ctk.CTkFrame(self._content,
                                          fg_color=THEME["bg"], corner_radius=0)
        self._pg_log       = ctk.CTkFrame(self._content,
                                          fg_color=THEME["bg"], corner_radius=0)
        self._pg_scan      = ctk.CTkFrame(self._content,
                                          fg_color=THEME["bg"], corner_radius=0)

        self._build_dashboard(self._pg_dashboard)
        self._build_scan(self._pg_scan)
        self._build_settings(self._pg_settings)
        self._build_log(self._pg_log)

    # ── Navigation ────────────────────────────────────────────────────────────

    _PAGES = ("dashboard", "scan", "settings", "log")

    def _nav(self, key: str):
        self._cur_page = key
        titles = {"dashboard": "Dashboard", "scan": "Scanning",
                  "settings": "Settings", "log": "Log"}
        self._page_title.configure(text=titles.get(key, key.capitalize()))

        for k, btn in self._nav_btns.items():
            btn.set_active(k == key)

        pages = {"dashboard": self._pg_dashboard, "scan": self._pg_scan,
                 "settings":  self._pg_settings,  "log": self._pg_log}
        for pg in pages.values():
            pg.pack_forget()
        pages[key].pack(fill="both", expand=True)

    # ── Dashboard ─────────────────────────────────────────────────────────────

    def _build_dashboard(self, parent):
        # Hero status card — bg tints green/red/yellow with proxy state
        self._hero_card = ctk.CTkFrame(parent, fg_color=THEME["card"],
                                       corner_radius=12, border_width=1,
                                       border_color=THEME["border"])
        self._hero_card.pack(fill="x", padx=20, pady=(14, 10))

        hero_inner = ctk.CTkFrame(self._hero_card, fg_color="transparent")
        hero_inner.pack(fill="x", padx=24, pady=20)

        info = ctk.CTkFrame(hero_inner, fg_color="transparent")
        info.pack(side="left")

        self._hero_lbl = ctk.CTkLabel(
            info, text="STOPPED",
            font=ctk.CTkFont("Segoe UI", 24, weight="bold"),
            text_color=THEME["muted"])
        self._hero_lbl.pack(anchor="w")

        self._proxy_info_var = tk.StringVar(value="No proxy configured")
        self._proxy_info_lbl = ctk.CTkLabel(
            info, textvariable=self._proxy_info_var,
            font=ctk.CTkFont("Segoe UI", 11),
            text_color=THEME["muted"])
        self._proxy_info_lbl.pack(anchor="w", pady=(2, 0))

        self._uptime_var = tk.StringVar(value="")
        ctk.CTkLabel(info, textvariable=self._uptime_var,
                     font=ctk.CTkFont("Segoe UI", 10),
                     text_color=THEME["muted"]).pack(anchor="w")

        # Stats row
        stats = ctk.CTkFrame(parent, fg_color="transparent")
        stats.pack(fill="x", padx=20, pady=(0, 10))

        self._card_active = StatCard(stats, "Active",    "0")
        self._card_total  = StatCard(stats, "Total",     "0")
        self._card_bytes  = StatCard(stats, "Forwarded", "0 B")
        self._card_uptime = StatCard(stats, "Uptime",    "00:00:00")

        for c in (self._card_active, self._card_total, self._card_bytes,
                  self._card_uptime):
            c.pack(side="left", fill="both", expand=True, padx=4)

        # Live connections. The dashboard's job is to show what is going out
        # right now, in order, so anything odd stands out as it happens. The
        # diagnostic chatter that used to share this panel lives on the Log tab
        # only; the per-host reputation rollup lives on the Scanning tab.
        self._conn_feed = ConnectionFeed(parent)
        self._conn_feed.pack(fill="both", expand=True, padx=20, pady=(0, 14))

    # ── Scanning ──────────────────────────────────────────────────────────────

    def _build_scan(self, parent):
        self._scan_panel = ScanPanel(parent, on_apply_blocks=self._apply_blocks,
                                     on_override=self._override_site)
        self._scan_panel.pack(fill="both", expand=True)

    # ── Settings ──────────────────────────────────────────────────────────────

    def _build_settings(self, parent):
        self._settings_panel = SettingsPanel(parent)
        self._settings_panel.pack(fill="both", expand=True, padx=16, pady=(8, 0))

        btn_row = ctk.CTkFrame(parent, fg_color="transparent")
        btn_row.pack(fill="x", padx=20, pady=12)

        self._btn_check_updates = ctk.CTkButton(
                      btn_row, text="CHECK FOR UPDATES",
                      command=lambda: self._check_for_updates(manual=True),
                      fg_color=THEME["card2"], hover_color=THEME["border"],
                      text_color=THEME["text"], border_width=1,
                      border_color=THEME["border"],
                      font=ctk.CTkFont("Segoe UI", 11, weight="bold"),
                      corner_radius=8, width=180, height=38)
        self._btn_check_updates.pack(side="left", padx=4)

        ctk.CTkButton(btn_row, text="TEST PROXY",
                      command=self._test_proxy,
                      fg_color=THEME["card2"], hover_color=THEME["border"],
                      text_color=THEME["text"], border_width=1,
                      border_color=THEME["border"],
                      font=ctk.CTkFont("Segoe UI", 11, weight="bold"),
                      corner_radius=8, width=140, height=38
                      ).pack(side="right", padx=4)

        ctk.CTkButton(btn_row, text="SAVE CONFIG",
                      command=self._save_config,
                      fg_color=THEME["accent_dk"], hover_color=THEME["accent"],
                      text_color=("#FFFFFF", "#FFFFFF"),
                      font=ctk.CTkFont("Segoe UI", 11, weight="bold"),
                      corner_radius=8, width=150, height=38
                      ).pack(side="right", padx=4)

    # ── Log page ──────────────────────────────────────────────────────────────

    def _build_log(self, parent):
        # What failed, above the raw log it is distilled from. Built after the
        # Scanning tab, whose SitesPanel defines the table style this reuses.
        self._failures = FailuresPanel(parent)
        self._failures.pack(fill="x", padx=20, pady=(16, 0))
        self._full_log = LogPanel(parent, title="SING-BOX LOG")
        self._full_log.pack(fill="both", expand=True, padx=20, pady=(10, 16))

    # ── Config ────────────────────────────────────────────────────────────────

    def _load_and_apply_config(self):
        cfg = load_config()
        self._settings_panel.set_values(cfg)
        if cfg.get("host"):
            auth     = cfg.get("auth_type", "none")
            auth_str = f"  [{auth.upper()}]" if auth != "none" else ""
            self._proxy_info_var.set(f"→ {cfg['host']}:{cfg['port']}{auth_str}")
        mode_label = _APPEARANCE_RMAP.get(cfg.get("appearance", "system"), "🖥 Auto")
        self._theme_var.set(mode_label)
        for w in auth_config_warnings(cfg):
            self._log(w, "warning")

        # Show what is already blocked, on the tab where it can be cleared. The
        # alert is suppressed for these: they were alerted on when they were
        # flagged, and a tray notification per blocked host at every launch
        # would be noise rather than news.
        blocked = self._scanner.note_blocked(cfg.get("rep_blocklist"))
        self._flagged_seen.update(blocked)
        self._sync_blocked(cfg.get("rep_blocklist"))
        if blocked:
            self._log(f"{len(blocked)} site(s) are blocked. Scanning tab → "
                      f"right-click a row to clear one you believe is wrong.",
                      "warning")

        if consume_legacy_auto_bypass_flag() and cfg.get("bypass_list"):
            self._log("Automatic bypass discovery has been removed. Review "
                      "Settings ▸ Bypass List and delete any entries you did not "
                      "add yourself — earlier versions could add hosts there on "
                      "their own.", "warning")

    def _save_config(self):
        # Normalized both sides: get_values() rewrites what was typed, and a
        # stored entry that only differs in case would otherwise read as one
        # override deleted and another added.
        prev_allow = {rep.normalize_override(a)
                      for a in (load_config().get("rep_allowlist") or [])}
        prev_allow.discard("")
        vals = self._settings_panel.get_values()
        for w in getattr(self._settings_panel, "_bypass_warnings", []):
            self._log(w, "warning")
        for w in getattr(self._settings_panel, "_allow_warnings", []):
            self._log(w, "warning")
        for w in auth_config_warnings(vals):
            self._log(w, "warning")
        vals["appearance"] = _APPEARANCE_MAP.get(self._theme_var.get(), "system")
        if not save_config(vals):
            messagebox.showerror("ProxyForce",
                "Could not save configuration.\nRun ProxyForce as administrator.")
            self._log("Config save FAILED.", "error")
            return
        try:
            save_autostart(bool(vals.get("autostart")), sys.executable)
        except Exception:
            pass
        auth     = vals.get("auth_type", "none")
        auth_str = f"  [{auth.upper()}]" if auth != "none" else ""
        self._proxy_info_var.set(f"→ {vals['host']}:{vals['port']}{auth_str}")
        self._log("Configuration saved.", "success")

        # Hotspot options apply to the running engine as-is — they do not touch
        # sing-box's configuration, so they must not cost a reconnect.
        eng = self._engine
        if eng is not None:
            try:
                eng.set_hotspot_options(vals.get("hotspot_share", True),
                                        vals.get("hotspot_autostart", False))
            except Exception:
                pass

        for w in rep_config_warnings(vals):
            self._log(w, "warning")
        # Switching scanning on should check the hosts already seen while it was
        # off, rather than leaving them blank until they are visited again.
        scan_on = bool(vals.get("rep_scan"))
        if scan_on and not self._rep_last_scan_on:
            self._scanner.rescan_all()
            self._log("Site scanning enabled — checking the sites seen so far.",
                      "info")
        self._rep_last_scan_on = scan_on

        # Switching BLOCKING on has to act on what is already flagged. Those hosts
        # were alerted on while blocking was off and are remembered as handled, so
        # without this they stayed reachable until the app was restarted.
        block_on = bool(vals.get("rep_block"))
        if block_on and not self._rep_last_block_on:
            for record in list(self._scanner.sites()):
                if record.status == rep.MALICIOUS:
                    self._flagged_seen.discard(record.host)
                    self._on_site_update(record)
        self._rep_last_block_on = block_on

        # An override deleted by hand here has to put the host back under the
        # scanner, exactly as removing it from the Scanning tab would — the two
        # routes to the same list must not behave differently.
        now_allow = {rep.normalize_override(a)
                     for a in (vals.get("rep_allowlist") or [])}
        now_allow.discard("")
        for host in sorted(prev_allow - now_allow):
            self._scanner.set_override(host, False)
            self._log(f"{host} is back under the scanner.", "info")
        for host in sorted(now_allow - prev_allow):
            self._scanner.set_override(host, True)
            self._log(f"{host} will not be blocked or scanned.", "info")
        if prev_allow != now_allow:
            self._push_block_rules(vals)

        # Apply changes live: if a proxy-affecting field changed while the engine is
        # running, restart it so sing-box re-renders config.json with the new rules
        # (e.g. a freshly added bypass entry). sing-box has no hot-reload, so a
        # restart is the reliable path — the same brief-disconnect model the updater
        # uses. Cosmetic-only saves (theme, minimized, update options) don't restart.
        if (self._last_state in ("running", "waiting", "starting")
                and self._proxy_settings_changed(vals)):
            self._log("Applying updated settings — reconnecting…", "info")
            self._start_engine()

    # Proxy-affecting fields; a change to any of these while connected warrants an
    # engine restart. Cosmetic/app fields (appearance, start_minimized, autostart,
    # update_*) are intentionally excluded so they never cause a disconnect.
    _PROXY_FIELDS = ("host", "port", "auth_type", "username", "password",
                     "exclude_private", "exclude_loopback", "bypass_list",
                     "log_level", "ca_inject", "ca_cert_path")
    # rep_allowlist / rep_blocklist are deliberately NOT here: the engine reloads
    # its block rule-set from disk on change (see _push_block_rules), so an
    # override takes effect without the outage a restart costs.

    def _proxy_settings_changed(self, vals: dict) -> bool:
        """True if any proxy-affecting field in `vals` differs from the config the
        currently-running engine was started with."""
        eng = self._engine
        if eng is None:
            return False
        new_cfg = make_proxy_config(vals)
        cur_cfg = eng.config
        return any(getattr(new_cfg, f) != getattr(cur_cfg, f)
                   for f in self._PROXY_FIELDS)

    # ── Engine control ────────────────────────────────────────────────────────

    def _toggle(self):
        if self._last_state in ("running", "waiting", "starting", "stopping"):
            self._stop_engine()
        else:
            self._start_engine()

    def _start_engine(self):
        vals = self._settings_panel.get_values()
        if not vals.get("host"):
            messagebox.showerror("ProxyForce",
                "Configure a proxy host in Settings first.")
            self._nav("settings")
            return
        if not save_config(vals):
            messagebox.showerror("ProxyForce",
                "Could not save configuration.\nRun ProxyForce as administrator.")
            self._log("Config save FAILED.", "error")
            return
        for w in auth_config_warnings(vals):
            self._log(w, "warning")
        auth     = vals.get("auth_type", "none")
        auth_str = f"  [{auth.upper()}]" if auth != "none" else ""
        self._proxy_info_var.set(f"→ {vals['host']}:{vals['port']}{auth_str}")
        self._log("Starting ProxyForce engine…", "info")
        self._apply_state("starting")

        gen = self._engine_gen

        def work():
            # One engine operation at a time. start() returns once sing-box is
            # launched, so holding the lock across it costs a Stop a second or
            # two — and guarantees that Stop acts on the engine that is starting
            # rather than finding no engine and doing nothing.
            with self._engine_lock:
                self._start_engine_locked(vals, gen)

        threading.Thread(target=work, daemon=True).start()

    def _start_engine_locked(self, vals, gen):
        try:
            if self._engine is not None:
                old = self._engine
                self._engine = None
                old.stop()
            if gen != self._engine_gen:
                # Stop was pressed while the old engine was shutting down.
                self._queue.put(("state", "stopped"))
                return

            def on_state(s):
                self._queue.put(("state", getattr(s, "value", str(s))))

            def on_stats(st):
                self._queue.put(("stats", st))

            def on_log(m, l):
                self._queue.put(("log", m, l))

            # The block list belongs to the scanner, and the scanner may have
            # added to it since `vals` was read — the old engine can take half
            # a minute to shut down. Starting from the stale copy left a host
            # that was flagged in that window reachable until the next restart.
            try:
                vals = dict(vals)
                vals["rep_blocklist"] = list(
                    load_config().get("rep_blocklist") or [])
            except Exception:
                pass
            proxy_cfg    = make_proxy_config(vals)
            engine       = SingBoxController(proxy_cfg,
                                              on_state_change=on_state,
                                              on_stats_update=on_stats,
                                              on_log=on_log,
                                              on_host_seen=self._on_host_seen)
            self._engine  = engine
            engine.start()
        except Exception as e:
            self._queue.put(("log", f"Failed to start engine: {e}", "error"))
            self._queue.put(("state", "error"))

    # Serialises engine start/stop workers; _engine_gen counts Stop requests so a
    # start that was queued before a Stop can tell it has been cancelled.
    _engine_lock = threading.Lock()
    _engine_gen = 0

    def _stop_engine(self):
        self._log("Stopping ProxyForce engine…", "info")
        self._engine_gen += 1
        self._apply_state("stopping")

        def work():
            # Waits out a reconnect in progress, then stops whichever engine is
            # current. Always reports "stopped": with no engine, or one that was
            # already stopped, nothing else would, and the window sat on
            # STOPPING… for good.
            with self._engine_lock:
                try:
                    eng = self._engine
                    if eng is not None:
                        eng.stop()
                except Exception as e:
                    self._queue.put(("log", f"Stop failed: {e}", "error"))
                finally:
                    self._queue.put(("state", "stopped"))

        threading.Thread(target=work, daemon=True).start()

    # ── Proxy test ────────────────────────────────────────────────────────────

    def _test_proxy(self):
        import socket
        vals = self._settings_panel.get_values()
        if not vals.get("host"):
            messagebox.showwarning("ProxyForce",
                "Enter a proxy host in Settings first.")
            return
        self._log(f"Testing {vals['host']}:{vals['port']}…", "info")

        # Probe target: the first Bypass List host if the user has one (so the
        # CONNECT matrix below tests the exact host they're trying to reach),
        # else a generic well-known name.
        probe_target = "example.com"
        for entry in (vals.get("bypass_list") or []):
            base, _apex, err = normalize_bypass_entry(entry)
            if base and "/" not in base:
                probe_target = base
                break

        def do_test():
            try:
                s = socket.create_connection(
                    (vals["host"], int(vals["port"])), timeout=5)
                s.close()
                self._queue.put(("log",
                    f"✓ Proxy reachable at {vals['host']}:{vals['port']}",
                    "success"))
            except Exception as e:
                self._queue.put(("log", f"✗ Cannot reach proxy: {e}", "error"))
                return

            # A bare TCP connect above only proves the proxy answers on its own
            # port — it says nothing about which CONNECT ports its POLICY allows.
            # Many corporate proxies permit CONNECT only to :443 and 403 every
            # other port (diagnosed 2026-08-07: this is exactly why Outlook's
            # IMAPS/SMTPS couldn't connect while ProxyForce ran, and why the old
            # version of this test could never have caught it).
            self._queue.put(("log", f"Probing CONNECT policy via {probe_target}…", "info"))
            for port in _CONNECT_PROBE_PORTS:
                code, reason = probe_connect(
                    vals["host"], vals["port"], probe_target, port,
                    username=(vals.get("username") or "") if vals.get("auth_type") == "basic" else "",
                    password=vals.get("password") or "")
                if code == 200:
                    self._queue.put(("log",
                        f"✓ CONNECT :{port} → 200 {reason}".rstrip(), "success"))
                elif code:
                    self._queue.put(("log",
                        f"✗ CONNECT :{port} → {code} {reason} — this port cannot be "
                        f"tunnelled; put the destination host in the Bypass List",
                        "error"))
                else:
                    self._queue.put(("log", f"✗ CONNECT :{port} → {reason}", "error"))

        threading.Thread(target=do_test, daemon=True).start()

    # ── Updates ───────────────────────────────────────────────────────────────

    def _pending_staged(self):
        """Return a pending protected transaction; never trust a persisted path."""
        st = updater.load_state()
        tag, txid = st.get("staged_tag"), st.get("transaction_id")
        # A build that has already failed and been rolled back 3 times is not
        # going to succeed on a 4th silent retry — stop offering it automatically
        # rather than looping forever on the same broken transaction.
        if tag and st.get("apply_attempts_tag") == tag and int(st.get("apply_attempts") or 0) >= 3:
            return None
        try:
            ddir = updater.transaction_dir(txid) if txid else None
        except Exception:
            ddir = None
        if tag and ddir and os.path.isdir(ddir) \
                and updater.version_gt(tag, updater.current_version()):
            return {"tag": tag, "version": st.get("staged_version") or tag.lstrip("vV"),
                    "transaction_id": txid}
        return None

    def _check_for_updates(self, manual: bool = False):
        """Check the selected channel, then download+verify+stage in a worker thread.
        If a verified build is already staged, go straight to the install prompt.

        Guarded by _updates_busy + a disabled button so mashing "CHECK FOR
        UPDATES" (or the tray menu item firing while a check is already in
        flight) can't start a second overlapping download/install."""
        if self._updates_busy:
            return
        if manual:
            # Asking by hand is a request to try again: forget that this build
            # was given up on, so the prompt below can offer it.
            st = updater.load_state()
            if int(st.get("apply_attempts") or 0) >= 3:
                st.pop("apply_attempts", None)
                st.pop("apply_attempts_tag", None)
                updater.save_state(st)
        pend = self._pending_staged()
        if pend:
            if manual:
                self._prompt_install(pend["tag"], pend["version"])
            return
        cfg = load_config()
        if not cfg.get("host"):
            if manual:
                messagebox.showwarning("ProxyForce", "Configure a proxy host in Settings first.")
            return
        self._updates_busy = True
        self._btn_check_updates.configure(state="disabled")
        self._settings_panel.set_update_status("Checking for updates…", THEME["text"])

        def work():
            try:
                try:
                    info = updater.check_latest(cfg)
                except Exception as e:
                    self._queue.put(("upd_error", f"Update check failed: {e}"))
                    return
                if not info:
                    chan = "Development" if cfg.get("update_channel") == "dev" else "Stable"
                    self._queue.put(("upd_status",
                        f"Up to date — v{updater.current_version()} ({chan})", THEME["muted"]))
                    if manual:
                        self._queue.put(("log", "No updates available.", "info"))
                    return
                # A build that failed to install three times is not offered
                # again automatically (_pending_staged). Without this check the
                # nightly run did not find it "pending", so it downloaded the
                # same release again — every night, one more full copy on disk —
                # and announced an update that could not then be installed.
                st = updater.load_state()
                if (st.get("apply_attempts_tag") == info.tag
                        and int(st.get("apply_attempts") or 0) >= 3):
                    self._queue.put(("upd_status",
                        f"v{info.version} failed to install 3 times — "
                        f"use Check for Updates to try again", THEME["accent"]))
                    return
                self._queue.put(("log", f"Update {info.version} available — downloading…", "info"))
                self._queue.put(("upd_status", f"Downloading {info.version}…", THEME["text"]))
                try:
                    def prog(done, total):
                        if total:
                            self._queue.put(("upd_progress", done / total))
                    ddir = updater.download(info, cfg, prog)
                    self._queue.put(("upd_progress", None))
                    self._queue.put(("upd_status", f"Verifying {info.version}…", THEME["text"]))
                    if not updater.verify(info, ddir):
                        self._queue.put(("upd_error",
                            "Verification FAILED (signature/checksum) — update rejected."))
                        return
                    txid = updater.transaction_id(ddir)
                    st = updater.load_state()
                    st.update({"staged_tag": info.tag, "staged_version": info.version,
                               "transaction_id": txid})
                    st.pop("staged_dir", None)
                    st.pop("apply_at_hour", None)
                    updater.save_state(st)
                    self._queue.put(("upd_ready", info.tag, info.version, manual))
                except Exception as e:
                    self._queue.put(("upd_progress", None))
                    self._queue.put(("upd_error", f"Update download failed: {e}"))
            finally:
                self._queue.put(("upd_done",))

        threading.Thread(target=work, daemon=True).start()

    def _prompt_install(self, tag: str, version: str):
        hour = int(load_config().get("update_hour", 3))
        ans = messagebox.askyesnocancel(
            "ProxyForce Update",
            f"Update {version} is downloaded and verified.\n\n"
            f"•  Yes — install now (brief disconnect, then auto-reconnect)\n"
            f"•  No — install tonight at {hour:02d}:00\n"
            f"•  Cancel — remind me later")
        if ans is True:
            self._apply_staged()
        elif ans is False:
            st = updater.load_state()
            st["apply_at_hour"] = hour
            updater.save_state(st)
            self._settings_panel.set_update_status(
                f"v{version} will install at {hour:02d}:00", THEME["accent"])
            self._log(f"Update {version} scheduled to install at {hour:02d}:00.", "info")
        else:
            self._settings_panel.set_update_status(
                f"v{version} ready — install via Check for Updates", THEME["accent"])
            self._log(f"Update {version} staged; install later.", "info")

    def _apply_staged(self):
        pend = self._pending_staged()
        if not pend:
            self._log("No staged update to install.", "warning")
            return
        if not getattr(sys, "frozen", False):
            messagebox.showinfo("ProxyForce",
                "Self-update only runs in the packaged build, not from source.")
            return
        install_dir = os.path.dirname(sys.executable)
        txid = pend["transaction_id"]
        self._settings_panel.set_update_status("Validating staged build…", THEME["text"])
        self._log("Validating staged build (selftest)…", "info")

        def work():
            info = updater.UpdateInfo(pend["tag"], False, "", "", "")
            try:
                staged = updater.prepare_apply(info, txid, install_dir)
            except Exception as e:
                self._queue.put(("upd_error", f"Final update verification failed: {e}"))
                return
            if not updater.selftest_staged(staged):
                self._queue.put(("upd_error", "Staged build failed selftest — not installing."))
                return
            st = updater.load_state()
            st["resume_proxy"] = self._last_state in ("running", "waiting", "starting")
            updater.save_state(st)
            self._queue.put(("upd_do_apply", staged, install_dir))

        threading.Thread(target=work, daemon=True).start()

    def _notify_tray(self, title: str, msg: str):
        try:
            if getattr(self, "_tray", None):
                self._tray.notify(msg, title)
        except Exception:
            pass

    def _maybe_resume_after_update(self):
        """On startup after an update swap, reconnect if we were running, and clean
        up old staging folders."""
        # Write the readiness marker FIRST, in its own try/except, before anything
        # else in this method (icacls-heavy legacy migration included) gets a
        # chance to raise and silently skip it — a missed marker reads to the
        # waiting worker as "the new build never came up" and it rolls back to
        # the OLD build with no visible error, which is exactly the reliability
        # bug this ordering fixes.
        txid = updater.load_state().get("transaction_id")
        if txid:
            try:
                updater.mark_update_ready(txid)
            except FileExistsError:
                pass
            except Exception:
                pass
        try:
            updater.migrate_legacy_update_state()
            st = updater.load_state()
            if st.get("resume_proxy"):
                st["resume_proxy"] = False
                updater.save_state(st)
                self._log("Reconnecting after update…", "info")
                self._start_engine()
            staged_tag = st.get("staged_tag")
            if staged_tag and not updater.version_gt(staged_tag, updater.current_version()):
                for key in ("staged_tag", "staged_version", "transaction_id", "apply_at_hour"):
                    st.pop(key, None)
                updater.save_state(st)
            last_error = st.get("last_apply_error")
            if last_error:
                failed_tag = st.get("last_apply_tag") or "the update"
                gave_up = (st.get("apply_attempts_tag") == st.get("last_apply_tag")
                          and int(st.get("apply_attempts") or 0) >= 3)
                st.pop("last_apply_error", None)
                st.pop("last_apply_tag", None)
                st.pop("last_apply_time", None)
                updater.save_state(st)
                log_path = os.path.join(updater.update_dir(), "apply.log")
                suffix = " — no further automatic attempts will be made" if gave_up else ""
                self._log(f"Update to {failed_tag} failed and was rolled back{suffix} — "
                          f"see {log_path}", "error")
                self._settings_panel.set_update_status(
                    f"Update to {failed_tag} failed — rolled back", THEME["red"])
                messagebox.showwarning("ProxyForce Update Failed",
                    f"The update to {failed_tag} could not be installed and was "
                    f"rolled back to the previous version.{suffix}\n\n"
                    f"Details: {log_path}")
            updater.cleanup_staging(keep_txid=txid)
        except Exception:
            pass

    def _check_autostart_task(self):
        try:
            info = autostart_task_info()
            if not info or not info.get("time_limited"):
                return
            _LOG.warning("Autostart task has Task Scheduler's 72-hour run limit: "
                         "Windows will stop ProxyForce three days after logon. "
                         "Fix (administrator PowerShell, once): %s",
                         AUTOSTART_FIX_COMMAND)
            self._queue.put(("log",
                "Windows is set to stop ProxyForce 72 hours after each logon "
                "(a Task Scheduler default on the autostart task). To remove "
                "the limit, run this once in an ADMINISTRATOR PowerShell:",
                "warning"))
            self._queue.put(("log", AUTOSTART_FIX_COMMAND, "info"))
        except Exception:
            pass

    def _auto_start_if_configured(self):
        """Auto-connect on launch when a proxy host is configured. The 'stopped'
        guard means this no-ops when _maybe_resume_after_update already started the
        engine (post-update resume), so the two paths never double-start."""
        try:
            if self._last_state == "stopped" and load_config().get("host"):
                self._log("Auto-connecting on launch…", "info")
                self._start_engine()
        except Exception:
            pass

    def _update_timer_loop(self):
        """Once-a-day background check at the configured hour, and scheduled
        ('install tonight') applies. Hour-granularity, fired at most once/day."""
        while self._running:
            try:
                cfg = load_config()
                now = datetime.now()
                today = now.strftime("%Y-%m-%d")
                st = updater.load_state()
                if (cfg.get("auto_update_check") and cfg.get("host")
                        and int(cfg.get("update_hour", 3)) == now.hour
                        and st.get("last_check_date") != today):
                    st["last_check_date"] = today
                    updater.save_state(st)
                    self._queue.put(("upd_check", False))
                st = updater.load_state()
                ah = st.get("apply_at_hour")
                if ah is not None and int(ah) == now.hour and st.get("transaction_id"):
                    st.pop("apply_at_hour", None)
                    updater.save_state(st)
                    self._queue.put(("upd_apply",))
            except Exception:
                pass
            time.sleep(300)

    # ── Logging ───────────────────────────────────────────────────────────────

    def _log(self, msg: str, level: str = "info"):
        """Diagnostics go to the Log tab and nowhere else.

        The dashboard used to mirror this, which buried the connection lines it
        exists to show. Nothing is lost — the Log tab keeps every line it always
        did, and a detection still reaches the user through the live feed and a
        tray notification."""
        self._full_log.log(msg, level)

    # ── State display ─────────────────────────────────────────────────────────

    def _apply_state(self, state: str):
        label, color_key, hero_bg = STATE_UI.get(
            state, ("STOPPED", "muted", "card"))
        color = cc(color_key)
        state_changed = state != self._last_state
        if state_changed:
            self._icon_frame = 0

        self._status_lbl.configure(text=label, text_color=color)
        self._hero_lbl.configure(text=label, text_color=color)
        self._proxy_info_lbl.configure(
            text_color=THEME["text"] if state == "running" else THEME["muted"])

        # Tint the hero card with the state colour
        self._hero_card.configure(fg_color=THEME.get(hero_bg, THEME["card"]))

        if state in ("running", "waiting", "starting", "stopping"):
            self._toggle_btn.configure(
                text="■  STOP",
                fg_color=THEME["stop_bg"],
                hover_color=THEME["stop_hov"])
        else:
            self._toggle_btn.configure(
                text="▶  START",
                fg_color=THEME["accent_dk"],
                hover_color=THEME["accent"])

        if state == "stopped":
            self._card_active.update_value("0")

        self._last_state = state
        if state_changed:
            self._draw_icon(self._icon_canvas, "sidebar")
            self._update_tray_icon()
            self._start_status_animation()

    def _update_stats(self, st):
        self._card_active.update_value(str(st.active_connections))
        self._card_total.update_value(str(st.total_connections))
        self._card_bytes.update_value(st.bytes_str())
        uptime = st.uptime_str()
        self._card_uptime.update_value(uptime)
        self._uptime_var.set(f"Uptime: {uptime}" if uptime else "")

    # ── Theme ─────────────────────────────────────────────────────────────────

    def _on_theme_change(self, label: str):
        mode = _APPEARANCE_MAP.get(label, "system")
        ctk.set_appearance_mode(mode)
        self._repaint_theme()
        try:
            cfg = load_config()
            cfg["appearance"] = mode
            save_config(cfg)
        except Exception:
            pass

    def _repaint_theme(self):
        """Repaint all raw-tk widgets after an appearance mode change."""
        # Sidebar
        self._sidebar.configure(fg_color=THEME["sidebar"])
        self._draw_icon(self._icon_canvas, "sidebar")
        # Nav buttons
        for btn in self._nav_btns.values():
            btn.repaint()
        # Stat cards
        for card in (self._card_active, self._card_total, self._card_bytes,
                     self._card_uptime):
            card.repaint_theme()
        # Log panels, sites table and the scanning view
        self._full_log.repaint_theme()
        self._failures.repaint_theme()
        self._conn_feed.repaint_theme()
        self._scan_panel.repaint_theme()
        # Settings bypass text
        self._settings_panel.repaint_theme()
        # Re-apply state to refresh colours
        self._apply_state(self._last_state)

    # ── System tray ───────────────────────────────────────────────────────────

    def _setup_tray(self):
        try:
            img  = self._make_tray_image()
            menu = pystray.Menu(
                # Through the queue like every other tray action: pystray calls
                # back on ITS thread, and Tk must only be touched from its own.
                pystray.MenuItem("Show ProxyForce",
                                 lambda icon=None, item=None:
                                 self._queue.put(("show",)), default=True),
                pystray.MenuItem("Start Proxy",     self._tray_start),
                pystray.MenuItem("Stop Proxy",      self._tray_stop),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("Check for updates", self._tray_check),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("Quit",            self._tray_quit),
            )
            self._tray = pystray.Icon("ProxyForce", img, "ProxyForce", menu)
            self._tray.run_detached()
        except Exception as e:
            self._tray = None
            self._log(f"System tray unavailable: {e}", "warning")

    def _tray_show(self, icon=None, item=None):
        self.deiconify()
        self.lift()
        self.focus_force()
        # The displays may have changed while the window was in the tray.
        self.after(300, self._fit_to_monitor)
        # One-shot icon reapply for the restore-from-tray case (CustomTkinter's
        # own build-time icon reset doesn't recur here, but this covers it if
        # ever needed) -- bounded to exactly one call per restore, unlike the
        # blanket <Map> bind this replaces.
        self.after(50, self._set_window_icon)

    def _tray_start(self, icon=None, item=None):
        self._queue.put(("tray_start",))

    def _tray_stop(self, icon=None, item=None):
        self._queue.put(("tray_stop",))

    def _tray_check(self, icon=None, item=None):
        self._queue.put(("upd_check", True))

    def _tray_quit(self, icon=None, item=None):
        self._queue.put(("quit",))

    def _on_close(self):
        self.withdraw()

    # ── Quit ──────────────────────────────────────────────────────────────────

    def _do_quit(self):
        self._running = False
        _LOG.info("ProxyForce quitting (user request or update).")
        if _HAS_TRAY and hasattr(self, "_tray") and self._tray:
            try:
                self._tray.stop()
            except Exception:
                pass
        eng = self._engine
        if eng is not None:
            try:
                eng.stop()
            except Exception:
                pass
        # Flushes the verdict cache, so the next launch starts with everything
        # already known-good rather than re-scanning it.
        try:
            self._scanner.stop()
        except Exception:
            pass
        try:
            self.destroy()
        except Exception:
            sys.exit(0)

    # ── Polling ───────────────────────────────────────────────────────────────

    def _poll_singbox_log(self):
        try:
            if os.path.exists(SINGBOX_LOG):
                size = os.path.getsize(SINGBOX_LOG)
                if size < self._sb_log_pos:
                    self._sb_log_pos = 0
                if size > self._sb_log_pos:
                    with open(SINGBOX_LOG, "rb") as f:
                        f.seek(self._sb_log_pos)
                        # Was 8 KB per poll: a busy engine writes more than
                        # that in two seconds, so the reader fell behind and
                        # never caught up. Everything new is read now; only
                        # the display below is capped.
                        chunk = f.read(_SB_LOG_READ_MAX)
                        # Stop at the last complete line: sing-box may be midway
                        # through writing one, and its two halves would each be
                        # parsed (and each fail to match) as a line of their own.
                        cut = chunk.rfind(b"\n") + 1
                        if cut or len(chunk) < _SB_LOG_READ_MAX:
                            chunk = chunk[:cut]
                        self._sb_log_pos += len(chunk)
                    lines = [_ANSI_RE.sub("", ln).strip() for ln in
                             chunk.decode("utf-8", errors="replace").splitlines()]
                    # Every line is checked for a failed connection — the tail
                    # shown in the log box is 50 lines, and a failure must not
                    # be missed for having scrolled past it.
                    for line in lines:
                        hit = self._failures.feed(line) if line else None
                        if hit and hit[1]:
                            failure = hit[0]
                            if not failure.lan:
                                _LOG.warning("not forwarded: %s via %s — %s",
                                             failure.dest, failure.route,
                                             failure.reason)
                    self._failures.refresh()
                    for line in lines[-50:]:
                        if not line:
                            continue
                        low = line.lower()
                        lvl = ("error"   if "fatal" in low or "error" in low else
                               "warning" if "warn"  in low else
                               "debug"   if "debug" in low else "info")
                        self._full_log.log("[sb] " + line, lvl)
        except Exception:
            pass
        if self._running:
            self.after(2000, self._poll_singbox_log)

    # ── Site reputation ───────────────────────────────────────────────────────

    def _on_host_seen(self, host, port, route, conn_id):
        """Every new connection, from the sing-box supervisor thread.

        Two consumers: the scanner (deduplicated, one lookup per host) and the
        dashboard feed (one line per connection, because the sequence is the
        point). Must not raise — it runs inside the supervisor loop."""
        try:
            self._scanner.observe(host, port, route, conn_id)
        except Exception:
            pass
        try:
            self._queue.put(("conn", host, port, route))
        except Exception:
            pass

    def _on_conn(self, host, port, route):
        """Render one connection. Runs on the Tk thread via _poll_queue."""
        verdict = self._scanner.verdict_for(host)
        if verdict is not None:
            status = verdict.status
        elif self._scanner.is_pending(host):
            status = "pending"
        else:
            status = ""
        self._conn_feed.add(host, port, route, status)

    def _on_site_update(self, record):
        """One host's verdict changed. Runs on the Tk thread via _poll_queue."""
        self._scan_panel.upsert_site(record)
        if record.status != rep.MALICIOUS:
            self._maybe_lift_block(record.host)
            return
        if record.host in self._flagged_seen:
            return
        self._flagged_seen.add(record.host)
        self._raise_alert(record)

    def _sync_blocked(self, blocklist):
        """Remember what is on the saved block list, so that a verdict arriving
        for some other host costs a set lookup and not a config read."""
        hosts = {rep.normalize_override(b) for b in (blocklist or [])}
        hosts.discard("")
        self._blocked_hosts = hosts

    def _maybe_lift_block(self, host):
        """Take `host` off the block list once nothing stands behind the block.

        The scanner goes back to every blocked host on a timer (it has to: a
        blocked host never connects, so nothing else would ever ask). When
        every source that is switched on has looked again and none lists the
        host, the block comes off by itself — it used to stay until somebody
        found the row and cleared it by hand. Whether that point has been
        reached is the scanner's call (may_unblock), and it is a strict one."""
        if host not in self._blocked_hosts:
            return
        try:
            if not self._scanner.may_unblock(host):
                return
        except Exception:
            return
        cfg = load_config()
        blocked = list(cfg.get("rep_blocklist") or [])
        keep = [b for b in blocked if rep.normalize_override(b) != host]
        if len(keep) == len(blocked):
            self._sync_blocked(blocked)
            return
        cfg["rep_blocklist"] = keep
        if not save_config(cfg):
            self._log(f"{host} is no longer listed by any source, but the "
                      f"block list could not be saved — it stays blocked.",
                      "error")
            return
        self._sync_blocked(keep)
        self._settings_panel.set_values({"rep_blocklist": keep})
        # A later flag on the same host is news again, and must block again.
        self._flagged_seen.discard(host)
        live = self._push_block_rules(cfg)
        if live is False:
            self._stage_rule_change()
            self._log(f"{host} is no longer listed by any source. The engine "
                      f"is still running the old reject rule — press APPLY "
                      f"RULE CHANGES to restore access.", "warning")
        else:
            self._log(f"{host} is no longer listed by any source — unblocked.",
                      "success")

    def _raise_alert(self, record):
        """Alert, then act. Alerting always happens; blocking is opt-in."""
        verdict = record.verdict
        detail = verdict.detail if verdict else ""
        source = verdict.source if verdict else "scanner"
        self._log(f"⚠ {record.host} flagged by {source}: {detail}", "error")
        # The verdict arrives seconds after the connection, by which point that
        # line has scrolled on — so the detection gets its own entry in the feed.
        self._conn_feed.alert(record.host, f"{source}: {detail}")
        self._notify_tray("ProxyForce blocked a site"
                          if load_config().get("rep_block")
                          else "ProxyForce flagged a site",
                          f"{record.host} — {detail}")

        cfg = load_config()
        if not cfg.get("rep_block"):
            return
        override = rep.allowlist_match(record.host, cfg.get("rep_allowlist"))
        if override:
            via = "" if override == record.host else f" (override on {override})"
            self._log(f"{record.host} is allowed by you{via} — not blocked.",
                      "warning")
            return

        # 1. Persist it, so the block survives a restart.
        blocklist = list(cfg.get("rep_blocklist") or [])
        if record.host not in blocklist:
            blocklist.append(record.host)
            cfg["rep_blocklist"] = blocklist
            if save_config(cfg):
                self._settings_panel.set_values({"rep_blocklist": blocklist})
            else:
                self._log("Could not save the block list.", "error")
                # Not blocked, so not "dealt with": try again when it is seen next.
                self._flagged_seen.discard(record.host)
                return
        self._blocked_hosts.add(record.host)

        # 2. Enforce it now. The engine reloads its block rule-set from disk, so
        #    this needs no restart and nobody has to press anything.
        live = self._push_block_rules(cfg)
        if live:
            self._log(f"{record.host} is now blocked.", "warning")
        elif live is False:
            # The rule file could not be written: fall back to the restart
            # path, which re-renders everything from the saved config.
            self._stage_rule_change()

        # 3. Close what is already open — the rule only stops NEW connections.
        #    Again a moment later, for anything that slipped in while the
        #    engine was picking the rule up.
        self._close_connections(record.host)
        self.after(1500, lambda h=record.host: self._close_connections(h, quiet=True))

    def _close_connections(self, host, quiet=False):
        engine = self._engine
        if engine is None:
            return
        try:
            closed = engine.close_connections_to(host)
            if closed and not quiet:
                self._log(f"Closed {closed} live connection(s) to {host}.",
                          "warning")
        except Exception:
            pass

    def _push_block_rules(self, cfg):
        """Hand the saved block/override lists to the running engine, which
        applies them without a restart. True = live now; False = the engine is
        running but could not take them; None = no engine running (the lists
        are read from the saved config at the next start, nothing to do)."""
        engine = self._engine
        if engine is None or self._last_state not in ("running", "waiting",
                                                      "starting"):
            return None
        try:
            return bool(engine.update_blocklist(cfg.get("rep_blocklist"),
                                                cfg.get("rep_allowlist")))
        except Exception:
            return False

    def _override_site(self, host, allowed=True):
        """Clear a wrong verdict, or put a cleared host back under the scanner.

        Reputation providers get it wrong — a feed lists a CDN for an hour, Safe
        Browsing flags a domain over one bad subpath — and until now the only
        way out was to switch blocking off for everything. Clearing one verdict
        has to do three things or it is not worth having: stop the host being
        looked up again (or the next scan re-raises the same flag), take it off
        the block list, and drop the reject rule the running engine already
        loaded — which needs a restart, so it is staged next to every other rule
        change rather than dropping the network under the user."""
        entry, _apex, err = normalize_bypass_entry(host)
        if err or not entry or "/" in entry:
            self._log(f"Cannot override {host!r}: "
                      f"{err or 'that is not a hostname'}.", "error")
            return

        cfg = load_config()
        allow = [a for a in (cfg.get("rep_allowlist") or [])
                 if rep.normalize_override(a) not in ("", entry)]
        blocked = list(cfg.get("rep_blocklist") or [])
        unblocked = []
        if allowed:
            allow.append(entry)
            # Everything the override now covers comes off the block list, not
            # just the exact name: the block reaches subdomains, so the clear
            # has to as well.
            unblocked = [b for b in blocked
                         if rep.host_matches(rep.normalize_override(b), entry)]
            blocked = [b for b in blocked if b not in unblocked]
        cfg["rep_allowlist"] = allow
        cfg["rep_blocklist"] = blocked
        if not save_config(cfg):
            messagebox.showerror("ProxyForce",
                "Could not save the override.\nRun ProxyForce as administrator.")
            self._log("Could not save the site override.", "error")
            return
        self._settings_panel.set_values({"rep_allowlist": allow,
                                         "rep_blocklist": blocked})
        self._sync_blocked(blocked)

        # The scanner keeps its own copy of every verdict; bring it into line now
        # rather than leaving a stale FLAGGED row until the host is visited again.
        self._scanner.set_override(entry, allowed)
        for seen in [h for h in self._flagged_seen
                     if rep.host_matches(h, entry)]:
            self._flagged_seen.discard(seen)

        if allowed:
            self._log(f"{entry} cleared — it will not be blocked or scanned "
                      f"again. Delete it from Settings → Site Scanning to undo.",
                      "success")
            live = self._push_block_rules(cfg)
            if unblocked and live:
                self._log(f"Access to {entry} is restored.", "success")
            elif unblocked and live is False:
                self._stage_rule_change()
                self._log("The engine is still running the old reject rule — "
                          "press APPLY RULE CHANGES to restore access.",
                          "warning")
        else:
            self._log(f"{entry} is back under the scanner; it will be checked "
                      f"on its next connection.", "info")

    def _stage_rule_change(self):
        """Count one block-list change that the running engine has not loaded."""
        self._pending_rules += 1
        self._scan_panel.set_pending_rules(self._pending_rules)

    def _apply_blocks(self):
        """Restart the engine so pending reject rules take effect.

        The fallback only. Blocks and overrides normally go live on their own
        (_push_block_rules); a change is staged behind this button only when
        the engine could not take it. A restart tears down the TUN and kills
        every open TCP connection — a 10-40s outage — so that stays the user's
        call rather than a side effect of a background scan."""
        if self._pending_rules <= 0:
            return
        if self._last_state not in ("running", "waiting", "starting"):
            self._pending_rules = 0
            self._scan_panel.set_pending_rules(0)
            return
        if not messagebox.askyesno(
                "ProxyForce",
                f"Apply {self._pending_rules} rule change"
                f"{'s' if self._pending_rules != 1 else ''}?\n\n"
                "The engine restarts to load the new rules. Every open "
                "connection drops and the network is unavailable for roughly "
                "10-40 seconds."):
            return
        self._pending_rules = 0
        self._scan_panel.set_pending_rules(0)
        self._log("Applying block-list changes — reconnecting…", "info")
        self._start_engine()

    def _refresh_scan_view(self):
        """Repaint the Scanning tab once a second, and only while it is the
        visible page — this loop runs for the whole life of the process."""
        try:
            if self._cur_page == "scan":
                self._scan_panel.update_view(
                    self._scanner.overall_state(),
                    self._scanner.provider_status(),
                    self._scanner.stats(),
                    self._scanner.recent_flags())
        except Exception:
            pass
        if self._running:
            self.after(1000, self._refresh_scan_view)

    def _poll_queue(self):
        # Bounded per pass, and one bad item must not end the loop: this is the
        # only path from every worker thread to the window, and an exception
        # escaping here used to stop it being rescheduled — the app stayed up
        # but never updated again.
        for _ in range(500):
            try:
                item = self._queue.get_nowait()
            except queue.Empty:
                break
            try:
                if self._handle_queue_item(item):
                    return
            except Exception:
                _LOG.exception("queue item %r failed", item[:1])
        if self._running:
            self.after(100, self._poll_queue)  # was 50ms

    def _handle_queue_item(self, item) -> bool:
        """Apply one worker-thread message on the Tk thread. Returns True when
        the app is quitting and polling must stop."""
        tag  = item[0]
        if tag == "log":
            self._log(item[1], item[2] if len(item) > 2 else "info")
        elif tag == "state":
            self._apply_state(item[1])
        elif tag == "stats":
            self._update_stats(item[1])
        elif tag == "conn":
            self._on_conn(item[1], item[2], item[3])
        elif tag == "site":
            self._on_site_update(item[1])
        elif tag == "show":
            self._tray_show()
        elif tag == "tray_start":
            self._tray_show()
            # Already connected: "Start" must not cost a 10-40 s reconnect.
            if self._last_state not in ("running", "waiting", "starting"):
                # after(): _start_engine can open a message box, and a modal
                # dialog opened from inside this loop stops the loop — the only
                # path from every worker thread to the window — until someone
                # answers it. Same for the update prompts below.
                self.after(0, self._start_engine)
        elif tag == "tray_stop":
            self._stop_engine()
        elif tag == "upd_status":
            self._settings_panel.set_update_status(
                item[1], item[2] if len(item) > 2 else None)
        elif tag == "upd_progress":
            self._settings_panel.set_update_progress(item[1])
        elif tag == "upd_error":
            self._settings_panel.set_update_progress(None)
            self._settings_panel.set_update_status(item[1])
            self._log(item[1], "error")
        elif tag == "upd_ready":
            rtag, rver, rmanual = item[1], item[2], item[3]
            self._settings_panel.set_update_progress(None)
            self._settings_panel.set_update_status(
                f"v{rver} ready to install", THEME["accent"])
            self._log(f"Update {rver} downloaded and verified.", "success")
            if rmanual:
                self.after(0, self._prompt_install, rtag, rver)
            else:
                self._notify_tray("ProxyForce update ready",
                                  f"v{rver} is ready — open ProxyForce to install.")
        elif tag == "upd_done":
            self._updates_busy = False
            self._btn_check_updates.configure(state="normal")
        elif tag == "upd_check":
            self.after(0, lambda m=item[1]: self._check_for_updates(manual=m))
        elif tag == "upd_apply":
            self.after(0, self._apply_staged)
        elif tag == "upd_do_apply":
            staged, install_dir = item[1], item[2]
            self._log("Installing update — ProxyForce will restart…", "info")
            try:
                updater.begin_apply(staged, install_dir, os.getpid())
            except Exception as e:
                self._log(f"Could not launch the updater: {e}", "error")
                self._settings_panel.set_update_status("Update failed to launch")
            else:
                self._do_quit()
                return True
        elif tag == "quit":
            self._do_quit()
            return True
        return False


# ── Entry point ───────────────────────────────────────────────────────────────

def main(start_minimized: bool = False):
    ctk.set_default_color_theme("blue")
    app = ProxyForceApp(start_minimized=start_minimized)
    app.mainloop()


if __name__ == "__main__":
    main(start_minimized="--minimized" in sys.argv)
