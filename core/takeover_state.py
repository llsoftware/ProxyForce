"""What a takeover remembers, so it can be undone without doing damage.

ProxyForce points Windows' proxy settings and a set of environment variables at
itself while it runs and puts the originals back when it stops. It used to save
only the originals, and "put back" meant writing that snapshot over whatever was
there. That went wrong in ways that all come down to the snapshot no longer
describing the machine:

  * A run that was killed never restored, so its snapshot was kept — for weeks,
    across reboots — as "the original". If IT or the user changed the proxy in
    the meantime, the next Stop wrote the old value back over the new one.
  * A variable somebody set while ProxyForce was running was deleted on Stop,
    because the snapshot said it had not existed.
  * If the snapshot was lost while ProxyForce's own values were still in place,
    the next start recorded 127.0.0.1:<port> as "the original" and every later
    Stop restored a dead proxy.
  * A registry key that could not be read was recorded as "nothing set", and
    restoring that deleted the real settings.

So the saved state now holds two things: the ORIGINAL values and what was
APPLIED over them. With both, every decision is a comparison against the live
value:

  starting, nothing saved   -> the live values are the original, except any that
                              already equal what is about to be applied (those
                              are leftovers of ours: recorded as "not set");
  starting, state saved     -> a live value that is no longer what was applied
                              was changed by someone else: it becomes the
                              original;
  stopping                  -> a value is put back only if it still holds what
                              was applied; anything else is left alone.

A scope that could not be read is recorded as None and never written.

The shape used throughout: {scope: {name: [value, registry_type] or None}}, where
None means "the value does not exist".
"""

import json
import os

REG_SZ = 1
_VERSION = 2


def _val(entry):
    """The comparable part of an entry: its value, or None when absent."""
    return entry[0] if entry else None


# ── the file ──────────────────────────────────────────────────────────────────

def load(path: str):
    """(original, applied) from `path`. (None, None) when there is nothing saved
    or it cannot be read. A file written by an older version holds only the
    original: applied is then None, which callers treat as "cannot compare"."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return None, None
    if not isinstance(data, dict):
        return None, None
    if data.get("v") == _VERSION and isinstance(data.get("original"), dict):
        applied = data.get("applied")
        return data["original"], applied if isinstance(applied, dict) else None
    return data, None


def save(path: str, original: dict, applied):
    """Write the state so that it is either fully there or not there at all.
    Raises OSError on failure: a takeover whose original cannot be saved cannot
    be undone, so the caller must not go ahead with it."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"v": _VERSION, "original": original, "applied": applied}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except Exception as e:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise OSError(f"could not save the original settings ({e})")


def clear(path: str):
    try:
        os.remove(path)
    except OSError:
        pass


# ── the three decisions ───────────────────────────────────────────────────────

def expected(values: dict, scopes) -> dict:
    """What `values` ({name: string, "" = delete}) will look like once written to
    every scope."""
    entry = {name: ([val, REG_SZ] if val else None) for name, val in values.items()}
    return {scope: dict(entry) for scope in scopes}


def fresh_original(current: dict, applied: dict) -> dict:
    """The original to record when nothing is saved yet."""
    original = {}
    for scope, entry in current.items():
        if entry is None:
            original[scope] = None              # unreadable: never touch it
            continue
        ours = applied.get(scope) or {}
        kept = {}
        for name, cur in entry.items():
            mine = _val(ours.get(name))
            # Already holds exactly what we are about to write, with no saved
            # state: a leftover from a run whose state was lost, not a setting
            # anyone chose.
            kept[name] = None if (cur is not None and mine is not None
                                  and _val(cur) == mine) else cur
        original[scope] = kept
    return original


def adopt(original: dict, old_applied: dict, new_applied: dict, current: dict) -> dict:
    """Bring a saved original up to date at the start of a new run: whatever is
    live now and is NOT one of our own values was put there by someone else
    since, and is what should come back on Stop."""
    out = {}
    for scope, entry in original.items():
        cur_scope = (current or {}).get(scope)
        if entry is None or cur_scope is None:
            out[scope] = entry
            continue
        was = (old_applied or {}).get(scope) or {}
        now = (new_applied or {}).get(scope) or {}
        kept = dict(entry)
        for name in entry:
            if name not in cur_scope or name not in was:
                continue
            live = _val(cur_scope[name])
            if live != _val(was.get(name)) and live != _val(now.get(name)):
                kept[name] = cur_scope[name]
        out[scope] = kept
    return out


def plan_restore(original: dict, applied, current) -> dict:
    """What to write back on Stop: {scope: {name: entry}} holding ONLY the values
    that still are what was applied. A name left out is left alone."""
    plan = {}
    for scope, entry in (original or {}).items():
        if not entry:
            continue                            # unreadable when saved, or empty
        ours = (applied or {}).get(scope)
        live = (current or {}).get(scope)
        if ours is None or live is None:
            plan[scope] = dict(entry)           # cannot compare: old behaviour
            continue
        plan[scope] = {name: stored for name, stored in entry.items()
                       if name not in ours or name not in live
                       or _val(live[name]) == _val(ours[name])}
    return plan


def skipped(original: dict, plan: dict) -> list:
    """Names plan_restore() left alone, as "scope:name", for the log."""
    out = []
    for scope, entry in (original or {}).items():
        if not entry:
            continue
        for name in entry:
            if name not in (plan.get(scope) or {}):
                out.append(f"{scope}:{name}")
    return out
