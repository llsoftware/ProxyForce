"""Keep ProxyForce's data folder writable by administrators only.

WHY: ProxyForce runs elevated and acts on files it keeps under
%ProgramData%\\ProxyForce — the saved "original" proxy and environment settings it
writes back on Stop, the CA bundle every command-line tool is pointed at, the
sing-box configuration it launches. That folder was created with whatever
permissions it inherited, and ordinary users can at least create files in
%ProgramData% (on some machines, modify everything in it). Whoever can write
there can decide what the elevated app writes into HKLM on the next Stop, or what
every tool on the machine trusts as a certificate authority.

protect_data_dir() replaces the folder's permissions outright — SYSTEM and
Administrators full control, Users read-only, nothing inherited from the parent —
takes ownership for Administrators, and strips whatever explicit permissions the
files already inside carry. After that only an elevated process can change
anything in it.

What it cannot do is vouch for files that were already there the first time it
runs: those are kept as they are (first use is trusted). From then on the
folder's own owner and permissions are the proof that nobody unprivileged has
written to it.

Everything here is Windows-only and best-effort from the caller's side: every
public function reports failure instead of raising, and a folder that could not
be protected is used the way it always was.
"""

import ctypes
import os
import re
import stat
from ctypes import wintypes

# SYSTEM + Administrators: full control. "P" = protected (no inherited entries),
# "AI" = children inherit from here.
SDDL_ADMINS_ONLY = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
# ...plus read & execute for Users: logs, diagnostics and the CA bundle have to be
# readable by the person (and the tools) using the machine.
SDDL_USERS_READ = SDDL_ADMINS_ONLY + "(A;OICI;0x1200a9;;;BU)"

_ADMIN_OWNERS = ("BA", "SY", "S-1-5-32-544", "S-1-5-18")

_SE_FILE_OBJECT = 1
_OWNER = 0x00000001
_DACL = 0x00000004
_PROTECTED_DACL = 0x80000000
_UNPROTECTED_DACL = 0x20000000
_SDDL_REVISION_1 = 1
_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

_ACE_RE = re.compile(r"\(([^)]*)\)")


def _advapi():
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.DWORD)]
    adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    adv.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
        ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(wintypes.DWORD)]
    adv.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL
    adv.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL)]
    adv.GetSecurityDescriptorDacl.restype = wintypes.BOOL
    adv.GetSecurityDescriptorOwner.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.BOOL)]
    adv.GetSecurityDescriptorOwner.restype = wintypes.BOOL
    adv.SetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    adv.SetNamedSecurityInfoW.restype = wintypes.DWORD
    adv.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p)]
    adv.GetNamedSecurityInfoW.restype = wintypes.DWORD
    adv.InitializeAcl.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD]
    adv.InitializeAcl.restype = wintypes.BOOL
    return adv


def _local_free(ptr):
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    k32.LocalFree.restype = ctypes.c_void_p
    k32.LocalFree(ptr)


# ── reading ───────────────────────────────────────────────────────────────────

def describe(path: str):
    """The owner and permissions of `path` as an SDDL string ("O:BAD:PAI(...)"),
    or None if they cannot be read."""
    if os.name != "nt":
        return None
    try:
        adv = _advapi()
        sd = ctypes.c_void_p()
        rc = adv.GetNamedSecurityInfoW(path, _SE_FILE_OBJECT, _OWNER | _DACL,
                                       None, None, None, None, ctypes.byref(sd))
        if rc != 0 or not sd.value:
            return None
        try:
            text = wintypes.LPWSTR()
            if not adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    sd, _SDDL_REVISION_1, _OWNER | _DACL, ctypes.byref(text), None):
                return None
            try:
                return text.value
            finally:
                _local_free(ctypes.cast(text, ctypes.c_void_p))
        finally:
            _local_free(sd)
    except Exception:
        return None


def _parse(sddl: str):
    """(owner, dacl flags, frozenset of ACE strings) from an SDDL string."""
    owner = ""
    m = re.search(r"O:(S-[0-9-]+|[A-Z]{2})", sddl or "")
    if m:
        owner = m.group(1)
    flags, aces = "", frozenset()
    m = re.search(r"D:([A-Z]*)((?:\([^)]*\))*)", sddl or "")
    if m:
        flags = m.group(1)
        aces = frozenset(_ACE_RE.findall(m.group(2)))
    return owner, flags, aces


def owner_of(path: str) -> str:
    """The owner of `path` as SDDL gives it ("BA", "SY" or a SID string); "" when
    it cannot be read."""
    return _parse(describe(path) or "")[0]


def owned_by_admins(path: str) -> bool:
    return owner_of(path) in _ADMIN_OWNERS


def owned_by_someone_else(path: str) -> bool:
    """True only when the owner was READ and is not Administrators/SYSTEM. Not
    being able to tell is not evidence of anything, and must never be the reason
    something gets deleted."""
    owner = owner_of(path)
    return bool(owner) and owner not in _ADMIN_OWNERS


def is_protected(path: str, sddl: str = SDDL_USERS_READ,
                 check_owner: bool = True) -> bool:
    """True if `path` carries exactly the permissions `sddl` describes, inherits
    nothing, and (unless check_owner is False) belongs to Administrators/SYSTEM."""
    owner, flags, aces = _parse(describe(path) or "")
    _o, _f, want = _parse(sddl)
    if "P" not in flags or aces != want:
        return False
    return (owner in _ADMIN_OWNERS) if check_owner else True


# ── writing ───────────────────────────────────────────────────────────────────

def _apply(path: str, sddl: str, set_owner: bool):
    adv = _advapi()
    text = ("O:BA" if set_owner else "") + sddl
    sd = ctypes.c_void_p()
    if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text, _SDDL_REVISION_1, ctypes.byref(sd), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        present, defaulted = wintypes.BOOL(), wintypes.BOOL()
        dacl = ctypes.c_void_p()
        if not adv.GetSecurityDescriptorDacl(sd, ctypes.byref(present),
                                             ctypes.byref(dacl),
                                             ctypes.byref(defaulted)):
            raise ctypes.WinError(ctypes.get_last_error())
        if not present.value or not dacl.value:
            # A missing DACL means "everyone, full control" — never apply that.
            raise OSError("security descriptor carries no access list")
        info = _DACL | _PROTECTED_DACL
        owner = ctypes.c_void_p()
        if set_owner:
            if not adv.GetSecurityDescriptorOwner(sd, ctypes.byref(owner),
                                                  ctypes.byref(defaulted)):
                raise ctypes.WinError(ctypes.get_last_error())
            info |= _OWNER
        rc = adv.SetNamedSecurityInfoW(path, _SE_FILE_OBJECT, info,
                                       owner if set_owner else None, None,
                                       dacl, None)
        if rc != 0:
            raise ctypes.WinError(rc)
    finally:
        _local_free(sd)


def _inherit_only(path: str, set_owner: bool):
    """Drop every explicit permission on `path`, leaving what its folder hands
    down; optionally give it to Administrators."""
    adv = _advapi()
    acl = ctypes.create_string_buffer(8)                    # an EMPTY access list
    if not adv.InitializeAcl(acl, 8, 2):
        raise ctypes.WinError(ctypes.get_last_error())
    info = _DACL | _UNPROTECTED_DACL
    owner = None
    sd = ctypes.c_void_p()
    try:
        if set_owner:
            if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    "O:BA", _SDDL_REVISION_1, ctypes.byref(sd), None):
                raise ctypes.WinError(ctypes.get_last_error())
            owner = ctypes.c_void_p()
            defaulted = wintypes.BOOL()
            if not adv.GetSecurityDescriptorOwner(sd, ctypes.byref(owner),
                                                  ctypes.byref(defaulted)):
                raise ctypes.WinError(ctypes.get_last_error())
            info |= _OWNER
        rc = adv.SetNamedSecurityInfoW(path, _SE_FILE_OBJECT, info, owner, None,
                                       ctypes.cast(acl, ctypes.c_void_p), None)
        if rc != 0:
            raise ctypes.WinError(rc)
    finally:
        if sd.value:
            _local_free(sd)


def _is_link(entry) -> bool:
    """A symlink or junction (anything Windows would follow somewhere else)."""
    try:
        st = entry.stat(follow_symlinks=False)
    except OSError:
        return True                     # cannot tell -> do not walk into it
    return bool(getattr(st, "st_file_attributes", 0) & _REPARSE) or entry.is_symlink()


def _reset_tree(root: str, set_owner: bool, skip=(), links_only: bool = False):
    """Make everything under `root` inherit from it. Returns (reset, removed,
    failed) counts. With links_only, just remove the links (see protect()).

    Two things are REMOVED rather than re-permissioned, because changing
    permissions "on them" changes them somewhere else:
      * links and junctions — the change lands on whatever they point at;
      * files with more than one name (hard links) — the same file exists
        elsewhere on the disk, possibly deliberately locked down there.
    Nothing ProxyForce creates is either, so only a planted one is ever lost.
    Removing a link removes the link, never its target."""
    reset = removed = failed = 0
    skip = {os.path.normcase(os.path.abspath(s)) for s in skip}
    stack = [root]
    while stack:
        folder = stack.pop()
        try:
            entries = list(os.scandir(folder))
        except OSError:
            failed += 1
            continue
        for entry in entries:
            path = entry.path
            if os.path.normcase(os.path.abspath(path)) in skip:
                continue
            try:
                if _is_link(entry):
                    try:
                        os.rmdir(path)              # junction / directory link
                    except OSError:
                        os.unlink(path)             # file link
                    removed += 1
                    continue
                is_dir = entry.is_dir(follow_symlinks=False)
                # os.lstat, not entry.stat(): a directory listing on Windows does
                # not carry the link count (it reads as 0).
                if not is_dir and os.lstat(path).st_nlink > 1:
                    os.unlink(path)
                    removed += 1
                    continue
                if not links_only:
                    _inherit_only(path, set_owner)
                    reset += 1
                if is_dir:
                    stack.append(path)
            except OSError:
                failed += 1
    return reset, removed, failed


def empty_dir(path: str) -> int:
    """Delete everything inside the folder `path` without following any link out
    of it. Returns how many top-level items were removed."""
    import shutil
    removed = 0
    try:
        entries = list(os.scandir(path))
    except OSError:
        return 0
    for entry in entries:
        try:
            if _is_link(entry):
                try:
                    os.rmdir(entry.path)
                except OSError:
                    os.unlink(entry.path)
            elif entry.is_dir(follow_symlinks=False):
                shutil.rmtree(entry.path)       # does not descend into junctions
            else:
                os.unlink(entry.path)
            removed += 1
        except OSError:
            pass
    return removed


def protect(path: str, sddl: str = SDDL_USERS_READ, set_owner: bool = True,
            skip=()) -> dict:
    """Give the folder `path` exactly the permissions in `sddl` and make its
    contents inherit them. Raises OSError if the folder itself cannot be
    protected; trouble with individual files inside is counted, not raised."""
    if os.name != "nt":
        raise OSError("not Windows")
    # Links go FIRST. Setting the folder's permissions makes Windows push the
    # inherited part down to everything inside straight away, and for a file
    # that is a second name of one elsewhere on the disk that rewrites the
    # permissions of that other file.
    _r, swept, _f = _reset_tree(path, set_owner, skip, links_only=True)
    _apply(path, sddl, set_owner)
    reset, removed, failed = _reset_tree(path, set_owner, skip)
    return {"reset": reset, "removed": swept + removed, "failed": failed}


def protect_data_dir(path: str, log=None, skip=()) -> bool:
    """Protect ProxyForce's data folder. Cheap when it already is (one read of the
    folder's own permissions, no walk). Returns True if the folder is protected
    on return; never raises."""
    def say(msg, level="info"):
        if log:
            try:
                log(msg, level)
            except Exception:
                pass

    try:
        os.makedirs(path, exist_ok=True)
        if is_protected(path):
            return True
        before = describe(path)
        stats = protect(path, skip=skip)
        if not is_protected(path):
            say(f"Could not lock down {path}: the permissions did not take.",
                "warning")
            return False
        note = ""
        if stats["removed"]:
            note += f" {stats['removed']} link(s) found inside were removed."
        if stats["failed"]:
            note += (f" {stats['failed']} item(s) inside could not be changed "
                     f"and keep their old permissions.")
        say(f"Locked down {path}: only administrators can change it now "
            f"(was {before}).{note}")
        return True
    except Exception as e:
        say(f"Could not lock down {path}: {e}", "warning")
        return False
