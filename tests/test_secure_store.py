"""core.secure_store — replacing a folder's permissions so only administrators
can write to it.

These run unelevated against temp folders, so they never take ownership
(set_owner=False) and use a variant of the real access list that keeps the test
process able to write. What they prove is the mechanism: the folder's own list
is replaced and stops inheriting, planted explicit entries on files inside are
gone afterwards, and nothing outside the folder is touched through a link.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import secure_store as ss

# The real list, plus full control for any signed-in user so the test can still
# clean up after itself.
SDDL = ss.SDDL_ADMINS_ONLY + "(A;OICI;FA;;;AU)"
EVERYONE = "*S-1-1-0"


@unittest.skipUnless(os.name == "nt", "Windows permissions")
class ProtectTests(unittest.TestCase):

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="pf_acl_")
        self.outside = tempfile.mkdtemp(prefix="pf_out_")
        os.makedirs(os.path.join(self.root, "sub", "deep"))
        for rel in ("a.txt", os.path.join("sub", "b.txt"),
                    os.path.join("sub", "deep", "c.txt")):
            with open(os.path.join(self.root, rel), "w") as f:
                f.write("x")
        with open(os.path.join(self.outside, "victim.txt"), "w") as f:
            f.write("v")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)
        shutil.rmtree(self.outside, ignore_errors=True)

    def _grant_everyone(self, path):
        subprocess.run(["icacls", path, "/grant", EVERYONE + ":(M)"],
                       capture_output=True, check=True)

    def test_the_folder_gets_exactly_the_wanted_list_and_stops_inheriting(self):
        self.assertFalse(ss.is_protected(self.root, SDDL, check_owner=False))
        ss.protect(self.root, SDDL, set_owner=False)
        self.assertTrue(ss.is_protected(self.root, SDDL, check_owner=False))
        owner, flags, aces = ss._parse(ss.describe(self.root))
        self.assertIn("P", flags)
        self.assertEqual(aces, ss._parse(SDDL)[2])

    def test_a_different_list_is_not_mistaken_for_protected(self):
        ss.protect(self.root, SDDL, set_owner=False)
        self.assertFalse(ss.is_protected(self.root, ss.SDDL_USERS_READ,
                                         check_owner=False))

    def test_an_unelevated_owner_does_not_count_as_protected(self):
        """The real check includes ownership: a folder an ordinary user created
        (and so can re-permission at will) is not protected, whatever its list."""
        ss.protect(self.root, SDDL, set_owner=False)
        if ss.owned_by_admins(self.root):
            self.skipTest("running elevated: new folders belong to Administrators")
        self.assertFalse(ss.is_protected(self.root, SDDL))

    def test_planted_permissions_on_files_inside_are_removed(self):
        planted = os.path.join(self.root, "a.txt")
        deep = os.path.join(self.root, "sub", "deep", "c.txt")
        self._grant_everyone(planted)
        self._grant_everyone(deep)
        self.assertIn(";WD)", ss.describe(planted))
        stats = ss.protect(self.root, SDDL, set_owner=False)
        self.assertEqual(stats["failed"], 0)
        for path in (planted, deep):
            self.assertNotIn(";WD)", ss.describe(path))
            # Everything left is inherited from the folder.
            _o, _f, aces = ss._parse(ss.describe(path))
            self.assertTrue(aces and all(";ID;" in ace or ace.split(";")[1] == "ID"
                                         for ace in aces), aces)

    def test_files_created_afterwards_inherit_the_list(self):
        ss.protect(self.root, SDDL, set_owner=False)
        new = os.path.join(self.root, "new.txt")
        with open(new, "w") as f:
            f.write("n")
        self.assertNotIn(";WD)", ss.describe(new))

    def test_a_junction_is_removed_and_its_target_left_alone(self):
        junction = os.path.join(self.root, "junc")
        r = subprocess.run(["cmd", "/c", "mklink", "/J", junction, self.outside],
                           capture_output=True)
        if r.returncode:
            self.skipTest("cannot create a junction here")
        victim = os.path.join(self.outside, "victim.txt")
        before = ss.describe(victim)
        stats = ss.protect(self.root, SDDL, set_owner=False)
        self.assertFalse(os.path.lexists(junction))
        self.assertTrue(os.path.isfile(victim))
        self.assertEqual(ss.describe(victim), before)
        self.assertGreaterEqual(stats["removed"], 1)

    def test_a_hard_link_is_removed_and_the_other_name_keeps_its_permissions(self):
        """A second name for a file elsewhere on the disk: re-permissioning "it"
        would re-permission that other file. Even the automatic push-down that
        happens when the folder's list is set must not reach it."""
        victim = os.path.join(self.outside, "victim.txt")
        link = os.path.join(self.root, "hard.txt")
        try:
            os.link(victim, link)
        except OSError:
            self.skipTest("cannot create a hard link here")
        before = ss.describe(victim)
        ss.protect(self.root, SDDL, set_owner=False)
        self.assertFalse(os.path.lexists(link))
        self.assertTrue(os.path.isfile(victim))
        self.assertEqual(ss.describe(victim), before)

    def test_a_skipped_subfolder_is_not_walked(self):
        keep = os.path.join(self.root, "sub")
        planted = os.path.join(keep, "b.txt")
        self._grant_everyone(planted)
        ss.protect(self.root, SDDL, set_owner=False, skip=[keep])
        self.assertIn(";WD)", ss.describe(planted))

    def test_empty_dir_does_not_follow_a_junction_out(self):
        junction = os.path.join(self.root, "junc")
        r = subprocess.run(["cmd", "/c", "mklink", "/J", junction, self.outside],
                           capture_output=True)
        if r.returncode:
            self.skipTest("cannot create a junction here")
        removed = ss.empty_dir(self.root)
        self.assertEqual(os.listdir(self.root), [])
        self.assertGreaterEqual(removed, 3)
        self.assertTrue(os.path.isfile(os.path.join(self.outside, "victim.txt")))


class ParseTests(unittest.TestCase):

    def test_parses_owner_flags_and_entries(self):
        owner, flags, aces = ss._parse(
            "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)")
        self.assertEqual(owner, "BA")
        self.assertEqual(flags, "PAI")
        self.assertEqual(len(aces), 3)

    def test_a_sid_owner_is_read_whole(self):
        owner, _f, _a = ss._parse("O:S-1-5-21-1-2-3-1000D:AI(A;ID;FA;;;SY)")
        self.assertEqual(owner, "S-1-5-21-1-2-3-1000")

    def test_garbage_is_not_protected(self):
        self.assertEqual(ss._parse(""), ("", "", frozenset()))
        self.assertEqual(ss._parse(None), ("", "", frozenset()))

    def test_a_missing_path_is_not_protected(self):
        self.assertFalse(ss.is_protected(os.path.join(tempfile.gettempdir(),
                                                      "pf-no-such-folder-xyz")))

    def test_protect_data_dir_reports_failure_instead_of_raising(self):
        notes = []
        ok = ss.protect_data_dir(
            os.path.join(tempfile.gettempdir(), "pf-bad\0name"),
            log=lambda m, level="info": notes.append((level, m)))
        self.assertFalse(ok)
        self.assertTrue(notes and notes[-1][0] == "warning")


if __name__ == "__main__":
    unittest.main(verbosity=2)
