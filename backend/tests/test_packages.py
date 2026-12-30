import unittest

from packaging.version import Version as V

from app.services import packages as p


def vuln(package="requests", installed="2.31.0", fixed="2.32.0", cve="CVE-2024-1", path="requirements.txt", **more):
    return {"id": f"{package}-{cve}", "category": "dependency", "severity": "high", "path": path, "line": None, "package": package, "installed_version": installed, "fixed_version": fixed, "vulnerability_id": cve, **more}


class TargetTests(unittest.TestCase):
    def target(self, installed, *fixed):
        found = p.choose_target(V(installed), [{V(x) for x in f.split()} for f in fixed])
        return found and str(found)

    def test_lowest_version_that_fixes_everything_and_never_a_downgrade(self):
        self.assertEqual(self.target("16.2.9", "15.5.24 16.3.3"), "16.3.3")
        self.assertEqual(self.target("2.3.3", "2.5.4 3.0.4 4.0.4"), "2.5.4")
        self.assertEqual(self.target("1.0", "1.1", "1.4", "1.2"), "1.4")
        self.assertEqual(self.target("1.0", "1.5 2.3", "2.0"), "2.3", "2.0 would still have the first problem")
        self.assertIsNone(self.target("3.0", "2.5"))
        self.assertEqual(self.target("1.0", "1.1rc1 1.1"), "1.1")


class OverviewTests(unittest.TestCase):
    def test_one_row_per_package_without_double_counting(self):
        old_report = [vuln("form-data", "2.3.3", "", "GHSA-FJXV-7RQG-78G4", "package-lock.json", evidence="package=form-data; aliases=CVE-2025-7783", severity="medium"),
                      vuln("form-data", "2.3.3", "2.5.4", "CVE-2025-7783", "package-lock.json", evidence="fixed=2.5.4, 3.0.4, 4.0.4; target_type=npm", severity="critical"),
                      vuln("left-pad", "1.0.0", "", "CVE-2020-1", "package-lock.json")]
        files = p.overview(old_report)
        first, second = files[0]["packages"]
        self.assertEqual((first["package"], first["target"], first["advisories"], first["severity"], first["automatic"]), ("form-data", "2.5.4", 1, "critical", False))
        self.assertEqual((second["target"], second["without_fix"]), ("", 1))
        self.assertIn("npm audit fix", files[0]["hint"])

    def test_hostile_package_names_are_ignored(self):
        self.assertEqual(p.overview([vuln("a; rm -rf /"), vuln("$(x)")]), [])

    def test_protected_paths_are_never_automatic(self):
        for path in ("tests/requirements.txt", "../requirements.txt"):
            self.assertFalse(p.overview([vuln(path=path)])[0]["packages"][0]["automatic"], path)


class UpdateTests(unittest.TestCase):
    def update(self, source, *findings):
        proposal, line = p.update_package(list(findings) or [vuln()], source)
        text = p.ed.apply_edits(p.ed.normalize_newlines(source), proposal.edits) if proposal.edits else None
        return proposal, line, text

    def test_only_the_version_changes(self):
        for old, new in [("requests==2.31.0", "requests==2.32.0"), ("requests == 2.31.0  # keep 2.31.0", "requests == 2.32.0  # keep 2.31.0"),
                         ("Requests[socks]>=2.31.0,<3 ; python_version > '3.8'", "Requests[socks]>=2.32.0,<3 ; python_version > '3.8'"), ("requests>=2.0", "requests>=2.32.0")]:
            proposal, line, text = self.update(f"flask==3.0\n{old}\nrequests-oauthlib==2.31.0\n")
            self.assertEqual((proposal.status, line, text), ("proposed", 2, f"flask==3.0\n{new}\nrequests-oauthlib==2.31.0\n"), proposal.message)

    def test_a_name_inside_another_name_is_not_changed(self):
        _, _, text = self.update("foo-requests==2.31.0\nrequests==2.31.0\n")
        self.assertEqual(text, "foo-requests==2.31.0\nrequests==2.32.0\n")

    def test_what_cannot_be_updated_safely_is_explained(self):
        for source, words in [("flask==3.0\n", "not listed"), ("requests==2.31.0 \\\n    --hash=sha256:abc\n", "checksums"), ("requests>=2.0,<2.32\n", "excludes"),
                              ("requests\n", "no single version"), ("requests==2.*\n", "no single version"), ("requests @ https://example.com/a.whl\n", "no single version")]:
            proposal, _, text = self.update(source)
            self.assertEqual((proposal.status, text), ("manual", None), source)
            self.assertIn(words, proposal.message)

    def test_reviewer_learns_about_major_versions_and_open_advisories(self):
        proposal, _, _ = self.update("requests==2.31.0\n", vuln(fixed="3.0.1"), vuln(cve="CVE-2024-2", fixed=""))
        self.assertIn("major version", proposal.risk)
        self.assertIn("no fixed version", proposal.notes[0])
        self.assertIn("CVE-2024-1", proposal.explanation)

    def test_index_credentials_stay_hidden(self):
        proposal, _, text = self.update("--index-url https://user:s3cretpass@pypi.example.com/simple\nrequests==2.31.0\n")
        self.assertNotIn("s3cretpass", proposal.patch + repr(proposal.edits))
        self.assertIn("requests==2.32.0", text)


if __name__ == "__main__":
    unittest.main()
