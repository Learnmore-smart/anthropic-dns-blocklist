#!/usr/bin/env python3
"""Tests for anthropic-dns-blocklist registry and build outputs."""
import os
import re
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import build  # noqa: E402

DIST = os.path.join(ROOT, "dist")

FORMATS = ["adguard.txt", "hosts.txt", "domains.txt", "dnsmasq.conf",
           "unbound.conf", "rpz.zone", "clash-surge.yaml"]


def read(tier, name):
    with open(os.path.join(DIST, tier, name), encoding="utf-8") as f:
        return f.read()


def lines(text):
    return [l for l in text.splitlines() if l.strip() and not l.startswith("#") and not l.startswith(";")]


class TestRegistry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = build.load_registry()
        cls.core = build.tier_domains(cls.registry, "core")
        cls.extended = build.tier_domains(cls.registry, "extended")

    def test_all_domains_rfc1123(self):
        for d in self.core + self.extended:
            self.assertRegex(d, build.RFC1123)

    def test_no_duplicates(self):
        self.assertEqual(len(self.core), len(set(self.core)))
        self.assertEqual(len(self.extended), len(set(self.extended)))

    def test_sorted_deterministic(self):
        self.assertEqual(self.core, sorted(self.core))
        self.assertEqual(self.extended, sorted(self.extended))

    def test_core_excludes_subsidiaries(self):
        self.assertNotIn("bun.sh", self.core)
        self.assertNotIn("stainless.com", self.core)
        self.assertNotIn("humanloop.com", self.core)

    def test_extended_includes_subsidiaries(self):
        self.assertIn("bun.sh", self.extended)
        self.assertIn("stainless.com", self.extended)
        self.assertIn("oven.sh", self.extended)

    def test_core_includes_primaries(self):
        for d in ["anthropic.com", "claude.ai", "claude.com", "api.anthropic.com"]:
            self.assertIn(d, self.core)

    def test_extended_is_superset(self):
        for d in self.core:
            self.assertIn(d, self.extended)
        self.assertGreater(len(self.extended), len(self.core))


class TestOutputs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.path.isdir(DIST):
            build.build(DIST)

    def test_all_formats_exist_both_tiers(self):
        for tier in ("core", "extended"):
            for name in FORMATS:
                self.assertTrue(os.path.exists(os.path.join(DIST, tier, name)), f"missing {tier}/{name}")

    def test_adguard_format(self):
        for tier in ("core", "extended"):
            for l in lines(read(tier, "adguard.txt")):
                self.assertRegex(l, r"^\|\|[a-z0-9.-]+\^$")

    def test_hosts_format(self):
        for tier in ("core", "extended"):
            for l in lines(read(tier, "hosts.txt")):
                self.assertRegex(l, r"^0\.0\.0\.0 [a-z0-9.-]+$")

    def test_domains_format(self):
        for tier in ("core", "extended"):
            for l in lines(read(tier, "domains.txt")):
                self.assertRegex(l, r"^[a-z0-9.-]+$")
                self.assertRegex(l, build.RFC1123)

    def test_dnsmasq_format(self):
        for tier in ("core", "extended"):
            ls = lines(read(tier, "dnsmasq.conf"))
            self.assertTrue(any(l.endswith("/0.0.0.0") for l in ls))
            self.assertTrue(any(l.endswith("/::") for l in ls))
            for l in ls:
                self.assertRegex(l, r"^address=/[a-z0-9.-]+/(0\.0\.0\.0|::)$")

    def test_unbound_format(self):
        for tier in ("core", "extended"):
            for l in lines(read(tier, "unbound.conf")):
                self.assertRegex(l, r'^local-zone: "[a-z0-9.-]+\." always_nxdomain$')

    def test_rpz_format(self):
        for tier in ("core", "extended"):
            ls = [l for l in read(tier, "rpz.zone").splitlines() if "CNAME" in l]
            self.assertGreater(len(ls), 0)
            for l in ls:
                self.assertRegex(l, r"^(\*\.)?[a-z0-9.-]+ CNAME \.$")

    def test_clash_format(self):
        for tier in ("core", "extended"):
            text = read(tier, "clash-surge.yaml")
            self.assertIn("payload:", text)
            for l in text.splitlines():
                if l.strip().startswith("- "):
                    self.assertRegex(l.strip(), r"^- 'DOMAIN-SUFFIX,[a-z0-9.-]+'$")

    def test_core_lists_do_not_include_bun(self):
        self.assertNotIn("bun.sh", read("core", "domains.txt"))
        self.assertIn("bun.sh", read("extended", "domains.txt"))

    def test_build_to_custom_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            written, counts = build.build(tmp)
            self.assertEqual(len(written), 14)
            self.assertGreater(counts["extended"], counts["core"])
            self.assertTrue(os.path.exists(os.path.join(tmp, "core", "hosts.txt")))

    def test_rpz_has_ns_record_and_clean_comments(self):
        for tier in ("core", "extended"):
            lines = read(tier, "rpz.zone").splitlines()
            self.assertIn("@ IN NS localhost.", lines)
            self.assertIn("@ IN SOA localhost. root.localhost. (1 300 60 86400 60)", lines)
            self.assertLess(lines.index("@ IN SOA localhost. root.localhost. (1 300 60 86400 60)"),
                            lines.index("@ IN NS localhost."))
            for line in lines:
                if line.startswith(";"):
                    self.assertNotIn("; #", line)


if __name__ == "__main__":
    unittest.main()
