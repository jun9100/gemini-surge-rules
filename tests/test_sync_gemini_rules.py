#!/usr/bin/env python3
"""Offline unit tests for scripts/sync_gemini_rules.py and generated Gemini.list."""

from __future__ import annotations

import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import sync_gemini_rules as sgr  # noqa: E402


class ParseV2flyTests(unittest.TestCase):
    def test_parses_prefixes_comments_and_attrs(self) -> None:
        sample = """
        # comment line
        gemini.google.com  # inline comment
        domain:deepmind.google @!cn
        full:robinfrontend-pa.googleapis.com
        keyword:alkalimakersuite
        regexp:^foo\\.bar$
        blocked-in-cn.example.com @cn
        """
        warnings: list[str] = []
        rules = sgr.parse_v2fly_content(sample, warnings=warnings)
        self.assertEqual(
            rules,
            [
                ("DOMAIN-SUFFIX", "gemini.google.com", ()),
                ("DOMAIN-SUFFIX", "deepmind.google", ()),
                ("DOMAIN", "robinfrontend-pa.googleapis.com", ()),
            ],
        )
        self.assertTrue(any("regexp" in w for w in warnings))
        self.assertTrue(any("keyword" in w for w in warnings))

    def test_blocks_upstream_keyword_bypasses(self) -> None:
        sample = """
        keyword:google.com
        keyword:googleapis.com
        keyword:.google
        keyword:goog
        keyword:a
        gemini.google
        """
        warnings: list[str] = []
        rules = sgr.parse_v2fly_content(sample, warnings=warnings)
        self.assertEqual(rules, [("DOMAIN-SUFFIX", "gemini.google", ())])
        self.assertEqual(len(warnings), 5)

    def test_denylists_broad_keywords_in_surge_ruleset(self) -> None:
        for bad_kw in ("google.com", ".google", "goog", "a", "mygoogleapp"):
            bad = sgr.HEADER + f"DOMAIN-KEYWORD,{bad_kw}\n"
            errors = sgr.validate_ruleset_text(bad, required_hosts=())
            self.assertTrue(errors, f"expected {bad_kw!r} to be rejected")

    def test_denylists_broad_domains_and_keywords(self) -> None:
        sample = """
        google.com
        full:googleapis.com
        domain:.google.com.
        gstatic.com
        youtube.com
        gmail.com
        withgoogle.com
        keyword:google
        gemini.google
        """
        warnings: list[str] = []
        rules = sgr.parse_v2fly_content(sample, warnings=warnings)
        self.assertEqual(rules, [("DOMAIN-SUFFIX", "gemini.google", ())])
        self.assertGreaterEqual(len(warnings), 7)

    def test_include_allowlist_and_cycle_guard(self) -> None:
        files = {
            "google-deepmind": "include:google-deepmind\ngemini.google\ninclude:google\n",
            "google": "google.com\n",
        }
        warnings: list[str] = []
        rules = sgr.parse_v2fly_content(
            files["google-deepmind"],
            source_name="google-deepmind",
            fetcher=files.__getitem__,
            safe_includes={"google-deepmind"},
            warnings=warnings,
        )
        self.assertEqual(rules, [("DOMAIN-SUFFIX", "gemini.google", ())])
        self.assertTrue(any("google" in w and "白名单" in w for w in warnings))

    def test_include_depth_guard(self) -> None:
        files = {f"node-{i}": f"include:node-{i + 1}\n" for i in range(6)}
        files["node-6"] = "gemini.google\n"
        warnings: list[str] = []
        rules = sgr.parse_v2fly_content(
            files["node-0"],
            source_name="node-0",
            fetcher=files.__getitem__,
            safe_includes=set(files.keys()),
            warnings=warnings,
        )
        self.assertEqual(rules, [])
        self.assertTrue(any("深度" in w for w in warnings))


class DeduplicateAndValidateTests(unittest.TestCase):
    def test_deduplicates_normalizes_and_subsumes(self) -> None:
        raw = [
            ("DOMAIN", "sub.gemini.google.com", ()),
            ("DOMAIN", "gemini.google.com", ()),
            ("DOMAIN-SUFFIX", "sub.gemini.google.com", ()),
            ("DOMAIN-SUFFIX", "gemini.google.com", ()),
            ("DOMAIN-SUFFIX", "google.com", ()),
            ("DOMAIN", "cloudcode-pa.googleapis.com", ()),
            ("DOMAIN", "cloudcode-pa.googleapis.com", ()),
        ]
        result = sgr.deduplicate_and_sort(raw)
        self.assertEqual(
            result,
            [
                ("DOMAIN-SUFFIX", "gemini.google.com", ()),
                ("DOMAIN", "cloudcode-pa.googleapis.com", ()),
            ],
        )

    def test_deterministic_formatting(self) -> None:
        rules_a = sgr.deduplicate_and_sort(
            [
                ("DOMAIN", "b.example.com", ()),
                ("DOMAIN-SUFFIX", "z.example.org", ()),
                ("DOMAIN-SUFFIX", "a.example.org", ()),
            ]
        )
        rules_b = list(reversed(rules_a))
        self.assertEqual(
            sgr.format_ruleset(sgr.deduplicate_and_sort(rules_a)),
            sgr.format_ruleset(sgr.deduplicate_and_sort(rules_b)),
        )

    def test_rejects_broad_domain_and_policy_in_ruleset(self) -> None:
        bad = sgr.HEADER + "DOMAIN-SUFFIX,google.com\nDOMAIN,gemini.google.com,DIRECT\n"
        errors = sgr.validate_ruleset_text(bad, required_hosts=())
        self.assertGreaterEqual(len(errors), 2)

    def test_rejects_leading_dot_bypass(self) -> None:
        bad = sgr.HEADER + "DOMAIN-SUFFIX,.google.com\n"
        errors = sgr.validate_ruleset_text(bad, required_hosts=())
        self.assertGreaterEqual(len(errors), 1)

    def test_rejects_ipv4_literal_invalid_cidr_wildcard_and_wrong_flag(self) -> None:
        samples = [
            "DOMAIN,1.2.3.4\n",
            "IP-CIDR,999.999.999.999/99\n",
            "IP-CIDR6,::::/999\n",
            "DOMAIN-WILDCARD,*.google.com\n",
            "DOMAIN-SUFFIX,gemini.google,no-resolve\n",
            "IP-CIDR,1.1.1.1/32,extended-matching\n",
            "DOMAIN-SUFFIX,gemini.google,pre-matching\n",
        ]
        for line in samples:
            errors = sgr.validate_ruleset_text(sgr.HEADER + line, required_hosts=())
            self.assertTrue(errors, f"expected rejection for: {line.strip()}")

        # Domain containing the substring "pre-matching" should not false-positive
        ok = sgr.parse_surge_ruleset("DOMAIN-SUFFIX,pre-matching.example.com\n")
        self.assertEqual(ok[1], [])

    def test_fetch_upstream_guards_name_and_size(self) -> None:
        for bad_name in (".", "..", "../google", "google"):
            with self.assertRaises(ValueError):
                sgr.fetch_upstream(bad_name)

        class FakeResp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        with mock.patch("urllib.request.urlopen", return_value=FakeResp(b"x" * 20)):
            with self.assertRaises(ValueError):
                sgr.fetch_upstream("google-deepmind", max_bytes=10)

    def test_sync_rules_roundtrip_with_temp_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "Gemini.list"
            extra = Path(tmp) / "extra.list"
            extra.write_text(
                "\n".join(f"DOMAIN-SUFFIX,{h}" for h in sgr.REQUIRED_CORE_HOSTS) + "\n",
                encoding="utf-8",
            )
            fake_upstream = "full:geminiweb-pa.clients6.google.com\ngemma.ai\n"
            count, _ = sgr.sync_rules(out, extra, fetcher=lambda _: fake_upstream)
            self.assertGreater(count, len(sgr.REQUIRED_CORE_HOSTS))
            self.assertEqual(sgr.validate_ruleset_text(out.read_text(encoding="utf-8")), [])

    def test_generated_gemini_list_is_valid(self) -> None:
        ruleset = ROOT / "Gemini.list"
        self.assertTrue(ruleset.exists(), "Gemini.list must exist in repo root")
        content = ruleset.read_text(encoding="utf-8")
        errors = sgr.validate_ruleset_text(content)
        self.assertEqual(errors, [], f"Gemini.list validation errors: {errors}")


if __name__ == "__main__":
    unittest.main()
