"""Regression tests: curated CVE ranges must match NVD CPE ranges at fixed-version boundaries."""
import unittest

from tribom_verify.cve_db import match_cves


def ids(pkg, ver):
    return {r.cve_id for r in match_cves(pkg, ver)}


class TestNvdBoundaries(unittest.TestCase):
    def test_mbedtls_cve_2024_28960_two_branches(self):
        # NVD: 2.18.0 <= v < 2.28.8 and 3.0.0 <= v < 3.6.0
        self.assertIn("CVE-2024-28960", ids("mbedtls", "2.28.7"))
        self.assertNotIn("CVE-2024-28960", ids("mbedtls", "2.28.8"))
        self.assertNotIn("CVE-2024-28960", ids("mbedtls", "2.28.9"))  # OpenWrt 23.05.5
        self.assertIn("CVE-2024-28960", ids("mbedtls", "3.5.2"))
        self.assertNotIn("CVE-2024-28960", ids("mbedtls", "3.6.0"))

    def test_dnsmasq_cve_2017_14491_fixed_in_2_78(self):
        self.assertIn("CVE-2017-14491", ids("dnsmasq", "2.77"))
        self.assertNotIn("CVE-2017-14491", ids("dnsmasq", "2.78"))

    def test_nginx_cve_2022_41741_fixed_in_1_22_1_and_1_23_2(self):
        self.assertIn("CVE-2022-41741", ids("nginx", "1.22.0"))
        self.assertNotIn("CVE-2022-41741", ids("nginx", "1.22.1"))
        self.assertIn("CVE-2022-41741", ids("nginx", "1.23.1"))
        self.assertNotIn("CVE-2022-41741", ids("nginx", "1.23.2"))

    def test_openssl_cve_2022_0778_branches(self):
        self.assertIn("CVE-2022-0778", ids("openssl", "1.0.2u"))
        self.assertIn("CVE-2022-0778", ids("openssl", "1.1.1m"))
        self.assertNotIn("CVE-2022-0778", ids("openssl", "1.1.1n"))
        self.assertIn("CVE-2022-0778", ids("openssl", "3.0.1"))
        self.assertNotIn("CVE-2022-0778", ids("openssl", "3.0.2"))

    def test_busybox_cve_2021_42374_range(self):
        self.assertNotIn("CVE-2021-42374", ids("busybox", "1.26.2"))
        self.assertIn("CVE-2021-42374", ids("busybox", "1.33.1"))
        self.assertNotIn("CVE-2021-42374", ids("busybox", "1.33.2"))


if __name__ == "__main__":
    unittest.main()
