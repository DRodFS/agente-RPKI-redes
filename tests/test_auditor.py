import ipaddress
import os
import tempfile
import unittest

from rpkiagent.auditor import audit, authorized_count, coverage_stats, vrp_stats
from rpkiagent.loaders import (build_index, load_announcements_bgpdump,
                               load_announcements_csv, load_vrps)
from rpkiagent.models import Announcement, VRP

net = ipaddress.ip_network


def run(vrps, anns, **kw):
    return audit(vrps, build_index(anns), **kw)


class AuditorTests(unittest.TestCase):
    def test_lab_example_is_vulnerable(self):
        f = run([VRP(net("10.0.0.0/16"), 24, 64500)], [Announcement(net("10.0.0.0/16"), 64500)])
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].authorized_subprefixes, 510)
        self.assertEqual(f[0].exposed_subprefixes, 510)
        self.assertEqual(f[0].severity, "alta")
        self.assertEqual(f[0].example_hijack, "10.0.0.0/24")
        self.assertEqual(f[0].attackable_blocks, 256)

    def test_exact_prefix_flag(self):
        v = [VRP(net("10.0.0.0/16"), 24, 64500)]
        self.assertTrue(run(v, [Announcement(net("10.0.0.0/16"), 64500)])[0].exact_prefix_announced)
        self.assertFalse(run(v, [])[0].exact_prefix_announced)

    def test_as0_vrps_are_skipped(self):
        self.assertEqual(run([VRP(net("10.0.0.0/16"), 24, 0)], []), [])

    def test_coverage_stats(self):
        vrps = [VRP(net("10.0.0.0/16"), 24, 64500), VRP(net("10.9.0.0/16"), 16, 64501), VRP(net("10.8.0.0/16"), 24, 0)]
        idx = build_index([Announcement(net("10.0.0.0/16"), 64500)])
        st = coverage_stats(vrps, idx, audit(vrps, idx))
        self.assertEqual((st["vrps_consideradas"], st["vrps_as0_omitidas"]), (2, 1))
        self.assertEqual(st["vrps_con_prefijo_exacto_anunciado"], 1)
        self.assertEqual((st["vrps_con_maxlength_alcanzable"], st["vrps_con_alerta"]), (1, 1))

    def test_minimal_roa_has_no_finding(self):
        self.assertEqual(run([VRP(net("10.3.0.0/16"), 16, 64503)], []), [])

    def test_fully_announced_maxlength_is_compliant(self):
        subs = [net("10.1.0.0/23"), net("10.1.2.0/23")] + list(net("10.1.0.0/22").subnets(new_prefix=24))
        anns = [Announcement(s, 64501) for s in subs]
        self.assertEqual(run([VRP(net("10.1.0.0/22"), 24, 64501)], anns), [])

    def test_covered_exposure_is_informational(self):
        # todos los /24 anunciados: los /23 no anunciados no captan tráfico
        anns = [Announcement(s, 64502) for s in net("10.2.0.0/22").subnets(new_prefix=24)]
        f = run([VRP(net("10.2.0.0/22"), 24, 64502)], anns)
        self.assertEqual(len(f), 1)
        self.assertEqual((f[0].authorized_subprefixes, f[0].exposed_subprefixes), (6, 2))
        self.assertEqual((f[0].attackable_blocks, f[0].severity, f[0].example_hijack), (0, "info", None))

    def test_severity_levels(self):
        two = [Announcement(s, 1) for s in list(net("10.2.0.0/22").subnets(new_prefix=24))[:2]]
        self.assertEqual(run([VRP(net("10.2.0.0/22"), 24, 1)], two)[0].severity, "baja")
        self.assertEqual(run([VRP(net("10.2.0.0/20"), 24, 1)], [])[0].severity, "media")  # 16 bloques
        self.assertEqual(run([VRP(net("10.2.0.0/16"), 24, 1)], [])[0].severity, "alta")   # 256 bloques

    def test_as0_is_skipped(self):
        self.assertEqual(run([VRP(net("10.4.0.0/16"), 24, 0)], []), [])

    def test_vrp_stats(self):
        v = [VRP(net("10.0.0.0/16"), 24, 1), VRP(net("10.1.0.0/16"), 16, 2), VRP(net("10.4.0.0/16"), 24, 0)]
        self.assertEqual(vrp_stats(v), {"vrps_total": 3, "vrps_as0_omitidas": 1, "vrps_maxlength_laxo": 1})

    def test_other_origin_announcements_do_not_count(self):
        anns = [Announcement(s, 99999) for s in net("10.2.0.0/22").subnets(new_prefix=24)]
        f = run([VRP(net("10.2.0.0/22"), 24, 64502)], anns)
        self.assertEqual(f[0].exposed_subprefixes, 6)

    def test_ipv6(self):
        f = run([VRP(net("2001:db8::/32"), 48, 64504)], [])
        self.assertEqual(f[0].authorized_subprefixes, 131070)

    def test_cap_limits_counted_lengths(self):
        f = run([VRP(net("10.0.0.0/16"), 28, 64500)], [])
        self.assertEqual(f[0].effective_max_length, 24)
        self.assertEqual(f[0].authorized_subprefixes, 510)

    def test_authorized_count(self):
        self.assertEqual(authorized_count(16, 16), 0)
        self.assertEqual(authorized_count(22, 24), 6)

    def test_suggested_roas_are_minimal(self):
        f = run([VRP(net("10.0.0.0/16"), 24, 64500)], [Announcement(net("10.0.1.0/24"), 64500)])
        self.assertEqual(f[0].suggested_roas[0], {"prefix": "10.0.0.0/16", "maxLength": 16, "asn": 64500})
        self.assertEqual(f[0].suggested_roas[1], {"prefix": "10.0.1.0/24", "maxLength": 24, "asn": 64500})
        self.assertEqual(f[0].exposed_subprefixes, 509)


class LoaderTests(unittest.TestCase):
    def _tmp(self, text):
        fh = tempfile.NamedTemporaryFile("w", delete=False, suffix=".tmp", encoding="utf-8")
        fh.write(text)
        fh.close()
        self.addCleanup(os.unlink, fh.name)
        return fh.name

    def test_vrps_routinator_and_rpki_client_and_dedup(self):
        p = self._tmp('{"roas":[{"asn":"AS1","prefix":"10.0.0.0/8","maxLength":16,"ta":"a"},'
                      '{"asn":1,"prefix":"10.0.0.0/8","maxlen":16,"ta":"b"},'
                      '{"asn":"AS2","prefix":"10.0.0.0/8","maxLength":4}]}')
        vrps = load_vrps(p)
        self.assertEqual(len(vrps), 1)  # duplicado fusionado, maxLength inválido ignorado
        self.assertEqual((vrps[0].asn, vrps[0].max_length), (1, 16))

    def test_vrps_missing_roas_key_raises(self):
        p = self._tmp('{"vrps": []}')
        with self.assertRaises(ValueError):
            load_vrps(p)

    def test_announcements_csv_skips_header(self):
        p = self._tmp("prefix,origin_asn\n10.0.0.0/16,AS64500\n10.0.0.0/16,64500\n")
        self.assertEqual(len(load_announcements_csv(p)), 1)

    def test_bgpdump_loader(self):
        p = self._tmp("TABLE_DUMP2|1700000000|B|1.1.1.1|65000|10.0.0.0/16|65000 3356 64500|IGP|1.1.1.1|0|0||NAG||\n"
                      "TABLE_DUMP2|1700000000|B|1.1.1.1|65000|10.9.0.0/16|65000 {1,2}|IGP|1.1.1.1|0|0||NAG||\n")
        anns = load_announcements_bgpdump(p)
        self.assertEqual(len(anns), 1)
        self.assertEqual((str(anns[0].prefix), anns[0].origin), ("10.0.0.0/16", 64500))


if __name__ == "__main__":
    unittest.main()
