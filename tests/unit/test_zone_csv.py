import unittest

from apps.admin_api.zone_csv import parse_zone_csv
from global_dns_observatory.sweep.targets import PRIMARY_TARGET, sweep_zone

CH = sweep_zone("ch")
CH_UPPER = CH.upper()
CH_BARE = CH.rstrip(".")


class ZoneCsvTests(unittest.TestCase):
    def test_utf8_csv_with_optional_fields_and_quotes(self):
        data = ('\ufefftags,zone,expected_ns\r\n"Bern, Schweiz;Zürich",' + CH_BARE.upper() + ',ns1.example.;ns2.example\r\n'
                f'\r\n,{PRIMARY_TARGET},\r\n').encode()
        ch, com = parse_zone_csv(data)
        self.assertEqual((ch.zone, ch.tags, ch.expected_ns),
                         (CH, ["Bern, Schweiz", "Zürich"], ["ns1.example.", "ns2.example."]))
        self.assertEqual((com.zone, com.tags, com.expected_ns), (PRIMARY_TARGET, [], None))

    def test_invalid_files_report_the_problem(self):
        for data, error in [
            (b"zone\n", "no zone rows"), (b"zone,tags,tags\n", "header"),
            (b"zone,schedule\n", "header"), (b"zone\n\xff", "UTF-8"),
            (f'zone\n"{CH}'.encode(), "line 2"), (f"zone\n{CH},extra".encode(), "line 2"),
            (f"zone\n{CH}\nother.org.".encode(), "line 3: unsupported"),
            (f"zone\n{CH_BARE}\n{CH_UPPER}".encode(), "line 3: duplicate"),
            (f"zone,expected_ns\n{CH},bad name".encode(), "line 2, expected_ns"),
            (f"zone,tags\n{CH},bad\x00tag".encode(), "line 2"),
        ]:
            with self.subTest(data=data), self.assertRaisesRegex(ValueError, error):
                parse_zone_csv(data)
