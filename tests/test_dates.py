import calendar
import unittest

from cookie_check.dates import days_from_civil, days_in_month, iso, parse_cookie_date, tokens

# The 25 date strings of the research behind this tool (input, Unix seconds or None).
# With --month-case literal every one of them fails, because each month name has a capital.
RFC_ROWS = (
    ("Sun, 06 Nov 1994 08:49:37 GMT", 784111777),
    ("Sunday, 06-Nov-94 08:49:37 GMT", 784111777),
    ("Sun Nov  6 08:49:37 1994", 784111777),
    ("SUN, 06 NOV 1994 08:49:37 GMT", 784111777),
    ("06 Nov 69 08:49:37", 3150953377),
    ("06 Nov 70 08:49:37", 26729377),
    ("06 Nov 1600 08:49:37", None),
    ("31 Feb 2021 08:49:37", None),
    ("32 Nov 2021 08:49:37", None),
    ("Thu, 01 Jan 1970 00:00:00 GMT", 0),
    ("Wed, 09 Jun 2021 10:18:14 GMT+0200", 1623233894),
    ("09 Jun 2021 10:18:14 +0200", 1623233894),
    ("09 Jun 2021 10:18 GMT", None),
    ("9 Jun 21 1:2:3", 1623200523),
    ("09 Jun 2021 25:00:00 GMT", None),
    ("09 Jun 2021 10:18:60 GMT", None),
    ("2021 Jun 09 10:18:14", 1623233894),
    ("09 Jun 2021 10:18:14junk", 1623233894),
    ("09 Jun 12345 10:18:14", None),
    ("foo=bar; 09 Jun 2021 10:18:14", 1623233894),
    ("09 Jun 21 10:18:14", 1623233894),
    ("09 Jun 0021 10:18:14", 1623233894),
    ("09 Jun 01 10:18:14", 992081894),
    ("Jun 09 2021 10:18:14 PST", 1623233894),
    ("09 junk2021 Jun 10:18:14", None),
)


class TokenTests(unittest.TestCase):
    def test_tokens_split_at_delimiters(self):
        self.assertEqual(tokens("Sun, 06-Nov-94 08:49:37 GMT"),
                         ["Sun", "06", "Nov", "94", "08:49:37", "GMT"])
        self.assertEqual(tokens("\t;a{b}c~ "), ["a", "b", "c"])
        self.assertEqual(tokens("x\x00y\x7fz\xe9"), ["x\x00y\x7fz\xe9"])
        self.assertEqual(tokens(" ,;"), [])

    def test_rfc_rows_insensitive_and_literal(self):
        for text, seconds in RFC_ROWS:
            with self.subTest(text=text):
                self.assertEqual(parse_cookie_date(text).seconds, seconds)
                self.assertIsNone(parse_cookie_date(text, "literal").seconds)

    def test_rfc_example_literal_fails_on_month(self):
        result = parse_cookie_date("Sun, 06 Nov 1994 08:49:37 GMT", "literal")
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "missing month")
        self.assertEqual(result.unused, ("Sun", "Nov", "GMT"))
        lower = parse_cookie_date("Sun, 06 nov 1994 08:49:37 GMT", "literal")
        self.assertEqual(lower.seconds, 784111777)

    def test_tokens_are_taken_in_production_order(self):
        result = parse_cookie_date("Sun, 06 Nov 1994 08:49:37 GMT")
        self.assertEqual([(t.kind, t.text) for t in result.used],
                         [("day-of-month", "06"), ("month", "Nov"), ("year", "1994"),
                          ("time", "08:49:37")])
        self.assertEqual(result.unused, ("Sun", "GMT"))
        later = parse_cookie_date("1:2:3 4:5:6 07 08 Jan Feb 2021 2022")
        self.assertEqual(iso(later.seconds), "2007-01-04T01:02:03Z")
        self.assertEqual([t.text for t in later.used], ["1:2:3", "4:5:6", "07", "Jan"])
        self.assertEqual(later.unused, ("08", "Feb", "2021", "2022"))

    def test_two_digit_years(self):
        cases = (("00", 2000), ("69", 2069), ("70", 1970), ("99", 1999), ("0021", 2021),
                 ("100", None), ("1601", 1601), ("9999", 9999))
        for year, want in cases:
            with self.subTest(year=year):
                result = parse_cookie_date("01 Jan %s 00:00:00" % year)
                if want is None:
                    self.assertEqual(result.reason, "year 100 is before 1601")
                else:
                    self.assertEqual(iso(result.seconds)[:4], "%04d" % want)

    def test_trailing_text_erratum_4148(self):
        self.assertEqual(parse_cookie_date("09x Jun 2021x 10:18:14x").seconds, 1623233894)
        self.assertEqual(parse_cookie_date("09 June 2021 10:18:14").seconds, 1623233894)
        self.assertIsNone(parse_cookie_date("009 Jun 2021 10:18:14").seconds)
        self.assertEqual(parse_cookie_date("09 Jun 2021 10:18:145").reason, "missing time")
        self.assertEqual(parse_cookie_date("09 Jun 2021 10:18:14:99").seconds, 1623233894)

    def test_failure_reasons(self):
        cases = (
            ("Jun 2021 10:18:14", "missing day-of-month"),
            ("09 2021 10:18:14", "missing month"),
            ("09 Jun 10:18:14", "missing year"),
            ("09 Jun 2021", "missing time"),
            ("", "missing day-of-month, month, year, time"),
            ("00 Jun 2021 10:18:14", "day-of-month 0 is not 1 to 31"),
            ("32 Jun 2021 10:18:14", "day-of-month 32 is not 1 to 31"),
            ("09 Jun 1600 10:18:14", "year 1600 is before 1601"),
            ("09 Jun 2021 24:00:00", "hour 24 is over 23"),
            ("09 Jun 2021 10:60:00", "minute 60 is over 59"),
            ("09 Jun 2021 10:18:60", "second 60 is over 59"),
            ("31 Jun 2021 10:18:14", "2021-06-31 does not exist"),
            ("29 Feb 2100 00:00:00", "2100-02-29 does not exist"),
            ("32 Jun 1600 99:99:99", "day-of-month 32 is not 1 to 31"),
        )
        for text, reason in cases:
            with self.subTest(text=text):
                result = parse_cookie_date(text)
                self.assertFalse(result.ok)
                self.assertIsNone(result.seconds)
                self.assertEqual(result.reason, reason)

    def test_leap_days(self):
        self.assertEqual(iso(parse_cookie_date("29 Feb 2024 00:00:00").seconds),
                         "2024-02-29T00:00:00Z")
        self.assertEqual(iso(parse_cookie_date("29 Feb 2000 00:00:00").seconds),
                         "2000-02-29T00:00:00Z")
        self.assertFalse(parse_cookie_date("29 Feb 2023 00:00:00").ok)

    def test_only_ascii_digits_count(self):
        self.assertEqual(parse_cookie_date("09 Jun 2021 10:18:\xb2\xb3").reason, "missing time")
        self.assertEqual(iso(parse_cookie_date("09 Jun 2021 10:18:1\xb2").seconds),
                         "2021-06-09T10:18:01Z")
        self.assertEqual(parse_cookie_date("\xb9\xb2 Jun 2021 10:18:14").reason,
                         "missing day-of-month")

    def test_zone_is_never_read(self):
        base = parse_cookie_date("09 Jun 2021 10:18:14 GMT").seconds
        for zone in ("+0200", "-1100", "PST", "UTC+14", "EST5EDT"):
            with self.subTest(zone=zone):
                self.assertEqual(parse_cookie_date("09 Jun 2021 10:18:14 " + zone).seconds, base)


class CalendarTests(unittest.TestCase):
    def test_days_and_iso_match_calendar(self):
        for date in ((1601, 1, 1), (1969, 12, 31), (1970, 1, 1), (2000, 2, 29), (2024, 12, 31),
                     (2100, 3, 1), (9999, 12, 31)):
            with self.subTest(date=date):
                seconds = days_from_civil(*date) * 86400 + 3661
                self.assertEqual(seconds, calendar.timegm(date + (1, 1, 1)))
                self.assertEqual(iso(seconds), "%04d-%02d-%02dT01:01:01Z" % date)

    def test_days_in_month(self):
        self.assertEqual([days_in_month(2023, m) for m in range(1, 13)],
                         [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31])
        self.assertEqual([days_in_month(y, 2) for y in (1700, 1600, 2024, 2100)], [28, 29, 29, 28])


if __name__ == "__main__":
    unittest.main()
