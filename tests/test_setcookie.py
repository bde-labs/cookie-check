import unittest

from cookie_check.findings import Collector
from cookie_check.setcookie import has_max_age, max_age, parse_set_cookie

NOW = 1767225600  # 2026-01-01T00:00:00Z


def run(text, now=NOW, month_case="insensitive"):
    sink = Collector()
    result = parse_set_cookie(text, "line 1", sink, now, month_case)
    return result, sink.finish("line 1")


def codes(findings):
    return [(f.severity, f.code) for f in findings]


class NameValueTests(unittest.TestCase):
    def test_split_at_first_equals_and_first_semicolon(self):
        result, _ = run("a==b=c;d=e")
        self.assertEqual((result.name, result.value), ("a", "=b=c"))
        self.assertEqual([(a.name, a.value) for a in result.attributes], [("d", "e")])

    def test_only_sp_and_htab_are_stripped(self):
        result, _ = run(" \t id \t= \ta b\t ")
        self.assertEqual((result.name, result.value), ("id", "a b"))
        result, _ = run("\x0bid=a\x0c")
        self.assertEqual((result.name, result.value), ("\x0bid", "a\x0c"))

    def test_empty_value_is_kept(self):
        result, findings = run("id=; Path=/")
        self.assertEqual((result.ignored, result.name, result.value), (False, "id", ""))
        self.assertEqual(findings, ())

    def test_ignored_strings(self):
        cases = (("id", 'no "=" in the name-value pair'),
                 ("", 'no "=" in the name-value pair'),
                 ("id; a=b", 'no "=" in the name-value pair'),
                 ("=a", "empty cookie name"),
                 (" \t=a; Path=/", "empty cookie name"),
                 ("=", "empty cookie name"))
        for text, reason in cases:
            with self.subTest(text=text):
                result, findings = run(text)
                self.assertTrue(result.ignored)
                self.assertEqual(result.reason, reason)
                self.assertEqual(result.attributes, ())
                self.assertEqual(codes(findings), [("error", "cookie-ignored")])


class AttributeTests(unittest.TestCase):
    def test_attribute_split_and_offsets(self):
        result, _ = run("id=a;Path=/a=b; Secure ;;HttpOnly")
        got = [(a.index, a.offset, a.name, a.value, a.kind) for a in result.attributes]
        self.assertEqual(got, [(1, 5, "Path", "/a=b", "path"), (2, 15, "Secure", "", "secure"),
                               (3, 24, "", "", "unknown"), (4, 25, "HttpOnly", "", "httponly")])
        self.assertEqual(result.attribute_count, 4)

    def test_names_match_ascii_case_insensitively(self):
        result, _ = run("id=a; EXPIRES=Wed, 09 Jun 2021 10:18:14 GMT; mAX-aGE=5; pATH=/; "
                        "domain=x; SECURE; httponly")
        self.assertEqual([a.kind for a in result.attributes],
                         ["expires", "max-age", "path", "domain", "secure", "httponly"])
        result, _ = run("id=a; Max_Age=5; Max-Age\x0b=5")
        self.assertEqual([a.kind for a in result.attributes], ["unknown", "unknown"])

    def test_max_age_values(self):
        cases = (
            ("60", ("seconds", NOW + 60), ""),
            ("0060", ("seconds", NOW + 60), ""),
            ("0", ("earliest", None), ""),
            ("000", ("earliest", None), ""),
            ("-0", ("earliest", None), ""),
            ("-5", ("earliest", None), ""),
            ("-99999999999999999999999", ("earliest", None), ""),
            ("999999999999999999", ("seconds", NOW + 999999999999999999), ""),
            ("1000000000000000000", ("beyond", None), ""),
            ("", None, 'first character is not a DIGIT or "-"'),
            ("+5", None, 'first character is not a DIGIT or "-"'),
            ("abc", None, 'first character is not a DIGIT or "-"'),
            ("\xb9", None, 'first character is not a DIGIT or "-"'),
            ("5a", None, "a character after the first is not a DIGIT"),
            ("1e3", None, "a character after the first is not a DIGIT"),
            ("--5", None, "a character after the first is not a DIGIT"),
            ("5 0", None, "a character after the first is not a DIGIT"),
            ("-", None, '"-" alone is not a number'),
        )
        for value, want, why in cases:
            with self.subTest(value=value):
                expiry, reason = max_age(value, NOW)
                self.assertEqual(reason, why)
                self.assertEqual(None if expiry is None else tuple(expiry), want)

    def test_max_age_findings_and_text(self):
        result, findings = run("id=a; Max-Age=60; Max-Age=abc; Max-Age=0; "
                               "Max-Age=99999999999999999999")
        self.assertEqual([a.outcome() for a in result.attributes], [
            "Max-Age 2026-01-01T00:01:00Z (unix 1767225660)",
            "Max-Age ignored",
            "Max-Age earliest representable time (delete now)",
            "Max-Age later than 9999-12-31T23:59:59Z"])
        self.assertEqual(codes(findings), [("warning", "max-age-ignored"),
                                           ("warning", "repeated-attribute"),
                                           ("info", "max-age-delete-now")])
        self.assertEqual(findings[0].text(), 'warning: max-age-ignored: line 1 offset 17: '
                         'attribute 2 Max-Age "abc": first character is not a DIGIT or "-"')
        late, _ = run("id=a; Max-Age=999999999999999999")
        self.assertEqual(late.attributes[0].outcome(), "Max-Age later than 9999-12-31T23:59:59Z")

    def test_expires_kept_and_ignored(self):
        result, findings = run("id=a; Expires=Wed, 09 Jun 2021 10:18:14 GMT; Expires=31 Feb 2021")
        self.assertEqual([a.outcome() for a in result.attributes], [
            "Expires 2021-06-09T10:18:14Z (unix 1623233894)", "Expires ignored"])
        self.assertEqual(findings[0].text(), 'warning: expires-ignored: line 1 offset 44: '
                         'attribute 2 Expires "31 Feb 2021": missing time')

    def test_month_case_applies_to_expires(self):
        result, findings = run("id=a; Expires=Sun, 06 Nov 1994 08:49:37 GMT", month_case="literal")
        self.assertFalse(result.attributes[0].kept)
        self.assertEqual(findings[0].message,
                         'attribute 1 Expires "Sun, 06 Nov 1994 08:49:37 GMT": missing month')

    def test_expiry_choice_section_5_3(self):
        cases = (
            ("id=a", "session (no Max-Age or Expires kept)"),
            ("id=a; Expires=09 Jun 2021 10:18:14; Max-Age=5", "Max-Age (attribute 2)"),
            ("id=a; Max-Age=5; Expires=09 Jun 2021 10:18:14", "Max-Age (attribute 1)"),
            ("id=a; Max-Age=5; Max-Age=0", "Max-Age (attribute 2)"),
            ("id=a; Max-Age=5; Max-Age=x", "Max-Age (attribute 1)"),
            ("id=a; Max-Age=x; Expires=09 Jun 2021 10:18:14", "Expires (attribute 2)"),
            ("id=a; Expires=09 Jun 2021 10:18:14; Expires=10 Jun 2021 10:18:14",
             "Expires (attribute 2)"),
            ("id=a; Expires=09 Jun 2021 10:18:14; Expires=bad", "Expires (attribute 1)"),
            ("id=a; Expires=bad; Max-Age=", "session (no Max-Age or Expires kept)"),
        )
        for text, want in cases:
            with self.subTest(text=text):
                self.assertEqual(run(text)[0].expiry_text(), want)

    def test_domain_path_secure_httponly(self):
        result, findings = run("id=a; Domain=.Example.COM; Path=docs; Domain=; Secure=yes; "
                               "HttpOnly=; Path=")
        self.assertEqual([a.outcome() for a in result.attributes], [
            "Domain kept raw", "Path kept raw", "Domain ignored", "Secure kept, value ignored",
            "HttpOnly kept", "Path kept raw"])
        self.assertEqual(result.attributes[0].value, ".Example.COM")
        self.assertEqual(codes(findings), [("warning", "domain-empty"),
                                           ("warning", "repeated-attribute"),
                                           ("warning", "repeated-attribute"),
                                           ("info", "attribute-value-ignored")])

    def test_unknown_attributes(self):
        result, findings = run("id=a; SameSite=Lax; Partitioned; =x")
        self.assertEqual([a.outcome() for a in result.attributes], ["unknown, ignored"] * 3)
        self.assertEqual([f.message for f in findings], [
            'attribute 1 "SameSite" is not an RFC 6265 attribute; ignored',
            'attribute 2 "Partitioned" is not an RFC 6265 attribute; ignored',
            'attribute 3 "" is not an RFC 6265 attribute; ignored'])

    def test_repeated_attribute_message(self):
        _, findings = run("id=a" + "; path=/" * 12)
        self.assertEqual(findings[0].message, "Path appears 12 times (attributes 1, 2, 3, 4, 5, "
                         "6, 7, 8, 9, 10, ...); servers SHOULD NOT repeat it")

    def test_repeated_unknown_names(self):
        _, findings = run("a=b; Foo=1; foo=2; x; X; ; ;")
        self.assertEqual([f.message for f in findings if f.code == "repeated-attribute"], [
            '"Foo" appears 2 times (attributes 1, 2); servers SHOULD NOT repeat it',
            '"x" appears 2 times (attributes 3, 4); servers SHOULD NOT repeat it'])

    def test_many_attributes_are_counted_not_stored(self):
        result, findings = run("id=a" + ";x" * 25)
        self.assertEqual(len(result.attributes), 20)
        self.assertEqual(result.attribute_count, 25)
        self.assertEqual(codes(findings), [("warning", "repeated-attribute")]
                         + [("info", "unknown-attribute")] * 20 + [("info", "more-findings")])
        self.assertEqual(findings[-1].message, "5 more info unknown-attribute findings not shown")

    def test_has_max_age(self):
        self.assertTrue(has_max_age("id=a; MAX-AGE =x"))
        self.assertTrue(has_max_age("id; Max-Age"))
        self.assertFalse(has_max_age("id=a; Max-Ages=5"))
        self.assertFalse(has_max_age("Max-Age=5"))


if __name__ == "__main__":
    unittest.main()
