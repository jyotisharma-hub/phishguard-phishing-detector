import unittest
from detector import analyze_url

class DetectorTests(unittest.TestCase):
    def test_empty_url(self):
        self.assertIn("error", analyze_url(""))

    def test_invalid_scheme(self):
        self.assertIn("error", analyze_url("ftp://example.com"))

    def test_http_is_flagged(self):
        result = analyze_url("http://example.com")
        self.assertTrue(any(x["title"] == "No HTTPS" for x in result["findings"]))

    def test_shortener_is_flagged(self):
        result = analyze_url("https://bit.ly/example")
        self.assertTrue(any(x["title"] == "URL shortener" for x in result["findings"]))

    def test_suspicious_host_patterns(self):
        result = analyze_url("http://secure-login-account-verify.example.com/signin")
        self.assertIn(result["risk"], ("Suspicious", "High Risk"))

if __name__ == "__main__":
    unittest.main()
