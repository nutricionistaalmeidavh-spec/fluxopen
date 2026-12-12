import unittest
from ops.mail_relay import build_message

class MailRelayTests(unittest.TestCase):
    def test_verify(self):
        msg=build_message({"type":"verify","to":"owner@example.org","token":"a"*64},"blindora@example.org")
        self.assertEqual(msg["To"],"owner@example.org")
        self.assertIn("a"*64,msg.get_content())
    def test_digest_ignores_raw_details(self):
        msg=build_message({"type":"digest","to":"owner@example.org","count":4,"summary":"private evidence"},"blindora@example.org")
        self.assertIn("4 incidentes",msg.get_content())
        self.assertNotIn("private evidence",msg.get_content())
    def test_invalid_input(self):
        for data in [{"type":"verify","to":"owner@example.org","token":"invalid"},{"type":"digest","to":"owner@example.org\nBcc: victim@example.org","count":1},{"type":"digest","to":"owner@example.org","count":True}]:
            with self.assertRaises(ValueError):
                build_message(data,"blindora@example.org")
