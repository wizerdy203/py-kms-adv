import logging
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'py-kms'))
from pykms_Allowlist import client_allowed


class AllowlistTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'allowlist.txt'
        self.logger = logging.getLogger('allowlist-test')
        self.logger.disabled = True

    def write(self, content):
        self.path.write_text(content, encoding='utf-8')

    def allowed(self, ip):
        return client_allowed((ip, 12345), self.path, self.logger)

    def test_ipv4_and_cidr(self):
        self.write('# comment\n192.0.2.10 # host\n198.51.100.0/24\n')
        self.assertTrue(self.allowed('192.0.2.10'))
        self.assertTrue(self.allowed('198.51.100.254'))
        self.assertFalse(self.allowed('192.0.2.11'))
        self.assertFalse(self.allowed('203.0.113.1'))

    def test_ipv6_and_mapped(self):
        self.write('2001:db8::/64\n192.0.2.10\n::ffff:198.51.100.0/120\n')
        self.assertTrue(self.allowed('2001:db8::1'))
        self.assertFalse(self.allowed('2001:db8:1::1'))
        self.assertTrue(self.allowed('::ffff:192.0.2.10'))
        self.assertFalse(self.allowed('::ffff:192.0.2.11'))
        self.assertTrue(self.allowed('198.51.100.2'))

    def test_missing_empty_and_comments(self):
        self.assertFalse(self.allowed('127.0.0.1'))
        self.write('')
        self.assertFalse(self.allowed('127.0.0.1'))
        self.write('# no entries\n')
        self.assertFalse(self.allowed('127.0.0.1'))

    def test_invalid_entry_denies_even_previous_match(self):
        for invalid in ('invalid', '192.0.2.7/24', '2001:db8::1/64'):
            self.write('192.0.2.10\n' + invalid + '\n')
            self.assertFalse(self.allowed('192.0.2.10'))

    def test_invalid_encoding_and_read_error(self):
        self.path.write_bytes(b'192.0.2.10\n\xff')
        self.assertFalse(self.allowed('192.0.2.10'))
        with patch('builtins.open', side_effect=PermissionError):
            self.assertFalse(self.allowed('192.0.2.10'))

    def test_reload_and_removal(self):
        self.write('192.0.2.10\n')
        self.assertTrue(self.allowed('192.0.2.10'))
        self.write('192.0.2.11\n')
        self.assertFalse(self.allowed('192.0.2.10'))
        self.assertTrue(self.allowed('192.0.2.11'))
        self.path.unlink()
        self.assertFalse(self.allowed('192.0.2.11'))

    def test_env_path_and_bom(self):
        self.write('\ufeff127.0.0.1\n')
        with patch.dict('os.environ', {'PYKMS_ALLOWLIST_PATH': str(self.path)}):
            self.assertTrue(client_allowed(('127.0.0.1', 12345), logger=self.logger))


if __name__ == '__main__':
    unittest.main()
