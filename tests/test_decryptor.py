import tempfile
import textwrap
import unittest
from pathlib import Path

from navicat.decryptor import NavicatPassword, decrypt_ncx_file


class NavicatDecryptorTests(unittest.TestCase):
    def test_decrypt_version_11_known_ciphertext(self):
        self.assertEqual(NavicatPassword(version=11).decrypt("15057D7BA390"), "123456")

    def test_decrypt_version_12_known_ciphertext(self):
        self.assertEqual(
            NavicatPassword(version=12).decrypt("833E4ABBC56C89041A9070F043641E3B"),
            "123456",
        )

    def test_auto_detect_version(self):
        self.assertEqual(
            NavicatPassword(version="auto").decrypt("833E4ABBC56C89041A9070F043641E3B"),
            "123456",
        )

    def test_decrypt_ncx_file_collects_per_connection_errors(self):
        xml_content = textwrap.dedent(
            """\
            <Connections>
                <Connection ConnectionName="ok" Host="127.0.0.1" Port="3306" UserName="root" Password="833E4ABBC56C89041A9070F043641E3B" />
                <Connection ConnectionName="bad" Host="127.0.0.1" Port="3306" UserName="root" Password="NOT_HEX" />
            </Connections>
            """
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            file_path = Path(tmpdir) / "sample.ncx"
            file_path.write_text(xml_content, encoding="utf-8")

            result = decrypt_ncx_file(str(file_path), version="auto")

        self.assertEqual(len(result), 2)
        self.assertEqual(result[0]["decrypted_password"], "123456")
        self.assertIsNone(result[0]["error"])
        self.assertIsNone(result[1]["decrypted_password"])
        self.assertIsNotNone(result[1]["error"])


if __name__ == "__main__":
    unittest.main()
