import argparse
import hashlib
import xml.etree.ElementTree as ET
from binascii import unhexlify

from Crypto.Cipher import AES, Blowfish
from Crypto.Util.Padding import unpad


class NavicatPassword:
    def __init__(self, version="auto"):
        self.version = version
        self.aes_key = b"libcckeylibcckey"
        self.aes_iv = b"libcciv libcciv "
        self.blow_string = "3DC5CA39"
        self.blow_key = hashlib.sha1(self.blow_string.encode("utf-8")).digest()
        self.blow_iv = unhexlify("d9c7c3c8870d64bd")

    def decrypt(self, string):
        if not string:
            raise ValueError("密码字段为空")

        if self.version == 11:
            return self.decrypt_eleven(string)
        if self.version == 12:
            return self.decrypt_twelve(string)
        if self.version == "auto":
            errors = []
            for version, method in ((12, self.decrypt_twelve), (11, self.decrypt_eleven)):
                try:
                    return method(string)
                except Exception as exc:  # pragma: no cover - 用于聚合自动识别错误
                    errors.append(f"v{version}: {exc}")
            raise ValueError("无法自动识别加密版本，" + "; ".join(errors))
        raise ValueError(f"不支持的版本: {self.version}")

    def xor_bytes(self, left, right):
        return bytes(x ^ y for x, y in zip(left, right))

    def encrypt_block(self, data):
        cipher = Blowfish.new(self.blow_key, Blowfish.MODE_ECB)
        return cipher.encrypt(data)

    def decrypt_block(self, data):
        cipher = Blowfish.new(self.blow_key, Blowfish.MODE_ECB)
        return cipher.decrypt(data)

    def decrypt_eleven(self, upper_string):
        string = unhexlify(upper_string.strip().lower())
        result = b""
        current_vector = self.blow_iv

        for i in range(len(string) // 8):
            encrypted_block = string[8 * i:8 * i + 8]
            temp = self.xor_bytes(self.decrypt_block(encrypted_block), current_vector)
            current_vector = self.xor_bytes(current_vector, encrypted_block)
            result += temp

        if len(string) % 8:
            current_vector = self.encrypt_block(current_vector)
            result += self.xor_bytes(string[8 * (len(string) // 8):], current_vector)

        return result.decode("utf-8")

    def decrypt_twelve(self, upper_string):
        string = unhexlify(upper_string.strip().lower())
        cipher = AES.new(self.aes_key, AES.MODE_CBC, self.aes_iv)
        decrypted_data = unpad(cipher.decrypt(string), AES.block_size)
        return decrypted_data.decode("utf-8")


def decrypt_ncx_file(ncx_file_path, version="auto"):
    tree = ET.parse(ncx_file_path)
    root = tree.getroot()

    results = []
    for connection in root.findall("Connection"):
        connection_name = connection.get("ConnectionName")
        host = connection.get("Host")
        port = connection.get("Port")
        username = connection.get("UserName")
        encrypted_password = connection.get("Password")

        item = {
            "connection_name": connection_name,
            "host": host,
            "port": port,
            "username": username,
            "encrypted_password": encrypted_password,
            "decrypted_password": None,
            "error": None,
        }

        try:
            navicat_password = NavicatPassword(version=version)
            item["decrypted_password"] = navicat_password.decrypt(encrypted_password)
        except Exception as exc:
            item["error"] = str(exc)

        results.append(item)

    return results


def build_parser():
    parser = argparse.ArgumentParser(description="Navicat 密码解密工具")
    parser.add_argument("--file", type=str, required=True, help="输入 .ncx 文件路径")
    parser.add_argument(
        "--version",
        default="auto",
        choices=("auto", "11", "12"),
        help="加密版本，支持 auto/11/12，默认 auto",
    )
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    version = args.version if args.version == "auto" else int(args.version)

    try:
        result = decrypt_ncx_file(args.file, version=version)
    except ET.ParseError:
        print("解析 XML 文件时出错，请检查文件格式是否正确。")
        raise SystemExit(1)
    except OSError as exc:
        print(f"读取文件失败: {exc}")
        raise SystemExit(1)

    has_error = False
    for item in result:
        print(f"Connection Name: {item['connection_name']}")
        print(f"Host: {item['host']}")
        print(f"Port: {item['port']}")
        print(f"Username: {item['username']}")
        if item["error"]:
            has_error = True
            print(f"Error: {item['error']}")
        else:
            print(f"Decrypted Password: {item['decrypted_password']}")
        print()

    if has_error:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
