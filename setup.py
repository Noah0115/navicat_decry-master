from pathlib import Path

from setuptools import find_packages, setup


BASE_DIR = Path(__file__).parent
README = (BASE_DIR / "README.md").read_text(encoding="utf-8")


setup(
    name="navicat_password_decryptor",
    version="1.1.0",
    description="Navicat .ncx 文件密码解密工具",
    long_description=README,
    long_description_content_type="text/markdown",
    author="Noah0115",
    author_email="1404441626@qq.com",
    packages=find_packages(),
    install_requires=[
        "pycryptodome==3.20.0",
    ],
    python_requires=">=3.9",
    entry_points={
        "console_scripts": [
            "ncx_decryptor=navicat.decryptor:main",
        ],
    },
)
