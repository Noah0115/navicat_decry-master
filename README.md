# navicat_password_decryptor

一个用于解析 Navicat `.ncx` 文件并解密连接密码的小工具，支持：

- Navicat 11
- Navicat 12
- 自动识别版本
- 单条连接失败时继续处理其余连接

## 环境准备

建议使用项目内虚拟环境：

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
```

## 命令行用法

```powershell
.\.venv\Scripts\python -m navicat.decryptor --file path\to\connections.ncx
```

指定版本：

```powershell
.\.venv\Scripts\python -m navicat.decryptor --file path\to\connections.ncx --version 11
.\.venv\Scripts\python -m navicat.decryptor --file path\to\connections.ncx --version 12
.\.venv\Scripts\python -m navicat.decryptor --file path\to\connections.ncx --version auto
```

如果通过 `setup.py` 安装，也可以直接使用：

```powershell
ncx_decryptor --file path\to\connections.ncx
```

## 输出说明

每个连接都会输出以下字段：

- `Connection Name`
- `Host`
- `Port`
- `Username`
- `Decrypted Password` 或 `Error`

当某些连接解密失败时，程序会继续输出其他连接，并以退出码 `2` 结束。

## 作为模块使用

```python
from navicat import NavicatPassword, decrypt_ncx_file

password = NavicatPassword(version="auto").decrypt("833E4ABBC56C89041A9070F043641E3B")
results = decrypt_ncx_file("connections.ncx", version="auto")
```

## 测试

```powershell
.\.venv\Scripts\python -m unittest discover -s tests -v
```

## 当前仓库内容

- `navicat/decryptor.py`
- `tests/test_decryptor.py`
- `setup.py`
