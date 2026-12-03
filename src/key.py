"""可逆重识别密钥：本地加密保存「假名 → 原值」映射表。

纯标准库实现：PBKDF2-HMAC-SHA256 派生密钥 + SHA256 计数模式流异或加密。
这是教学级方案（不是 AES），仅用于演示"可选可逆"的工程形态；生产环境
应使用经过审计的加密库与密钥管理服务。
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from pathlib import Path

PBKDF2_ROUNDS = 120_000


class ReidentificationKey:
    """加密保存/加载可逆映射表。密码错误时 load() 会抛出 ValueError。"""

    def __init__(self, password: str, path: str | Path):
        if not password:
            raise ValueError("密码不能为空")
        self.password = password
        self.path = Path(path)

    @staticmethod
    def _keystream(key: bytes, length: int) -> bytes:
        """由 key + 计数器生成伪随机密钥流（SHA256 计数模式）。"""
        out = bytearray()
        counter = 0
        while len(out) < length:
            out.extend(hashlib.sha256(key + counter.to_bytes(8, "big")).digest())
            counter += 1
        return bytes(out[:length])

    @staticmethod
    def _derive(password: str, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS, dklen=32)

    def save(self, mapping: dict[str, str]) -> Path:
        """加密写入映射表，返回文件路径。"""
        salt = secrets.token_bytes(16)
        key = self._derive(self.password, salt)
        data = json.dumps(mapping, ensure_ascii=False).encode("utf-8")
        stream = self._keystream(key, len(data))
        cipher = bytes(a ^ b for a, b in zip(data, stream))
        payload = {
            "version": 1,
            "salt": base64.b64encode(salt).decode("ascii"),
            "cipher": base64.b64encode(cipher).decode("ascii"),
            "kdf": f"pbkdf2-sha256-{PBKDF2_ROUNDS}",
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        return self.path

    def load(self) -> dict[str, str]:
        """解密读取映射表；密码错误或文件损坏抛 ValueError。"""
        payload = json.loads(self.path.read_text(encoding="utf-8"))
        if payload.get("version") != 1:
            raise ValueError("不支持的重识别密钥文件格式")
        salt = base64.b64decode(payload["salt"])
        cipher = base64.b64decode(payload["cipher"])
        key = self._derive(self.password, salt)
        stream = self._keystream(key, len(cipher))
        data = bytes(a ^ b for a, b in zip(cipher, stream))
        try:
            mapping = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("密码错误或密钥文件损坏") from exc
        if not isinstance(mapping, dict):
            raise ValueError("解密结果不是合法映射表")
        return mapping

    def reidentify(self, text: str, mapping: dict[str, str] | None = None) -> str:
        """把文本中的假名 token 还原为原值（需提供映射，或从本地加载）。"""
        mapping = mapping if mapping is not None else self.load()
        out = text
        for key, token in mapping.items():
            value = key.split(":", 1)[1]
            out = out.replace(token, value)
        return out
