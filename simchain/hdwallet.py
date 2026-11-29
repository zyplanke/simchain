"""分层确定性（HD）钱包密钥派生。"""

import hashlib
import hmac
from typing import Optional, Union

from .ecc import (
    INFINITY,
    Point,
    SigningKey,
    VerifyingKey,
    bytes_to_number,
    number_to_bytes,
    orderlen,
    secp256k1,
)

# 分层确定性（HD）钱包参数：链码长度、曲线阶、最大子索引等
CHAIN_LEN: int = 32
ORDER: int = secp256k1.order
MAX_CHILD_NUM: int = 2**32 - 1
KEY_BASE_LEN: int = secp256k1.baselen


class Keys:
    # 一个 HD 密钥节点：既可以是私钥节点（int），也可以是公钥节点（Point）
    # 链码 chain 与深度、父指纹、子索引共同记录该节点在派生树中的位置

    def __init__(
        self,
        key: Union[Point, int],
        chain: bytes,
        depth: Optional[int] = None,
        pfp: Optional[bytes] = None,
        child_index: Optional[int] = None,
    ) -> None:
        self.__pubkey: Optional[Point] = None
        self.__privkey: Optional[int] = None

        if isinstance(key, Point):
            self.__pubkey = key

        elif isinstance(key, int):
            assert 0 < key < ORDER
            self.__privkey = key

        else:
            raise TypeError("Unknown key type: {0}".format(key))

        assert len(chain) == CHAIN_LEN
        self.__chain: bytes = chain

        if not depth:
            depth = 0
            pfp = b"\x00" * 4

        assert depth < 256
        self.__depth: int = depth
        self.__pfp: Optional[bytes] = pfp
        self.__child_index: Optional[int] = child_index

    @classmethod
    def from_master_seed(cls, master_seed: bytes) -> "Keys":
        # 用固定 key 的 HMAC-SHA512 从种子推导主密钥：
        # 左半部分取模后作为主私钥，右半部分作为链码
        deriv: bytes = hmac.new(
            key=b"Simchain seed", msg=master_seed, digestmod=hashlib.sha512
        ).digest()
        master_key: int = bytes_to_number(deriv[:CHAIN_LEN]) % ORDER
        master_chain: bytes = deriv[CHAIN_LEN:]
        return cls(master_key, master_chain)

    @property
    def sk(self) -> Optional[SigningKey]:
        # 私钥节点才能导出签名私钥；公钥节点返回 None
        if self.__privkey:
            return SigningKey.from_number(self.__privkey)
        return

    @property
    def pk(self) -> VerifyingKey:
        return VerifyingKey.from_point(self.point)

    @property
    def chain(self) -> bytes:
        return self.__chain

    @property
    def fp(self) -> bytes:
        # 公钥指纹：RIPEMD160(SHA256(公钥)) 的前 4 个字节
        str_K: bytes = self.pk.to_bytes()
        sha = hashlib.new("ripemd160")
        sha.update(hashlib.sha256(str_K).digest())
        return sha.digest()[:4]

    @property
    def depth(self) -> int:
        return self.__depth

    @property
    def pfp(self) -> bytes:
        # 根节点没有父指纹，返回固定的 4 字节占位值
        if self.__depth == 0:
            return b"\x00" * 4
        return self.__pfp

    @property
    def child_index(self) -> Optional[int]:
        return self.__child_index

    @property
    def point(self) -> Point:
        # 公钥点延迟计算：只有私钥时，由私钥乘以基点 G 得到
        if not self.__pubkey:
            self.__pubkey = secp256k1.generator * self.__privkey
        return self.__pubkey

    def child(self, i: int) -> Optional["Keys"]:
        # 由当前节点派生出第 i 个子节点；退化情况返回 None
        assert 0 <= i < MAX_CHILD_NUM
        assert self.__depth < 0xFF

        len_i: int = orderlen(MAX_CHILD_NUM)
        str_i: bytes = number_to_bytes(i, len_i)

        if self.__privkey:
            # 私钥派生：HMAC 输入为 0x00 + 父私钥 + 子索引
            str_k: bytes = number_to_bytes(self.__privkey, KEY_BASE_LEN)
            deriv: bytes = hmac.new(
                key=self.__chain, msg=b"\x00" + str_k + str_i, digestmod=hashlib.sha512
            ).digest()
        else:
            # 公钥派生：HMAC 输入为父公钥 + 子索引
            str_K: bytes = self.pk.to_bytes()
            deriv = hmac.new(key=self.__chain, msg=str_K + str_i, digestmod=hashlib.sha512).digest()

        child_chain: bytes = deriv[CHAIN_LEN:]
        child_modifier: int = bytes_to_number(deriv[:CHAIN_LEN])

        if child_modifier >= ORDER:
            child_modifier %= ORDER

        if self.__privkey:
            # 子私钥 = (父私钥 + 派生偏移) mod n；为 0 时该索引无效
            child_privkey: int = (self.__privkey + child_modifier) % ORDER
            if child_privkey == 0:
                return

            child_key: Union[int, Point] = child_privkey

        else:
            # 子公钥 = 父公钥 + 偏移*G；为无穷远点时该索引无效
            child_pubkey: Point = self.point + secp256k1.generator * child_modifier
            if child_pubkey == INFINITY:
                return

            child_key = child_pubkey

        return self.__class__(
            child_key, child_chain, depth=self.__depth + 1, pfp=self.fp, child_index=i
        )


if __name__ == "__main__":
    import os

    master_seed: bytes = os.urandom(32)
    keys: Keys = Keys.from_master_seed(master_seed)
