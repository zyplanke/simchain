"""钱包与 ECDSA 密钥管理。"""

import os
from typing import List, Tuple

from .ecc import (
    SigningKey,
    VerifyingKey,
    convert_pubkey_to_addr,
    randrange_from_seed__trytryagain,
    secp256k1,
)


class Keys(tuple):
    """不可变密钥对容器：元素 0 为私钥，元素 1 为公钥。"""

    def __new__(cls, sk: SigningKey, pk: VerifyingKey) -> "Keys":
        return super(Keys, cls).__new__(cls, (sk, pk))

    @property
    def sk(self) -> SigningKey:
        # 私钥
        return self[0]

    @property
    def pk(self) -> VerifyingKey:
        # 公钥
        return self[1]

    def __repr__(self) -> str:
        return "keys pair"


class Wallet(object):
    """钱包：管理多组 ECDSA 密钥对及其派生地址。"""

    def __init__(self, keys_generation_method: str = "ecc") -> None:
        # 密钥生成方式（当前仅支持 "ecc"）
        self.keys_generation_method: str = keys_generation_method
        # 钱包持有的密钥对列表
        self.keys: List[Keys] = []
        # 与 keys 一一对应的、由公钥推导出的钱包地址列表
        self.addrs: List[str] = []

    def generate_keys(self) -> None:
        # 生成一对 ECDSA 密钥，并同时保存由公钥推导出的地址
        if self.keys_generation_method == "ecc":
            sk: SigningKey
            pk: VerifyingKey
            sk, pk = generate_keys_by_ecdsa()
            keys: Keys = Keys(sk, pk)
            addr: str = convert_pubkey_to_addr(pk.to_bytes())
            self.keys.append(keys)
            self.addrs.append(addr)

    @property
    def nok(self) -> int:
        # 钱包中密钥对的数量
        return len(self.keys)

    def __repr__(self) -> str:
        return "wallet"


def make_key(seed: bytes) -> SigningKey:
    # 由种子确定性地推导出 secp256k1 范围内的私钥
    number: int = randrange_from_seed__trytryagain(seed, secp256k1.order)
    return SigningKey.from_number(number)


def generate_keys_by_ecdsa() -> Tuple[SigningKey, VerifyingKey]:
    # 用系统随机数作为种子生成 ECDSA 密钥对
    seed: bytes = os.urandom(secp256k1.baselen)
    signkey: SigningKey = make_key(seed)
    pubkey: VerifyingKey = signkey.get_verifying_key()
    return signkey, pubkey


if __name__ == "__main__":
    w: Wallet = Wallet()
    w.generate_keys()
