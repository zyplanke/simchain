"""交易、区块与 UTXO 等核心数据结构。"""

import os
from typing import Iterator, List, Optional, Sequence, Union

from .ecc import sha256d


# A pointer to a transaction unspent output
# 指向某笔交易中一个未花费输出（UTXO）的指针，由交易 id 和输出序号 n 唯一确定
class Pointer(tuple):
    def __new__(cls, tx_id: str, n: int) -> "Pointer":
        return super(Pointer, cls).__new__(cls, (tx_id, n))

    @property
    def tx_id(self) -> str:
        return self[0]

    @property
    def n(self) -> int:
        return self[1]

    def __repr__(self) -> str:
        return "Pointer(tx_id:{0},n:{1})".format(self[0], self[1])


# value input for a transaction
# 交易输入：标明要花费哪个 UTXO、对应的签名以及付款方公钥
class Vin(tuple):
    def __new__(
        cls, to_spend: Optional[Pointer], signature: Union[bytes, str], pubkey: Optional[bytes]
    ) -> "Vin":
        return super(cls, Vin).__new__(cls, (to_spend, signature, pubkey))

    @property
    def to_spend(self) -> Optional[Pointer]:
        return self[0]

    @property
    def signature(self) -> Union[bytes, str]:
        return self[1]

    @property
    def pubkey(self) -> Optional[bytes]:
        return self[2]

    @property
    def sig_script(self) -> Union[bytes, str]:
        # 解锁脚本：签名与公钥拼接，执行时供输出的锁定脚本校验
        return self[1] + self[2]

    def __repr__(self) -> str:
        return "Vin(to_spend:{0},signature:{1},pubkey:{2})".format(self[0], self[1], self[2])


# value output for a transaction
# 交易输出：收款地址与金额
class Vout(tuple):
    def __new__(cls, to_addr: str, value: int) -> "Vout":
        return super(Vout, cls).__new__(cls, (to_addr, value))

    @property
    def to_addr(self) -> str:
        return self[0]

    @property
    def value(self) -> int:
        return self[1]

    @property
    def pubkey_script(self) -> str:
        # 锁定脚本：要求花费者提供与地址匹配的公钥并附上有效签名
        script = "OP_DUP OP_ADDR {0} OP_EQ OP_CHECKSIG".format(self[0])
        return script

    def __repr__(self) -> str:
        return "Vout(to_addr:{0},value:{1})".format(self[0], self[1])


# unspent transation output
# 未花费交易输出（UTXO），并记录它是否仍可花费、是否已确认
class UTXO(tuple):
    def __new__(
        cls,
        vout: Vout,
        pointer: Pointer,
        is_coinbase: bool,
        unspent: bool = True,
        confirmed: bool = False,
    ) -> "UTXO":
        return super(UTXO, cls).__new__(cls, (vout, pointer, is_coinbase, unspent, confirmed))

    @property
    def vout(self) -> Vout:
        return self[0]

    @property
    def pointer(self) -> Pointer:
        return self[1]

    @property
    def is_coinbase(self) -> bool:
        return self[2]

    @property
    def pubkey_script(self) -> str:
        return self[0].pubkey_script

    @property
    def unspent(self) -> bool:
        return self[3]

    @property
    def confirmed(self) -> bool:
        return self[4]

    def _replace(self, unspent: bool = True, confirmed: bool = False) -> "UTXO":
        # 返回一个只改变状态标记的新 UTXO（tuple 本身不可变）
        return UTXO(self[0], self[1], self[2], unspent, confirmed)

    def __repr__(self) -> str:
        return "UTXO(vout:{0},pointer:{1})".format(self[0], self[1])


# transaction
# 交易：由若干输入、若干输出以及手续费、时间戳、锁定时间组成
class Tx(tuple):
    def __new__(
        cls,
        tx_in: List[Vin],
        tx_out: List[Vout],
        fee: int = 0,
        timestamp: int = 0,
        nlocktime: int = 0,
    ) -> "Tx":
        return super(Tx, cls).__new__(cls, (tx_in, tx_out, fee, timestamp, nlocktime))

    @property
    def tx_in(self) -> List[Vin]:
        return self[0]

    @property
    def tx_out(self) -> List[Vout]:
        return self[1]

    @property
    def fee(self) -> int:
        return self[2]

    @property
    def timestamp(self) -> int:
        # 交易创建时间（当前实现中仅存储，不参与交易 id）
        return self[3]

    @property
    def nlocktime(self) -> int:
        return self[4]

    @property
    def is_coinbase(self) -> bool:
        # 创币交易只有一个输入，且该输入不引用任何已有 UTXO
        return len(self[0]) == 1 and self[0][0].to_spend is None

    @classmethod
    def create_coinbase(cls, pay_to_addr: str, value: int) -> "Tx":
        # 构造创币（Coinbase）交易：没有真实输入，输出直接支付给矿工地址
        return cls(
            tx_in=[Vin(to_spend=None, signature=str(os.urandom(32)), pubkey=None)],
            tx_out=[Vout(to_addr=pay_to_addr, value=value)],
        )

    @property
    def id(self) -> str:
        # 交易 id 为交易内容的双 SHA256 十六进制字符串
        return sha256d(self.to_string())

    def to_string(self) -> str:
        # 参与哈希的内容：第 0、1、3 个字段
        return "{0}{1}{2}".format(self[0], self[1], self[3])

    def __repr__(self) -> str:
        return "Tx(id:{0})".format(self.id)


# block
# 区块：区块头字段（版本、前块哈希、时间戳、难度、nonce）加上交易列表
class Block(tuple):
    def __new__(
        cls,
        version: int,
        prev_block_hash: Optional[str],
        timestamp: Union[int, float],
        bits: int,
        nonce: int,
        txs: List[Tx],
    ) -> "Block":
        return super(Block, cls).__new__(
            cls, (version, prev_block_hash, timestamp, bits, nonce, txs)
        )

    @property
    def version(self) -> int:
        return self[0]

    @property
    def prev_block_hash(self) -> Optional[str]:
        return self[1]

    @property
    def timestamp(self) -> Union[int, float]:
        return self[2]

    @property
    def bits(self) -> int:
        return self[3]

    @property
    def nonce(self) -> int:
        return self[4]

    @property
    def txs(self) -> List[Tx]:
        return self[5]

    @property
    def merkle_root_hash(self) -> Optional[str]:
        return self.get_merkle_root()

    def _replace(self, nonce: int = 0) -> "Block":
        # 返回替换了 nonce 的新区块，用于挖矿成功后组装最终区块
        return Block(self[0], self[1], self[2], self[3], nonce, self[5])

    def get_merkle_root(self) -> Optional[str]:
        # 没有交易时不存在 Merkle 根
        return get_merkle_root_of_txs(self.txs) if self.txs else None

    def header(self, nonce: Optional[int] = None, merkle_root_hash: Optional[str] = None) -> str:
        # 拼接区块头；未显式传入时使用区块自身的 nonce 与 Merkle 根
        if merkle_root_hash is None:
            merkle_root_hash = self.get_merkle_root()

        return "{0}{1}{2}{3}{4}{5}".format(
            self[0],
            self[1],
            self[2],
            self[3],
            merkle_root_hash,
            self[4] if nonce is None else nonce,
        )

    @property
    def hash(self) -> str:
        # 区块哈希为区块头的双 SHA256
        return sha256d(self.header())

    def __repr__(self) -> str:
        return "Block(hash:{0})".format(self.hash)


def get_merkle_root_of_txs(txs: Sequence[Tx]) -> str:
    # 以所有交易的 id 作为叶子节点计算 Merkle 根
    return get_merkle_root([tx.id for tx in txs])


def get_merkle_root(level: List[str]) -> str:
    # 逐层两两拼接后做双 SHA256；若该层节点数为奇数，最后一个节点直接晋级
    while len(level) != 1:
        odd: Optional[str] = None
        if len(level) % 2 == 1:
            odd = level.pop()

        level = [sha256d(i1 + i2) for i1, i2 in pair_node(level)]

        if odd:
            level.append(odd)
    return level[0]


def pair_node(l: List[str]) -> Iterator[List[str]]:
    # 按每两个相邻元素分组，生成器逐一返回每组的切片
    return (l[i : i + 2] for i in range(0, len(l), 2))


if __name__ == "__main__":
    p: Pointer = Pointer(1, 2)
    vout: Vout = Vout(1, 2)
    utxo: UTXO = UTXO((1, 2), [2, 3], True, 1)
    vin: Vin = Vin(p, b"1", b"12")
    tx: Tx = Tx([vin], [vout])
    block: Block = Block(1, 2, 3, 4, 5, [tx])
