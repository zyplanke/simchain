"""共识算法：PoW 挖矿、区块奖励与共识节点选择。"""

import time
from typing import TYPE_CHECKING, List, Optional, Sequence, Tuple

from .ecc import sha256d

if TYPE_CHECKING:
    # 仅用于类型标注，避免运行时产生循环导入
    from .datatype import Block
    from .peer import Peer


def calculate_target(bits: int) -> int:
    # 由难度位数 bits 计算目标值：bits 越大，目标值越小，挖矿越难
    return 1 << (256 - bits)


# 兼容旧拼写
caculate_target = calculate_target


def mine(block: "Block") -> int:
    # 工作量证明：不断递增 nonce，直到区块头的双 SHA256 哈希小于目标值
    nonce: int = 0
    target: int = calculate_target(block.bits)
    merkle_root_hash: Optional[str] = block.get_merkle_root()
    while int(sha256d(block.header(nonce, merkle_root_hash)), 16) >= target:
        nonce += 1

    return nonce


def consensus_with_fastest_miner(peers: Sequence["Peer"]) -> Tuple[int, int, float]:
    # 依次让每个共识节点寻找满足难度的 nonce，取 nonce 最小者作为获胜者，
    # 返回获胜者下标、其 nonce 以及全部挖矿所耗时间
    l: List[int]
    start: float
    l, start = [], time.time()
    for peer in peers:
        l.append(peer.consensus())
    return l.index(min(l)), min(l), time.time() - start


# 兼容旧拼写
consensus_with_fasttest_minner = consensus_with_fastest_miner


def get_block_reward(height: int, fees: int = 0) -> int:
    # 区块奖励：每 210000 个块减半一次；减半 64 次后只收取交易手续费
    ##    COIN = int(1e8)
    reward_interval: int = 210000
    reward: int = 50
    halvings: int = height // reward_interval

    if halvings >= 64:
        return fees

    reward >>= halvings
    return reward + fees


if __name__ == "__main__":
    from itertools import accumulate

    import matplotlib.pyplot as plt

    plt.rcParams["font.sans-serif"] = ["SimHei"]
    plt.rcParams["axes.unicode_minus"] = False
    # 粗略展示比特币流通总量随减半周期增长的趋势
    x: List[int] = [2009, 2013, 2017, 2021, 2025, 2029, 2033]
    d: int = 4 * 365 * 24 * 6 * 50
    y: List[float] = [0, d, d / 2, d / 4, d / 8, d / 16, d / 32]
    y = list(accumulate(y))
    plt.plot(x, y, "r-")
    plt.xlim([2009, 2033])
    plt.ylim([0, 21e6])
    plt.xlabel("年份")
    plt.ylabel("流通中的比特币总量")
    plt.show()

##    from datatype import Block,Vin,Vout,Tx
##    block = Block(version=0,
##              prev_block_hash=None,
##              timestamp=12234,
##              bits= 21,
##              nonce=100000,
##              txs=[Tx(tx_in=[Vin(to_spend=None,
##                                 signature=b'0',
##                                 pubkey=None)],
##                      tx_out=[Vout(to_addr='143UVyz7ooiAv1pMqbwPPpnH4BV9ifJGFF',
##                                          value=5000000000)],nlocktime= 111)])
##
##    b = mine(block)
