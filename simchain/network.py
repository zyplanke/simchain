"""P2P 网络与共识流程。"""

import random
from itertools import accumulate
from math import ceil
from typing import TYPE_CHECKING, Iterator, List, Optional, Tuple

from .consensus import consensus_with_fastest_miner
from .datatype import Block, Tx, Vin, Vout
from .logger import logger
from .params import Params
from .peer import Peer, add_utxos_to_set, find_utxos_from_block

if TYPE_CHECKING:
    # 仅用于类型标注，避免运行时导入
    from .datatype import UTXO


# Class p2p Network
# =============================================================================


class Network(object):
    """P2P 区块链网络。

    维护在线/离线节点，负责创世块生成、随机交易、共识节点选择与出块广播。
    """

    def __init__(self, nop: Optional[int] = None, init_value: Optional[int] = None) -> None:
        # nop：初始节点数量；init_value：每个节点在创世块中获得的初始金额
        # 未指定时使用 Params 中的默认值
        self.init_peers_number: int = nop or Params.INIT_NUMBER_OF_PEERS
        self.init_value: int = init_value or Params.INIT_COIN_PER_PEER  # 每节点的初始创世币数量

        # 在线节点列表
        self.on_peers: List[Peer] = []
        # 离线节点列表
        self.off_peers: List[Peer] = []
        # 本轮参与共识的节点集合
        self.consensus_peers: List[Peer] = []
        # 最近一次共识的获胜节点
        self.current_winner: Optional[Peer] = None
        # 历次共识的获胜节点列表
        self.winner: List[Peer] = []
        # 创建创世块，为每个初始节点分配初始金额
        self.create_genesis_block(self.init_peers_number, self.init_value)
        # 各次共识耗时；第一个 0 作为累计时间的起点
        self.time_spent: List[float] = [0]

        # 是否已经选定本轮参与共识的节点
        self._is_consensus_peers_chosen: bool = False
        # 本轮随机生成的交易数量（当前仅记录，未参与后续逻辑）
        self._not: int = 0

    def init_peers(self, number: int) -> None:
        # 按给定数量创建节点并接入网络
        for _ in range(number):
            coords: Tuple[int, int] = generate_random_coords()
            peer: Peer = Peer(coords)
            create_peer(self, peer)

    def add_peer(self) -> None:
        # 新增节点，并让它从已有节点同步区块链、交易池和 UTXO 集
        coords: Tuple[int, int] = generate_random_coords()
        peer: Peer = Peer(coords)
        create_peer(self, peer)
        peer.update_blockchain(self.on_peers[0])
        peer.update_mem_pool(self.on_peers[0])
        peer.update_utxo_set(self.on_peers[0])
        logger.info("A new peer joined in --> {0}(pid={1})".format(peer, peer.pid))

    def create_genesis_block(self, number: int, value: int) -> None:
        # 创世块：每个初始节点各有一笔金额为 value 的输出
        self.init_peers(number=number)
        tx_in: List[Vin] = [
            Vin(to_spend=None, signature=b"this is genesis blockchain, no in", pubkey=None)
        ]

        tx_out: List[Vout] = [
            Vout(value=value, to_addr=peer.wallet.addrs[-1]) for peer in self.on_peers
        ]

        txs: List[Tx] = [Tx(tx_in=tx_in, tx_out=tx_out, nlocktime=0)]
        genesis_block: Block = Block(
            version=0, prev_block_hash=None, timestamp=841124, bits=0, nonce=0, txs=txs
        )

        logger.info(
            "A blockchain p2p network created,{0} peers joined".format(self.number_of_on_peers)
        )
        logger.info("genesis block has been generated")

        utxos: List["UTXO"] = find_utxos_from_block(txs)
        for peer in self.on_peers:
            peer.blockchain.append(genesis_block)
            add_utxos_to_set(peer.utxo_set, utxos)

    def make_random_transactions(self) -> None:
        # 至少需要两个节点才能互相转账
        if self.number_of_on_peers < 2:
            return
        # 随机挑选若干节点，各发起一笔金额随机的交易
        k: int = random.randint(1, self.number_of_on_peers)
        self._not = k
        for _ in range(k):
            sender: Peer = random.choice(self.on_peers[1:])
            receiver: Peer = random.choice(self.on_peers[1:])
            sender.create_transaction(receiver.wallet.addrs[-1], tx_random_value())

            sender.broadcast_transaction()

    def set_consensus_peers(self, *idx: int) -> None:
        # 用节点下标显式指定参与共识的节点集合
        for i in idx:
            self.consensus_peers.append(self.on_peers[i])

        self._is_consensus_peers_chosen = True

    def choose_random_consensus_peers(self) -> None:
        n: int = self.number_of_on_peers
        # we suppose we have 20%~60% nodes are consensus node
        # 假设全网有 20%~60% 的节点参与共识，随机抽样
        ub: float
        lb: float
        ub, lb = Params.UPPER_BOUND_OF_CONSENSUS_PEERS, Params.LOWER_BOUND_OF_CONSENSUS_PEERS
        k: int = random.randint(ceil(lb * n), ceil(ub * n))
        self.consensus_peers = random.sample(self.on_peers, k)
        self._is_consensus_peers_chosen = True

    def consensus(self, meth: str = "pow") -> None:
        # 未指定共识节点时先随机选择
        if not self._is_consensus_peers_chosen:
            self.choose_random_consensus_peers()

        if meth == "pow":
            logger.info("{0} peers are mining".format(len(self.consensus_peers)))
            # 依次计算各共识节点的 nonce，以 nonce 最小者作为获胜者
            n: int
            nonce: int
            elapsed: float
            n, nonce, elapsed = consensus_with_fastest_miner(self.consensus_peers)
            self.time_spent.append(elapsed)
            self.current_winner = self.consensus_peers[n]
            self.winner.append(self.current_winner)

            logger.info(
                "{0}(pid={1}) is winner,{2} secs used".format(
                    self.current_winner, self.current_winner.pid, elapsed
                )
            )

            # 获胜者打包区块，先自己接收，再广播给其他节点
            block: Block = self.current_winner.package_block(nonce=nonce)
            self.current_winner.receive_block(block)
            self.current_winner.broadcast_block(block)

    def draw(self) -> None:
        pass

    @property
    def time(self) -> List[float]:
        # 各次共识耗时的累计值
        return _accumulate(self.time_spent)

    def get_time(self) -> float:
        return self.time[-1]

    @property
    def number_of_on_peers(self) -> int:
        # 当前在线节点数量
        return len(self.on_peers)

    @property
    def peers(self) -> List[Peer]:
        # 兼容旧 API：等同于 on_peers
        return self.on_peers

    @property
    def nop(self) -> int:
        # 兼容旧 API：等同于 number_of_on_peers
        return self.number_of_on_peers

    def __repr__(self) -> str:
        return "A p2p blockchain network with {0} peers".format(self.number_of_on_peers)


def create_peer(net: Network, peer: Peer) -> None:
    # 对新节点分配 pid、绑定网络、生成钱包，然后加入在线节点列表
    peer.pid = net.number_of_on_peers
    peer.network = net
    peer.wallet.generate_keys()
    net.on_peers.append(peer)


# functions
# =============================================================================


# Iterables
# =============================================================================


def addr_finder(tx: Tx) -> Iterator[str]:
    return (out.to_addr for out in tx.tx_out)


def _accumulate(l: List[float]) -> List[float]:
    return list(accumulate(l))


# random data
# =============================================================================


def tx_random_value() -> int:
    # 交易金额取自 0~100 的随机整数
    return random.randint(0, 100)


def generate_random_coords() -> Tuple[int, int]:
    # 用二维坐标模拟节点的随机位置
    return (random.randint(0, 100), random.randint(0, 100))


if __name__ == "__main__":
    pass

    ##    net = Network(nop = 2,von = 10000)
    ##
    ##    zhangsan,lisi = net.on_peers[0],net.on_peers[1]
    ##    zhangsan.create_transaction(lisi.wallet.addrs[0],100)
    ##    zhangsan.broadcast_transaction()
    ##    lisi.create_transaction(zhangsan.wallet.addrs[0],100)
    ##    lisi.broadcast_transaction()

    ##
    net: Network = Network()
    net.make_random_transactions()
    net.consensus()
##    b = zhangsan.get_utxo()[0]
##    print(b.pubkey_script)
##    tx = zhangsan.current_tx
##    vin = tx.tx_in[0]
##    vin1 = Vin(vin.to_spend,b'1'*64,vin.pubkey)
##    tx.tx_in[0] = vin1
##    lisi.mem_pool = {}
##    lisi.verify_transaction(tx,lisi.mem_pool)


##
##
##    for _ in range(4):
##        net.make_random_transactions()
##        net.consensus()
