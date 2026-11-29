"""区块链节点：钱包、交易路由与记账功能。"""

import random
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Optional, Set, Tuple, Union

from .consensus import calculate_target, mine
from .datatype import UTXO, Block, Pointer, Tx, Vin, Vout
from .ecc import VerifyingKey, build_message, convert_pubkey_to_addr
from .logger import logger
from .merkletree import MerkleTree
from .params import Params
from .vm import LittleMachine
from .wallet import Wallet

if TYPE_CHECKING:
    # 仅用于类型标注，避免与 network.py 形成循环导入
    from .ecc import SigningKey
    from .network import Network


class Peer(object):
    """区块链网络节点。

    同时承担钱包、交易路由和记账（矿工）三种角色，维护交易池、UTXO 集合和本地区块链。
    """

    def __init__(self, coords: Optional[Tuple[int, int]] = None) -> None:
        # 节点在模拟网络中的二维坐标，仅用于展示和区分节点
        self.coords: Optional[Tuple[int, int]] = coords
        # 节点所属的 P2P 网络；加入网络前为 None
        self.network: Optional["Network"] = None
        # 本节点创建的交易列表；验证自身交易时可直接通过
        self.txs: List[Tx] = []
        # 当前候选区块中准备打包的交易
        self.candidate_block_txs: List[Tx] = []
        # 当前正在挖矿的候选区块
        self.candidate_block: Optional[Block] = None
        # 本节点保存的区块链（从创世块到链尾）
        self.blockchain: List[Block] = []
        # 因前块哈希暂时无法定位而暂存的孤块
        self.orphan_block: List[Block] = []
        # 本节点维护的 UTXO 集合，键为 Pointer
        self.utxo_set: Dict[Pointer, UTXO] = {}
        # 已验证、等待打包的交易池，键为交易 id
        self.mem_pool: Dict[str, Tx] = {}
        # 因引用的 UTXO 尚不存在而暂存的孤立交易池，键为交易 id
        self.orphan_pool: Dict[str, Tx] = {}
        # 节点编号，加入 Network 时由 create_peer() 分配
        self.pid: Optional[int] = None
        # 本节点发起交易时支付的固定手续费
        self.fee: int = Params.FIX_FEE_PER_TX
        # 候选交易选择策略："whole" 表示全选，"random" 表示随机选取
        self.tx_choice_method: str = "whole"
        # 当前正在创建或广播的交易
        self.current_tx: Optional[Tx] = None
        # 是否允许使用交易池中尚未确认的 UTXO
        self.allow_utxo_from_pool: bool = True
        # 用于执行交易输入解锁脚本的简易脚本虚拟机
        self.machine: LittleMachine = LittleMachine()
        # 钱包是否已生成，避免重复初始化
        self._is_wallet_generated: bool = False
        self.generate_wallet()  # 生成节点钱包（密钥对与地址）

        # 候选区块是否已创建
        self._is_block_candidate_created: bool = False
        # 当前交易是否已创建
        self._is_current_tx_created: bool = False
        # 当前交易是否已发送到本节点交易池
        self._is_current_tx_sent: bool = False
        # 因模拟网络延迟而暂存的交易
        self._delayed_tx: Optional[Tx] = None
        # 预留的延迟区块缓存（当前未使用）
        self._delayed_block: Optional[Block] = None
        # 接收新区块时被花费的 UTXO，用于回滚
        self._utxos_from_vins: Optional[List[UTXO]] = None
        # 接收新区块时新增输出对应的 Pointer，用于回滚
        self._pointers_from_vouts: Optional[List[Pointer]] = None
        # 接收新区块时新增输出对应的 UTXO，用于回滚
        self._utxos_from_vouts: Optional[List[UTXO]] = None
        # 接收新区块时从交易池移除的交易，用于回滚
        self._txs_removed: Optional[Dict[str, Tx]] = None

    ############################################################
    # peer as wallet
    ############################################################
    """
    Generate wallet
    """

    def generate_wallet(self) -> None:
        # 生成一个钱包
        if not self._is_wallet_generated:
            self.wallet: Wallet = Wallet()  # 节点钱包：保存密钥对和地址
            self._is_wallet_generated = True

    @property
    def sk(self) -> Optional[bytes]:
        # 当前钱包最后一组密钥的私钥字节串
        return self.wallet.keys[-1].sk.to_bytes() if self.wallet.keys else None

    @property
    def pk(self) -> Optional[bytes]:
        # 当前钱包最后一组密钥的公钥字节串
        return self.wallet.keys[-1].pk.to_bytes() if self.wallet.keys else None

    @property
    def addr(self) -> Optional[str]:
        # 当前钱包的收款地址
        return self.wallet.addrs[-1] if self.wallet.addrs else None

    @property
    def key_base_len(self) -> int:
        return len(self.sk)

    """
    your bank balance
    """

    def get_balance(self) -> int:
        # 余额 = 属于本钱包的全部未花费输出金额之和
        utxos: List[UTXO] = self.get_utxo()
        return sum(utxo.vout.value for utxo in utxos)

    """
    your output
    """

    def get_utxo(self) -> List[UTXO]:
        # 筛选出收款地址属于本钱包、且仍可花费的 UTXO
        return [
            utxo
            for utxo in self.utxo_set.values()
            if (utxo.vout.to_addr in self.wallet.addrs) and utxo.unspent
        ]

    def get_unconfirmed_utxo(self) -> List[UTXO]:
        # 尚未被区块确认的 UTXO
        utxos: List[UTXO] = self.get_utxo()
        return [utxo for utxo in utxos if not utxo.confirmed]

    def get_confirmed_utxo(self) -> List[UTXO]:
        # 已被区块确认的 UTXO
        utxos: List[UTXO] = self.get_utxo()
        return [utxo for utxo in utxos if utxo.confirmed]

    def set_fee(self, value: int) -> None:
        self.fee = value

    def get_fee(self) -> int:
        return self.fee

    def calculate_fees(self, txs: Optional[List[Tx]] = None) -> int:
        # 汇总一组交易的手续费
        if txs is None:
            txs = []
        return sum(tx.fee for tx in txs)

    def get_block_reward(self) -> int:
        return Params.FIX_BLOCK_REWARD

    """
    create a transaction
    """

    def create_transaction(
        self, to_addr: str, value: int, tx_type: str = "normal"
    ) -> Optional[bool]:

        if tx_type == "normal":
            outputs: Optional[Tuple[List[Vin], List[Vout], int]] = create_normal_tx(
                self, to_addr, value
            )
            if outputs:
                tx_in, tx_out, fee = outputs
                self.current_tx = Tx(tx_in, tx_out, fee=fee, nlocktime=0)
                self.txs.append(self.current_tx)
                self._is_current_tx_created = True

                logger.info("{0}(pid={1}) created a transaction".format(self, self.pid))
                return True
            return False

    """
    if this is a recorder peer, build rewards for self after won
    """

    def create_coinbase(self, value: int) -> Tx:
        return Tx.create_coinbase(self.wallet.addrs[-1], value=value)

    ############################################################
    # peer as route
    ############################################################
    """
    broadcast a transaction
    """

    def send_transaction(self) -> bool:
        # 把交易引用的 UTXO 标记为已花费，然后放入本节点的交易池
        if not self.txs:
            return False

        if self._is_current_tx_created:
            sign_utxo_from_tx(self.utxo_set, self.current_tx)

            add_tx_to_mem_pool(self, self.current_tx)
            self._is_current_tx_created = False
            self._is_current_tx_sent = True

            logger.info("{0}(pid={1}) sent a transaction to network".format(self, self.pid))
            return True
        return False

    def receive_transaction(self, tx: Tx) -> bool:
        # 收到交易后先验证，通过才放入交易池
        if tx and (tx.id not in self.mem_pool):
            if self.verify_transaction(tx, self.mem_pool):
                add_tx_to_mem_pool(self, tx)
                return True

        return False

    # 兼容旧拼写
    recieve_transaction = receive_transaction

    def broadcast_transaction(self, tx: Optional[Tx] = None) -> int:
        # 先把本节点交易放入交易池，再广播给其他节点，返回验证通过的节点数
        if not self._is_current_tx_sent:
            self.send_transaction()

        self._is_current_tx_created = False
        self._is_current_tx_sent = False

        tx = tx or self.current_tx
        if tx:
            peers: List[Peer] = self.network.on_peers[:]
            peers.remove(self)
            number: int = broadcast_tx(peers, tx)
            self.current_tx = None

            logger.info(
                "{0}(pid={1})'s transaction verified by {2} peers".format(self, self.pid, number)
            )
            return number
        return 0

    """
    broadcast a transaction
    """

    def broadcast_block(self, block: Block) -> None:
        peers: List[Peer] = self.network.on_peers[:]
        peers.remove(self)
        number: int = broadcast_winner_block(peers, block)
        logger.info("{0} received by {1} peers".format(block, number))

    def locate_block(self, block_hash: str) -> Optional[int]:
        return locate_block_by_hash(self, block_hash)

    def receive_block(self, block: Block) -> Optional[bool]:
        # 收到区块后先校验，通过后再尝试接入本地链
        if not self.verify_block(block):
            return False
        return try_to_add_block(self, block)

    # 兼容旧拼写
    recieve_block = receive_block

    """
    verify a transaction
    """

    def verify_transaction(self, tx: Tx, pool: Optional[Dict[str, Tx]] = None) -> bool:
        if pool is None:
            pool = {}
        if tx in self.txs:
            return True
        return verify_tx(self, tx, pool)

    """
    verify a block
    """

    def verify_block(self, block: Block) -> bool:
        # 处理延迟交易与孤立交易池，再交给区块校验逻辑
        if self._delayed_tx:
            fill_mem_pool(self)

        if self.orphan_pool:
            check_orphan_tx_from_pool(self)

        if block == self.candidate_block:
            return True

        if not verify_winner_block(self, block):
            return False

        return True

    def response_path(
        self, tx: Tx
    ) -> Optional[Union[str, bool, Tuple[int, List[Tuple[str, str]]]]]:
        # 交易在交易池中尚未确认
        if tx.id in self.mem_pool:
            return "unconfirmed"

        tot_height: int = self.get_height()
        for i in range(tot_height):
            txs: List[Tx] = self.blockchain[-i - 1].txs
            if tx in txs:
                break
        else:
            # 遍历完整条链仍未找到该交易
            return False

        # 找到交易所在区块后，计算它在该区块 Merkle 树中的路径
        height: int = tot_height - i
        idx: int = txs.index(tx)
        idxs: List[str] = [tx.id for tx in txs]
        merkle: MerkleTree = MerkleTree(idxs)
        path: List[Tuple[str, str]] = merkle.get_path(idx)
        return height, path

    """
    peer links to p2p network
    """

    def login(self) -> None:
        assert self in self.network.off_peers, "This peer does not connect to network or online"
        repeat_log_in(self, self.network)
        # 上线后从网络中的其他节点同步链
        other_peers: List[Peer] = [p for p in self.network.on_peers if p is not self]
        if other_peers:
            self.update_blockchain(other_peers[0])

    """
    peer logs out
    """

    def logout(self) -> None:
        assert self in self.network.on_peers, "This peer does not connect to network"
        log_out(self, self.network)

    def update_blockchain(self, other: "Peer") -> bool:
        # 从其他节点同步更长的链
        return update_chain(self, other)

    def update_mem_pool(self, other: "Peer") -> bool:
        # 合并对方交易池中的新交易
        if other._delayed_tx:
            fill_mem_pool(other)
        return update_pool(self, other.mem_pool)

    def update_utxo_set(self, other: "Peer") -> None:
        self.utxo_set.update(other.utxo_set)

    ############################################################
    # peer as recorder
    ############################################################

    """
    if u r a consensus peer, u have create a candidate block
    """

    def create_candidate_block(self) -> None:
        # 打包候选区块：挑选交易、加入 coinbase 奖励交易，并引用当前链尾
        self.choose_tx_candidates()
        txs: List[Tx] = self.candidate_block_txs
        value: int = self.get_block_reward() + self.calculate_fees(txs)
        coinbase: Tx = self.create_coinbase(value)
        txs = [coinbase] + txs

        prev_block_hash: str = self.blockchain[-1].hash
        bits: int = Params.INITIAL_DIFFICULTY_BITS
        self.candidate_block = Block(
            version=0,
            prev_block_hash=prev_block_hash,
            timestamp=self.network.time[-1],
            bits=bits,
            nonce=0,
            txs=txs or [],
        )

        self._is_block_candidate_created = True

    """
    pow used right now
    """

    def consensus(self, meth: str = "pow") -> Optional[int]:
        # 参与共识：没有候选块则先打包，然后执行工作量证明
        if not self._is_block_candidate_created:
            self.create_candidate_block()
            self._is_block_candidate_created = False

        if meth == "pow":
            return mine(self.candidate_block)

    """
    if this is a recorder peer, we have package the candidate block
    """

    def package_block(self, nonce: int) -> Block:
        # 用挖到的 nonce 生成最终区块
        block: Block = self.candidate_block._replace(nonce=nonce)
        return block

    """
    choose transactions for candidate block
    """

    def choose_tx_candidates(self) -> None:
        if self.tx_choice_method == "whole":
            if not self.mem_pool:
                self.update_mem_pool(self.network.on_peers[0])
            self.candidate_block_txs = choose_whole_txs_from_pool(self.mem_pool)

        elif self.tx_choice_method == "random":
            if not self.mem_pool:
                self.update_mem_pool(self.network.on_peers[0])
            self.candidate_block_txs = choose_random_txs_from_pool(self.mem_pool)

    """
    get transactions for candidate block
    """

    def get_tx_candidates(self) -> List[Tx]:
        return self.candidate_block_txs

    def get_height(self) -> int:
        return len(self.blockchain)

    def roll_back_now(self) -> None:
        roll_back(self)

    def __repr__(self) -> str:
        return "peer{0}".format(self.coords)


# =============================================================================
# login and logout


def repeat_log_in(peer: Peer, net: "Network") -> None:
    # 将节点从离线列表移入在线列表
    net.off_peers.remove(peer)
    net.on_peers.append(peer)


def log_out(peer: Peer, net: "Network") -> None:
    # 将节点从在线列表移入离线列表，并清空其交易池
    net.on_peers.remove(peer)
    net.off_peers.append(peer)
    peer.mem_pool = {}


def update_chain(peer: Peer, other: Peer) -> bool:
    # 对方链更长时，复制对方的整条链
    other_height: int = other.get_height()
    height: int = peer.get_height()
    if other_height > height:
        peer.blockchain = []
        for block in other.blockchain:
            peer.blockchain.append(block)
        return True
    return False


def update_pool(peer: Peer, pool: Dict[str, Tx]) -> bool:
    # 把对方交易池中本节点没有的交易合并进来
    a, b = set(peer.mem_pool), set(pool)
    for tx_id in b - a:
        tx = pool.get(tx_id)
        peer.mem_pool[tx_id] = tx

    if peer._delayed_tx:
        fill_mem_pool(peer)

    if peer.orphan_pool:
        check_orphan_tx_from_pool(peer)

    return True


# =============================================================================
# create transactions
def create_normal_tx(
    peer: Peer, to_addr: str, value: int
) -> Optional[Tuple[List[Vin], List[Vout], int]]:
    # 构造普通交易：选取足够的 UTXO、生成收款输出和找零输出，并逐个签名
    utxos: List[UTXO]
    balance: int
    utxos, balance = peer.get_utxo(), peer.get_balance()
    fee: int
    wallet: Wallet
    fee, wallet = peer.fee, peer.wallet

    tx_in: List[Vin]
    tx_out: List[Vout]
    tx_in, tx_out = [], []
    value = value + fee
    if balance < value:
        logger.info("no enough money for transaction for {0}(pid = {1})".format(peer, peer.pid))
        return

    need_to_spend: int
    n: int
    need_to_spend, n = 0, 0
    for i, utxo in enumerate(utxos):
        need_to_spend += utxo.vout.value
        if need_to_spend >= value:
            n = i + 1
            break

    if need_to_spend > value:
        # 输入金额大于应付金额时，把差额找零回自己的地址
        my_addr: str = wallet.addrs[-1]
        tx_out += [Vout(to_addr, value - fee), Vout(my_addr, need_to_spend - value)]
    else:
        tx_out += [Vout(to_addr, value - fee)]

    for utxo in utxos[:n]:
        addr: str = utxo.vout.to_addr
        idx: int = wallet.addrs.index(addr)
        sk: SigningKey
        pk: VerifyingKey
        sk, pk = wallet.keys[idx].sk, wallet.keys[idx].pk

        string: str = str(utxo.pointer) + str(pk.to_bytes()) + str(tx_out)
        message: bytes = build_message(string)
        signature: bytes = sk.sign(message)
        tx_in.append(Vin(utxo.pointer, signature, pk.to_bytes()))

    return tx_in, tx_out, fee


def create_subtle_tx(nd: Any, to_addr: str, value: int) -> None:
    pass


def choose_random_txs_from_pool(pool: Dict[str, Tx]) -> List[Tx]:
    # 从交易池中随机挑选至多 MAX_TX_NUMBER_FOR_MINER 笔交易
    n: int = len(pool)
    n = n if n < Params.MAX_TX_NUMBER_FOR_MINER else Params.MAX_TX_NUMBER_FOR_MINER
    candidates: List[str] = random.sample(list(pool.keys()), n)
    return [pool.get(t) for t in candidates]


# 兼容旧拼写
choose_raondom_txs_from_pool = choose_random_txs_from_pool


def choose_whole_txs_from_pool(pool: Dict[str, Tx]) -> List[Tx]:
    # 交易池中的全部交易都作为候选
    return list(pool.values())


# =============================================================================
# broadcast transactions
# =============================================================================


def broadcast_tx(peers: List[Peer], current_tx: Tx) -> int:
    # 模拟广播：随机让部分节点延迟接收交易，返回成功验证并接收的节点数
    if not peers:
        return 0
    rand: float
    idxs: range
    choice: List[int]
    rand, idxs, choice = random.uniform(0, 1), range(len(peers)), [-1]
    number_of_verifications: int = 0

    if rand < Params.SLOW_PEERS_IN_NETWORK:
        choice = [random.choice(idxs)]
    if rand < Params.SLOWER_PEERS_IN_NETWORK:
        # 延迟节点数量不能超过当前对端总数
        choice = random.sample(idxs, k=min(2, len(peers)))

    for i, peer in enumerate(peers):
        if peer._delayed_tx:
            dice: float = random.uniform(0, 1)
            if dice > Params.SLOW_PEERS_IN_NETWORK:
                fill_mem_pool(peer)

        if peer.verify_transaction(current_tx, peer.mem_pool):
            if (i in choice) and (not peer._delayed_tx):
                peer._delayed_tx = current_tx
                continue

            add_tx_to_mem_pool(peer, current_tx)
            number_of_verifications += 1

        if peer.orphan_pool:
            check_orphan_tx_from_pool(peer)

    return number_of_verifications


def check_orphan_tx_from_pool(peer: Peer) -> bool:
    # 重新校验孤立交易池中的交易，能验证通过的移入正常交易池
    copy_pool: Dict[str, Tx] = peer.orphan_pool.copy()
    for tx in copy_pool.values():
        if not verify_tx(peer, tx, peer.mem_pool):
            return False
        add_tx_to_mem_pool(peer, tx)
        del peer.orphan_pool[tx.id]
    return True


# =============================================================================
# broadcast_block
# =============================================================================


def broadcast_winner_block(peers: List[Peer], block: Block) -> int:
    # 把获胜区块广播给其他节点，返回成功接收的节点数
    number_of_verifications: int = 0
    for peer in peers:
        if peer.verify_block(block):
            try_to_add_block(peer, block)
            number_of_verifications += 1

    return number_of_verifications


# =============================================================================
# UTXO functions
# =============================================================================


def find_utxos_from_txs(txs: List[Tx]) -> List[UTXO]:
    # 为每笔交易的每个输出生成对应的 UTXO（默认未确认）
    return [
        UTXO(vout, Pointer(tx.id, i), tx.is_coinbase)
        for tx in txs
        for i, vout in enumerate(tx.tx_out)
    ]


def find_utxos_from_block(txs: List[Tx]) -> List[UTXO]:
    # 区块内的输出都已确认，因此标记为 confirmed
    return [
        UTXO(vout, Pointer(tx.id, i), tx.is_coinbase, True, True)
        for tx in txs
        for i, vout in enumerate(tx.tx_out)
    ]


def find_utxos_from_tx(tx: Tx) -> List[UTXO]:
    # 为单笔交易的每个输出生成 UTXO
    return [UTXO(vout, Pointer(tx.id, i), tx.is_coinbase) for i, vout in enumerate(tx.tx_out)]


def find_vout_pointer_from_txs(txs: List[Tx]) -> List[Pointer]:
    # 列出所有交易输出对应的 Pointer
    return [Pointer(tx.id, i) for tx in txs for i, vout in enumerate(tx.tx_out)]


def find_vin_pointer_from_txs(txs: List[Tx]) -> List[Optional[Pointer]]:
    # 列出所有交易输入所引用的 UTXO 指针（创币交易为 None）
    return [vin.to_spend for tx in txs for vin in tx.tx_in]


##def confirm_utxos_from_txs(utxo_set,txs,allow_utxo_from_pool):
##    if allow_utxo_from_pool:
##        utxos = find_utxos_from_txs(txs[1:])
##        add_utxos_from_tx_to_set(utxo_set,txs[0])
##        pointers = find_vout_pointer_from_txs(txs)
##        confirm_utxo_by_pointers(utxo_set,pointers)
##        return pointers,utxos
##    else:
##        utxos = find_utxos_from_block(txs)
##        pointers = find_vout_pointer_from_txs(txs)
##        add_utxos_to_set(utxo_set,utxos)
##        return pointers,utxos


def confirm_utxos_from_txs(
    utxo_set: Dict[Pointer, UTXO], txs: List[Tx], allow_utxo_from_pool: bool
) -> Tuple[List[Pointer], List[UTXO]]:
    if allow_utxo_from_pool:
        # 允许使用交易池中的 UTXO 时，额外返回区块内非 coinbase 输出的未确认副本，供回滚使用
        utxos: List[UTXO] = find_utxos_from_txs(txs[1:])
        add_utxo_from_block_to_set(utxo_set, txs)
        pointers: List[Pointer] = find_vout_pointer_from_txs(txs)
        return pointers, utxos
    else:
        utxos = find_utxos_from_block(txs)
        pointers = find_vout_pointer_from_txs(txs)
        add_utxos_to_set(utxo_set, utxos)
        return pointers, []


def remove_spent_utxo_from_txs(utxo_set: Dict[Pointer, UTXO], txs: List[Tx]) -> List[UTXO]:
    # 删除被这些交易花费掉的 UTXO，并返回被删除的列表
    pointers: List[Optional[Pointer]] = find_vin_pointer_from_txs(txs)
    utxos: List[UTXO] = delete_utxo_by_pointers(utxo_set, pointers)
    return utxos


def delete_utxo_by_pointers(
    utxo_set: Dict[Pointer, UTXO], pointers: List[Optional[Pointer]]
) -> List[UTXO]:
    utxos_from_vins: List[UTXO] = []
    for pointer in pointers:
        if pointer in utxo_set:
            utxos_from_vins.append(utxo_set[pointer])
            del utxo_set[pointer]
    return utxos_from_vins


def sign_utxo_from_tx(utxo_set: Dict[Pointer, UTXO], tx: Tx) -> None:
    # 把交易输入引用的 UTXO 标记为已花费（unspent=False）
    for vin in tx.tx_in:
        pointer: Optional[Pointer] = vin.to_spend
        utxo: UTXO = utxo_set[pointer]
        utxo = utxo._replace(unspent=False)
        utxo_set[pointer] = utxo


def add_utxos_from_tx_to_set(utxo_set: Dict[Pointer, UTXO], tx: Tx) -> None:
    # 把单笔交易的输出加入 UTXO 集
    utxos: List[UTXO] = find_utxos_from_tx(tx)
    for utxo in utxos:
        utxo_set[utxo.pointer] = utxo


def add_utxo_from_txs_to_set(utxo_set: Dict[Pointer, UTXO], txs: List[Tx]) -> None:
    utxos: List[UTXO] = find_utxos_from_txs(txs)
    add_utxos_to_set(utxo_set, utxos)


def add_utxo_from_block_to_set(utxo_set: Dict[Pointer, UTXO], txs: List[Tx]) -> None:
    utxos: List[UTXO] = find_utxos_from_block(txs)
    add_utxos_to_set(utxo_set, utxos)


def add_utxos_to_set(
    utxo_set: Dict[Pointer, UTXO], utxos: Union[Dict[Pointer, UTXO], Iterable[UTXO]]
) -> None:
    # 支持传入 UTXO 列表或“指针->UTXO”的字典
    if isinstance(utxos, dict):
        utxos = utxos.values()

    for utxo in utxos:
        utxo_set[utxo.pointer] = utxo


def remove_utxos_from_set(utxo_set: Dict[Pointer, UTXO], pointers: List[Pointer]) -> None:
    for pointer in pointers:
        if pointer in utxo_set:
            del utxo_set[pointer]


# =============================================================================
# verify transaction
# =============================================================================


def verify_tx(peer: Peer, tx: Tx, pool: Optional[Dict[str, Tx]] = None) -> bool:
    if pool is None:
        pool = {}

    if not verify_tx_basics(tx):
        return False

    if double_payment(pool, tx):
        logger.info("{0} double payment".format(tx))
        return False

    available_value: int = 0

    for vin in tx.tx_in:
        utxo: Optional[UTXO] = peer.utxo_set.get(vin.to_spend)

        if not utxo:
            # 引用的 UTXO 还不存在，先记为孤立交易
            logger.info("{0}(pid={1}) find a orphan transaction {2}".format(peer, peer.pid, tx))
            peer.orphan_pool[tx.id] = tx
            return False

        if not verify_signature(peer, vin, utxo, tx.tx_out):
            logger.info("singature does not math for {0}".format(tx))
            return False

        available_value += utxo.vout.value

    if available_value < sum(vout.value for vout in tx.tx_out):
        logger.info(
            "{0} no enought available value to spend by {1}(pid={2})".format(tx, peer, peer.pid)
        )
        return False

    return True


def verify_signature(peer: Peer, vin: Vin, utxo: UTXO, tx_out: List[Vout]) -> Any:
    # 构造并执行解锁脚本，验证输入签名是否有效
    script: Union[bool, List[Any]] = check_script_for_vin(vin, utxo, peer.key_base_len)
    if not script:
        return False
    string: str = str(vin.to_spend) + str(vin.pubkey) + str(tx_out)
    message: bytes = build_message(string)
    peer.machine.set_script(script, message)
    return peer.machine.run()


def check_script_for_vin(vin: Vin, utxo: UTXO, baselen: int) -> Union[bool, List[Any]]:
    # 把输入的签名脚本与输出的锁定脚本拼成待执行脚本
    sig_script: Union[bytes, str]
    pubkey_script: Union[str, List[str]]
    sig_script, pubkey_script = vin.sig_script, utxo.pubkey_script
    double: int
    fourfold: int
    double, fourfold = int(baselen * 2), int(baselen * 4)
    if len(sig_script) != fourfold:
        return False
    sig_script_parts: List[Union[bytes, str]] = [sig_script[:double], sig_script[double:]]
    try:
        pubkey_script = pubkey_script.split(" ")
    except Exception:
        return False

    return sig_script_parts + pubkey_script


def verify_signature_for_vin(vin: Vin, utxo: UTXO, tx_out: List[Vout]) -> bool:
    # 另一种验签方式：直接比较公钥地址，并调用 ECDSA 验证
    pk_str: Optional[bytes]
    signature: Union[bytes, str]
    pk_str, signature = vin.pubkey, vin.signature
    if pk_str is None:
        return False
    to_addr: str = utxo.vout.to_addr
    string: str = str(vin.to_spend) + str(pk_str) + str(tx_out)
    message: bytes = build_message(string)
    pubkey_as_addr: str = convert_pubkey_to_addr(pk_str)
    verifying_key: Optional[VerifyingKey] = VerifyingKey.from_bytes(pk_str)

    if verifying_key is None:
        return False

    if pubkey_as_addr != to_addr:
        return False

    if not verifying_key.verify(signature, message):
        return False

    return True


def verify_tx_basics(tx: Tx) -> bool:
    # 基础检查：必须是 Tx 类型，且输入输出均非空
    if not isinstance(tx, Tx):
        logger.info("{0} is not Tx type".format(tx))
        return False

    if (not tx.tx_out) or (not tx.tx_in):
        logger.info("{0} Missing tx_out or tx_in".format(tx))
        return False
    return True


def double_payment(pool: Dict[str, Tx], tx: Tx) -> Union[bool, Set[Optional[Pointer]]]:
    # 检查交易是否已在池中，或与其他池中交易引用了同一 UTXO（双花）
    if tx.id in pool:
        return True
    a: Set[Optional[Pointer]] = {vin.to_spend for vin in tx.tx_in}
    b: Set[Optional[Pointer]] = {vin.to_spend for tx in pool.values() for vin in tx.tx_in}
    return a.intersection(b)


def verify_coinbase(tx: Tx, reward: int) -> bool:
    # 校验 coinbase 交易结构及其奖励金额
    if not isinstance(tx, Tx):
        return False
    if not tx.is_coinbase:
        return False
    if (not (len(tx.tx_out) == 1)) or (tx.tx_out[0].value != reward):
        return False
    return True


# =============================================================================
# verify block
# =============================================================================


def verify_winner_block(peer: Peer, block: Block) -> bool:
    if not isinstance(block, Block):
        return False

    # 校验工作量证明：区块哈希必须不大于目标值
    if int(block.hash, 16) > calculate_target(block.bits):
        logger.info("{0} wrong answer".format(block))
        return False

    txs: List[Tx] = block.txs
    if not isinstance(txs, list) and not isinstance(txs, tuple):
        logger.info("incorrect txs type in {0}".format(block))
        return False

    if len(txs) < 2:
        logger.info("no enough txs for txs {0}".format(block))
        return False

    # 第一笔必须是 coinbase，且奖励等于固定奖励加所有交易手续费
    block_txs: List[Tx] = txs[1:]
    rewards: int = peer.get_block_reward() + peer.calculate_fees(block_txs)
    if not verify_coinbase(block.txs[0], rewards):
        logger.info("{0} coinbase incorrect".format(block))
        return False

    if double_payment_in_block_txs(block_txs):
        logger.info("double payment in {0}".format(block))
        return False

    for tx in block_txs:
        if not verify_tx(peer, tx):
            return False
    return True


def double_payment_in_block_txs(txs: List[Tx]) -> bool:
    # 同一个区块内若同一 UTXO 被引用两次，则存在双花
    a: Set[Optional[Pointer]] = {vin.to_spend for tx in txs for vin in tx.tx_in}
    b: List[Optional[Pointer]] = [vin.to_spend for tx in txs for vin in tx.tx_in]
    return len(a) != len(b)


# =============================================================================
# try to receive a block
# =============================================================================


def locate_block_by_hash(peer: Peer, block_hash: Optional[str]) -> Optional[int]:
    # 返回区块在链中的高度（从 1 开始），找不到返回 None
    for height, block in enumerate(peer.blockchain):
        if block.hash == block_hash:
            return height + 1
    return None


def try_to_add_block(peer: Peer, block: Block) -> Optional[bool]:
    # 根据前块哈希判断新块应接到链尾、触发分叉处理，还是作为孤块暂存
    prev_hash: Optional[str] = block.prev_block_hash
    height: Optional[int] = locate_block_by_hash(peer, prev_hash)
    if not height:
        logger.info("{0}(pid={1} find a orphan {2})".format(peer, peer.pid, block))
        peer.orphan_block.append(block)
        return False

    if height == peer.get_height():
        peer.blockchain.append(block)
        receive_new_prev_hash_block(peer, block.txs)
        return True

    elif height == peer.get_height() - 1:
        # 分叉：比较当前链尾与新区块的哈希，按哈希较小者优先决定是否替换链尾
        b1: Block
        b2: Block
        b1, b2 = peer.blockchain[-1], block
        a: int
        b: int
        a, b = int(b1.hash, 16), int(b2.hash, 16)
        if a < b:
            return False
        else:
            peer.blockchain.pop()
            peer.blockchain.append(block)
            receive_exist_prev_hash_block(peer, block.txs)
    else:
        return False


def check_orphan_block(peer: Peer) -> None:
    pass


def receive_new_prev_hash_block(peer: Peer, txs: List[Tx]) -> None:
    # 新块接到链尾后，更新 UTXO 集合并从交易池移除已确认交易
    utxo_set: Dict[Pointer, UTXO]
    pool: Dict[str, Tx]
    utxo_set, pool = peer.utxo_set, peer.mem_pool
    allow_utxo_from_pool: bool = peer.allow_utxo_from_pool
    peer._utxos_from_vins = remove_spent_utxo_from_txs(utxo_set, txs)
    peer._pointers_from_vouts, peer._utxos_from_vouts = confirm_utxos_from_txs(
        utxo_set, txs, allow_utxo_from_pool
    )
    peer._txs_removed = remove_txs_from_pool(pool, txs)


def receive_exist_prev_hash_block(peer: Peer, txs: List[Tx]) -> None:
    # 发生链尾替换时，先回滚旧链尾的状态，再应用新块
    roll_back(peer)
    receive_new_prev_hash_block(peer, txs)


# 兼容旧拼写
recieve_new_prev_hash_block = receive_new_prev_hash_block
recieve_exist_prev_hash_block = receive_exist_prev_hash_block


def roll_back(peer: Peer) -> None:
    # 回滚上一区块对交易池和 UTXO 集合造成的影响
    peer.mem_pool.update(peer._txs_removed)
    add_utxos_to_set(peer.utxo_set, peer._utxos_from_vins)
    remove_utxos_from_set(peer.utxo_set, peer._pointers_from_vouts)
    add_utxos_to_set(peer.utxo_set, peer._utxos_from_vouts)
    peer._utxos_from_vins = []
    peer._pointers_from_vouts = []
    peer._utxos_from_vouts = []
    peer._txs_removed = {}


def compare_block_by_hash(a: Block, b: Block) -> None:
    pass


# =============================================================================
# transactions functions
# =============================================================================


def get_unknown_txs_from_block(mem_pool: Dict[str, Tx], txs: List[Tx]) -> Dict[str, Tx]:
    # 收集区块中交易池尚未包含的交易
    subtraction: Dict[str, Tx] = {}
    for tx in txs:
        if tx not in mem_pool.values():
            subtraction[tx.id] = tx
    return subtraction


def fill_mem_pool(peer: Peer) -> None:
    # 把之前因网络延迟而暂存的交易正式放入交易池
    add_tx_to_mem_pool(peer, peer._delayed_tx)
    peer._delayed_tx = None


def remove_txs_from_pool(pool: Dict[str, Tx], txs: List[Tx]) -> Dict[str, Tx]:
    # 从交易池移除已确认交易，并返回被移除的交易
    n_txs: Dict[str, Tx] = {}
    for tx in txs:
        if tx.id in pool:
            n_txs[tx.id] = tx
            del pool[tx.id]
    return n_txs


def add_txs_to_pool(pool: Dict[str, Tx], txs: List[Tx]) -> None:
    for tx in txs:
        pool[tx.id] = tx


def add_tx_to_mem_pool(peer: Peer, tx: Tx) -> None:
    peer.mem_pool[tx.id] = tx
    if peer.allow_utxo_from_pool:
        add_utxos_from_tx_to_set(peer.utxo_set, tx)


def calculate_next_block_bits(local_time: List[float], prev_height: int, prev_bits: int) -> int:
    # 每 TOTAL_BLOCKS 个块检查一次出块耗时，偏慢则降低难度，偏快则提高难度
    flag: float = (prev_height + 1) % Params.TOTAL_BLOCKS
    if flag != 0:
        return prev_bits

    count: float = ((prev_height + 1) // Params.TOTAL_BLOCKS) * Params.TOTAL_BLOCKS
    actual_time_taken: Any = local_time[:prev_height] - local_time[:count]

    if actual_time_taken < Params.PERIOD_FOR_TOTAL_BLOCKS:
        return prev_bits + 1
    elif actual_time_taken > Params.PERIOD_FOR_TOTAL_BLOCKS:
        return prev_bits - 1
    else:
        return prev_bits


if __name__ == "__main__":
    a: Peer
    b: Peer
    a, b = Peer(), Peer()
