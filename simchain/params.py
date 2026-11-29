"""模拟器运行参数。"""


class Params:
    # 网络参数集中定义在此，便于统一调整模拟器的运行行为

    # 最大允许的未来区块时间偏移（当前代码中未被引用）
    MAX_FUTURE_BLOCK_TIME: int = 10 * 6

    # 期望完成一次共识（出一个块）的时间间隔（秒）
    PERIOD_FOR_ONE_CONSENSUS: int = 1 * 5  # we hope 10 secs for one consensus

    # 难度调整周期的总时长（秒），每经过该周期重新调整一次难度
    PERIOD_FOR_TOTAL_BLOCKS: int = 5 * 20  # adjust difficults 20 blocks are found

    # 一个难度调整周期内应产出的区块数量（= 总时长 / 单块周期）
    TOTAL_BLOCKS: float = PERIOD_FOR_TOTAL_BLOCKS / PERIOD_FOR_ONE_CONSENSUS

    # 创世块之后使用的初始难度（bits，数值越大目标值越小、难度越高）
    INITIAL_DIFFICULTY_BITS: int = 18

    # 固定区块奖励
    FIX_BLOCK_REWARD: int = 500

    # 矿工打包候选块时最多选取的交易数量
    MAX_TX_NUMBER_FOR_MINER: int = 5

    # 网络初始化时创建的节点数量
    INIT_NUMBER_OF_PEERS: int = 12

    # 每个节点在创世块中分到的初始金额（分）
    INIT_COIN_PER_PEER: int = 100000

    # 每笔交易支付的固定手续费
    FIX_FEE_PER_TX: int = 10

    # 参与共识的节点数量占全网节点数的比例上界
    UPPER_BOUND_OF_CONSENSUS_PEERS: float = 60.0 / 100

    # 参与共识的节点数量占全网节点数的比例下界
    LOWER_BOUND_OF_CONSENSUS_PEERS: float = 20.0 / 100

    # 兼容旧拼写
    LOWWER_BOUND_OF_CONSENSUS_PEERS: float = LOWER_BOUND_OF_CONSENSUS_PEERS

    # 网络中“慢节点”所占比例（广播时可能延迟转发）
    SLOW_PEERS_IN_NETWORK: float = 20.0 / 100

    # 网络中“更慢节点”所占比例（广播时可能延迟更久）
    SLOWER_PEERS_IN_NETWORK: float = 10.0 / 100
