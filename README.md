# Simchain

Simchain 是一个用于教学与研究的简易区块链模拟器，主要参考比特币的核心机制实现。
项目由湖北工业大学的 Pei 博士发起。

## 版本

当前版本：1.0.0

## 环境要求

- Python 3.11+

## 安装

从 PyPI 安装：

```bash
pip install simchain
```

从源码安装（推荐使用 [uv](https://docs.astral.sh/uv/)）：

```bash
uv sync
uv run python -c "from simchain import Network; print(Network())"
```

如需使用格密码实验模块 `simchain.lbc`，安装可选依赖：

```bash
uv sync --extra lbc
```

## 使用场景

- **教学**：像比特币模拟器一样，直观观察数据在 P2P 节点之间的流动。
- **研究**：用于算法验证；后续也可作为网络延迟与压力测试工具。

## 算法

- 哈希函数：双 SHA-256
- 数字签名：ECDSA（secp256k1）
- 格密码：提供实验性实现（`simchain.lbc`，需要 NumPy 2.x）

## 数据类型

| 类型 | 说明 |
| --- | --- |
| `Pointer` | 指向某笔交易未花费输出的指针 |
| `Vin` | 交易输入 |
| `Vout` | 交易输出 |
| `UTXO` | 未花费交易输出 |
| `Tx` | 交易 |
| `Block` | 区块 |
| `MerkleTree` | Merkle 树 |
| `SigningKey` | 私钥 |
| `VerifyingKey` | 公钥 |
| `Wallet` | 钱包 |

## 示例

### 1. 创建网络

```pycon
>>> from simchain import Network
>>> net = Network()
>>> net.number_of_on_peers
12
>>> net.on_peers[0].get_balance()
100000
```

默认创建 12 个节点，每个节点在创世区块中获得 100000 分。
`net.on_peers` 是在线节点列表，`net.off_peers` 是离线节点列表；`net.peers` 与 `net.nop` 作为兼容接口保留。

### 2. 发起交易

```pycon
>>> satoshi = net.on_peers[0]
>>> john = net.on_peers[4]
>>> satoshi.create_transaction(john.addr, 100)
>>> satoshi.broadcast_transaction()
>>> satoshi.get_balance()
99890
>>> john.get_balance()
100100
```

发送 100 分，并支付 10 分手续费，因此发送方余额减少 110 分。
交易在共识完成前处于未确认状态：

```pycon
>>> satoshi.get_unconfirmed_utxo()
[...]
>>> john.get_unconfirmed_utxo()
[...]
```

### 3. 达成共识

```pycon
>>> net.consensus()
```

共识完成后：

- 交易由未确认变为已确认；
- 获胜矿工获得 500 分区块奖励和 10 分手续费；
- 所有在线节点同步到新的区块链高度。

也可以直接生成随机交易并达成一次共识：

```pycon
>>> net.make_random_transactions()
>>> net.consensus()
```

### 4. 钱包与密钥

每个节点都拥有一个钱包：

```pycon
>>> satoshi.wallet.keys
[keys pair]
>>> satoshi.wallet.keys[0].sk.to_bytes()
b'...'
>>> satoshi.wallet.keys[0].pk.to_bytes()
b'...'
>>> satoshi.wallet.addrs[0]
'1DnxfAWqMPW2nvQug2x2ocPvrM7Fjf2g55'
```

生成新的密钥对与地址：

```pycon
>>> satoshi.wallet.generate_keys()
>>> len(satoshi.wallet.keys)
2
>>> len(satoshi.wallet.addrs)
2
```

`Wallet.addrs` 只保存由公钥推导出的钱包地址。

## 开发

```bash
# 安装开发依赖
uv sync --dev

# 运行测试
uv run pytest

# 代码检查
uv run ruff check .

# 格式化代码
uv run ruff format .

# 构建 wheel 与 sdist
uv build
```

## 许可证

本项目使用 [Unlicense](LICENSE) 许可证。
