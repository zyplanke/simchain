"""Simchain：用于教学与研究的简易区块链模拟器。"""

from .datatype import UTXO, Block, Pointer, Tx, Vin, Vout
from .ecc import CurveFp, Point, SigningKey, VerifyingKey, secp256k1, sha256d
from .merkletree import MerkleTree
from .network import Network
from .peer import Peer
from .vm import LittleMachine
from .wallet import Wallet

__version__: str = "1.0.0"
# 兼容旧代码中的 version 名称
version: str = __version__

__all__ = [
    "Block",
    "CurveFp",
    "LittleMachine",
    "MerkleTree",
    "Network",
    "Peer",
    "Point",
    "Pointer",
    "SigningKey",
    "Tx",
    "UTXO",
    "VerifyingKey",
    "Vin",
    "Vout",
    "Wallet",
    "secp256k1",
    "sha256d",
]
