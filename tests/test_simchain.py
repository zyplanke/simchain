"""Simchain 核心功能的基础回归测试。"""

import hashlib

from simchain import Network
from simchain.base58 import b58decode_check, b58encode_check
from simchain.datatype import Block, Pointer, Tx, Vin, Vout
from simchain.ecc import SigningKey, build_message, convert_pubkey_to_addr, sha256d
from simchain.hdwallet import Keys
from simchain.merkletree import MerkleTree
from simchain.mnemonics import Mnemonics
from simchain.params import Params
from simchain.wallet import Wallet


def test_base58_roundtrip():
    for payload in (b"", b"hello", b"\x00\x01\x02"):
        assert b58decode_check(b58encode_check(payload)) == payload


def test_sha256d():
    expected = hashlib.sha256(hashlib.sha256(b"abc").digest()).hexdigest()
    assert sha256d(b"abc") == expected
    assert sha256d("abc") == expected


def test_ecdsa_sign_verify():
    signing_key = SigningKey.from_number(12345)
    verifying_key = signing_key.get_verifying_key()
    message = build_message("hello")
    signature = signing_key.sign(message)
    assert verifying_key.verify(signature, message)
    assert not verifying_key.verify(signature, build_message("other"))


def test_tx_and_block_fields():
    pointer = Pointer("aa" * 32, 0)
    tx = Tx(
        [Vin(pointer, b"1" * 64, b"2" * 64)],
        [Vout("address", 5)],
        fee=1,
        timestamp=123,
        nlocktime=456,
    )
    assert (tx.timestamp, tx.nlocktime, tx.fee) == (123, 456, 1)
    block = Block(1, "00" * 32, 100, 18, 7, [tx])
    assert block.header(nonce=0) != block.header()
    assert block.header(nonce=0).endswith("0")


def test_merkle_tree():
    tree = MerkleTree(["aa", "bb", "cc", "dd"])
    root = tree.get_root()
    assert root is not None
    assert tree.get_path(2)[0] == ("cc", "SELF")


def test_mnemonics_roundtrip():
    seed = bytes(range(32))
    mnemonics = Mnemonics(seed)
    assert Mnemonics.decode_from_english(mnemonics.english) == seed
    assert Mnemonics.decode_from_chinese(mnemonics.chinese) == seed


def test_hd_wallet_child():
    keys = Keys.from_master_seed(b"master seed")
    assert keys.pfp == b"\x00" * 4
    expected_fingerprint = hashlib.new(
        "ripemd160", hashlib.sha256(keys.pk.to_bytes()).digest()
    ).digest()[:4]
    assert keys.fp == expected_fingerprint
    child = keys.child(7)
    assert child is not None
    assert child.pfp == keys.fp


def test_wallet_addresses():
    wallet = Wallet()
    wallet.generate_keys()
    assert len(wallet.addrs) == 1
    assert wallet.addrs[0] == convert_pubkey_to_addr(wallet.keys[0].pk.to_bytes())


def test_network_peer_aliases():
    net = Network(nop=2, init_value=1000)
    assert net.nop == net.number_of_on_peers == 2
    assert net.peers is net.on_peers


def test_network_consensus(monkeypatch):
    monkeypatch.setattr(Params, "INITIAL_DIFFICULTY_BITS", 8)
    net = Network(nop=3, init_value=10000)
    sender, receiver, observer = net.on_peers

    sender.create_transaction(receiver.addr, 100)
    assert sender.broadcast_transaction() >= 1

    net.set_consensus_peers(1)
    net.consensus()

    assert (sender.get_balance(), receiver.get_balance(), observer.get_balance()) == (
        9890,
        10610,
        10000,
    )
    assert [peer.get_height() for peer in net.on_peers] == [2, 2, 2]
