"""secp256k1 椭圆曲线、ECDSA 签名与地址编码实现。"""

import binascii
import math
import operator
import struct
import sys
from hashlib import new, sha256
from random import SystemRandom
from typing import Callable, Dict, Iterator, List, Optional, Sequence, Tuple, Union

from .base58 import b58encode_check

# 定义椭圆曲线加密相关对象
from .logger import logger

# SHA-256 算法使用的 64 个轮常量
_K: Tuple[int, ...] = (
    0x428A2F98,
    0x71374491,
    0xB5C0FBCF,
    0xE9B5DBA5,
    0x3956C25B,
    0x59F111F1,
    0x923F82A4,
    0xAB1C5ED5,
    0xD807AA98,
    0x12835B01,
    0x243185BE,
    0x550C7DC3,
    0x72BE5D74,
    0x80DEB1FE,
    0x9BDC06A7,
    0xC19BF174,
    0xE49B69C1,
    0xEFBE4786,
    0x0FC19DC6,
    0x240CA1CC,
    0x2DE92C6F,
    0x4A7484AA,
    0x5CB0A9DC,
    0x76F988DA,
    0x983E5152,
    0xA831C66D,
    0xB00327C8,
    0xBF597FC7,
    0xC6E00BF3,
    0xD5A79147,
    0x06CA6351,
    0x14292967,
    0x27B70A85,
    0x2E1B2138,
    0x4D2C6DFC,
    0x53380D13,
    0x650A7354,
    0x766A0ABB,
    0x81C2C92E,
    0x92722C85,
    0xA2BFE8A1,
    0xA81A664B,
    0xC24B8B70,
    0xC76C51A3,
    0xD192E819,
    0xD6990624,
    0xF40E3585,
    0x106AA070,
    0x19A4C116,
    0x1E376C08,
    0x2748774C,
    0x34B0BCB5,
    0x391C0CB3,
    0x4ED8AA4A,
    0x5B9CCA4F,
    0x682E6FF3,
    0x748F82EE,
    0x78A5636F,
    0x84C87814,
    0x8CC70208,
    0x90BEFFFA,
    0xA4506CEB,
    0xBEF9A3F7,
    0xC67178F2,
)

# SHA-256 初始哈希值
_H: Tuple[int, ...] = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)


# 纯 Python 实现的 SHA-256（工程中的 sha256d 实际使用 hashlib 实现）
class sha_256:
    def __init__(self, m: Optional[bytes] = None) -> None:
        self.buffer: bytes = b""
        self.counter: int = 0
        self.H: Sequence[int] = _H
        self.K: Tuple[int, ...] = _K

        # 未传入消息时按空消息处理；update 采用一次性输入并立即完成填充
        self.update(b"" if m is None else m)

    def rotr(self, x: int, y: int) -> int:
        # 32 位整数的循环右移
        return ((x >> y) | (x << (32 - y))) & 0xFFFFFFFF

    def operate(self, c: bytes) -> None:
        # 处理一个 64 字节分组：扩展消息字并做 64 轮压缩
        w: List[int] = [0] * 64
        w[0:16] = struct.unpack("!16L", c)

        for i in range(16, 64):
            s0 = self.rotr(w[i - 15], 7) ^ self.rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
            s1 = self.rotr(w[i - 2], 17) ^ self.rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF

        a, b, c, d, e, f, g, h = self.H

        for i in range(64):
            s0 = self.rotr(a, 2) ^ self.rotr(a, 13) ^ self.rotr(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            t2 = s0 + maj
            s1 = self.rotr(e, 6) ^ self.rotr(e, 11) ^ self.rotr(e, 25)
            ch = (e & f) ^ ((~e) & g)
            t1 = h + s1 + ch + self.K[i] + w[i]

            h = g
            g = f
            f = e
            e = (d + t1) & 0xFFFFFFFF
            d = c
            c = b
            b = a
            a = (t1 + t2) & 0xFFFFFFFF

        self.H = [
            (x + y) & 0xFFFFFFFF for x, y in zip(self.H, [a, b, c, d, e, f, g, h], strict=False)
        ]

    def update(self, m: bytes) -> None:
        # 处理完整分组，并按 SHA-256 规则补位（追加 0x80、零填充和 64 位长度）
        self.buffer = m
        self.counter = len(m)
        length: bytes = struct.pack("!Q", int(self.counter * 8))

        while len(self.buffer) >= 64:
            self.operate(self.buffer[:64])
            self.buffer = self.buffer[64:]

        mdi: int = self.counter % 64
        if mdi < 56:
            padlen: int = 55 - mdi
            self.buffer += b"\x80" + (b"\x00" * padlen) + length
            self.operate(self.buffer)
        else:
            padlen = 119 - mdi
            self.buffer += b"\x80" + (b"\x00" * padlen) + length
            for i in range(2):
                self.operate(self.buffer[i * 64 : (i + 1) * 64])

    def digest(self) -> bytes:
        return struct.pack("!8L", *self.H)

    def hexdigest(self) -> str:
        return binascii.hexlify(self.digest()).decode()


def sha256d(string: Union[str, bytes]) -> str:
    # 双 SHA256（比特币常用的哈希方式），返回十六进制字符串
    if not isinstance(string, bytes):
        string = string.encode()

    return sha256(sha256(string).digest()).hexdigest()


def inv_mod(b: int, p: int) -> int:
    # 用扩展欧几里得算法求 b 在模 p 下的乘法逆元

    if b < 0 or p <= b:
        b = b % p

    c, d = b, p
    uc, vc, ud, vd = 1, 0, 0, 1
    while c != 0:
        q, c, d = divmod(d, c) + (c,)
        uc, vc, ud, vd = ud - q * uc, vd - q * vc, uc, vc

    assert d == 1
    if ud > 0:
        return ud
    else:
        return ud + p


def leftmost_bit(x: int) -> int:
    # 返回不大于 x 的最大 2 的幂
    assert x > 0
    result: int = 1
    while result <= x:
        result = 2 * result
    return result // 2


class CurveFp(object):
    def __init__(self, p: int, a: int, b: int) -> None:
        """y^2 = x^3 + a*x + b (mod p)."""
        # 有限域上的椭圆曲线参数
        self.p: int = p
        self.a: int = a
        self.b: int = b

    def contains_point(self, x: int, y: int) -> bool:
        # 判断 (x, y) 是否满足曲线方程
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def show_all_points(self) -> List[Tuple[int, int]]:
        # 枚举曲线在有限域上的所有点（仅适用于很小的 p）
        return [
            (x, y)
            for x in range(self.p)
            for y in range(self.p)
            if (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0
        ]

    def __repr__(self) -> str:
        return "Curve(p={0:d}, a={1:d}, b={2:d})".format(self.p, self.a, self.b)


class Point(object):
    def __init__(
        self,
        curve: Optional[CurveFp],
        x: Optional[int],
        y: Optional[int],
        order: Optional[int] = None,
    ) -> None:

        self.curve: Optional[CurveFp] = curve
        self.x: Optional[int] = x
        self.y: Optional[int] = y
        self.order: Optional[int] = order
        # self.curve is allowed to be None only for INFINITY:
        if self.curve:
            assert self.curve.contains_point(x, y)
        if order:
            assert self * order == INFINITY

    def __eq__(self, other: "Point") -> bool:
        """Is this point equals to another"""
        # 两条曲线及坐标都相同才视为同一个点
        if self.curve == other.curve and self.x == other.x and self.y == other.y:
            return True
        else:
            return False

    def __add__(self, other: "Point") -> "Point":
        """Add one point to another point."""
        # 椭圆曲线点的加法：处理无穷远点、互为逆元以及一般两点相加

        if other == INFINITY:
            return self
        if self == INFINITY:
            return other
        assert self.curve == other.curve

        if self.x == other.x:
            if (self.y + other.y) % self.curve.p == 0:
                return INFINITY
            else:
                return self.double()

        p = self.curve.p
        l = ((other.y - self.y) * inv_mod(other.x - self.x, p)) % p

        x3 = (l * l - self.x - other.x) % p
        y3 = (l * (self.x - x3) - self.y) % p

        return Point(self.curve, x3, y3)

    def __mul__(self, other: int) -> "Point":
        # 标量乘法：用倍点-加法链计算 other * self
        e = other
        if self.order:
            e = e % self.order
        if e == 0:
            return INFINITY
        if self == INFINITY:
            return INFINITY

        e3 = 3 * e
        negative_self = Point(self.curve, self.x, -self.y, self.order)
        i = leftmost_bit(e3) // 2
        result = self

        while i > 1:
            result = result.double()
            if (e3 & i) != 0 and (e & i) == 0:
                result = result + self
            if (e3 & i) == 0 and (e & i) != 0:
                result = result + negative_self
            i = i // 2
        return result

    def __rmul__(self, other: int) -> "Point":
        """Multiply a point by an integer."""
        return self * other

    def __repr__(self) -> str:
        if self == INFINITY:
            return "infinity"
        return "({0},{1})".format(self.x, self.y)

    def double(self) -> "Point":
        """the double point."""
        # 倍点运算：用切线的斜率求 2P
        if self == INFINITY:
            return INFINITY

        p = self.curve.p
        a = self.curve.a
        l = ((3 * self.x * self.x + a) * inv_mod(2 * self.y, p)) % p

        x3 = (l * l - 2 * self.x) % p
        y3 = (l * (self.x - x3) - self.y) % p

        return Point(self.curve, x3, y3)

    def invert(self) -> "Point":
        # 返回关于 x 轴对称的点 -P
        return Point(self.curve, self.x, -self.y % self.curve.p)


# 无穷远点（椭圆曲线加法的单位元）
INFINITY: Point = Point(None, None, None)


def show_points(p: int, a: int, b: int) -> List[Tuple[int, int]]:
    # 枚举曲线上的点（用于教学演示）
    return [
        (x, y) for x in range(p) for y in range(p) if (y * y - (x * x * x + a * x + b)) % p == 0
    ]


def double(x: int, y: int, p: int, a: int, b: int) -> Tuple[int, int]:
    # 直接以坐标形式计算倍点
    l = ((3 * x * x + a) * inv_mod(2 * y, p)) % p
    x3 = (l * l - 2 * x) % p
    y3 = (l * (x - x3) - y) % p
    return x3, y3


def add(x1: int, y1: int, x2: int, y2: int, p: int, a: int, b: int) -> Tuple[int, int]:
    # 直接以坐标形式计算两点之和；两点重合时退化为倍点

    if x1 == x2 and y1 == y2:
        return double(x1, y1, p, a, b)

    l = ((y2 - y1) * inv_mod(x2 - x1, p)) % p
    x3 = (l * l - x1 - x2) % p
    y3 = (l * (x1 - x3) - y1) % p
    return x3, y3


def get_bits(n: int) -> List[int]:
    # 从低位到高位取出整数的二进制位
    bits: List[int] = []
    while n != 0:
        bits.append(n & 1)
        n >>= 1
    return bits


def orderlen(order: int) -> int:
    # 曲线阶所需占用的字节数
    return (1 + len("%x" % order)) // 2


def bytes_to_number(string: bytes) -> int:
    # 把字节串按大端序解释为整数
    return int(binascii.hexlify(string), 16)


def number_to_bytes(num: int, l: int) -> bytes:
    # 把整数按固定长度 l 字节的大端序编码
    fmt_str = "%0" + str(2 * l) + "x"
    string = binascii.unhexlify((fmt_str % num).encode())
    return string


def sigencode_strings(r: int, s: int, l: int) -> Tuple[bytes, bytes]:
    # 把签名中的 r、s 分别编码为固定长度字节串
    r_str = number_to_bytes(r, l)
    s_str = number_to_bytes(s, l)
    return (r_str, s_str)


def sigencode_string(r: int, s: int, l: int) -> bytes:
    # 把 r、s 拼接成 2l 字节的紧凑签名
    r_str, s_str = sigencode_strings(r, s, l)
    return r_str + s_str


def bytes_to_number_fixedlen(string: bytes) -> int:
    return int(binascii.hexlify(string), 16)


def sigdecode_string(signature: bytes, l: int) -> Tuple[int, int]:
    # 从 2l 字节签名中还原 r、s
    r = bytes_to_number_fixedlen(signature[:l])
    s = bytes_to_number_fixedlen(signature[l:])
    return r, s


PY3: bool = sys.version_info[0] == 3

if sys.version_info[1] <= 1:

    def int2byte(i: int) -> bytes:
        return bytes((i,))
else:
    int2byte: Callable[[int], bytes] = operator.methodcaller("to_bytes", 1, "big")


def b(s: str) -> bytes:
    return s.encode("latin-1")


class PRNG:
    # 由种子确定性地产生伪随机字节流（基于 SHA256 计数器模式）

    def __init__(self, seed: bytes) -> None:
        self.generator: Iterator[int] = self.block_generator(seed)

    def __call__(self, numbytes: int) -> bytes:
        a: List[int] = [next(self.generator) for i in range(numbytes)]

        if PY3:
            return bytes(a)
        else:
            return "".join(a)

    def block_generator(self, seed: bytes) -> Iterator[int]:
        counter: int = 0
        while True:
            for byte in sha256(("prng-%d-%s" % (counter, seed)).encode()).digest():
                yield byte
            counter += 1


def bits_and_bytes(order: int) -> Tuple[int, int, int]:
    # 计算曲线阶的位数，以及完整字节数和剩余位数
    bits = int(math.log(order - 1, 2) + 1)
    bytes = bits // 8
    extrabits = bits % 8
    return bits, bytes, extrabits


def lsb_of_ones(numbits: int) -> int:
    # 低 numbits 位全为 1 的掩码
    return (1 << numbits) - 1


def randrange_from_seed__trytryagain(seed: bytes, order: int) -> int:
    # 从种子生成字节流并映射到 [1, order) 范围内的私钥
    bits, bytes, extrabits = bits_and_bytes(order)
    generate = PRNG(seed)
    while True:
        extrabyte = b("")
        if extrabits:
            extrabyte = int2byte(ord(generate(1)) & lsb_of_ones(extrabits))
        guess = bytes_to_number(extrabyte + generate(bytes)) + 1
        if 1 <= guess < order:
            return guess


class Curve:
    # 椭圆曲线封装：名称、曲线参数、基点及其阶
    def __init__(self, name: str, curve: CurveFp, generator: Point) -> None:
        self.name: str = name
        self.curvefp: CurveFp = curve
        self.generator: Point = generator
        self.order: int = generator.order
        self.baselen: int = orderlen(self.order)


# secp256k1 曲线参数：p 为域模数，a、b 为曲线方程系数
_p: int = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
# 基点的阶
_r: int = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_b: int = 0x0000000000000000000000000000000000000000000000000000000000000007
_a: int = 0x0000000000000000000000000000000000000000000000000000000000000000
# 基点 G 的坐标
_Gx: int = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_Gy: int = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

curve_secp256k1: CurveFp = CurveFp(_p, _a, _b)
generator_secp256k1: Point = Point(curve_secp256k1, _Gx, _Gy, _r)
secp256k1: Curve = Curve("SECP256k1", curve_secp256k1, generator_secp256k1)


class SigningKey(object):
    # ECDSA 私钥：保存私钥整数，并可对消息签名、导出对应公钥

    def __init__(self, curve: Curve = secp256k1) -> None:
        self.curve: Curve = curve
        self.order: int = curve.order
        self.baselen: int = curve.baselen
        self.generator: Point = curve.generator

    @classmethod
    def from_bytes(cls, string: bytes, curve: Curve = secp256k1) -> "SigningKey":
        # 从字节串解析私钥，并对曲线阶取模
        number = bytes_to_number(string) % curve.order
        return cls.from_number(number, curve=curve)

    @classmethod
    def from_number(cls, number: int, curve: Curve = secp256k1) -> "SigningKey":
        # 由私钥整数构造对象，同时预计算对应公钥
        self = cls(curve=curve)
        self.__number: int = number

        pubkey_point = self.curve.generator * number
        self.__pubkey: VerifyingKey = VerifyingKey.from_point(pubkey_point)
        return self

    def to_bytes(self) -> bytes:
        # 按曲线字节长度导出私钥
        s = number_to_bytes(self.__number, self.baselen)
        return s

    def get_verifying_key(self) -> "VerifyingKey":
        return self.__pubkey

    def sign(
        self, message: bytes, sigencode: Callable[[int, int, int], bytes] = sigencode_string
    ) -> bytes:
        # ECDSA 签名：随机选取 k，计算 r = (kG).x，再求出 s
        k, n, G = self.__number, self.order, self.generator
        h = bytes_to_number(message)
        r, s = 0, 0
        while r == 0 or s == 0:
            rk = SystemRandom().randrange(1, n)
            rG = rk * G
            r = rG.x
            s = ((h + (r * k) % n) * inv_mod(rk, n)) % n

        return sigencode(r, s, self.baselen)


class VerifyingKey(object):
    # ECDSA 公钥：曲线上的一个点，用于验证签名

    def __init__(self, curve: Curve = secp256k1) -> None:
        self.curve: Curve = curve
        self.order: int = curve.order
        self.baselen: int = curve.baselen
        self.generator: Point = curve.generator
        self.point: Point

    @classmethod
    def from_bytes(cls, string: bytes, curve: Curve = secp256k1) -> Optional["VerifyingKey"]:
        # 从 x、y 坐标字节串还原公钥点；点不在曲线上时返回 None
        l = curve.baselen
        xs = string[:l]
        ys = string[l:]
        x = bytes_to_number(xs)
        y = bytes_to_number(ys)

        if not curve.curvefp.contains_point(x, y):
            return
        point = Point(curve.curvefp, x, y, curve.order)
        return cls.from_point(point)

    @classmethod
    def from_point(cls, point: Point, curve: Curve = secp256k1) -> "VerifyingKey":
        self = cls(curve=curve)
        self.point = point
        return self

    def to_bytes(self) -> bytes:
        # 把公钥点的 x、y 坐标编码为字节串
        x_str = number_to_bytes(self.point.x, self.baselen)
        y_str = number_to_bytes(self.point.y, self.baselen)
        return x_str + y_str

    def verify(
        self,
        sig: bytes,
        message: bytes,
        sigdecode: Callable[[bytes, int], Tuple[int, int]] = sigdecode_string,
    ) -> bool:
        # ECDSA 验签：由 r、s 计算点 u1*G + u2*K，并比较其 x 坐标与 r
        r, s = sigdecode(sig, self.baselen)
        K, n, G = self.point, self.order, self.generator
        h = bytes_to_number(message)
        w = inv_mod(s, n)
        u1, u2 = (h * w) % n, (r * w) % n
        p = u1 * G + u2 * K
        return r == p.x % n

    @staticmethod
    def convert_to_addr(p_str: Optional[bytes] = None) -> str:
        # 把公钥字节串转换为 Base58Check 地址
        p_str = p_str
        return convert_pubkey_to_addr(p_str)


def verify_signature_by_pubkey(
    pk_str: bytes, to_addr: str, signature: bytes, string: str
) -> Optional[bool]:
    # 用公钥验证签名，并检查公钥推导出的地址是否与目标地址一致
    pubkey_as_addr = convert_pubkey_to_addr(pk_str)
    verifying_key = VerifyingKey.from_bytes(pk_str)

    if verifying_key is None:
        logger.info("invalid public key")
        return

    if pubkey_as_addr != to_addr:
        logger.info("pubkey does not match")
        return

    message = build_message(string)

    if not verifying_key.verify(signature, message):
        logger.info("signature does not match")
        return

    return True


def build_message(string: str) -> bytes:
    # 待签名内容先做双 SHA256，再编码为字节串
    return sha256d(string).encode()


def convert_pubkey_to_addr(pubkey_str: bytes) -> str:
    # Legacy P2PKH 地址‌ 生成流程，最终会得到以数字 1 开头的比特币地址
    # 比特币风格地址：公钥 -> SHA256 -> RIPEMD160 -> 加版本字节 0x00 -> Base58Check
    sha = sha256(pubkey_str).digest()
    ripe = new("ripemd160", sha).digest()
    return b58encode_check(b"\x00" + ripe).decode()


def sign(message: bytes, G: Point, k: int) -> Tuple[int, int]:
    # 按给定私钥 k 对消息签名，返回 (r, s)
    n = G.order
    mess_hash = sha256(message).digest()
    h = bytes_to_number(mess_hash)
    (
        r,
        s,
    ) = 0, 0
    while r == 0 or s == 0:
        rk = SystemRandom().randrange(1, n)
        rG = rk * G
        r = rG.x
        s = ((h + (r * k) % n) * inv_mod(rk, n)) % n
    return r, s


def sign_same_rk(message: bytes, G: Point, k: int, rk: int) -> Tuple[int, int]:
    # 使用指定的随机数 rk 签名，便于演示“重复 k 导致私钥泄露”的攻击
    n = G.order
    mess_hash = sha256(message).digest()
    h = bytes_to_number(mess_hash)
    (
        r,
        s,
    ) = 0, 0
    while r == 0 or s == 0:
        rG = rk * G
        r = rG.x
        s = ((h + (r * k) % n) * inv_mod(rk, n)) % n
    return r, s


def verify(sig: Tuple[int, int], G: Point, K: Point, message: bytes) -> bool:
    # 验证 (r, s) 签名是否由公钥 K 对应的私钥签署
    r, s = sig
    n = G.order
    mess_hash = sha256(message).digest()
    h = bytes_to_number(mess_hash)
    w = inv_mod(s, n)
    u1, u2 = (h * w) % n, (r * w) % n
    p = u1 * G + u2 * K
    return r == p.x % n


#######Try all possibilities

from math import ceil, sqrt
from time import perf_counter


def crack_by_brute_force(G: Point, K: Point) -> Optional[int]:
    # 暴力枚举私钥 k，直到 k*G 等于目标公钥 K
    start_time = perf_counter()
    for k in range(G.order):
        if k * G == K:
            end_time = perf_counter()
            print("Priv key: k = " + str(k))
            print("Time: " + str(round(end_time - start_time, 3)) + " secs")

            return k


#######use baby step giant step
def crack_by_bsgs(G: Point, K: Point) -> Optional[int]:
    # 用大步小步（BSGS）算法求解离散对数
    start_time = perf_counter()
    m = int(ceil(sqrt(G.order)))
    table: Dict[str, int] = {}
    for i in range(m):
        iG = i * G
        table[str(iG)] = i

    for j in range(m):
        jmG = j * m * G
        # 等价于 K - j*m*G，Point 没有定义减法，因此加上 jmG 的逆点
        R = K + jmG.invert()
        if str(R) in table.keys():
            i = table[str(R)]
            end_time = perf_counter()
            print("Priv key: k = " + str(i + j * m))
            print("Time: " + str(round(end_time - start_time, 3)) + " secs")
            return i + j * m


#######use pollard's rho alg
def crack_by_pollard_rho(G: Point, K: Point, bits: int) -> int:
    # 用 Pollard's rho 算法求解离散对数
    start_time = perf_counter()
    R, n = [], G.order
    for _ in range(2**bits):
        a, b = SystemRandom().randrange(0, n), SystemRandom().randrange(0, n)
        R.append((a * G + b * K, a, b))
    At, Bt = SystemRandom().randrange(0, n), SystemRandom().randrange(0, n)
    Ah, Bh = At, Bt
    T = At * G + Bt * K
    H = Ah * G + Bh * K
    while True:
        j = int(bin(T.x)[len(bin(T.x)) - bits : len(bin(T.x))], 2)
        T, At, Bt = T + R[j][0], (At + R[j][1]) % n, (Bt + R[j][2]) % n

        j = int(bin(H.x)[len(bin(H.x)) - bits : len(bin(H.x))], 2)
        H, Ah, Bh = H + R[j][0], (Ah + R[j][1]) % n, (Bh + R[j][2]) % n

        if T == H:
            break

    if Bh == Bt:
        end_time = perf_counter()
        k = -1
        print("failed")
        print(str(end_time - start_time) + " secs")
    else:
        end_time = perf_counter()
        k = (At - Ah) * inv_mod((Bh - Bt) % n, n) % n
        print("Priv key: k = " + str((At - Ah) * inv_mod((Bh - Bt) % n, n) % n))
        print("Time: " + str(round(end_time - start_time, 3)) + " secs")
    return k


# by signature
def crack_by_signature_form_same_rk(
    G: Point,
    K: Point,
    message1: bytes,
    sig1: Tuple[int, int],
    message2: bytes,
    sig2: Tuple[int, int],
) -> Optional[int]:
    # 当两次签名复用了同一个随机数 k 时，可由两组 (r, s) 反推出私钥
    r1, s1 = sig1
    r2, s2 = sig2
    n = G.order
    assert r1 == r2
    mess1_hash = sha256(message1).digest()
    h1 = bytes_to_number(mess1_hash)
    mess2_hash = sha256(message2).digest()
    h2 = bytes_to_number(mess2_hash)

    rk_candidates = [
        (h1 - h2) * inv_mod((s1 - s2) % n, n) % n,
        (h1 - h2) * inv_mod((s1 + s2) % n, n) % n,
        (h1 - h2) * inv_mod((-s1 - s2) % n, n) % n,
        (h1 - h2) * inv_mod((-s1 + s2) % n, n) % n,
    ]

    for rk in rk_candidates:
        k = inv_mod(r1, n) * ((s1 * rk) % n - h1) % n
        if k * G == K:
            return k
            print("Priv key: k = " + str(k))
        else:
            print("not found")


if __name__ == "__main__":
    G: Point = secp256k1.generator
##    ks = (100,1000,10000,100000)
##    sk = SigningKey.from_number(1111)
##    pk = sk.get_verifying_key()
##    me = b'111'
##    sig = sk.sign(me)
##    flag = pk.verify(sig,me)
##
##    Ks = [k*G for k in ks]
##    time_spent = []
##    for K in Ks:
##        ts = crack_by_brute_force(G,K)
##        time_spent.append(ts)
##    time_spent = [0.071,1.172,16.45,208.364]
##    import matplotlib.pyplot as plt
##    plt.rcParams['font.sans-serif']=['SimHei']
##    plt.rcParams['axes.unicode_minus']=False
##    plt.plot(ks,time_spent,'r-')
##    plt.xlabel(u'计算私钥k')
##    plt.ylabel(u'计算时间/s')
##    plt.show()
##
