"""Base58 encoding

Implementations of Base58 and Base58Check endcodings that are compatible
with the bitcoin network.
"""

# This module is based upon base58 snippets found scattered over many bitcoin
# tools written in python. From what I gather the original source is from a
# forum post by Gavin Andresen, so direct your praise to him.
# This module adds shiny packaging and support for python3.

from hashlib import sha256
from typing import Any, Callable, List, Union

__version__: str = "0.2.5"

# 58 character alphabet used
# Base58 字母表：去掉了容易混淆的 0、O、I、l 四个字符
alphabet: bytes = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


# Python 3 下的输入/输出适配
def iseq(s: Any) -> Any:
    return s


bseq: Callable[[Any], bytes] = bytes


def buffer(s: Any) -> Any:
    return s.buffer


def scrub_input(v: Union[str, bytes]) -> bytes:
    # 将 str 按 ASCII 编码为 bytes，并校验输入必须是字节串
    if isinstance(v, str) and not isinstance(v, bytes):
        v = v.encode("ascii")

    if not isinstance(v, bytes):
        raise TypeError("a bytes-like object is required (also str), not '%s'" % type(v).__name__)

    return v


def b58encode_int(i: int, default_one: bool = True) -> bytes:
    """Encode an integer using Base58"""
    # 整数 0 在默认情况下编码为字母表的第一个字符 '1'
    if not i and default_one:
        return alphabet[0:1]
    string: bytes = b""
    while i:
        i, idx = divmod(i, 58)
        string = alphabet[idx : idx + 1] + string
    return string


def b58encode(v: Union[str, bytes]) -> bytes:
    """Encode a string using Base58"""

    v = scrub_input(v)

    # 先记下前导零字节的个数，这些零在编码后要还原为前导 '1'
    nPad: int = len(v)
    v = v.lstrip(b"\0")
    nPad -= len(v)

    # 把字节串按大端序解释为一个大整数
    p: int
    acc: int
    p, acc = 1, 0
    for c in iseq(reversed(v)):
        acc += p * c
        p = p << 8

    result: bytes = b58encode_int(acc, default_one=False)

    return alphabet[0:1] * nPad + result


def b58decode_int(v: Union[str, bytes]) -> int:
    """Decode a Base58 encoded string as an integer"""

    v = scrub_input(v)

    # 逐字符查表，按 58 进制累加得到十进制整数
    decimal: int = 0
    for char in v:
        decimal = decimal * 58 + alphabet.index(char)
    return decimal


def b58decode(v: Union[str, bytes]) -> bytes:
    """Decode a Base58 encoded string"""

    v = scrub_input(v)

    # 统计前导 '1' 的个数，它们对应解码后的前导零字节
    origlen: int = len(v)
    v = v.lstrip(alphabet[0:1])
    newlen: int = len(v)

    acc: int = b58decode_int(v)

    # 反复对 256 取余，得到小端序的字节值
    result: List[int] = []
    while acc > 0:
        acc, mod = divmod(acc, 256)
        result.append(mod)

    return b"\0" * (origlen - newlen) + bseq(reversed(result))


def b58encode_check(v: bytes) -> bytes:
    """Encode a string using Base58 with a 4 character checksum"""

    # 校验和为内容做两次 SHA256 后的前 4 个字节
    digest: bytes = sha256(sha256(v).digest()).digest()
    return b58encode(v + digest[:4])


def b58decode_check(v: Union[str, bytes]) -> bytes:
    """Decode and verify the checksum of a Base58 encoded string"""

    result: bytes = b58decode(v)
    result, check = result[:-4], result[-4:]
    digest: bytes = sha256(sha256(result).digest()).digest()

    if check != digest[:4]:
        raise ValueError("Invalid checksum")

    return result


def main() -> None:
    """Base58 encode or decode FILE, or standard input, to standard output."""

    import argparse
    import sys

    # 以二进制方式写入标准输出
    stdout: Any = buffer(sys.stdout)

    parser: argparse.ArgumentParser = argparse.ArgumentParser(description=main.__doc__)
    parser.add_argument("file", metavar="FILE", nargs="?", type=argparse.FileType("r"), default="-")
    parser.add_argument("-d", "--decode", action="store_true", help="decode data")
    parser.add_argument(
        "-c", "--check", action="store_true", help="append a checksum before encoding"
    )

    args: argparse.Namespace = parser.parse_args()
    # 根据 --decode 与 --check 的组合选择对应的编解码函数
    fun: Callable[[Any], bytes] = {
        (False, False): b58encode,
        (False, True): b58encode_check,
        (True, False): b58decode,
        (True, True): b58decode_check,
    }[(args.decode, args.check)]

    data: bytes = buffer(args.file).read()

    try:
        result: bytes = fun(data)
    except Exception as e:
        sys.exit(e)

    if not isinstance(result, bytes):
        result = result.encode("ascii")

    stdout.write(result)


if __name__ == "__main__":
    main()
