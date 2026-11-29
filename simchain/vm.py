"""简易脚本虚拟机。"""

from typing import Any, Callable, Dict, List

from .ecc import VerifyingKey, convert_pubkey_to_addr, sha256d
from .logger import logger


# 简单的栈结构：push 直接复用 list.append，peek 读取栈顶
class Stack(list):
    push: Callable[[Any], None] = list.append

    def peek(self) -> Any:
        return self[-1]


class LittleMachine(object):
    # 简易脚本虚拟机：按顺序执行脚本中的操作码，所有中间值存放在栈上

    stack: Stack
    _map: Dict[str, Callable[[], None]]
    result: bool
    pointer: int
    message: bytes
    script: List[Any]

    def __init__(self) -> None:
        self.stack = Stack()
        # 操作码到具体处理函数的映射表
        self._map = {
            "OP_ADD": self.add,
            "OP_MINUS": self.minus,
            "OP_MUL": self.mul,
            "OP_EQ": self.equal_check,
            "OP_EQUAL": self.equal,
            "OP_CHECKSIG": self.check_sig,
            "OP_ADDR": self.calc_addr,
            "OP_DUP": self.dup,
            "OP_NDUP": self.ndup,
            "OP_CHECKMULSIG": self.check_mulsig,
            "OP_MULHASH": self.calc_mulhash,
        }

    def set_script(self, script: List[Any], message: bytes = b"") -> None:
        # 重置虚拟机状态并载入待执行的脚本
        self.clear()
        self.result = True
        self.pointer = 0
        self.message = message
        self.script = script

    def clear(self) -> None:
        self.stack.clear()

    def peek(self) -> Any:
        return self.stack.peek()

    def pop(self) -> Any:
        return self.stack.pop()

    def push(self, value: Any) -> None:
        self.stack.push(value)

    def evaluate(self, op: Any) -> None:
        # 操作码已注册则调用对应函数；否则把该值原样压栈作为数据
        if op in self._map:
            self._map[op]()

        elif (
            isinstance(op, str)
            or isinstance(op, bytes)
            or isinstance(op, int)
            or isinstance(op, bool)
        ):
            self.push(op)
        else:
            logger.info("Unknown opcode: {0}".format(op))

    def add(self) -> None:
        self.push(self.pop() + self.pop())

    def minus(self) -> None:
        # 注意出栈顺序：先弹出的是减数
        last: Any = self.pop()
        self.push(self.pop() - last)

    def mul(self) -> None:
        self.push(self.pop() * self.pop())

    def dup(self) -> None:
        self.push(self.peek())

    def ndup(self) -> None:
        # 弹出 n，把当前栈顶的 n 个元素复制一份，最后再把 n 压回栈
        n: int = self.pop()
        for val in self.stack[-n:]:
            self.push(val)
        self.push(n)

    def equal_check(self) -> None:
        # 弹出两个值比较，不相等则把虚拟机整体结果置为 False
        flag: bool = self.pop() == self.pop()
        if not flag:
            self.result = False

    def equal(self) -> None:
        # 弹出两个值比较，并把布尔结果压栈
        self.push(self.pop() == self.pop())

    def calc_mulhash(self) -> None:
        # 弹出 n 和各公钥，按原始顺序拼接后计算双 SHA256
        n: int = self.pop()
        pk_strs: List[bytes] = [self.pop() for _ in range(n)]
        s: bytes = b""
        for val in pk_strs[::-1]:
            s += val
        self.push(sha256d(s))

    def check_sig(self) -> None:
        # 栈顶依次弹出公钥和签名，用公钥验证签名是否针对当前 message
        pk_str: bytes = self.pop()
        sig: bytes = self.pop()
        verifying_key: VerifyingKey = VerifyingKey.from_bytes(pk_str)

        try:
            flag: bool = verifying_key.verify(sig, self.message)
        except Exception:
            flag = False
        self.push(flag)

    def check_mulsig(self) -> None:
        # 多签验证：弹出参与人数 n、公钥列表、签名数量 m 和签名列表
        n: int = self.pop()
        pk_strs: List[bytes] = [self.pop() for _ in range(n)]
        m: int = self.pop()
        sigs: List[bytes] = [self.pop() for _ in range(m)]
        pk_strs = pk_strs[-m:]
        # 没有任何签名时按验证失败处理，避免 flag 未定义
        flag: bool = False
        for i in range(m):
            verifying_key: VerifyingKey = VerifyingKey.from_bytes(pk_strs[i])
            try:
                flag: bool = verifying_key.verify(sigs[i], self.message)
            except Exception:
                flag = False
            if not flag:
                flag = False
                break
        self.push(flag)

    def calc_addr(self) -> None:
        # 由公钥推导地址并压栈，对应锁定脚本中的 OP_ADDR
        pk_str: bytes = self.pop()
        self.push(convert_pubkey_to_addr(pk_str))

    def run(self) -> Any:
        # 从脚本开头逐条执行；中途校验失败直接返回 False，否则返回栈顶值
        while self.pointer < len(self.script):
            op: Any = self.script[self.pointer]
            self.pointer += 1
            self.evaluate(op)

        if not self.result:
            return False
        else:
            return self.peek()


if __name__ == "__main__":
    from ecc import SigningKey, convert_pubkey_to_addr

    ##    k = 12356
    ##    k1 = 23464
    ##    sk = SigningKey.from_number(k)
    ##    pk = sk.get_verifying_key()
    ##
    ##    sk1 = SigningKey.from_number(k1)
    ##    pk1 = sk1.get_verifying_key()
    ##    addr = convert_pubkey_to_addr(pk.to_bytes())
    ##    addr1 = convert_pubkey_to_addr(pk1.to_bytes())
    ##
    ##    m1 = b'hello'
    ##    m2 = b'go away'
    ##    sig = sk.sign(m1)
    ##    sig1 = sk1.sign(m2)
    ##    vin = Vin(None,sig1,pk1.to_bytes())
    ##    vout = Vout(addr,10)
    ##
    ##    sig_script = [vin.sig_script[:64],vin.sig_script[64:]]
    ##    pubkey_script = vout.pubkey_script.split(' ')

    kA: int = 3453543
    kB: int = 2349334
    skA: SigningKey = SigningKey.from_number(kA)
    skB: SigningKey = SigningKey.from_number(kB)
    pkA: VerifyingKey = skA.get_verifying_key()
    pkB: VerifyingKey = skB.get_verifying_key()
    message: bytes = b"I love blockchain"

    sigA: bytes = skA.sign(message)
    sigB: bytes = skB.sign(message)
    Hash: str = sha256d(pkA.to_bytes() + pkB.to_bytes())
    sig_script: List[Any] = [sigA, sigB, 2, pkA.to_bytes(), pkB.to_bytes(), 2]
    pubkey_script: List[Any] = ["OP_NDUP", "OP_MULHASH", Hash, "OP_EQ", 2, "OP_CHECKMULSIG"]
    script: List[Any] = sig_script + pubkey_script
    machine: LittleMachine = LittleMachine()
    machine.set_script(script, message)
    print(machine.run())

##    script = [a,1,2,'OP_DUP','OP_ADD','OP_EQ']
##    machine = LittleMachine()
##    machine.set_script(script)
##    print(machine.run())
