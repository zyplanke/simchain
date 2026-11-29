"""Merkle 树实现。"""

from typing import List, Optional, Tuple

from .ecc import sha256d


# Merkle 树的节点：保存哈希值以及与父节点、兄弟节点、子节点之间的引用
class Node(object):
    def __init__(self, data: str, prehashed: bool = False) -> None:
        # prehashed 为 True 时表示 data 已经是哈希值，直接用；否则先做双 SHA256
        if prehashed:
            self.val: str = data
        else:
            self.val = sha256d(data)

        self.left_child: Optional["Node"] = None
        self.right_child: Optional["Node"] = None
        self.parent: Optional["Node"] = None
        self.bro: Optional["Node"] = None
        self.side: Optional[str] = None

    def __repr__(self) -> str:
        return "MerkleTreeNode('{0}')".format(self.val)


class MerkleTree(object):
    def __init__(self, leaves: Optional[List[str]] = None) -> None:
        # leaves 传入的是已经计算好的哈希值，因此以 prehashed=True 建节点
        if leaves is None:
            leaves = []
        self.leaves: List[Node] = [Node(leaf, True) for leaf in leaves]
        self.root: Optional[Node] = None

    def add_node(self, leaf: str) -> None:
        self.leaves.append(Node(leaf))

    def clear(self) -> None:
        # 只重置树的链接关系，保留叶子节点
        self.root = None
        for leaf in self.leaves:
            leaf.parent, leaf.bro, leaf.side = (None,) * 3

    def get_root(self) -> Optional[str]:
        if not self.leaves:
            return None

        # 逐层归并，直到只剩唯一的根节点
        level: List[Node] = self.leaves[::]
        while len(level) != 1:
            level = self._build_new_level(level)
        self.root = level[0]
        return self.root.val

    def _build_new_level(self, leaves: List[Node]) -> List[Node]:
        # 相邻两个节点拼哈希生成父节点；奇数个时最后一个节点直接进入下一层
        new: List[Node]
        odd: Optional[Node]
        new, odd = [], None
        if len(leaves) % 2 == 1:
            odd = leaves.pop(-1)
        for i in range(0, len(leaves), 2):
            newnode: Node = Node(leaves[i].val + leaves[i + 1].val)
            newnode.left_child, newnode.right_child = leaves[i], leaves[i + 1]
            (
                leaves[i].side,
                leaves[i + 1].side,
            ) = "LEFT", "RIGHT"
            leaves[i].parent, leaves[i + 1].parent = newnode, newnode
            leaves[i].bro, leaves[i + 1].bro = leaves[i + 1], leaves[i]
            new.append(newnode)
        if odd:
            new.append(odd)
        return new

    def get_path(self, index: int) -> List[Tuple[str, str]]:
        # 返回从指定叶子到根的路径：每项为 (哈希值, 该节点相对父节点的方向)
        path: List[Tuple[str, str]] = []
        this: Node = self.leaves[index]
        path.append((this.val, "SELF"))
        while this.parent:
            path.append((this.bro.val, this.bro.side))
            this = this.parent
        path.append((this.val, "ROOT"))
        return path
