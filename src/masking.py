"""脱敏策略：完全掩码 / 部分保留 / 一致假名化 / 泛化。

MaskingStrategy 保存一份共享映射表，保证同一原始实体在全文范围内
只会被替换为同一个假名（ConsistencyChecker 会再次核验这一点）。
"""

from __future__ import annotations

import re

from .pii import Entity


class MaskingStrategy:
    """根据实体类型与配置策略生成替换文本。"""

    FULL = "full"
    PARTIAL = "partial"
    PSEUDONYM = "pseudonym"
    GENERALIZE = "generalize"
    VALID = {FULL, PARTIAL, PSEUDONYM, GENERALIZE}

    PREFIX = {
        "NAME": "NAME",
        "PHONE": "PHONE",
        "ID_CARD": "ID",
        "ADDRESS": "ADDR",
        "MRN": "MRN",
        "DATE": "DATE",
        "AGE": "AGE",
    }

    def __init__(
        self,
        strategy: str = "partial",
        per_kind: dict[str, str] | None = None,
        shared_map: dict[str, str] | None = None,
    ):
        if strategy not in self.VALID:
            raise ValueError(f"未知脱敏策略: {strategy}")
        if per_kind:
            bad = set(per_kind.values()) - self.VALID
            if bad:
                raise ValueError(f"未知脱敏策略: {bad}")
        self.strategy = strategy
        self.per_kind = per_kind or {}
        # 共享映射：key = "KIND:value"，value = 假名 token
        self.mapping: dict[str, str] = shared_map if shared_map is not None else {}

    def strategy_for(self, kind: str) -> str:
        """返回该实体类型实际采用的策略。"""
        return self.per_kind.get(kind, self.strategy)

    def mask(self, entity: Entity) -> str:
        """按策略生成替换文本。"""
        strategy = self.strategy_for(entity.kind)
        if strategy == self.FULL:
            return "*" * len(entity.value)
        if strategy == self.PARTIAL:
            return self._partial(entity)
        if strategy == self.PSEUDONYM:
            return self._pseudonym(entity)
        return self._generalize(entity)

    # ---- 假名化：同一实体稳定映射 -----------------------------------------
    def _pseudonym(self, entity: Entity) -> str:
        key = f"{entity.kind}:{entity.value}"
        if key in self.mapping:
            return self.mapping[key]
        prefix = self.PREFIX.get(entity.kind, "ENTITY")
        used = [v for k, v in self.mapping.items() if k.startswith(f"{entity.kind}:")]
        token = f"[[{prefix}_{len(used) + 1:03d}]]"
        self.mapping[key] = token
        return token

    # ---- 部分保留：保留可识别但不足以定位的信息 ----------------------------
    def _partial(self, entity: Entity) -> str:
        v = entity.value
        if entity.kind == "ID_CARD" and len(v) == 18:
            return v[:6] + "*" * 8 + v[-4:]
        if entity.kind == "PHONE" and len(v) == 11:
            return v[:3] + "****" + v[-4:]
        if entity.kind == "MRN":
            return "*" * max(0, len(v) - 4) + v[-4:]
        if entity.kind == "NAME":
            return v[0] + "*" * (len(v) - 1)
        if entity.kind in {"ADDRESS", "AGE", "DATE"}:
            return self._generalize(entity)
        return v[:1] + "*" * max(0, len(v) - 1)

    # ---- 泛化：具体值 → 粗粒度区间 / 类别 ----------------------------------
    def _generalize(self, entity: Entity) -> str:
        v = entity.value
        if entity.kind == "AGE":
            m = re.search(r"\d+", v)
            if m:
                n = int(m.group())
                return f"{n // 10 * 10}-{n // 10 * 10 + 9}岁"
            return "年龄段"
        if entity.kind == "DATE":
            m = re.search(r"((?:19|20)\d{2})", v)
            return f"{m.group(1)}年代" if m else "某年"
        if entity.kind == "ADDRESS":
            m = re.search(r"([\u4e00-\u9fa5]{2,10}?(?:省|市|自治区))", v)
            return m.group(1) if m else "某市"
        if entity.kind == "NAME":
            return "某"
        if entity.kind == "PHONE":
            return "某手机号"
        if entity.kind == "ID_CARD":
            return "某证件号"
        if entity.kind == "MRN":
            return "某病历号"
        return "[已泛化]"
