"""一致性校验：同一实体全文一致替换、避免假名冲突、残留 PHI 检测。"""

from __future__ import annotations

from .masking import MaskingStrategy
from .pii import Entity, PIIDetector


class ConsistencyChecker:
    """核验脱敏结果的一致性。"""

    def __init__(self, detector: PIIDetector | None = None):
        self.detector = detector or PIIDetector()

    def check(
        self,
        original: str,
        masked: str,
        entities: list[Entity],
        strategy: MaskingStrategy,
    ) -> list[str]:
        """返回问题列表；空列表表示脱敏一致且无残留。"""
        issues: list[str] = []

        # 1) 残留扫描：脱敏后文本中若仍出现原文 PHI 的完整值，视为残留
        original_values = {e.value for e in entities}
        for hit in self.detector.detect(masked):
            if hit.value in original_values:
                issues.append(f"残留 {hit.context}: {hit.value}")

        # 2) 假名唯一性：一个 token 不能分配给两个不同的原始实体
        seen: dict[str, str] = {}
        for key, token in strategy.mapping.items():
            if token in seen and seen[token] != key:
                issues.append(f"假名冲突: {token} 同时映射 {seen[token]} 与 {key}")
            seen[token] = key

        # 3) 每个实体都必须产生非空替换文本
        for ent in entities:
            if not strategy.mask(ent):
                issues.append(f"空替换: {ent.value}")

        return issues

    def verify_same_entity(self, entity: Entity, strategy: MaskingStrategy) -> bool:
        """同一实体重复脱敏应得到相同替换（假名一致性的直接验证）。"""
        return strategy.mask(entity) == strategy.mask(entity)

    def assert_consistent(
        self,
        original: str,
        masked: str,
        entities: list[Entity],
        strategy: MaskingStrategy,
    ) -> None:
        issues = self.check(original, masked, entities, strategy)
        if issues:
            raise AssertionError("脱敏一致性校验失败: " + "; ".join(issues))
