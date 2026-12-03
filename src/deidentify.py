"""去标识化门面：检测 → 脱敏 → 一致性校验 → 报告，一条龙完成。"""

from __future__ import annotations

from .consistency import ConsistencyChecker
from .masking import MaskingStrategy
from .pii import PIIDetector
from .report import DeidentifyReport


class Deidentifier:
    """组合各组件，提供统一的 deidentify() 入口。"""

    def __init__(self, detector: PIIDetector | None = None):
        self.detector = detector or PIIDetector()
        self.checker = ConsistencyChecker(self.detector)

    def deidentify(
        self,
        text: str,
        strategy: str = "partial",
        per_kind: dict[str, str] | None = None,
        shared_map: dict[str, str] | None = None,
    ) -> tuple[DeidentifyReport, dict[str, str]]:
        """返回（审计报告, 假名映射表）。

        替换从后往前进行，保证所有实体位置基于原文索引始终有效。
        """
        entities = self.detector.detect(text)
        masker = MaskingStrategy(strategy, per_kind, shared_map)

        masked = text
        for ent in sorted(entities, key=lambda e: e.start, reverse=True):
            replacement = masker.mask(ent)
            masked = masked[: ent.start] + replacement + masked[ent.end :]

        issues = self.checker.check(text, masked, entities, masker)
        label = strategy if not per_kind else f"mixed({per_kind})"
        return (
            DeidentifyReport(
                original=text,
                masked=masked,
                entities=entities,
                strategy_name=label,
                issues=issues,
            ),
            masker.mapping,
        )
