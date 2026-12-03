"""去标识化报告：命中统计、前后对比、残留风险扫描与文本渲染。"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from .pii import Entity, PIIDetector


@dataclass
class DeidentifyReport:
    """一次脱敏操作的完整审计报告。"""

    original: str
    masked: str
    entities: list[Entity]
    strategy_name: str
    issues: list[str] = field(default_factory=list)

    def counts_by_kind(self) -> dict[str, int]:
        """每类实体的命中数量。"""
        counts: dict[str, int] = {}
        for ent in self.entities:
            counts[ent.kind] = counts.get(ent.kind, 0) + 1
        return counts

    def comparisons(self) -> list[dict]:
        """脱敏前后逐实体对比明细。"""
        return [
            {
                "kind": ent.kind,
                "label": ent.context,
                "original": ent.value,
                "checksum_valid": ent.extra.get("checksum_valid"),
            }
            for ent in self.entities
        ]

    def residual_risk_scan(self, detector: PIIDetector | None = None) -> list[dict]:
        """重新扫描脱敏文本，返回仍可识别为原文 PHI 的残留项。

        通过与原文实体值精确比对，过滤掉泛化产生的「45-54岁」等新文本，
        避免把年龄段误报为残留。
        """
        detector = detector or PIIDetector()
        original_values = {ent.value for ent in self.entities}
        risks: list[dict] = []
        for hit in detector.detect(self.masked):
            if hit.value in original_values:
                risks.append({"kind": hit.kind, "label": hit.context, "value": hit.value})
        return risks

    def to_dict(self) -> dict:
        return {
            "strategy": self.strategy_name,
            "total_entities": len(self.entities),
            "counts": self.counts_by_kind(),
            "comparisons": self.comparisons(),
            "issues": self.issues,
            "residual_risks": self.residual_risk_scan(),
            "masked_text": self.masked,
        }

    def render(self) -> str:
        """渲染成便于打印的文本报告。"""
        lines = [
            "=" * 60,
            "医疗文档去标识化报告",
            "=" * 60,
            f"策略: {self.strategy_name}    命中实体: {len(self.entities)} 处",
            "-" * 60,
            "命中统计:",
        ]
        for kind, count in sorted(self.counts_by_kind().items()):
            lines.append(f"  {kind:<10} {count} 处")
        lines.append("-" * 60)
        lines.append("前后对比:")
        for ent in self.entities:
            mark = ""
            if ent.kind == "ID_CARD":
                mark = "（校验位有效）" if ent.extra.get("checksum_valid") else "（校验位无效，高风险）"
            lines.append(f"  [{ent.context}] {ent.value}{mark}")
        lines.append("-" * 60)
        lines.append("脱敏后文本:")
        lines.append("  " + self.masked.replace("\n", "\n  "))
        lines.append("-" * 60)
        risks = self.residual_risk_scan()
        lines.append(f"残留风险扫描: {'发现 ' + str(len(risks)) + ' 处' if risks else '未发现'}")
        for r in risks:
            lines.append(f"  ! [{r['label']}] {r['value']}")
        lines.append(f"一致性问题: {len(self.issues)} 处")
        for issue in self.issues:
            lines.append(f"  ! {issue}")
        return "\n".join(lines)

    def json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2)
