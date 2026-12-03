"""PHI 检测器：正则 + 上下文识别身份证 / 手机号 / 姓名 / 住址 / 病历号 / 日期 / 年龄。

借鉴 JuneYaooo/phi-pii-medical-deidentify 的思路：医疗文本里的敏感信息
既包括结构化标识（身份证、手机号），也包括需要上下文才能定位的字段
（姓名、住址、病历号）。本模块把「模式匹配 + 上下文关键词 + 校验位验证」
组合成统一的检测能力。

身份证校验依据 GB 11643-1999：17 位本体码按加权因子求和后 mod 11，
映射到校验码 '10X98765432'。校验失败仍会被识别，但标记为高风险。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class Entity:
    """一处被检测到的 PHI 实体。"""

    kind: str          # ID_CARD / PHONE / NAME / ADDRESS / MRN / DATE / AGE
    value: str         # 原始文本
    start: int         # 在原文中的起始下标
    end: int           # 结束下标（不含）
    context: str = ""  # 命中的上下文关键词
    extra: dict = field(default_factory=dict)

    @property
    def span(self) -> tuple[int, int]:
        return (self.start, self.end)


# 校验位算法常量
ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
ID_CHECK_CODES = "10X98765432"

# 正则 + 捕获组索引：group=1 表示只定位括号内内容，0 表示整体
PATTERNS: list[tuple[str, re.Pattern, int, str]] = [
    ("ID_CARD", re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)"), 0, "身份证号"),
    ("PHONE", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"), 0, "手机号"),
    ("MRN", re.compile(r"(?:病历号|住院号|门诊号|病案号)[:：]?\s*([A-Za-z0-9-]{6,20})"), 1, "病历号"),
    ("NAME", re.compile(r"(?:姓名|患者|病人)[:：]?\s*([\u4e00-\u9fa5]{2,4})"), 1, "姓名"),
    (
        "ADDRESS",
        re.compile(r"(?:住址|地址)[:：]?\s*([\u4e00-\u9fa5A-Za-z0-9省市区县路街号栋室单元-]{4,60})"),
        1,
        "住址",
    ),
    ("DATE", re.compile(r"(?<!\d)(?:19|20)\d{2}[-/年]\d{1,2}[-/月]\d{1,2}日?"), 0, "日期"),
    ("AGE", re.compile(r"(?<!\d)\d{1,3}\s*岁"), 0, "年龄"),
]

# 姓名模式容易误命中的常见字词，命中则丢弃
NAME_STOPWORDS = {"男性", "女性", "患者", "病人", "本人", "家属", "就诊"}

# 中文姓名启发式：单姓 + 常见句中副词容易让 {2,4} 贪婪匹配到"张三近一"，
# 这里用百家姓常用字 + 副词表把尾部裁掉，避免同一人 Mapping 到多个假名。
SINGLE_SURNAMES = set(
    "王李张刘陈杨黄赵吴周徐孙马朱胡郭何高林罗郑梁谢宋唐许韩冯邓曹彭曾"
    "肖田董袁潘于蒋蔡余杜叶程苏魏吕丁任沈姚卢姜崔钟谭陆汪范金石廖贾夏"
    "韦付方白邹孟熊秦邱江尹薛闫段雷侯龙史陶黎贺顾毛郝龚邵万钱严覃武戴"
    "莫孔向汤"
)
COMPOUND_SURNAMES = (
    "欧阳", "上官", "司马", "诸葛", "东方", "独孤", "南宫", "万俟", "闻人", "夏侯", "尉迟",
)
NAME_ADVERBS = set("近今昨因于的在有经来后前时曾将即已仍再又也")


def _normalize_name(value: str) -> str:
    """裁掉中文姓名尾部被贪婪匹配进来的句中副词。"""
    for comp in COMPOUND_SURNAMES:
        if value.startswith(comp):
            return value[: len(comp) + 2] if len(value) > len(comp) + 2 else value
    if len(value) >= 3 and value[0] in SINGLE_SURNAMES and value[2] in NAME_ADVERBS:
        return value[:2]
    return value


def validate_id_card(number: str) -> bool:
    """验证 18 位中国居民身份证校验位是否正确。"""
    if len(number) != 18 or not number[:17].isdigit():
        return False
    total = sum(int(ch) * weight for ch, weight in zip(number[:17], ID_WEIGHTS))
    expected = ID_CHECK_CODES[total % 11]
    return number[17].upper() == expected


class PIIDetector:
    """医疗文本 PHI 检测器。"""

    def __init__(self, kinds: set[str] | None = None):
        # kinds 为 None 表示检测全部类型
        self.kinds = kinds

    def detect(self, text: str) -> list[Entity]:
        """返回按位置排序、互不重叠的 PHI 实体列表。"""
        found: list[Entity] = []
        for kind, regex, group, label in PATTERNS:
            if self.kinds is not None and kind not in self.kinds:
                continue
            for m in regex.finditer(text):
                value = m.group(group).strip()
                if not value:
                    continue
                start, end = m.start(group), m.end(group)
                if kind == "NAME":
                    if value in NAME_STOPWORDS:
                        continue
                    # 裁剪贪婪匹配进来的副词，并同步收缩 span
                    norm = _normalize_name(value)
                    if norm != value:
                        end = start + len(norm)
                        value = norm
                extra: dict = {}
                if kind == "ID_CARD":
                    extra["checksum_valid"] = validate_id_card(value)
                found.append(
                    Entity(
                        kind=kind,
                        value=value,
                        start=start,
                        end=end,
                        context=label,
                        extra=extra,
                    )
                )

        # 按起点排序后，丢弃与已保留实体重叠的短实体（保留更长/更早的）
        found.sort(key=lambda e: (e.start, -(e.end - e.start)))
        kept: list[Entity] = []
        for ent in found:
            if any(ent.start < prev.end and prev.start < ent.end for prev in kept):
                continue
            kept.append(ent)
        return kept

    def detect_by_kind(self, text: str) -> dict[str, list[Entity]]:
        """按实体类型分组，便于报告统计。"""
        grouped: dict[str, list[Entity]] = {}
        for ent in self.detect(text):
            grouped.setdefault(ent.kind, []).append(ent)
        return grouped
