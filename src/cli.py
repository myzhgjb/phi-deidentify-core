"""CLI 演示入口：门诊病历 → 检测 → 多种策略脱敏 → 报告 → 残留扫描。

用法：python -m src.cli demo
"""

from __future__ import annotations

import sys
from pathlib import Path

from .deidentify import Deidentifier
from .key import ReidentificationKey
from .pii import PIIDetector, validate_id_card

KEY_PATH = Path(__file__).resolve().parent.parent / "logs" / "reid_key.json"

NOTE = """门诊病历记录
姓名: 张三
性别: 男    年龄: 45岁
身份证号: 11010519491231002X
联系电话: 13812345678
住址: 北京市朝阳区建国路88号
病历号: MZ2024050012
就诊日期: 2024-05-20
主诉: 患者张三近一周咳嗽伴低热，既往体健。
"""


def _line(n: int = 60) -> None:
    print("=" * n)


def demo() -> None:
    _line()
    print("phi-deidentify-core 医疗文档去标识化演示")
    _line()

    deid = Deidentifier()

    # 1) 原始病历
    print("\n[1] 原始门诊病历（含多种 PHI）")
    print(NOTE)

    # 2) 检测
    print("[2] PHI 检测（正则 + 上下文 + 校验位）")
    entities = PIIDetector().detect(NOTE)
    print(f"  共命中 {len(entities)} 处:")
    for e in entities:
        extra = ""
        if e.kind == "ID_CARD":
            extra = "  校验位=" + ("有效" if e.extra.get("checksum_valid") else "无效")
        print(f"  {e.context:<6} {e.kind:<8} {e.value}{extra}")
    print(f"  身份证校验函数自测: 11010519491231002X -> {validate_id_card('11010519491231002X')}")

    # 3) 完全掩码
    print("\n[3] 策略一：完全掩码")
    r_full, _ = deid.deidentify(NOTE, strategy="full")
    print(r_full.masked)

    # 4) 部分保留
    print("[4] 策略二：部分保留")
    r_partial, _ = deid.deidentify(NOTE, strategy="partial")
    for line in r_partial.masked.splitlines():
        if any(k in line for k in ("姓名", "联系电话", "身份证", "病历号")):
            print("  " + line.strip())

    # 5) 假名化 + 一致性
    print("\n[5] 策略三：一致假名化（同一姓名出现两次）")
    r_pseudo, mapping = deid.deidentify(NOTE, strategy="pseudonym")
    print("  映射表:")
    for k, v in mapping.items():
        print(f"    {k} -> {v}")
    print(f"  一致性问题: {r_pseudo.issues}")
    for line in r_pseudo.masked.splitlines():
        if "NAME_001" in line:
            print("  " + line.strip())

    # 6) 混合策略 + 完整报告 + 残留扫描
    print("\n[6] 策略四：混合策略 + 审计报告")
    mixed = {
        "NAME": "pseudonym", "ID_CARD": "full", "PHONE": "partial",
        "ADDRESS": "generalize", "MRN": "partial", "DATE": "generalize", "AGE": "generalize",
    }
    r_mixed, _ = deid.deidentify(NOTE, strategy="pseudonym", per_kind=mixed)
    print(r_mixed.render())

    # 7) 可逆映射（可选）
    print("\n[7] 可逆重识别密钥（可选，本地加密保存）")
    key = ReidentificationKey("demo-passphrase", KEY_PATH)
    key.save(mapping)
    loaded = key.load()
    sample = "患者 [[NAME_001]]，电话 [[PHONE_001]]"
    restored = key.reidentify(sample, loaded)
    print(f"  密钥文件: {KEY_PATH}（logs/ 已被 .gitignore 忽略）")
    print(f"  还原示例: {sample}  ->  {restored}")
    print(f"  往返一致: {loaded == mapping}")
    try:
        ReidentificationKey("wrong-pass", KEY_PATH).load()
    except ValueError as exc:
        print(f"  错误密码被拒绝: {exc}")

    print("\n演示完成。")


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "demo"
    if cmd == "demo":
        demo()
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
