"""phi-deidentify-core 单元测试：校验位、实体识别、脱敏策略、一致性、报告、可逆映射。

运行：python -m unittest discover -s tests -v
"""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.cli import NOTE  # noqa: E402
from src.consistency import ConsistencyChecker  # noqa: E402
from src.deidentify import Deidentifier  # noqa: E402
from src.key import ReidentificationKey  # noqa: E402
from src.masking import MaskingStrategy  # noqa: E402
from src.pii import Entity, PIIDetector, validate_id_card  # noqa: E402
from src.report import DeidentifyReport  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


class TestIDChecksum(unittest.TestCase):
    def test_valid_checksum(self):
        # 经典有效测试身份证：校验位为 X
        self.assertTrue(validate_id_card("11010519491231002X"))
        self.assertFalse(validate_id_card("11010519491231002x1"))  # 长度错误
        self.assertFalse(validate_id_card("110105194912310021"))  # 末位被改

    def test_invalid_checksum_flagged(self):
        text = "身份证号: 110105194912310021"
        hit = PIIDetector().detect(text)[0]
        self.assertEqual(hit.kind, "ID_CARD")
        self.assertFalse(hit.extra["checksum_valid"])


class TestDetection(unittest.TestCase):
    def test_detect_all_kinds(self):
        kinds = {e.kind for e in PIIDetector().detect(NOTE)}
        self.assertEqual(
            kinds,
            {"NAME", "AGE", "ID_CARD", "PHONE", "ADDRESS", "MRN", "DATE"},
        )

    def test_detect_name_twice(self):
        names = [e for e in PIIDetector().detect(NOTE) if e.kind == "NAME"]
        self.assertEqual(len(names), 2)
        self.assertTrue(all(e.value == "张三" for e in names))


class TestMasking(unittest.TestCase):
    def test_partial_mask(self):
        ms = MaskingStrategy("partial")
        phone = ms.mask(Entity("PHONE", "13812345678", 0, 11))
        ident = ms.mask(Entity("ID_CARD", "11010519491231002X", 0, 18))
        self.assertEqual(phone, "138****5678")
        self.assertEqual(ident, "110105********002X")

    def test_full_mask(self):
        ms = MaskingStrategy("full")
        self.assertEqual(ms.mask(Entity("NAME", "张三", 0, 2)), "**")
        self.assertEqual(len(ms.mask(Entity("PHONE", "13812345678", 0, 11))), 11)

    def test_generalize(self):
        ms = MaskingStrategy("generalize")
        self.assertEqual(ms.mask(Entity("AGE", "45岁", 0, 3)), "40-49岁")
        self.assertEqual(ms.mask(Entity("ADDRESS", "北京市朝阳区建国路88号", 0, 13)), "北京市")
        self.assertEqual(ms.mask(Entity("DATE", "2024-05-20", 0, 10)), "2024年代")

    def test_invalid_strategy(self):
        with self.assertRaises(ValueError):
            MaskingStrategy("unknown")


class TestConsistency(unittest.TestCase):
    def test_pseudonym_consistency(self):
        ms = MaskingStrategy("pseudonym")
        e1 = Entity("NAME", "张三", 0, 2)
        e2 = Entity("NAME", "张三", 20, 22)
        e3 = Entity("NAME", "李四", 40, 42)
        self.assertEqual(ms.mask(e1), ms.mask(e2))
        self.assertNotEqual(ms.mask(e1), ms.mask(e3))
        self.assertTrue(ConsistencyChecker().verify_same_entity(e1, ms))
        self.assertIn("NAME_001", ms.mask(e1))

    def test_pseudonym_conflict_detected(self):
        ms = MaskingStrategy("pseudonym")
        ms.mapping = {"NAME:张三": "[[NAME_001]]", "NAME:李四": "[[NAME_001]]"}
        issues = ConsistencyChecker().check("原文", "脱敏文", [], ms)
        self.assertTrue(any("假名冲突" in i for i in issues))


class TestReport(unittest.TestCase):
    def test_residual_risk_scan(self):
        text = "姓名: 张三  联系电话: 13812345678"
        entities = PIIDetector().detect(text)
        report = DeidentifyReport(
            original=text,
            masked="姓名: [[NAME_001]]  联系电话: 13812345678",
            entities=entities,
            strategy_name="pseudonym",
        )
        risks = report.residual_risk_scan()
        self.assertEqual(len(risks), 1)
        self.assertEqual(risks[0]["kind"], "PHONE")
        self.assertIn("残留风险", report.render())

    def test_end_to_end(self):
        report, mapping = Deidentifier().deidentify(NOTE, strategy="pseudonym")
        self.assertGreaterEqual(len(report.entities), 7)
        self.assertEqual(report.issues, [])
        self.assertEqual(report.residual_risk_scan(), [])
        self.assertIn("NAME:张三", mapping)
        self.assertIn("命中统计", report.render())
        self.assertIn("counts", report.to_dict())


class TestKey(unittest.TestCase):
    def test_encrypt_roundtrip(self):
        mapping = {"NAME:张三": "[[NAME_001]]", "PHONE:13812345678": "[[PHONE_001]]"}
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            path = Path(tmp) / "key.json"
            ReidentificationKey("correct-horse", path).save(mapping)
            self.assertTrue(path.exists())
            loaded = ReidentificationKey("correct-horse", path).load()
            self.assertEqual(loaded, mapping)
            self.assertEqual(
                ReidentificationKey("correct-horse", path).reidentify(
                    "患者 [[NAME_001]]", loaded
                ),
                "患者 张三",
            )
            with self.assertRaises(ValueError):
                ReidentificationKey("wrong-password", path).load()


if __name__ == "__main__":
    unittest.main()
