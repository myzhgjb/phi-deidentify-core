"""phi-deidentify-core - 医疗文档去标识化核心实现（Python 标准库版）。

借鉴 JuneYaooo/phi-pii-medical-deidentify 的思想：检测医疗文本中的 PHI，
用可配置策略脱敏，保证实体替换一致，并输出可审计的报告。
"""

__version__ = "0.1.0"
