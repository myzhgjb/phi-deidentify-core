# phi-deidentify-core — 医疗文档去标识化（核心实现）

> 用 Python 标准库实现一套医疗文本 PHI 去标识化工具：检测 / 多策略脱敏 / 一致假名化 / 残留扫描 / 可选可逆密钥。零第三方依赖，开箱即跑。

本项目属于「GitHub 简历贡献系列 · 医疗领域」，借鉴真实开源项目 [JuneYaooo/phi-pii-medical-deidentify](https://github.com/JuneYaooo/phi-pii-medical-deidentify) 的思想：把医疗文本里的个人敏感信息（PHI）检测出来，按策略脱敏，并保证同一实体全文替换一致、结果可审计。这里抽取其核心工程内核做成一个能读懂、能运行、能测试的完整实现。

> ⚠️ 去标识化结果不能等同于匿名化，脱敏文本仍可能通过组合信息重识别；本项目仅用于工程教学与演示。

## 一、它解决什么问题

| 痛点 | 本项目的解法 |
| --- | --- |
| 身份证 / 手机号 / 姓名 / 住址 / 病历号 / 日期 / 年龄混在自由文本里 | `PIIDetector` 正则 + 上下文关键词 + 中文姓名启发式 |
| 身份证号可能填错 | 内置 GB 11643-1999 校验位验证，失败标为高风险 |
| 脱敏粒度要按场景调整 | `MaskingStrategy`：全掩码 / 部分保留 / 一致假名 / 泛化 |
| 同一个人被映射成多个假名 | 共享映射表 + `ConsistencyChecker` 一致性核验 |
| 脱敏后是否有残留、谁被脱了什么 | `DeidentifyReport` 命中统计 + 前后对比 + 残留风险扫描 |
| 某些场景需要可逆还原 | `ReidentificationKey` 本地加密保存映射表 |

## 二、核心架构

```
  门诊病历自由文本
        │
        ▼
  PIIDetector（正则 + 上下文 + 身份证校验位 + 姓名启发式）
        │  → list[Entity(kind, value, start, end, extra)]
        ▼
  MaskingStrategy（按 kind 选择策略）
   ├─ full        完全掩码      ********
   ├─ partial     部分保留      138****5678
   ├─ pseudonym   一致假名      [[NAME_001]]（共享映射表）
   └─ generalize  泛化          45岁→40-49岁，北京市朝阳区…→北京市
        │  → 从后往前替换，保证原文索引有效
        ▼
  ConsistencyChecker（残留扫描 + 假名冲突 + 空替换）
        │
        ▼
  DeidentifyReport（统计 / 前后对比 / 残留扫描 / 渲染）
        │
        └─(可选) ReidentificationKey → PBKDF2 + SHA256 流异或加密保存映射
```

关键设计：

- **实体定位精确**：`Entity` 记录原文起止下标，替换从后往前进行，避免索引漂移。
- **中文姓名歧义处理**：正则 `{2,4}` 容易把「患者张三近一周」贪婪匹配为「张三近一」，检测器用百家姓 + 副词表裁剪尾部并同步收缩 span。
- **假名一致**：同一 `(kind, value)` 只分配一个 token，校验器还会反向检查 token 是否被重复分配。
- **残留扫描排除误报**：重新扫描脱敏文本后，只把「命中值等于原文实体值」的算作残留，避免把泛化出的「40-49岁」误报。

## 三、目录结构

```
phi-deidentify/
├── src/
│   ├── __init__.py
│   ├── pii.py          # PIIDetector / Entity / 身份证校验位
│   ├── masking.py      # 四种脱敏策略与泛化规则
│   ├── consistency.py  # 一致性与残留校验
│   ├── report.py       # DeidentifyReport
│   ├── key.py          # ReidentificationKey 可逆密钥
│   ├── deidentify.py   # 门面：检测→脱敏→校验→报告
│   └── cli.py          # 命令行演示与样例病历
├── tests/
│   ├── test_phi.py          # 13 项单元测试
│   └── make_screenshots.py  # 截图生成脚本（需 Pillow）
├── screenshots/
│   ├── 01-cli-demo.png
│   └── 02-unit-tests.png
├── .gitignore
└── README.md
```

## 四、运行过程（本人实测，Windows + Python 3.13）

### 环境要求

仅需 Python 3.10+，无需 pip 安装任何包。生成截图时才需要 Pillow（可选）。

### 步骤 1：运行去标识化演示

```bash
cd phi-deidentify
python -m src.cli demo
```

实际输出见截图 `screenshots/01-cli-demo.png`：

![CLI 演示](screenshots/01-cli-demo.png)

演示依次完成七件事，以下为实测摘录：

1. 灌入含多种 PHI 的门诊病历（姓名、年龄、身份证、手机、住址、病历号、就诊日期，姓名出现两次）
2. 检测命中 8 处，身份证 `11010519491231002X` 校验位有效：

```
  姓名     NAME     张三
  身份证号   ID_CARD  11010519491231002X  校验位=有效
  联系电话   PHONE    13812345678
  住址     ADDRESS  北京市朝阳区建国路88号
  病历号    MRN      MZ2024050012
```

3. 完全掩码：`姓名: **`，`身份证号: ******************`
4. 部分保留：`138****5678`、`110105********002X`、`********0012`
5. 一致假名化：两处「张三」都替换为 `[[NAME_001]]`，一致性问题 0 处
6. 混合策略审计报告：

```
命中统计:
  ADDRESS    1 处        MRN        1 处
  AGE        1 处        NAME       2 处
  DATE       1 处        PHONE      1 处
  ID_CARD    1 处
脱敏后文本:
  姓名: [[NAME_002]]     年龄: 40-49岁
  住址: 北京市           就诊日期: 2024年代
残留风险扫描: 未发现
一致性问题: 0 处
```

7. 可逆密钥：映射表加密写入 `logs/reid_key.json`，密码正确可往返还原，错误密码被拒绝

### 步骤 2：运行单元测试

```bash
python -m unittest discover -s tests -v
```

实际输出见截图 `screenshots/02-unit-tests.png`：

![单元测试](screenshots/02-unit-tests.png)

13 项测试全部通过，覆盖：身份证有效/无效校验位、各类实体识别、姓名两次命中、部分掩码、完全掩码、泛化、假名一致性与冲突检测、残留扫描、报告渲染、端到端流程、可逆密钥往返与错误密码拒绝。

### 步骤 3：在代码中调用

```python
from src.deidentify import Deidentifier

deid = Deidentifier()
report, mapping = deid.deidentify(
    "姓名: 张三  联系电话: 13812345678",
    strategy="pseudonym",
)
print(report.render())       # 文本报告
print(report.to_dict())      # 结构化报告
print(report.residual_risk_scan())  # 残留风险
```

### 步骤 4：重新生成截图（可选）

```bash
pip install pillow
python tests/make_screenshots.py
```

脚本复用真实 CLI / unittest 输出渲染 PNG，字体 `C:/Windows/Fonts/msyh.ttc`，中文不会变成方块。

## 五、和原版的差距

这是教学向精简实现，刻意省略了：

- 原项目面向 Skill / AI 场景的完整规则集、多语言与大规模实体类型（如银行账号、医保号等）；
- 基于 NER 模型的实体识别（本项目用正则 + 上下文，对中国大陆常见格式覆盖较好，不是通用 NER）；
- 生产级加密（本项目用 PBKDF2 + SHA256 流异或教学级方案，非 AES，也未接入 KMS）。

保留的是核心思想——**多策略脱敏 + 一致替换 + 残留扫描 + 可选可逆**，代码约 600 行，适合作为医疗数据合规类项目的入口。

## 六、许可

MIT — 可自由使用、修改、商用。
