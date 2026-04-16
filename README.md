# PHI-Export-Sentry

数据脱敏出口巡查与 PHI 泄露预警系统

## 功能描述

在医院数据出口（数据库导出、文件共享、邮件附件）部署轻量 NLP 巡查层，检测文件名、路径、SQL 日志中疑似 PHI（受保护健康信息）的模式，输出 CLI 告警报告和 Web 可视化看板，支持信息科和安保处日常巡检。

## 功能特性

1. **多数据源适配**：支持数据库导出日志（CSV/JSON）、文件共享访问日志（SMB/NFS）、邮件附件外发日志的自动解析
2. **智能 PHI 检测**：
   - 正则引擎：身份证号（15/18位）、手机号、病案号、住院号、门诊号、电子健康卡号
   - 文件名分析器：检测【姓名_日期.xlsx】【病案号_报告.pdf】等 PHI 泄露高危文件名格式
   - 关键词检测：路径中的患者、诊断、病历、检验报告等 PHI 指示词
3. **血缘追踪**：记录【源系统 → 导出操作 → 目标路径】链条，识别 PHI 是否通过安全路径流出
4. **分级告警**：HIGH（立即核查）/ MEDIUM（24小时复核）/ LOW（定期巡查）三级告警体系
5. **频率异常检测**：同一操作者 N 分钟内多次导出触发批量泄露告警
6. **多格式报告**：CLI 彩色输出、HTML 报表、Excel 巡查报告（支持人工补充处置结果）
7. **Web 可视化看板**：告警分布饼图、PHI 泄露时间线、Top 风险文件清单、科室/操作者热力图

## 技术架构

```
┌─────────────────────────────────────────────────────────────────────┐
│                         PHI-Export-Sentry                          │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐         │
│  │  数据库导出   │    │  文件共享日志 │    │  邮件附件日志 │         │
│  │  CSV/JSON    │    │   SMB/NFS    │    │   SMTP       │         │
│  └──────┬───────┘    └──────┬───────┘    └──────┬───────┘         │
│         │                   │                   │                  │
│         ▼                   ▼                   ▼                  │
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │                      数据适配器层                            │   │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐         │   │
│  │  │DBExportAdapter│ │FileShareAdapter│ │EmailAdapter│        │   │
│  │  └─────────────┘  └─────────────┘  └─────────────┘         │   │
│  └─────────────────────────────────────────────────────────────┘   │
│                              │                                      │
│                              ▼                                      │
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │                      检测引擎层                              │   │
│  │  ┌───────────────┐ ┌─────────────────┐ ┌───────────────┐   │   │
│  │  │RegexDetector  │ │FilenameAnalyzer │ │KeywordDetector│   │   │
│  │  │  正则PHI检测   │ │  文件名上下文分析 │ │  关键词PHI检测 │   │   │
│  │  └───────────────┘ └─────────────────┘ └───────────────┘   │   │
│  │                              │                              │   │
│  │                    ┌─────────┴─────────┐                    │   │
│  │                    │  DetectionEngine   │                    │   │
│  │                    │     引擎整合器      │                    │   │
│  │                    └───────────────────┘                    │   │
│  └─────────────────────────────────────────────────────────────┘   │
│                              │                                      │
│         ┌────────────────────┼────────────────────┐                │
│         ▼                    ▼                    ▼                │
│  ┌───────────────┐  ┌─────────────────┐  ┌───────────────┐        │
│  │ 血缘追踪引擎  │  │   告警规则引擎   │  │   报告生成器   │        │
│  │LineageTracker │  │  AlertRuleEngine │  │CLIReporter/   │        │
│  │  血缘缺失告警 │  │频率/severity规则│  │ExcelExporter  │        │
│  └───────────────┘  └─────────────────┘  └───────────────┘        │
│                                                                     │
│  ┌──────────────────────────┬──────────────────────────────────┐   │
│  │      CLI (TypeScript)    │         Web (Express + Chart.js)│   │
│  │  scan / config / serve  │    告警看板 / 趋势分析 / 热力图   │   │
│  └──────────────────────────┴──────────────────────────────────┘   │
│                                                                     │
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │                     FastAPI Web API                         │   │
│  │           /scan  /alerts  /stats  /report/export           │   │
│  └─────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────┘
```

**技术栈**：
- **Python**：核心检测引擎（正则匹配、关键词分析、文件血缘追踪）
- **TypeScript/Node.js**：CLI 命令行工具 + Web 可视化看板
- **FastAPI**：Web API 服务
- **Chart.js**：可视化图表
- **Rich**：CLI 彩色输出
- **OpenPyXL**：Excel 报告生成

## 快速开始

### 环境要求

- Python 3.10+
- Node.js 18+
- npm 8+

### 安装依赖

```bash
# 克隆项目
git clone <repo-url>
cd phi-export-sentry

# Python 依赖
pip install -r requirements.txt

# Node.js 依赖
npm install

# TypeScript 编译
npm run build
```

### 使用 CLI

```bash
# 扫描日志目录，输出 HTML 报告
phi-export-sentry scan ./data/mock --format html --output report.html

# 仅显示高危告警
phi-export-sentry scan ./data/mock --severity-filter HIGH

# 查看当前配置
phi-export-sentry config show

# 验证配置文件格式
phi-export-sentry config-validate

# 启动 Web 服务
phi-export-sentry serve --port 8080
```

### 使用 Web 服务

访问 http://localhost:8080 查看可视化看板。

上传日志文件进行扫描：

```bash
# 通过 API 上传扫描
curl -X POST -F "file=@data/mock/db_export_log.csv" http://localhost:8080/scan
```

### Python 模块方式使用

```python
from phi_export_sentry.detection_engine import DetectionEngine
from phi_export_sentry.data_adapters import DBExportAdapter

# 初始化引擎
engine = DetectionEngine()

# 扫描数据库导出日志
adapter = DBExportAdapter()
entries = adapter.parse_csv("data/mock/db_export_log.csv")

for entry in entries:
    report = engine.scan_export_log(entry)
    if report.threats:
        print(f"发现 PHI 泄露: {report}")
```

## 配置说明

### phi_patterns.yaml - PHI 检测模式

| 字段 | 类型 | 说明 |
|------|------|------|
| `id_card` | 正则 | 15位或18位身份证号，`\b\d{15}|\b\d{18}\b` |
| `mobile` | 正则 | 中国大陆手机号，`\b1[3-9]\d{9}\b` |
| `medical_record_no` | 正则 | 病案号，支持 MR/BR/ZY/M/Z/Y 前缀 |
| `hospitalization_no` | 正则 | 住院号，前缀 ZY/BN/IN |
| `outpatient_no` | 正则 | 门诊号，前缀 MZ/OP/CL |
| `health_card_no` | 正则 | 电子健康卡号，前缀 EHC |
| `chinese_name` | 正则 | 2-4位中文姓名，`requires_context: true` 需上下文验证 |
| `date_name_combination` | 正则 | 日期+姓名组合，如 `2024-01-15张三` |
| `path_keywords` | 列表 | 路径 PHI 指示词：患者、病历、诊断、出院小结等 |
| `filename_phi_patterns` | 列表 | PHI 泄露高危文件名模板 |
| `sql_phi_keywords` | 对象 | SQL 中的 PHI 指示：列名和 WHERE 条件关键词 |
| `email` | 正则 | 邮箱地址 |
| `address` | 正则 | 详细地址（含省市区） |
| `birth_date` | 正则 | 出生日期格式 |

### severity_levels.yaml - 严重级别

| 级别 | 数值 | 说明 | 默认处置 |
|------|------|------|----------|
| HIGH | 3 | 明确 PHI 泄露 | 立即核查并阻断 |
| MEDIUM | 2 | 疑似 PHI 泄露 | 24小时内复核 |
| LOW | 1 | 可能的 PHI 指示 | 定期巡查 |

**批量告警阈值**：
- 时间窗口：30 分钟
- 警告阈值：3 次导出
- 严重阈值：5 次导出

### safe_paths.yaml.example - 安全路径配置

```yaml
safe_paths:
  - "/data/warehouse/dm/export/"
  - "/reports/approved/"
  - "\\\\file-server\\approved$"
```

### alert_rules.yaml - 告警规则

支持规则类型：
- `SeverityRule`：单条 threat 超过阈值触发
- `FrequencyRule`：时间窗口内同类操作超过次数触发
- `LineageMissingRule`：导出的文件不在安全路径且无血缘记录触发

## 输出示例

### CLI 彩色输出

```
╔══════════════════════════════════════════════════════════════╗
║            PHI 泄露告警报告 - 数据脱敏出口巡查                ║
╠══════════════════════════════════════════════════════════════╣
║  总计: 15  |  🔴 高危: 3  |  🟡 中危: 7  |  🟢 低危: 5       ║
╠══════════════════════════════════════════════════════════════╣
║  🔴 [HIGH]  2024-01-15 10:23:45                             ║
║      数据源: 数据库导出 | 类型: 身份证号                      ║
║      文件: /exports/his_patient_110101199001011234.xlsx      ║
║      操作者: zhangsan | 建议: 立即核查并阻断                 ║
╠══════════════════════════════════════════════════════════════╣
║  🟡 [MEDIUM]  2024-01-15 09:15:30                           ║
║      数据源: 文件共享 | 类型: 路径PHI指示词                   ║
║      文件: \\\\nas\\department\\内科\\患者名册_2024.xlsx    ║
║      操作者: wangwu | 建议: 24小时内复核                     ║
╚══════════════════════════════════════════════════════════════╝
```

### HTML 报告

HTML 报告包含：
- 告警总览（饼图：HIGH/MEDIUM/LOW 分布）
- PHI 泄露时间线（折线图：按天统计）
- 告警详情表格（可排序/筛选）
- Top 风险文件清单
- 建议处置措施

### Excel 巡查报告

多 Sheet 结构：
1. **总览**：统计数据、各 severity 分布、趋势摘要
2. **告警详情**：完整告警列表，含时间、来源、类型、操作者
3. **PHI 泄露清单**：风险文件路径、泄露类型、severity、建议操作
4. **处置记录**（可人工补充）：处置人、处置时间、处置结果

---

## 支持作者

如果您觉得这个项目对您有帮助，欢迎打赏支持！
Wechat:gdgdmp
![Buy Me a Coffee](buymeacoffee.png)

**Buy me a coffee (crypto)**

| 币种 | 地址 |
|------|------|
| BTC | `bc1qc0f5tv577z7yt59tw8sqaq3tey98xehy32frzd` |
| ETH / USDT | `0x3b7b6c47491e4778157f0756102f134d05070704` |
| SOL | `6Xuk373zc6x6XWcAAuqvbWW92zabJdCmN3CSwpsVM6sd` |
