# PHI-Export-Sentry

Data Desensitization Export Inspector & PHI Leak Early Warning System

## Overview

Deploy a lightweight NLP inspection layer at hospital data export endpoints (database exports, file shares, email attachments) to detect PHI (Protected Health Information) patterns in filenames, paths, and SQL logs. Outputs CLI alert reports and a Web visualization dashboard, supporting information科 (IT) and security teams in daily inspections.

## Features

1. **Multi-Source Adapter**: Automatically parses database export logs (CSV/JSON), file share access logs (SMB/NFS), and email attachment outbound logs
2. **Intelligent PHI Detection**:
   - Regex Engine: ID card numbers (15/18-digit), mobile numbers, medical record numbers, hospitalization numbers, outpatient numbers, electronic health card numbers
   - Filename Analyzer: Detects high-risk PHI-leaking filename formats like 【Name_Date.xlsx】【MedicalRecordNo_Report.pdf】
   - Keyword Detection: PHI indicator words in paths such as patient, diagnosis, medical record, lab report
3. **Lineage Tracking**: Records the chain 【Source System → Export Operation → Target Path】, identifying whether PHI flows out through safe paths
4. **Tiered Alerts**: Three-level alert system — HIGH (immediate investigation) / MEDIUM (24-hour review) / LOW (scheduled inspection)
5. **Frequency Anomaly Detection**: Triggers batch leak alerts when the same operator performs multiple exports within N minutes
6. **Multi-Format Reports**: CLI color output, HTML reports, Excel inspection reports (supports manual supplement of handling results)
7. **Web Visualization Dashboard**: Alert distribution pie chart, PHI leak timeline, Top risk file list, department/operator heatmap

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                         PHI-Export-Sentry                          │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐         │
│  │  DB Export   │    │ File Share   │    │ Email Attach │         │
│  │  CSV/JSON    │    │   SMB/NFS    │    │    SMTP      │         │
│  └──────┬───────┘    └──────┬───────┘    └──────┬───────┘         │
│         │                   │                   │                  │
│         ▼                   ▼                   ▼                  │
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │                      Data Adapter Layer                      │   │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐         │   │
│  │  │DBExportAdapter│ │FileShareAdapter│ │EmailAdapter│        │   │
│  │  └─────────────┘  └─────────────┘  └─────────────┘         │   │
│  └─────────────────────────────────────────────────────────────┘   │
│                              │                                      │
│                              ▼                                      │
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │                       Detection Engine Layer                 │   │
│  │  ┌───────────────┐ ┌─────────────────┐ ┌───────────────┐   │   │
│  │  │RegexDetector  │ │FilenameAnalyzer │ │KeywordDetector│   │   │
│  │  │ Regex PHI Det │ │ Filename Context │ │ Keyword PHI   │   │   │
│  │  └───────────────┘ └─────────────────┘ └───────────────┘   │   │
│  │                              │                              │   │
│  │                    ┌─────────┴─────────┐                    │   │
│  │                    │  DetectionEngine   │                    │   │
│  │                    │    Engine Core     │                    │   │
│  │                    └───────────────────┘                    │   │
│  └─────────────────────────────────────────────────────────────┘   │
│                              │                                      │
│         ┌────────────────────┼────────────────────┐                │
│         ▼                    ▼                    ▼                │
│  ┌───────────────┐  ┌─────────────────┐  ┌───────────────┐        │
│  │Lineage Tracker│  │  Alert Rule     │  │ Report Gen    │        │
│  │Lineage Missing│  │Frequency/Sev   │  │CLIReporter/   │        │
│  │    Alerts     │  │     Rules      │  │ExcelExporter  │        │
│  └───────────────┘  └─────────────────┘  └───────────────┘        │
│                                                                     │
│  ┌──────────────────────────┬──────────────────────────────────┐   │
│  │      CLI (TypeScript)    │         Web (Express + Chart.js)│   │
│  │  scan / config / serve  │    Alert Dashboard / Trends / Heatmap│ │
│  └──────────────────────────┴──────────────────────────────────┘   │
│                                                                     │
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │                     FastAPI Web API                         │   │
│  │           /scan  /alerts  /stats  /report/export           │   │
│  └─────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────┘
```

**Tech Stack**:
- **Python**: Core detection engine (regex matching, keyword analysis, file lineage tracking)
- **TypeScript/Node.js**: CLI command-line tool + Web visualization dashboard
- **FastAPI**: Web API service
- **Chart.js**: Visualization charts
- **Rich**: CLI color output
- **OpenPyXL**: Excel report generation

## Quick Start

### Requirements

- Python 3.10+
- Node.js 18+
- npm 8+

### Installation

```bash
# Clone the project
git clone <repo-url>
cd phi-export-sentry

# Python dependencies
pip install -r requirements.txt

# Node.js dependencies
npm install

# TypeScript compilation
npm run build
```

### CLI Usage

```bash
# Scan log directory and output HTML report
phi-export-sentry scan ./data/mock --format html --output report.html

# Show only high-severity alerts
phi-export-sentry scan ./data/mock --severity-filter HIGH

# View current configuration
phi-export-sentry config show

# Validate configuration file format
phi-export-sentry config-validate

# Start Web service
phi-export-sentry serve --port 8080
```

### Web Service

Access http://localhost:8080 to view the visualization dashboard.

Upload log files for scanning:

```bash
# Upload and scan via API
curl -X POST -F "file=@data/mock/db_export_log.csv" http://localhost:8080/scan
```

### Python Module Usage

```python
from phi_export_sentry.detection_engine import DetectionEngine
from phi_export_sentry.data_adapters import DBExportAdapter

# Initialize engine
engine = DetectionEngine()

# Scan database export log
adapter = DBExportAdapter()
entries = adapter.parse_csv("data/mock/db_export_log.csv")

for entry in entries:
    report = engine.scan_export_log(entry)
    if report.threats:
        print(f"PHI leak found: {report}")
```

## Configuration

### phi_patterns.yaml - PHI Detection Patterns

| Field | Type | Description |
|------|------|-------------|
| `id_card` | Regex | 15 or 18-digit ID card number, `\b\d{15}|\b\d{18}\b` |
| `mobile` | Regex | Mainland China mobile number, `\b1[3-9]\d{9}\b` |
| `medical_record_no` | Regex | Medical record number, supports MR/BR/ZY/M/Z/Y prefixes |
| `hospitalization_no` | Regex | Hospitalization number, prefixes ZY/BN/IN |
| `outpatient_no` | Regex | Outpatient number, prefixes MZ/OP/CL |
| `health_card_no` | Regex | Electronic health card number, prefix EHC |
| `chinese_name` | Regex | 2-4 character Chinese name, `requires_context: true` requires context verification |
| `date_name_combination` | Regex | Date+name combination, e.g. `2024-01-15ZhangSan` |
| `path_keywords` | List | Path PHI indicator words: patient, medical record, diagnosis, discharge summary, etc. |
| `filename_phi_patterns` | List | High-risk PHI leaking filename templates |
| `sql_phi_keywords` | Object | PHI indicators in SQL: column names and WHERE clause keywords |
| `email` | Regex | Email address |
| `address` | Regex | Full address (including province/city/district) |
| `birth_date` | Regex | Birth date format |

### severity_levels.yaml - Severity Levels

| Level | Value | Description | Default Action |
|------|------|-------------|---------------|
| HIGH | 3 | Confirmed PHI leak | Immediate investigation and blocking |
| MEDIUM | 2 | Suspected PHI leak | Review within 24 hours |
| LOW | 1 | Possible PHI indicator | Scheduled inspection |

**Batch Alert Thresholds**:
- Time window: 30 minutes
- Warning threshold: 3 exports
- Critical threshold: 5 exports

### safe_paths.yaml.example - Safe Path Configuration

```yaml
safe_paths:
  - "/data/warehouse/dm/export/"
  - "/reports/approved/"
  - "\\\\file-server\\approved$"
```

### alert_rules.yaml - Alert Rules

Supported rule types:
- `SeverityRule`: Triggers when a single threat exceeds threshold
- `FrequencyRule`: Triggers when same-type operations exceed count within time window
- `LineageMissingRule`: Triggers when an exported file is not in a safe path and has no lineage record

## Output Examples

### CLI Color Output

```
╔══════════════════════════════════════════════════════════════╗
║       PHI Leak Alert Report - Data Desensitization Export      ║
╠══════════════════════════════════════════════════════════════╣
║  Total: 15  |  🔴 HIGH: 3  |  🟡 MEDIUM: 7  |  🟢 LOW: 5       ║
╠══════════════════════════════════════════════════════════════╣
║  🔴 [HIGH]  2024-01-15 10:23:45                             ║
║      Source: DB Export | Type: ID Card Number                  ║
║      File: /exports/his_patient_110101199001011234.xlsx      ║
║      Operator: zhangsan | Action: Immediate investigation      ║
╠══════════════════════════════════════════════════════════════╣
║  🟡 [MEDIUM]  2024-01-15 09:15:30                           ║
║      Source: File Share | Type: Path PHI Indicator             ║
║      File: \\nas\department\内科\患者名册_2024.xlsx          ║
║      Operator: wangwu | Action: Review within 24 hours        ║
╚══════════════════════════════════════════════════════════════╝
```

### HTML Report

HTML report includes:
- Alert overview (pie chart: HIGH/MEDIUM/LOW distribution)
- PHI leak timeline (line chart: daily statistics)
- Alert detail table (sortable/filterable)
- Top risk file list
- Recommended actions

### Excel Inspection Report

Multi-sheet structure:
1. **Overview**: Statistics, severity distribution, trend summary
2. **Alert Details**: Complete alert list with time, source, type, operator
3. **PHI Leak List**: Risk file paths, leak types, severity, recommended actions
4. **Handling Records** (manually fillable): Handler, handling time, handling result

---

## Support the Author

If you find this project helpful, feel free to buy me a coffee! ☕

![Buy Me a Coffee](buymeacoffee.png)

**Buy me a coffee (crypto)**

| Chain | Address |
|-------|---------|
| BTC | `bc1qc0f5tv577z7yt59tw8sqaq3tey98xehy32frzd` |
| ETH / USDT | `0x3b7b6c47491e4778157f0756102f134d05070704` |
| SOL | `6Xuk373zc6x6XWcAAuqvbWW92zabJdCmN3CSwpsVM6sd` |
