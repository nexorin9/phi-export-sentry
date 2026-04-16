# PHI Export Sentry 使用示例

本文档提供 PHI Export Sentry 各命令的详细使用示例和输出说明。

## 目录

- [scan 命令](#scan-命令)
- [config-validate 命令](#config-validate-命令)
- [config 命令](#config-命令)
- [serve 命令](#serve-命令)

---

## scan 命令

扫描指定路径的日志文件或目录，检测 PHI 泄露风险。

### 基本用法

```bash
phi-export-sentry scan ./data/mock
```

**输出示例：**

```
[2026-04-16 10:30:15] PHI Export Sentry 扫描报告
============================================================

总览统计:
  HIGH 级别告警:     12
  MEDIUM 级别告警:   8
  LOW 级别告警:      5
  扫描文件总数:      156

============================================================
[HIGH] PHI 泄露告警
------------------------------------------------------------
  文件: /data/mock/db_export/2026_04_15_patient_records.csv
  类型: 身份证号 (18位)
  位置: 行 23, 列 3
  操作者: zhangwei@his-hospital
  建议: 立即核查该导出操作的合规性

[MEDIUM] PHI 泄露告警
------------------------------------------------------------
  文件: /data/mock/email_attachments/contact_list.xlsx
  类型: 手机号
  位置: Sheet1, B15
  建议: 检查是否涉及患者个人信息

============================================================
建议操作:
  1. 核查 HIGH 级别告警对应的导出操作
  2. 更新安全路径配置，排除已授权的数据导出路径
  3. 对 MEDIUM 级别告警进行人工复核
```

### 生成 HTML 报告

```bash
phi-export-sentry scan ./data/mock --format html --output phi_report_20260416.html
```

**输出说明：**
- 生成包含以下内容的 HTML 文件：
  - 饼图：各严重级别告警分布
  - 折线图：PHI 泄露时间趋势
  - 表格：高风险文件清单
  - 可直接提交给信息科存档

### 过滤严重级别

```bash
# 只显示高严重级别告警
phi-export-sentry scan ./data/mock --severity-filter HIGH

# 显示高和中严重级别告警
phi-export-sentry scan ./data/mock --severity-filter MEDIUM
```

### 输出 JSON 格式

```bash
phi-export-sentry scan ./data/mock --json > scan_result.json
```

适用于与其他监控系统集成。

### 使用自定义配置

```bash
phi-export-sentry scan ./logs --config ./config/my_phi_patterns.yaml
```

---

## config-validate 命令

验证配置文件的格式和规则是否正确。

### 基本用法（验证所有配置）

```bash
phi-export-sentry config-validate
```

**输出示例：**

```
=== PHI Export Sentry 配置验证 ===

PHI 检测模式配置:
  文件: /path/to/config/phi_patterns.yaml
  ✓ 配置正确

安全路径配置:
  文件: /path/to/config/safe_paths.yaml
  ✓ 配置正确

告警规则配置:
  文件: /path/to/config/alert_rules.yaml
  ✓ 配置正确

=== 验证汇总 ===
  ✓ 所有配置验证通过
```

### 验证失败示例

```
=== PHI Export Sentry 配置验证 ===

PHI 检测模式配置:
  文件: /path/to/config/phi_patterns.yaml
  ✗ [ERROR] 无效的正则表达式: \d{15}|\d{18}
    位置: line 23, field: id_card.pattern
  ⚠ [WARNING] 手机号正则可能遗漏 199 号段
    位置: line 31, field: mobile.pattern

=== 验证汇总 ===
  错误: 1
  警告: 1

✗ 配置验证失败，请修复上述错误
```

### 验证特定配置

```bash
# 仅验证 PHI 检测模式配置
phi-export-sentry config-validate --phi-patterns

# 仅验证安全路径配置
phi-export-sentry config-validate --safe-paths

# 仅验证告警规则配置
phi-export-sentry config-validate --alert-rules
```

---

## config 命令

查看和验证配置信息。

### 显示所有配置

```bash
phi-export-sentry config
```

### 显示特定配置

```bash
# 显示 PHI 检测模式配置
phi-export-sentry config --phi-patterns

# 显示告警规则配置
phi-export-sentry config --alert-rules
```

### 验证配置文件格式

```bash
phi-export-sentry config --validate
```

---

## serve 命令

启动 Web API 服务和可视化看板。

### 基本用法

```bash
phi-export-sentry serve
```

**输出：**
```
启动 PHI Export Sentry Web 服务...
端口: 8080, 地址: 127.0.0.1

✓ 服务已启动
API文档: http://127.0.0.1:8080/docs
Web界面: http://localhost:3000
```

启动后可在浏览器访问：
- **Web 界面**: http://localhost:3000 （可视化看板）
- **API 文档**: http://localhost:8080/docs （Swagger UI）

### 自定义端口

```bash
phi-export-sentry serve --port 3000
```

### 允许外部访问

```bash
phi-export-sentry serve --host 0.0.0.0 --port 8080
```

### 仅启动 API 服务

```bash
phi-export-sentry serve --no-web
```

适用于仅需 API 访问的场景。

---

## 常见使用场景

### 场景 1：信息科日常巡检

```bash
# 1. 验证配置
phi-export-sentry config-validate

# 2. 执行扫描
phi-export-sentry scan ./data/mock --format html --output daily_report_$(date +%Y%m%d).html

# 3. 只关注高风险告警
phi-export-sentry scan ./data/mock --severity-filter HIGH
```

### 场景 2：集成到监控系统

```bash
# 输出 JSON 格式供监控系统解析
phi-export-sentry scan ./data/mock --json | jq '.high_severity_count'
```

### 场景 3：配置更新后验证

```bash
# 修改配置文件后
phi-export-sentry config-validate --all
```

---

## 输出格式说明

### Colored 输出（默认）

- 彩色终端输出
- 高亮关键信息
- 适合人工阅读

### Plain 输出

- 无颜色代码
- 适合日志文件记录

### HTML 输出

- 交互式图表
- 可排序表格
- 适合存档和分享

### JSON 输出

- 结构化数据
- 适合程序解析
- 便于 CI/CD 集成

---

## 故障排除

### 扫描失败

```
错误: 路径不存在: ./data/mock
```

**解决：** 检查指定路径是否存在

### 配置验证失败

```
✗ 配置验证失败，请修复上述错误
```

**解决：** 运行 `phi-export-sentry config-validate` 查看详细错误信息

### 服务启动失败

```
API服务启动失败: Error: listen EADDRINUSE :::8080
```

**解决：** 端口被占用，使用 `phi-export-sentry serve --port 3000` 更换端口
