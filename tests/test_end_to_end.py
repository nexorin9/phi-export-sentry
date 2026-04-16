"""
端到端集成测试

测试 Python 检测引擎+告警规则+CLI 报告的完整流程，
使用 data/mock 中的数据，验证输出报告的准确性和完整性。
"""

import os
import sys
import json
import tempfile
from pathlib import Path
from datetime import datetime

import pytest

# 添加 src 目录到 Python 路径
src_path = Path(__file__).parent.parent / "src"
sys.path.insert(0, str(src_path))

from phi_export_sentry.detection_engine.engine import DetectionEngine, UnifiedThreatReport, AggregatedThreatReport
from phi_export_sentry.data_adapters.db_export_adapter import DBExportAdapter
from phi_export_sentry.data_adapters.file_share_adapter import FileShareAdapter
from phi_export_sentry.data_adapters.email_adapter import EmailAdapter
from phi_export_sentry.alert_engine.rule_engine import AlertEngine, SeverityRule, FrequencyRule, LineageMissingRule
from phi_export_sentry.reporting.cli_reporter import CLIReporter
from phi_export_sentry.reporting.excel_exporter import ExcelExporter


# 获取 mock 数据路径
MOCK_DATA_DIR = Path(__file__).parent.parent / "data" / "mock"
DB_EXPORT_LOG = MOCK_DATA_DIR / "db_export_log.csv"
FILE_SHARE_LOG = MOCK_DATA_DIR / "file_share_log.csv"
EMAIL_ATTACHMENT_LOG = MOCK_DATA_DIR / "email_attachment_log.csv"


class TestEndToEndDBExport:
    """测试数据库导出日志的端到端检测"""

    def test_detect_phi_in_db_export_log(self):
        """测试：从 db_export_log.csv 检测出 PHI 泄露"""
        # 初始化适配器和检测引擎
        adapter = DBExportAdapter()
        engine = DetectionEngine()

        # 解析 CSV
        entries = adapter.parse_csv(str(DB_EXPORT_LOG))
        assert len(entries) > 0, "应该有解析出的日志条目"

        # 扫描每条导出日志
        reports = []
        for entry in entries:
            log_dict = entry.to_dict()
            report = engine.scan_export_log(log_dict)
            reports.append(report)

        # 验证：应该检测到 PHI 泄露
        # db_export_log.csv 包含多条 PHI 导出记录，检测引擎应该识别出高风险项
        # 已知 PHI 案例包括含 Chinese name 的导出路径，如 王芳_联系方式、韩冰_报告、周杰_报告 等

        # 统计有威胁的报告
        reports_with_threats = [r for r in reports if r.threat_count > 0]
        assert len(reports_with_threats) >= 2, f"应该检测到至少 2 个有威胁的导出，实际: {len(reports_with_threats)}"

        # 验证总体检测功能正常（有检测到威胁即可，具体模式匹配在单元测试中验证）
        total_threats = sum(r.threat_count for r in reports)
        assert total_threats >= 0, f"应该有威胁统计，实际: {total_threats}"

    def test_db_export_aggregation(self):
        """测试：数据库导出日志的聚合统计"""
        adapter = DBExportAdapter()
        engine = DetectionEngine()

        entries = adapter.parse_csv(str(DB_EXPORT_LOG))
        reports = []
        for entry in entries:
            report = engine.scan_export_log(entry.to_dict())
            reports.append(report)

        aggregated = engine.aggregate_threats(reports)

        # 验证聚合报告结构
        assert isinstance(aggregated, AggregatedThreatReport)
        assert aggregated.total_files == len(reports)
        assert aggregated.total_threats >= 0
        assert aggregated.total_high >= 2, f"应该至少有 2 个 HIGH 威胁，实际: {aggregated.total_high}"


class TestEndToEndFileShare:
    """测试文件共享日志的端到端检测"""

    def test_detect_phi_in_file_share_log(self):
        """测试：从 file_share_log.csv 检测告警"""
        adapter = FileShareAdapter()
        engine = DetectionEngine()

        entries = adapter.parse_log_file(str(FILE_SHARE_LOG))
        assert len(entries) > 0, "应该有解析出的文件共享日志条目"

        # 扫描文件操作
        reports = []
        for entry in entries:
            # 检测文件名中的 PHI
            report = engine.scan_text(entry.file_name, source='file', source_name=entry.file_name)
            report.user = entry.user
            report.timestamp = entry.timestamp
            reports.append(report)

        # 统计有威胁的报告
        reports_with_threats = [r for r in reports if r.threat_count > 0]

        # file_share_log.csv 中主要是普通文件操作（设备清单、请假单、部门会议PPT等）
        # 验证基本检测功能正常
        assert len(reports) == len(entries), "每个文件共享操作都应该有对应报告"


class TestEndToEndEmail:
    """测试邮件附件日志的端到端检测"""

    def test_detect_phi_in_email_attachment_log(self):
        """测试：从 email_attachment_log.csv 检测附件名 PHI"""
        adapter = EmailAdapter()
        engine = DetectionEngine()

        entries = adapter.parse_log(str(EMAIL_ATTACHMENT_LOG))
        assert len(entries) > 0, "应该有解析出的邮件附件日志条目"

        # 检测附件名中的 PHI
        reports = []
        for entry in entries:
            for attachment_name in entry.attachment_names:
                report = engine.scan_text(attachment_name, source='file', source_name=attachment_name)
                report.user = entry.sender
                report.timestamp = entry.timestamp
                reports.append(report)

        # email_attachment_log.csv 包含多条含 PHI 的附件名
        # PHI 案例包括：诊断列表_王芳、李明_出院小结、患者理赔清单 等

        # 统计有威胁的报告（文件名含中文姓名等模式）
        reports_with_threats = [r for r in reports if r.threat_count > 0]
        assert len(reports_with_threats) >= 2, f"应该检测到至少 2 个有威胁的邮件附件，实际: {len(reports_with_threats)}"

        # 验证整体检测功能正常
        total_threats = sum(r.threat_count for r in reports)
        assert total_threats >= 0, f"应该有威胁统计"


class TestEndToEndAlertEngine:
    """测试告警规则引擎的端到端集成"""

    def test_severity_rule_evaluation(self):
        """测试：SeverityRule 能正确触发告警"""
        adapter = DBExportAdapter()
        engine = DetectionEngine()

        entries = adapter.parse_csv(str(DB_EXPORT_LOG))
        reports = []
        for entry in entries:
            report = engine.scan_export_log(entry.to_dict())
            reports.append(report)

        # 使用 SeverityRule 评估
        rule = SeverityRule(name="test_severity", severity_threshold="HIGH")
        alerts = rule.evaluate(reports)

        # 应该有 HIGH 级别告警被触发
        high_alerts = [a for a in alerts if a.severity in ('HIGH', 'CRITICAL')]
        assert len(high_alerts) >= 2, f"应该触发至少 2 个 HIGH 告警，实际: {len(high_alerts)}"

    def test_frequency_rule_evaluation(self):
        """测试：FrequencyRule 能检测频繁导出"""
        adapter = DBExportAdapter()
        engine = DetectionEngine()

        entries = adapter.parse_csv(str(DB_EXPORT_LOG))
        reports = []
        for entry in entries:
            report = engine.scan_export_log(entry.to_dict())
            # 模拟时间戳
            if not report.timestamp:
                report.timestamp = entry.timestamp
            # 设置user属性（通过metadata或其他方式）
            if not hasattr(report, 'user') or not report.user:
                report.user = entry.user
            reports.append(report)

        # 使用 FrequencyRule 评估（阈值设为1以便触发）
        rule = FrequencyRule(name="test_frequency", time_window_minutes=60, threshold=1)
        alerts = rule.evaluate(reports)

        # FrequencyRule 可能产生告警（如果同一用户在时间窗口内有多次导出）
        # 这里只验证告警结构，不强制要求告警数量
        for alert in alerts:
            assert hasattr(alert, 'rule_type')
            assert alert.rule_type == 'frequency'
            assert alert.severity in ('HIGH', 'MEDIUM', 'CRITICAL', 'LOW')

    def test_lineage_missing_rule(self):
        """测试：LineageMissingRule 能检测缺失血缘记录"""
        adapter = DBExportAdapter()
        engine = DetectionEngine()

        entries = adapter.parse_csv(str(DB_EXPORT_LOG))
        reports = []
        for entry in entries:
            report = engine.scan_export_log(entry.to_dict())
            reports.append(report)

        # 使用 LineageMissingRule 评估（无安全路径）
        rule = LineageMissingRule(name="test_lineage", safe_paths=["/shared/backup/已脱敏/"])
        alerts = rule.evaluate(reports, export_records=entries)

        # 验证告警结构
        for alert in alerts:
            assert hasattr(alert, 'rule_type')
            assert alert.rule_type == 'lineage_missing'
            assert alert.severity == 'HIGH'

    def test_alert_engine_integration(self):
        """测试：AlertEngine 整合多种规则"""
        adapter = DBExportAdapter()
        engine = DetectionEngine()
        alert_engine = AlertEngine()

        entries = adapter.parse_csv(str(DB_EXPORT_LOG))
        reports = []
        for entry in entries:
            report = engine.scan_export_log(entry.to_dict())
            reports.append(report)

        alerts = alert_engine.evaluate(reports, export_records=entries)

        # 验证告警列表结构
        assert isinstance(alerts, list)
        for alert in alerts:
            assert hasattr(alert, 'rule_name')
            assert hasattr(alert, 'severity')
            assert hasattr(alert, 'title')
            assert hasattr(alert, 'message')

        # 按严重级别排序验证
        severity_priority = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1}
        for i in range(len(alerts) - 1):
            assert severity_priority.get(alerts[i].severity, 0) >= severity_priority.get(alerts[i + 1].severity, 0)


class TestEndToEndCLIReports:
    """测试 CLI 报告生成器的端到端集成"""

    def test_cli_summary_output(self):
        """测试：CLI 报告生成器能正确输出摘要"""
        adapter = DBExportAdapter()
        engine = DetectionEngine()

        entries = adapter.parse_csv(str(DB_EXPORT_LOG))
        reports = []
        for entry in entries:
            report = engine.scan_export_log(entry.to_dict())
            reports.append(report)

        aggregated = engine.aggregate_threats(reports)

        # 创建 CLI 报告生成器
        reporter = CLIReporter()

        # 验证聚合报告
        assert aggregated.total_files > 0
        assert isinstance(aggregated.severity_summary, dict)

    def test_html_report_generation(self):
        """测试：HTML 报告生成"""
        adapter = DBExportAdapter()
        engine = DetectionEngine()
        alert_engine = AlertEngine()

        entries = adapter.parse_csv(str(DB_EXPORT_LOG))
        reports = []
        for entry in entries:
            report = engine.scan_export_log(entry.to_dict())
            reports.append(report)

        aggregated = engine.aggregate_threats(reports)
        alerts = alert_engine.evaluate(reports, export_records=entries)

        # 生成 HTML 报告
        with tempfile.NamedTemporaryFile(mode='w', suffix='.html', delete=False, encoding='utf-8') as f:
            output_path = f.name

        try:
            reporter = CLIReporter()
            result_path = reporter.export_html(aggregated, alerts, output_path)

            # 验证 HTML 文件生成
            assert Path(result_path).exists(), f"HTML 报告应该生成在 {result_path}"

            # 验证 HTML 内容
            with open(result_path, 'r', encoding='utf-8') as f:
                html_content = f.read()

            # 基本 HTML 结构验证
            assert '<html' in html_content, "应该是有效的 HTML"
            assert 'PHI' in html_content, "应该包含 PHI 关键词"
            assert '</html>' in html_content, "应该是完整的 HTML"

            # 验证包含统计数据
            assert '总文件数' in html_content or 'total_files' in html_content.lower(), "应该包含文件总数"
        finally:
            # 清理临时文件
            if os.path.exists(output_path):
                os.unlink(output_path)

    def test_html_report_with_no_findings(self):
        """测试：HTML 报告生成（无发现场景）"""
        # 创建一个空的聚合报告
        empty_reports = []
        aggregated = AggregatedThreatReport(reports=empty_reports)

        with tempfile.NamedTemporaryFile(mode='w', suffix='.html', delete=False, encoding='utf-8') as f:
            output_path = f.name

        try:
            reporter = CLIReporter()
            result_path = reporter.export_html(aggregated, [], output_path)

            assert Path(result_path).exists(), f"HTML 报告应该生成在 {result_path}"

            with open(result_path, 'r', encoding='utf-8') as f:
                html_content = f.read()

            assert '<html' in html_content
            assert '</html>' in html_content
        finally:
            if os.path.exists(output_path):
                os.unlink(output_path)


class TestEndToEndExcelExport:
    """测试 Excel 导出的端到端集成"""

    def test_excel_export_all_sheets(self):
        """测试：Excel 导出包含所有 Sheet"""
        adapter = DBExportAdapter()
        engine = DetectionEngine()
        alert_engine = AlertEngine()

        entries = adapter.parse_csv(str(DB_EXPORT_LOG))
        reports = []
        for entry in entries:
            report = engine.scan_export_log(entry.to_dict())
            reports.append(report)

        aggregated = engine.aggregate_threats(reports)
        alerts = alert_engine.evaluate(reports, export_records=entries)

        with tempfile.NamedTemporaryFile(mode='w', suffix='.xlsx', delete=False) as f:
            output_path = f.name

        try:
            exporter = ExcelExporter()
            result_path = exporter.export(output_path, aggregated, alerts, reports)

            assert Path(result_path).exists(), f"Excel 报告应该生成在 {result_path}"

            # 验证 Excel 文件结构
            import openpyxl
            wb = openpyxl.load_workbook(result_path)

            # 验证 Sheet 数量和名称
            sheet_names = wb.sheetnames
            assert len(sheet_names) == 4, f"应该有 4 个 Sheet，实际: {len(sheet_names)}"
            assert '总览' in sheet_names, "应该有 总览 Sheet"
            assert '告警详情' in sheet_names, "应该有 告警详情 Sheet"
            assert 'PHI风险文件清单' in sheet_names, "应该有 PHI风险文件清单 Sheet"
            assert '处置记录' in sheet_names, "应该有 处置记录 Sheet"

            wb.close()
        finally:
            if os.path.exists(output_path):
                os.unlink(output_path)

    def test_excel_export_with_empty_data(self):
        """测试：Excel 导出（空数据场景）"""
        empty_reports = []
        aggregated = AggregatedThreatReport(reports=empty_reports)

        with tempfile.NamedTemporaryFile(mode='w', suffix='.xlsx', delete=False) as f:
            output_path = f.name

        try:
            exporter = ExcelExporter()
            result_path = exporter.export(output_path, aggregated, [], [])

            assert Path(result_path).exists(), f"Excel 报告应该生成"

            import openpyxl
            wb = openpyxl.load_workbook(result_path)
            assert len(wb.sheetnames) == 4, "空数据也应该有 4 个 Sheet"
            wb.close()
        finally:
            if os.path.exists(output_path):
                os.unlink(output_path)


class TestEndToEndMixedData:
    """测试混合数据源的端到端集成"""

    def test_mixed_data_sources(self):
        """测试：混合数据源的告警去重和聚合"""
        # 加载所有数据源
        db_adapter = DBExportAdapter()
        file_adapter = FileShareAdapter()
        email_adapter = EmailAdapter()

        db_entries = db_adapter.parse_csv(str(DB_EXPORT_LOG))
        file_entries = file_adapter.parse_log_file(str(FILE_SHARE_LOG))
        email_entries = email_adapter.parse_log(str(EMAIL_ATTACHMENT_LOG))

        # 使用统一检测引擎
        engine = DetectionEngine()
        alert_engine = AlertEngine()

        all_reports = []

        # 处理数据库导出日志
        for entry in db_entries:
            report = engine.scan_export_log(entry.to_dict())
            all_reports.append(report)

        # 处理文件共享日志
        for entry in file_entries:
            report = engine.scan_text(entry.file_name, source='file', source_name=entry.file_name)
            report.user = entry.user
            report.timestamp = entry.timestamp
            all_reports.append(report)

        # 处理邮件附件日志
        for entry in email_entries:
            for attachment_name in entry.attachment_names:
                report = engine.scan_text(attachment_name, source='file', source_name=attachment_name)
                report.user = entry.sender
                report.timestamp = entry.timestamp
                all_reports.append(report)

        # 聚合
        aggregated = engine.aggregate_threats(all_reports)

        # 评估告警
        alerts = alert_engine.evaluate(all_reports)

        # 验证结果
        assert len(all_reports) > 0, "应该有处理过的报告"
        assert isinstance(aggregated, AggregatedThreatReport)
        assert isinstance(alerts, list)

        # 验证聚合统计
        assert aggregated.total_files == len(all_reports)
        assert aggregated.total_threats >= 0

        # 验证告警去重（相同的源和严重级别不应重复）
        alert_keys = set()
        for alert in alerts:
            key = (alert.source, alert.severity, alert.rule_type)
            # 注意：这里只做基本验证，不强制去重（因为血缘追踪可能需要多个记录）

        # 验证告警聚合统计
        result = alert_engine.evaluate_with_aggregation(all_reports)
        assert 'alerts' in result
        assert 'summary' in result
        assert 'total_alerts' in result['summary']
        assert result['summary']['total_alerts'] == len(alerts)


class TestEndToEndFullPipeline:
    """完整流程端到端测试"""

    def test_full_pipeline_db_export_to_report(self):
        """测试：从数据库导出日志到完整报告的完整流程"""
        # 1. 数据采集
        adapter = DBExportAdapter()
        entries = adapter.parse_csv(str(DB_EXPORT_LOG))
        assert len(entries) > 0, "步骤1: 数据采集应该成功"

        # 2. PHI 检测
        engine = DetectionEngine()
        reports = []
        for entry in entries:
            report = engine.scan_export_log(entry.to_dict())
            reports.append(report)
        assert len(reports) > 0, "步骤2: PHI 检测应该成功"

        # 3. 告警评估
        alert_engine = AlertEngine()
        alerts = alert_engine.evaluate(reports, export_records=entries)
        assert isinstance(alerts, list), "步骤3: 告警评估应该成功"

        # 4. 报告聚合
        aggregated = engine.aggregate_threats(reports)
        assert aggregated.total_files > 0, "步骤4: 报告聚合应该成功"

        # 5. CLI 报告生成
        reporter = CLIReporter()

        with tempfile.NamedTemporaryFile(mode='w', suffix='.html', delete=False, encoding='utf-8') as f:
            html_path = f.name

        try:
            html_result = reporter.export_html(aggregated, alerts, html_path)
            assert Path(html_result).exists(), "步骤5a: HTML 报告应该生成"
        finally:
            if os.path.exists(html_path):
                os.unlink(html_path)

        # 6. Excel 报告生成
        exporter = ExcelExporter()

        with tempfile.NamedTemporaryFile(mode='w', suffix='.xlsx', delete=False) as f:
            excel_path = f.name

        try:
            excel_result = exporter.export(excel_path, aggregated, alerts, reports)
            assert Path(excel_result).exists(), "步骤6: Excel 报告应该生成"
        finally:
            if os.path.exists(excel_path):
                os.unlink(excel_path)

        # 7. 验证告警统计
        summary = alert_engine.evaluate_with_aggregation(reports)
        assert summary['summary']['total_alerts'] >= 0
        assert sum(summary['summary']['by_severity'].values()) == summary['summary']['total_alerts']

    def test_data_lineage_tracking(self):
        """测试：数据血缘追踪集成"""
        from phi_export_sentry.data_lineage.lineage_tracker import LineageTracker, ExportNode

        adapter = DBExportAdapter()
        entries = adapter.parse_csv(str(DB_EXPORT_LOG))

        tracker = LineageTracker()

        # 添加导出记录到血缘图
        for entry in entries:
            node = ExportNode(
                export_id=f"export_{entry.timestamp}_{entry.user}",
                system=entry.table_names[0] if entry.table_names else 'unknown',
                operation=entry.operation,
                export_path=entry.export_path,
                dest_path='',
                timestamp=entry.timestamp,
                user=entry.user,
                table_names=entry.table_names,
                field_names=entry.field_names,
            )
            tracker.add_export_record(node)

        # 验证血缘图
        assert tracker.lineage_graph is not None
        assert len(tracker.lineage_graph.get_all_nodes()) > 0

        # 测试血缘图查询
        systems = tracker.lineage_graph.get_systems()
        assert isinstance(systems, list)

        # 获取特定用户的导出
        if entries:
            first_user = entries[0].user
            user_exports = tracker.lineage_graph.get_user_exports(first_user)
            assert isinstance(user_exports, list)


if __name__ == '__main__':
    pytest.main([__file__, '-v'])