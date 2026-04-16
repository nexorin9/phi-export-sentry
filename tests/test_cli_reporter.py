"""
CLI Reporter 测试
"""

import sys
from pathlib import Path
from io import StringIO
from datetime import datetime

# 添加 src 目录到路径
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from phi_export_sentry.reporting.cli_reporter import CLIReporter
from phi_export_sentry.detection_engine.engine import AggregatedThreatReport, UnifiedThreatReport
from phi_export_sentry.alert_engine.rule_engine import AlertRecord


def test_print_no_findings():
    """测试无发现时的友好提示"""
    output = StringIO()
    reporter = CLIReporter(output=output)
    reporter.print_no_findings()

    result = output.getvalue()
    assert "未检测到" in result or "✅" in result


def test_print_summary():
    """测试聚合报告输出"""
    # 创建模拟聚合报告
    report1 = UnifiedThreatReport(
        source='file',
        source_name='/data/test.csv',
        overall_severity='HIGH',
        threat_count=3,
        high_count=1,
        medium_count=1,
        low_count=1,
        is_phi_risk=True,
    )
    report2 = UnifiedThreatReport(
        source='file',
        source_name='/data/test2.csv',
        overall_severity='MEDIUM',
        threat_count=2,
        high_count=0,
        medium_count=2,
        low_count=0,
        is_phi_risk=True,
    )

    aggregated = AggregatedThreatReport(
        reports=[report1, report2],
        total_threats=5,
        total_high=1,
        total_medium=3,
        total_low=1,
        total_files=2,
        phi_risk_files=['/data/test.csv', '/data/test2.csv'],
        severity_summary={'HIGH': 1, 'MEDIUM': 3, 'LOW': 1, 'NONE': 0},
        phi_type_summary={'regex': 3, 'filename': 2},
    )

    output = StringIO()
    reporter = CLIReporter(output=output)
    reporter.print_summary(aggregated)

    result = output.getvalue()
    assert "总文件数" in result or "2" in result
    assert "PHI 泄露巡查报告总览" in result


def test_print_alerts():
    """测试告警列表输出"""
    alerts = [
        AlertRecord(
            rule_name='severity_threshold',
            rule_type='severity',
            severity='HIGH',
            title='PHI 泄露风险告警 [HIGH]',
            message='检测到 HIGH 级别 PHI 泄露风险。',
            source='/data/patients.csv',
            user='zhangsan',
            timestamp='2026-04-16T10:30:00',
            recommended_action='立即核查该导出操作的合规性',
            tags=['phi', 'severity', 'high'],
        ),
        AlertRecord(
            rule_name='frequency_anomaly',
            rule_type='frequency',
            severity='MEDIUM',
            title='频繁导出操作告警 [MEDIUM]',
            message='操作者 lisi 在 30 分钟内产生了 5 次 PHI 相关导出操作。',
            source='/data/exports/',
            user='lisi',
            timestamp='2026-04-16T10:25:00',
            recommended_action='批量导出风险极高，立即核查',
            tags=['phi', 'frequency', 'batch_export'],
        ),
    ]

    output = StringIO()
    reporter = CLIReporter(output=output)
    reporter.print_alerts(alerts)

    result = output.getvalue()
    assert "HIGH" in result or "告警" in result


def test_export_html():
    """测试 HTML 导出"""
    # 创建模拟数据
    report = UnifiedThreatReport(
        source='file',
        source_name='/data/test.csv',
        overall_severity='HIGH',
        threat_count=2,
        high_count=1,
        medium_count=1,
        low_count=0,
        is_phi_risk=True,
    )

    aggregated = AggregatedThreatReport(
        reports=[report],
        total_threats=2,
        total_high=1,
        total_medium=1,
        total_low=0,
        total_files=1,
        phi_risk_files=['/data/test.csv'],
    )

    alerts = [
        AlertRecord(
            rule_name='severity_threshold',
            rule_type='severity',
            severity='HIGH',
            title='PHI 泄露风险告警 [HIGH]',
            message='检测到 HIGH 级别 PHI 泄露风险。',
            source='/data/test.csv',
            user='testuser',
            timestamp='2026-04-16T10:30:00',
            recommended_action='立即核查',
            tags=['phi'],
        ),
    ]

    output_path = '/tmp/test_phi_report.html'
    reporter = CLIReporter()

    import os
    if os.name == 'nt':
        output_path = 'C:\\tmp\\test_phi_report.html'
        os.makedirs('C:\\tmp', exist_ok=True)

    result_path = reporter.export_html(aggregated, alerts, output_path)

    # 验证文件存在
    assert Path(result_path).exists()

    # 验证 HTML 内容
    with open(result_path, 'r', encoding='utf-8') as f:
        content = f.read()
        assert 'PHI 泄露巡查报告' in content
        assert 'HIGH' in content
        assert 'testuser' in content

    # 清理
    os.remove(result_path)


if __name__ == '__main__':
    test_print_no_findings()
    test_print_summary()
    test_print_alerts()
    test_export_html()
    print("All tests passed!")
