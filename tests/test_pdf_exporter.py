"""PDF 导出器测试"""

import os
import sys
import tempfile
from datetime import datetime
from pathlib import Path

import pytest

# 添加 src 目录到路径
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from phi_export_sentry.detection_engine.engine import (
    AggregatedThreatReport,
    UnifiedThreatReport,
    ThreatMatch
)
from phi_export_sentry.alert_engine.rule_engine import AlertRecord
from phi_export_sentry.reporting.pdf_exporter import PDFExporter, export_pdf_report


class TestPDFExporter:
    """PDF 导出器测试类"""

    @pytest.fixture
    def sample_threats(self) -> list[UnifiedThreatReport]:
        """创建示例威胁报告"""
        return [
            UnifiedThreatReport(
                source='file',
                source_name='/data/export/患者张三_20240101.csv',
                timestamp='2024-01-15 10:30:00',
                threats=[
                    ThreatMatch(
                        source='regex',
                        pattern_name='chinese_name',
                        label='中文姓名',
                        start=10,
                        end=13,
                        text='张三',
                        severity='HIGH',
                        confidence=0.9,
                    ),
                ],
                overall_severity='HIGH',
                threat_count=1,
                high_count=1,
                is_phi_risk=True,
                recommendations=['核查文件中是否存在未经授权的 PHI 泄露'],
            ),
            UnifiedThreatReport(
                source='file',
                source_name='/data/export/李四身份证号.xlsx',
                timestamp='2024-01-15 10:25:00',
                threats=[
                    ThreatMatch(
                        source='regex',
                        pattern_name='id_card',
                        label='身份证号',
                        start=5,
                        end=23,
                        text='110101199001011234',
                        severity='HIGH',
                        confidence=1.0,
                    ),
                ],
                overall_severity='HIGH',
                threat_count=1,
                high_count=1,
                is_phi_risk=True,
                recommendations=['立即核查该导出操作的合规性'],
            ),
        ]

    @pytest.fixture
    def sample_aggregated(self, sample_threats) -> AggregatedThreatReport:
        """创建示例聚合威胁报告"""
        return AggregatedThreatReport(
            reports=sample_threats,
            total_files=100,
            phi_risk_files=[
                '/data/export/患者张三_20240101.csv',
                '/data/export/李四身份证号.xlsx',
            ],
            total_threats=15,
            total_high=3,
            total_medium=5,
            total_low=7,
            phi_type_summary={
                '身份证号': 5,
                '手机号': 3,
                '病案号': 4,
                '中文姓名': 3,
            }
        )

    @pytest.fixture
    def sample_alerts(self) -> list[AlertRecord]:
        """创建示例告警列表"""
        return [
            AlertRecord(
                rule_name='SeverityRule',
                rule_type='severity',
                severity='HIGH',
                title='检测到高严重级别 PHI 泄露',
                message='在文件中检测到疑似患者敏感信息',
                source='/data/export/患者张三_20240101.csv',
                user='zhangsan',
                timestamp='2024-01-15 10:30:00',
                recommended_action='立即核查该导出操作的合规性',
                export_path='/data/export/患者张三_20240101.csv',
            ),
            AlertRecord(
                rule_name='FrequencyRule',
                rule_type='frequency',
                severity='MEDIUM',
                title='频率异常告警',
                message='操作者在30分钟内触发多次告警',
                source='/data/export/批量导出',
                user='lisi',
                timestamp='2024-01-15 10:25:00',
                recommended_action='核实是否为正常业务操作',
                export_path='/data/export/批量导出',
            ),
            AlertRecord(
                rule_name='LineageMissingRule',
                rule_type='lineage_missing',
                severity='LOW',
                title='血缘记录缺失',
                message='导出文件不在安全路径且无血缘记录',
                source='/data/export/未分类文件.pdf',
                user='wangwu',
                timestamp='2024-01-15 10:20:00',
                recommended_action='补充血缘记录或移至安全路径',
                export_path='/data/export/未分类文件.pdf',
            ),
        ]

    def test_pdf_exporter_init(self):
        """测试 PDFExporter 初始化"""
        exporter = PDFExporter()
        assert exporter is not None
        assert 'CRITICAL' in exporter.severity_colors
        assert 'HIGH' in exporter.severity_colors
        assert 'MEDIUM' in exporter.severity_colors
        assert 'LOW' in exporter.severity_colors

    def test_export_pdf_report(self, sample_aggregated, sample_alerts):
        """测试 PDF 报告导出"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, 'test_report.pdf')

            exporter = PDFExporter()
            result = exporter.export(output_path, sample_aggregated, sample_alerts)

            assert result == output_path
            assert os.path.exists(output_path)
            # 验证文件大小 > 0
            assert os.path.getsize(output_path) > 0

    def test_export_pdf_with_empty_alerts(self, sample_threats):
        """测试无告警时的 PDF 导出"""
        aggregated = AggregatedThreatReport(
            reports=sample_threats,
            total_files=10,
            phi_risk_files=[],
            total_threats=0,
            total_high=0,
            total_medium=0,
            total_low=0,
            phi_type_summary={'身份证号': 5},
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, 'empty_alerts.pdf')

            exporter = PDFExporter()
            result = exporter.export(output_path, aggregated, [])

            assert result == output_path
            assert os.path.exists(output_path)
            assert os.path.getsize(output_path) > 0

    def test_export_pdf_no_phi_types(self):
        """测试无 PHI 类型统计时的 PDF 导出"""
        aggregated = AggregatedThreatReport(
            reports=[],
            total_files=10,
            phi_risk_files=[],
            total_threats=0,
            total_high=0,
            total_medium=0,
            total_low=0,
            phi_type_summary=None
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, 'no_phi.pdf')

            exporter = PDFExporter()
            result = exporter.export(output_path, aggregated, [])

            assert result == output_path
            assert os.path.exists(output_path)

    def test_export_pdf_utility_function(self, sample_aggregated, sample_alerts):
        """测试便捷函数 export_pdf_report"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, 'utility.pdf')

            result = export_pdf_report(output_path, sample_aggregated, sample_alerts)

            assert result == output_path
            assert os.path.exists(output_path)
            assert os.path.getsize(output_path) > 0

    def test_pdf_file_extension(self, sample_threats):
        """测试 PDF 文件扩展名"""
        aggregated = AggregatedThreatReport(
            reports=sample_threats,
            total_files=10,
            phi_risk_files=['/data/test.csv'],
            total_threats=1,
            total_high=1,
            total_medium=0,
            total_low=0,
            phi_type_summary={'中文姓名': 1},
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, 'report.pdf')

            exporter = PDFExporter()
            exporter.export(output_path, aggregated, [])

            # 验证文件确实是 PDF（通过文件头）
            with open(output_path, 'rb') as f:
                header = f.read(4)
                assert header == b'%PDF', "File is not a valid PDF"

    def test_high_medium_recommendations(self):
        """测试高/中严重级别时的建议部分"""
        aggregated = AggregatedThreatReport(
            reports=[],
            total_files=50,
            phi_risk_files=['/data/test.csv'],
            total_threats=10,
            total_high=3,
            total_medium=2,
            total_low=0,
            phi_type_summary={'身份证号': 5}
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, 'high_medium.pdf')

            exporter = PDFExporter()
            result = exporter.export(output_path, aggregated, [])

            assert result == output_path
            assert os.path.exists(output_path)
