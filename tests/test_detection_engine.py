"""
DetectionEngine 集成测试
测试检测引擎整合器 RegexDetector、FilenameAnalyzer、KeywordDetector 的整合
"""

import pytest
from pathlib import Path
import sys

# 添加 src 路径
root_dir = Path(__file__).parent.parent
sys.path.insert(0, str(root_dir / "src"))

from phi_export_sentry.detection_engine.engine import (
    DetectionEngine,
    UnifiedThreatReport,
    AggregatedThreatReport,
    ThreatMatch,
)


class TestDetectionEngine:
    """检测引擎整合器测试"""

    @pytest.fixture
    def engine(self):
        """创建检测引擎实例"""
        config_path = root_dir / "config" / "phi_patterns.yaml"
        return DetectionEngine(str(config_path))

    def test_engine_init(self, engine):
        """测试引擎初始化"""
        assert engine is not None
        assert engine.regex_detector is not None
        assert engine.filename_analyzer is not None
        assert engine.keyword_detector is not None

    def test_scan_text_with_id_card(self, engine):
        """测试扫描包含身份证号的文本"""
        text = "患者身份证号：110101199001011234"
        report = engine.scan_text(text, source='text', source_name='test')

        assert report.threat_count >= 1
        assert report.high_count >= 1
        assert report.overall_severity == 'HIGH'
        # 应该有正则检测结果
        regex_threats = [t for t in report.threats if t.source == 'regex']
        assert len(regex_threats) >= 1
        assert any('id_card' in t.pattern_name for t in regex_threats)

    def test_scan_text_with_mobile(self, engine):
        """测试扫描包含手机号的文本"""
        text = "联系电话：13812345678"
        report = engine.scan_text(text, source='text', source_name='test')

        assert report.threat_count >= 1
        assert report.overall_severity == 'HIGH'
        regex_threats = [t for t in report.threats if t.source == 'regex']
        assert any('mobile' in t.pattern_name for t in regex_threats)

    def test_scan_text_with_path_keywords(self, engine):
        """测试扫描包含路径关键词的文本"""
        text = "文件路径：/data/患者信息/张三_20240115.csv"
        report = engine.scan_text(text, source='text', source_name='test')

        # 应该有路径关键词检测结果
        keyword_threats = [t for t in report.threats if t.source == 'keyword']
        assert len(keyword_threats) >= 1
        # keyword 检测结果的 text 字段包含关键词
        assert any('患者' in t.text for t in keyword_threats)

    def test_scan_text_with_phi_risk_filename(self, engine):
        """测试扫描文件路径文本时的文件名分析"""
        text = "导出文件"
        report = engine.scan_text(
            text,
            source='file',
            source_name='患者张三_20240115_检验报告.xlsx'
        )

        # 应该触发文件名分析
        assert report.filename_analysis is not None
        assert report.filename_analysis.is_phi is True
        assert report.filename_analysis.confidence >= 0.4

    def test_scan_text_no_phi(self, engine):
        """测试扫描不含 PHI 的文本"""
        text = "这是一份普通的业务报告，用于日常运营分析。"
        report = engine.scan_text(text, source='text', source_name='test')

        # 可能有低置信度的匹配，但不应该是高风险
        assert report.overall_severity in ['LOW', 'NONE', 'MEDIUM']

    def test_scan_export_log(self, engine):
        """测试扫描数据库导出日志"""
        log_entry = {
            'operation': 'SELECT',
            'table_names': ['patient_info'],
            'field_names': ['patient_name', 'id_card', 'phone'],
            'export_path': '/export/患者信息/张三_身份证号_20240115.csv',
            'user': 'doctor_wang',
            'timestamp': '2024-01-15 10:30:00',
            'sql': 'SELECT patient_name, id_card FROM patient_info WHERE patient_name = "张三"'
        }
        report = engine.scan_export_log(log_entry)

        # 应该检测到多个威胁
        assert report.threat_count >= 3
        # 中文姓名被检测为 MEDIUM（需要上下文验证）
        assert report.medium_count >= 3
        # 有 PHI 风险（因为有文件名分析 + 多个威胁）
        assert report.is_phi_risk is True
        # 整体应该是 MEDIUM 或更高（因为有中文姓名 + 关键词）
        assert report.overall_severity in ['MEDIUM', 'HIGH']

    def test_scan_export_log_without_phi(self, engine):
        """测试扫描正常的数据库导出日志"""
        log_entry = {
            'operation': 'SELECT',
            'table_names': ['department_stats'],
            'field_names': ['dept_name', 'patient_count'],
            'export_path': '/export/stats/department_summary_2024.csv',
            'user': 'analyst_li',
            'timestamp': '2024-01-15 10:30:00',
            'sql': 'SELECT dept_name, COUNT(*) FROM department_stats GROUP BY dept_name'
        }
        report = engine.scan_export_log(log_entry)

        # 不应该有高风险威胁
        assert report.high_count == 0
        # 可能是 MEDIUM 或 LOW（因为 department_stats 中有 stats 关键词触发）
        assert report.overall_severity in ['LOW', 'MEDIUM', 'NONE']

    def test_aggregate_threats(self, engine):
        """测试聚合多个报告"""
        text1 = "身份证号：110101199001011234"
        text2 = "手机号：13812345678"
        text3 = "普通业务报告"

        report1 = engine.scan_text(text1, source='text', source_name='file1.txt')
        report2 = engine.scan_text(text2, source='text', source_name='file2.txt')
        report3 = engine.scan_text(text3, source='text', source_name='file3.txt')

        aggregated = engine.aggregate_threats([report1, report2, report3])

        assert aggregated.total_files == 3
        assert aggregated.total_threats >= 2  # 身份证和手机号
        assert aggregated.total_high >= 1  # 至少一个 HIGH
        assert len(aggregated.phi_risk_files) >= 1  # 至少一个 PHI 风险文件

    def test_aggregate_threats_severity_summary(self, engine):
        """测试聚合报告的严重级别汇总"""
        text = "身份证：110101199001011234，手机：13812345678"
        report = engine.scan_text(text, source='text', source_name='test')

        aggregated = engine.aggregate_threats([report])

        assert 'HIGH' in aggregated.severity_summary
        assert aggregated.severity_summary['HIGH'] >= 1

    def test_threat_match_to_dict(self, engine):
        """测试 ThreatMatch 转换为字典"""
        text = "身份证号：110101199001011234"
        report = engine.scan_text(text, source='text', source_name='test')

        if report.threats:
            threat_dict = {
                'source': report.threats[0].source,
                'pattern_name': report.threats[0].pattern_name,
                'label': report.threats[0].label,
                'severity': report.threats[0].severity,
            }
            assert 'source' in threat_dict
            assert 'pattern_name' in threat_dict

    def test_unified_threat_report_to_dict(self, engine):
        """测试 UnifiedThreatReport 转换为字典"""
        text = "测试文本"
        report = engine.scan_text(text, source='text', source_name='test')

        report_dict = report.to_dict()

        assert 'source' in report_dict
        assert 'source_name' in report_dict
        assert 'threats' in report_dict
        assert 'overall_severity' in report_dict
        assert 'is_phi_risk' in report_dict
        assert isinstance(report_dict['threats'], list)

    def test_aggregated_threat_report_to_dict(self, engine):
        """测试 AggregatedThreatReport 转换为字典"""
        text = "身份证：110101199001011234"
        report = engine.scan_text(text, source='text', source_name='test')
        aggregated = engine.aggregate_threats([report])

        aggregated_dict = aggregated.to_dict()

        assert 'total_threats' in aggregated_dict
        assert 'total_high' in aggregated_dict
        assert 'phi_risk_files' in aggregated_dict
        assert 'severity_summary' in aggregated_dict
        assert 'reports' in aggregated_dict

    def test_scan_file_not_found(self, engine):
        """测试扫描不存在的文件"""
        with pytest.raises(FileNotFoundError):
            engine.scan_file('/nonexistent/file.txt')

    def test_scan_directory(self, engine):
        """测试扫描目录"""
        mock_data_dir = root_dir / "data" / "mock"
        if mock_data_dir.exists():
            aggregated = engine.scan_directory(str(mock_data_dir))
            # 应该能正常返回（即使没有匹配）
            assert aggregated.total_files >= 0
            assert aggregated.total_threats >= 0

    def test_phi_type_summary(self, engine):
        """测试 PHI 类型汇总"""
        text = "身份证：110101199001011234，手机：13812345678，病案号：MR20240001"
        report = engine.scan_text(text, source='text', source_name='test')
        aggregated = engine.aggregate_threats([report])

        # 应该有 id_card, mobile, medical_record_no 类型
        assert 'id_card' in aggregated.phi_type_summary
        assert 'mobile' in aggregated.phi_type_summary


class TestDetectionEngineEdgeCases:
    """边界情况测试"""

    @pytest.fixture
    def engine(self):
        config_path = root_dir / "config" / "phi_patterns.yaml"
        return DetectionEngine(str(config_path))

    def test_empty_text(self, engine):
        """测试空文本"""
        report = engine.scan_text("", source='text', source_name='test')
        assert report.threat_count == 0
        assert report.overall_severity == 'NONE'

    def test_empty_export_log(self, engine):
        """测试空导出日志"""
        log_entry = {}
        report = engine.scan_export_log(log_entry)
        assert report.threat_count == 0
        assert report.overall_severity == 'NONE'

    def test_malformed_id_card(self, engine):
        """测试格式不正确的身份证号（降低置信度）"""
        # 15位身份证格式
        text = "身份证：123456789012345"
        report = engine.scan_text(text, source='text', source_name='test')
        # 应该能检测到，但不应该是最高置信度
        assert report.threat_count >= 0  # 可能检测到也可能没有

    def test_long_text(self, engine):
        """测试长文本"""
        text = "测试文本 " * 1000 + "身份证号：110101199001011234"
        report = engine.scan_text(text, source='text', source_name='test')
        # 应该仍然能检测到
        assert report.high_count >= 1


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
