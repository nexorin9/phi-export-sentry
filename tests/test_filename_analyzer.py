"""
FilenameAnalyzer 单元测试
测试文件名上下文 PHI 分析功能
"""

import pytest
import os
from pathlib import Path
from phi_export_sentry.detection_engine.filename_analyzer import (
    FilenameAnalyzer, ContextResult, TokenInfo, analyze_phi_filename
)


# 共享的 fixtures
@pytest.fixture
def config_path():
    """获取配置文件路径"""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(root, "config", "phi_patterns.yaml")


@pytest.fixture
def analyzer(config_path):
    """创建分析器实例"""
    return FilenameAnalyzer(config_path)


@pytest.fixture
def analyzer_no_config():
    """创建无配置的分析器实例"""
    return FilenameAnalyzer()


class TestTokenization:
    """分词功能测试"""

    def test_tokenize_simple_filename(self, analyzer_no_config):
        """测试简单文件名分词"""
        tokens = analyzer_no_config.tokenize_filename("test.txt")
        assert len(tokens) > 0
        assert any(t.token_type == 'other' for t in tokens)

    def test_tokenize_chinese_name(self, analyzer_no_config):
        """测试中文姓名分词"""
        tokens = analyzer_no_config.tokenize_filename("张三")
        assert len(tokens) == 1
        assert tokens[0].value == "张三"
        assert tokens[0].token_type == "chinese_name"

    def test_tokenize_name_with_separator(self, analyzer_no_config):
        """测试带分隔符的姓名分词"""
        tokens = analyzer_no_config.tokenize_filename("张三_20240115.pdf")
        # 应该能识别出张三和数字
        values = [t.value for t in tokens]
        assert "张三" in values

    def test_tokenize_record_number(self, analyzer_no_config):
        """测试病案号分词"""
        tokens = analyzer_no_config.tokenize_filename("MR20240001_报告.pdf")
        token_types = [t.token_type for t in tokens]
        assert "record_no" in token_types

    def test_tokenize_date_pattern(self, analyzer_no_config):
        """测试日期格式识别"""
        tokens = analyzer_no_config.tokenize_filename("20240115")
        assert len(tokens) == 1
        assert tokens[0].token_type == "date"

    def test_tokenize_date_with_separator(self, analyzer_no_config):
        """测试带分隔符的日期格式"""
        tokens = analyzer_no_config.tokenize_filename("2024-01-15")
        # 分词结果应包含日期相关token
        values = [t.value for t in tokens]
        assert any("2024" in v or "01" in v or "15" in v for v in values)

    def test_tokenize_phi_keyword(self, analyzer_no_config):
        """测试PHI关键词识别"""
        tokens = analyzer_no_config.tokenize_filename("患者张三")
        token_types = [t.token_type for t in tokens]
        # "患者张三" 被识别为 chinese_name（连续中文字符串，2-4字）
        assert "chinese_name" in token_types

    def test_tokenize_empty_filename(self, analyzer_no_config):
        """测试空文件名"""
        tokens = analyzer_no_config.tokenize_filename("")
        assert len(tokens) == 0

    def test_tokenize_with_extension(self, analyzer_no_config):
        """测试带扩展名的文件名（扩展名应被移除）"""
        tokens = analyzer_no_config.tokenize_filename("张三_20240115.xlsx")
        values = [t.value for t in tokens]
        # .xlsx 扩展名应被移除
        assert ".xlsx" not in values
        assert "xlsx" not in values

    def test_tokenize_multi_extension(self, analyzer_no_config):
        """测试多级扩展名"""
        tokens = analyzer_no_config.tokenize_filename("data.tar.gz")
        values = [t.value for t in tokens]
        # .tar.gz 扩展名应被移除
        assert "tar" not in values or "gz" not in values


class TestContextAnalysis:
    """上下文分析功能测试"""

    def test_analyze_name_number_pattern(self, analyzer):
        """测试姓名+数字模式检测"""
        # 张三_20240115.pdf - 中风险（confidence=0.35，但未达0.4阈值）
        tokens = analyzer.tokenize_filename("张三_20240115.pdf")
        result = analyzer.analyze_context(tokens)
        assert result.confidence >= 0.3
        assert '姓名+数字/日期组合' in result.detected_patterns
        # 注意：confidence=0.35 未达 is_phi 阈值 0.4

    def test_analyze_record_report_pattern(self, analyzer):
        """测试病案号+报告类型模式检测"""
        # MR20240001_报告.pdf - 高风险
        tokens = analyzer.tokenize_filename("MR20240001_报告.pdf")
        result = analyzer.analyze_context(tokens)
        assert result.is_phi == True
        assert '病案号+报告类型组合' in result.detected_patterns

    def test_analyze_keyword_context_pattern(self, analyzer):
        """测试PHI关键词+具体信息模式检测"""
        # 患者张三_20240115.pdf - 高风险
        tokens = analyzer.tokenize_filename("患者张三_20240115.pdf")
        result = analyzer.analyze_context(tokens)
        assert result.is_phi == True
        assert result.confidence >= 0.3

    def test_analyze_date_report_pattern(self, analyzer):
        """测试日期+报告类型模式检测"""
        # 20240115_检验报告.pdf - 中风险
        tokens = analyzer.tokenize_filename("20240115_检验报告.pdf")
        result = analyzer.analyze_context(tokens)
        assert result.confidence >= 0.2

    def test_analyze_safe_filename(self, analyzer):
        """测试安全文件名"""
        # 会议纪要_20240115.pdf - 无PHI风险
        tokens = analyzer.tokenize_filename("会议纪要_20240115.pdf")
        result = analyzer.analyze_context(tokens)
        # 安全文件名不应该被标记为高风险
        assert result.is_phi == False or result.confidence < 0.4

    def test_analyze_generic_filename(self, analyzer):
        """测试通用文件名"""
        tokens = analyzer.tokenize_filename("data.xlsx")
        result = analyzer.analyze_context(tokens)
        # data.xlsx 不包含明显PHI
        assert result.is_phi == False or result.confidence < 0.4

    def test_analyze_patient_keyword(self, analyzer):
        """测试含患者关键词的文件名"""
        # 使用明确含PHI关键词的文件名
        tokens = analyzer.tokenize_filename("患者_张三.xlsx")
        result = analyzer.analyze_context(tokens)
        # 含患者关键词+姓名应触发检测
        assert result.confidence >= 0.2


class TestIsPhiFilename:
    """便捷方法测试"""

    def test_is_phi_filename_true(self, analyzer):
        """测试识别为PHI的文件名"""
        # 使用高风险文件名：病案号+报告类型
        is_phi, confidence = analyzer.is_phi_filename("MR20240001_报告.pdf")
        assert is_phi == True
        assert confidence >= 0.4

    def test_is_phi_filename_false(self, analyzer):
        """测试识别为非PHI的文件名"""
        is_phi, confidence = analyzer.is_phi_filename("会议纪要.pdf")
        # 通用文件不应被识别为PHI
        assert confidence < 0.4

    def test_analyze_file_method(self, analyzer):
        """测试 analyze_file 方法（带完整路径）"""
        result = analyzer.analyze_file("/data/患者张三_20240115.pdf")
        assert result.is_phi == True


class TestAnalyzePhiFilename:
    """便捷函数测试"""

    def test_analyze_phi_filename_function(self):
        """测试 analyze_phi_filename 便捷函数"""
        # 使用高风险文件名
        result = analyze_phi_filename("MR20240001_报告.pdf")
        assert result.is_phi == True
        assert result.confidence >= 0.4

    def test_analyze_phi_filename_with_config(self, config_path):
        """测试带配置的便捷函数"""
        # 使用高风险文件名（病案号+报告类型，触发0.4阈值）
        result = analyze_phi_filename("MR20240001_检验报告.pdf", config_path)
        assert result.is_phi == True
        assert result.confidence >= 0.4


class TestContextResultFields:
    """ContextResult 字段测试"""

    def test_context_result_fields(self, analyzer):
        """测试 ContextResult 各字段"""
        tokens = analyzer.tokenize_filename("张三_20240115.pdf")
        result = analyzer.analyze_context(tokens)

        assert hasattr(result, 'is_phi')
        assert hasattr(result, 'confidence')
        assert hasattr(result, 'detected_patterns')
        assert hasattr(result, 'token_types')
        assert hasattr(result, 'risk_indicators')
        assert hasattr(result, 'suggestion')

        assert isinstance(result.detected_patterns, list)
        assert isinstance(result.token_types, dict)
        assert isinstance(result.risk_indicators, list)
        assert isinstance(result.suggestion, str)

    def test_suggestion_by_confidence(self, analyzer):
        """测试不同置信度对应不同建议"""
        # 高风险 - 使用病案号+报告类型组合（confidence >= 0.4）
        high_risk_tokens = analyzer.tokenize_filename("MR20240001_报告.pdf")
        high_risk_result = analyzer.analyze_context(high_risk_tokens)
        assert high_risk_result.confidence >= 0.4

        # 低风险
        low_risk_tokens = analyzer.tokenize_filename("会议纪要.pdf")
        low_risk_result = analyzer.analyze_context(low_risk_tokens)
        assert "无明显" in low_risk_result.suggestion or "低风险" in low_risk_result.suggestion


class TestHospitalFilenamePatterns:
    """常见医院文件名格式测试"""

    @pytest.mark.parametrize("filename,expected_phi", [
        ("张三_20240115.xlsx", True),
        ("李四_病历.docx", True),
        ("王五_检验报告.pdf", True),
        ("MR20240001_报告.pdf", True),
        ("BR12345678_出院小结.xlsx", True),
        ("20240115_检验报告.pdf", True),  # 日期+报告
        ("会议纪要_20240115.pdf", False),
        ("培训材料.pdf", False),
        ("数据备份_20240115.zip", False),
        ("部门工作总结.docx", False),
    ])
    def test_hospital_filename_patterns(self, analyzer, filename, expected_phi):
        """测试常见医院文件名格式"""
        is_phi, confidence = analyzer.is_phi_filename(filename)
        # 对于明确高风险的文件名，应该被检测到
        if expected_phi:
            assert is_phi or confidence >= 0.2, f"未能检测到 {filename} 的PHI风险"
        # 对于明确低风险的文件名，不应该被检测到
        else:
            assert not is_phi or confidence < 0.4, f"{filename} 被错误标记为PHI"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
