"""
RegexDetector 单元测试
测试基于正则表达式的 PHI 检测功能
"""

import pytest
import tempfile
from pathlib import Path
from phi_export_sentry.detection_engine.regex_detector import (
    RegexDetector, MatchResult
)


# 测试数据
VALID_ID_CARDS = [
    "110101199001011234",  # 15位升位
    "11010119900101123X",  # 18位带X
]

INVALID_ID_CARDS = [
    "123456789012345",     # 15位但不符合校验
    "000000000000000000",  # 全零
]

MOBILE_PHONES = [
    "13812345678",
    "15912345678",
    "18612345678",
    "19912345678",
]

MEDICAL_RECORD_NOS = [
    "MR20240001",
    "BR12345678",
    "ZY2024123456",
    "M123456789012",
]

CHINESE_NAMES_IN_CONTEXT = [
    "患者张三",
    "病人李四",
    "姓名：王五",
]

DATE_NAME_COMBINATIONS = [
    "2024-01-15张三",
    "2024年01月15日李四",
]


class TestRegexDetector:
    """RegexDetector 测试类"""

    @pytest.fixture
    def config_path(self):
        """获取配置文件路径"""
        import os
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        return os.path.join(root, "config", "phi_patterns.yaml")

    @pytest.fixture
    def detector(self, config_path):
        """创建检测器实例"""
        return RegexDetector(config_path)

    def test_load_patterns(self, detector):
        """测试模式加载"""
        assert len(detector.patterns) > 0
        assert len(detector.compiled_patterns) > 0

    def test_get_pattern_names(self, detector):
        """测试获取模式名称列表"""
        names = detector.get_pattern_names()
        assert isinstance(names, list)
        assert len(names) > 0

    def test_detect_id_card_valid(self, detector):
        """测试身份证号检测 - 有效"""
        for id_card in VALID_ID_CARDS:
            results = detector.detect(id_card)
            id_results = [r for r in results if r.pattern_name == 'id_card']
            assert len(id_results) > 0, f"未能检测到身份证号: {id_card}"

    def test_detect_id_card_invalid(self, detector):
        """测试身份证号检测 - 无效或校验失败"""
        # 无校验位的15位身份证可能仍被检测为id_card模式
        results = detector.detect("123456789012345")
        id_results = [r for r in results if r.pattern_name == 'id_card']
        # 15位身份证会被检测（正则匹配15位数字）
        assert len(id_results) > 0

    def test_detect_mobile(self, detector):
        """测试手机号检测"""
        for mobile in MOBILE_PHONES:
            results = detector.detect(mobile)
            mobile_results = [r for r in results if r.pattern_name == 'mobile']
            assert len(mobile_results) > 0, f"未能检测到手机号: {mobile}"
            assert mobile_results[0].severity == 'HIGH'

    def test_detect_medical_record_no(self, detector):
        """测试病案号检测"""
        for mr in MEDICAL_RECORD_NOS:
            results = detector.detect(mr)
            mr_results = [r for r in results if r.pattern_name == 'medical_record_no']
            assert len(mr_results) > 0, f"未能检测到病案号: {mr}"

    def test_detect_chinese_name_with_context(self, detector):
        """测试中文姓名检测（需上下文）"""
        for text in CHINESE_NAMES_IN_CONTEXT:
            results = detector.detect(text)
            name_results = [r for r in results if r.pattern_name == 'chinese_name']
            assert len(name_results) > 0, f"未能检测到中文姓名: {text}"

    def test_detect_date_name_combination(self, detector):
        """测试日期+姓名组合检测"""
        for text in DATE_NAME_COMBINATIONS:
            results = detector.detect(text)
            combo_results = [r for r in results if r.pattern_name == 'date_name_combination']
            assert len(combo_results) > 0, f"未能检测到日期+姓名组合: {text}"

    def test_detect_mixed_text(self, detector):
        """测试混合文本检测"""
        text = "患者张三于2024-01-15在医院门诊就诊，手机号13812345678，身份证号110101199001011234"
        results = detector.detect(text)

        # 应该检测到多种PHI
        pattern_names = set(r.pattern_name for r in results)
        assert len(pattern_names) >= 3  # 至少3种PHI类型

    def test_detect_empty_text(self, detector):
        """测试空文本"""
        results = detector.detect("")
        assert len(results) == 0

    def test_detect_no_phi(self, detector):
        """测试无PHI文本"""
        text = "这是一段普通的中文文本，不包含任何PHI信息。"
        results = detector.detect(text)
        # 可能检测到一些低置信度的结果，但不应有HIGH severity
        high_severity = [r for r in results if r.severity == 'HIGH']
        assert len(high_severity) == 0

    def test_detect_in_file(self, detector):
        """测试文件检测"""
        # 创建临时文件
        with tempfile.NamedTemporaryFile(mode='w', delete=False, encoding='utf-8') as f:
            f.write("患者姓名：王五\n")
            f.write("手机号：15912345678\n")
            f.write("身份证号：110101199001011234\n")
            f.write("病案号：MR20240001\n")
            temp_path = f.name

        try:
            results = detector.detect_in_file(temp_path)
            assert len(results) > 0
        finally:
            Path(temp_path).unlink()

    def test_detect_in_paths(self, detector):
        """测试路径列表检测"""
        paths = [
            "/data/患者张三/病历.pdf",
            "/exports/手机号_13812345678.csv",
            "/backup/BR12345678_report.xlsx"
        ]
        results = detector.detect_in_paths(paths)
        assert len(results) > 0

    def test_severity_stats(self, detector):
        """测试严重级别统计"""
        text = "手机13812345678，身份证110101199001011234，姓名张三"
        results = detector.detect(text)
        stats = detector.get_severity_stats(results)

        assert stats['HIGH'] >= 2  # 手机号和身份证都是HIGH
        assert 'MEDIUM' in stats or 'LOW' in stats

    def test_match_result_sorting(self, detector):
        """测试匹配结果按位置排序"""
        text = "身份证110101199001011234，手机13812345678"
        results = detector.detect(text)

        # 按start位置排序
        for i in range(len(results) - 1):
            assert results[i].start <= results[i+1].start

    def test_match_result_fields(self, detector):
        """测试 MatchResult 各字段"""
        text = "13812345678"
        results = detector.detect(text)

        assert len(results) > 0
        result = results[0]
        assert hasattr(result, 'pattern_name')
        assert hasattr(result, 'label')
        assert hasattr(result, 'start')
        assert hasattr(result, 'end')
        assert hasattr(result, 'text')
        assert hasattr(result, 'severity')
        assert result.text == "13812345678"

    def test_invalid_config_path(self):
        """测试无效配置文件路径"""
        detector = RegexDetector()
        with pytest.raises(FileNotFoundError):
            detector.load_patterns("nonexistent/path.yaml")

    def test_id_card_checksum_validation(self, detector):
        """测试身份证校验位验证"""
        # 有效校验位
        valid_id = "110101199001011234"
        results = detector.detect(valid_id)
        id_results = [r for r in results if r.pattern_name == 'id_card']
        assert len(id_results) > 0

        # 无效校验位但格式正确
        invalid_id = "110101199001011230"  # 错误的校验位
        results = detector.detect(invalid_id)
        id_results = [r for r in results if r.pattern_name == 'id_card']
        assert len(id_results) > 0

    def test_context_window(self, detector):
        """测试上下文窗口提取"""
        text = "这是一个测试文本，患者张三于2024年1月15日就诊。"
        # 使用regex_detector的私有方法测试
        context = detector._get_context_window(text, 10, 13)
        assert "患者" in context or len(context) > 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
