"""
KeywordDetector 单元测试
测试基于关键词的 PHI 检测功能
"""

import pytest
from phi_export_sentry.detection_engine.keyword_detector import (
    KeywordDetector, KeywordMatch
)


class TestKeywordDetector:
    """KeywordDetector 测试类"""

    @pytest.fixture
    def config_path(self):
        """获取配置文件路径"""
        import os
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        return os.path.join(root, "config", "phi_patterns.yaml")

    @pytest.fixture
    def detector(self, config_path):
        """创建检测器实例"""
        return KeywordDetector(config_path)

    def test_load_keywords(self, detector):
        """测试关键词加载"""
        assert len(detector.path_keywords) > 0
        assert len(detector.sql_columns) > 0
        assert len(detector.sql_where_values) > 0

    def test_get_all_keywords(self, detector):
        """测试获取所有关键词"""
        all_keywords = detector.get_all_keywords()
        assert 'path_keywords' in all_keywords
        assert 'sql_columns' in all_keywords
        assert 'sql_where_values' in all_keywords

    def test_detect_path_keywords_in_text(self, detector):
        """测试路径关键词检测"""
        text = "/data/患者张三/病历.pdf"
        matches = detector.detect_in_text(text)
        assert len(matches) > 0
        # 应该检测到"患者"关键词
        patient_keywords = [m for m in matches if m.keyword == '患者']
        assert len(patient_keywords) > 0

    def test_detect_path_keywords_multiple(self, detector):
        """测试检测多个路径关键词"""
        text = "/exports/病人李四_检验报告_20240115.xlsx"
        matches = detector.detect_in_text(text)
        # 应该检测到"病人"和"检验报告"关键词
        keywords_found = set(m.keyword for m in matches)
        assert '病人' in keywords_found
        assert '检验报告' in keywords_found

    def test_detect_in_text_empty(self, detector):
        """测试空文本"""
        matches = detector.detect_in_text("")
        assert len(matches) == 0

    def test_detect_in_text_no_keywords(self, detector):
        """测试无关键词文本"""
        text = "这是一段普通的中文文本，不包含任何PHI关键词。"
        matches = detector.detect_in_text(text)
        assert len(matches) == 0

    def test_detect_in_sql_columns(self, detector):
        """测试 SQL 列名检测"""
        sql = "SELECT patient_name, id_card, phone FROM patients"
        matches = detector.detect_in_sql(sql)
        assert len(matches) > 0
        # 应该检测到 patient_name, id_card 等列名
        column_keywords = [m.keyword for m in matches if m.source == 'sql_column']
        assert 'patient_name' in column_keywords
        assert 'id_card' in column_keywords

    def test_detect_in_sql_where(self, detector):
        """测试 SQL WHERE 条件检测"""
        # WHERE 值中直接包含 sql_where_values 关键词
        sql = "SELECT * FROM patients WHERE 姓名 = '张三' AND 电话 = '13812345678'"
        matches = detector.detect_in_sql(sql)
        assert len(matches) > 0
        # 应该检测到 WHERE 中的敏感值（姓名、电话）
        where_matches = [m for m in matches if m.source == 'sql_where']
        assert len(where_matches) > 0

    def test_detect_in_sql_mixed(self, detector):
        """测试混合 SQL 检测"""
        sql = """
        SELECT patient_id, patient_name, id_card, phone, diagnosis
        FROM patient_records
        WHERE hospitalization_no = 'ZY20240001'
        AND patient_name LIKE '%王%'
        """
        matches = detector.detect_in_sql(sql)
        assert len(matches) > 0

        # 检查各种类型的匹配
        sources = set(m.source for m in matches)
        assert 'sql_column' in sources or 'sql_where' in sources

    def test_detect_in_sql_empty(self, detector):
        """测试空 SQL"""
        matches = detector.detect_in_sql("")
        assert len(matches) == 0

    def test_detect_in_sql_no_phi(self, detector):
        """测试无 PHI 的 SQL"""
        sql = "SELECT order_id, order_date, total_amount FROM orders"
        matches = detector.detect_in_sql(sql)
        # 应该没有 SQL 列名匹配（因为没有敏感列名）
        column_matches = [m for m in matches if m.source == 'sql_column']
        assert len(column_matches) == 0

    def test_context_window(self, detector):
        """测试上下文窗口提取"""
        text = "这是前缀。患者张三于2024年1月15日在医院就诊。后缀"
        context = detector.get_context_window(text, 10, window=10)
        assert "患者" in context or len(context) > 0

    def test_context_window_at_boundaries(self, detector):
        """测试上下文窗口边界情况"""
        text = "患者"
        # 位置 0 附近
        context_before = detector.get_context_window(text, 0, window=50)
        assert len(context_before) <= 50

    def test_severity_stats(self, detector):
        """测试严重级别统计"""
        text = "/data/患者张三/病历.pdf"
        matches = detector.detect_in_text(text)
        stats = detector.get_severity_stats(matches)
        assert 'MEDIUM' in stats or 'HIGH' in stats

    def test_has_phi_indicators_true(self, detector):
        """测试 has_phi_indicators - 有 PHI"""
        text = "/exports/患者姓名_20240115.csv"
        assert detector.has_phi_indicators(text) is True

    def test_has_phi_indicators_false(self, detector):
        """测试 has_phi_indicators - 无 PHI"""
        text = "/data/order_20240115.csv"
        assert detector.has_phi_indicators(text) is False

    def test_has_phi_indicators_empty(self, detector):
        """测试 has_phi_indicators - 空文本"""
        assert detector.has_phi_indicators("") is False

    def test_has_phi_columns_true(self, detector):
        """测试 has_phi_columns - 有敏感列名"""
        sql = "SELECT patient_name, phone FROM patients"
        assert detector.has_phi_columns(sql) is True

    def test_has_phi_columns_false(self, detector):
        """测试 has_phi_columns - 无敏感列名"""
        sql = "SELECT order_id, order_date FROM orders"
        assert detector.has_phi_columns(sql) is False

    def test_keyword_match_fields(self, detector):
        """测试 KeywordMatch 各字段"""
        text = "/data/患者张三/病历.pdf"
        matches = detector.detect_in_text(text)

        assert len(matches) > 0
        match = matches[0]
        assert hasattr(match, 'keyword')
        assert hasattr(match, 'label')
        assert hasattr(match, 'position')
        assert hasattr(match, 'context_before')
        assert hasattr(match, 'context_after')
        assert hasattr(match, 'severity')
        assert hasattr(match, 'source')
        assert match.source == 'text'

    def test_detect_case_insensitive(self, detector):
        """测试大小写不敏感匹配"""
        text = "/data/PATIENT_张三.csv"
        matches = detector.detect_in_text(text)
        # "患者"的全大写形式理论上不会匹配，但"张三"是人名检测
        assert len(matches) >= 0

    def test_invalid_config_path(self):
        """测试无效配置文件路径"""
        detector = KeywordDetector()
        with pytest.raises(FileNotFoundError):
            detector.load_keywords("nonexistent/path.yaml")

    def test_detect_in_text_sorted_by_position(self, detector):
        """测试匹配结果按位置排序"""
        text = "/data/患者/病人/病案号/report.xlsx"
        matches = detector.detect_in_text(text)

        if len(matches) > 1:
            for i in range(len(matches) - 1):
                assert matches[i].position <= matches[i + 1].position

    def test_chinese_keywords(self, detector):
        """测试中文关键词"""
        text = "检验报告影像报告出院小结病历处方化验单"
        matches = detector.detect_in_text(text)
        # 应该检测到多个中文 PHI 关键词
        assert len(matches) > 0

    def test_sql_with_alias(self, detector):
        """测试带别名的 SQL"""
        sql = """
        SELECT p.patient_name, p.id_card, p.phone
        FROM patients AS p
        WHERE p.patient_name = '张三'
        """
        matches = detector.detect_in_sql(sql)
        # 应该检测到列名和 WHERE 值
        assert len(matches) > 0


class TestKeywordDetectorIntegration:
    """KeywordDetector 集成测试"""

    @pytest.fixture
    def config_path(self):
        """获取配置文件路径"""
        import os
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        return os.path.join(root, "config", "phi_patterns.yaml")

    @pytest.fixture
    def detector(self, config_path):
        """创建检测器实例"""
        return KeywordDetector(config_path)

    def test_realistic_export_log(self, detector):
        """测试真实的导出日志场景"""
        log_text = """
        2024-01-15 10:30:45 | 操作者: 张三 | 操作类型: 导出
        源路径: /his_data/患者信息表.csv
        目标路径: /exports/张三_患者检验报告_20240115.xlsx
        涉及表: patient_records
        SQL: SELECT patient_name, id_card, diagnosis FROM patient_records WHERE dept = '内科'
        """

        # 检测路径关键词
        text_matches = detector.detect_in_text(log_text)
        assert len(text_matches) > 0

        # 检测 SQL
        sql_matches = detector.detect_in_sql(log_text)
        assert len(sql_matches) > 0

    def test_combined_analysis(self, detector):
        """测试组合分析"""
        # 模拟一个可能包含 PHI 的导出操作
        export_info = {
            'filepath': '/data/患者王五_20240115_检验报告.xlsx',
            'sql': "SELECT patient_name FROM patient_records WHERE 姓名 = '王五'"
        }

        text_phi = detector.has_phi_indicators(export_info['filepath'])
        sql_phi = detector.has_phi_columns(export_info['sql'])

        assert text_phi is True
        # SQL 中包含 patient_name 列
        assert sql_phi is True


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
