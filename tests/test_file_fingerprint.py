"""
文件类型指纹识别模块测试
"""

import os
import tempfile
import pytest
from pathlib import Path

from phi_export_sentry.detection_engine.file_fingerprint import (
    FileType,
    detect_file_type,
    get_phi_patterns_for_type,
    get_file_type_info,
    suggest_detection_strategy,
)


class TestDetectFileType:
    """测试 detect_file_type 函数"""

    def test_detect_csv_by_extension(self):
        """测试通过扩展名检测 CSV 文件"""
        with tempfile.NamedTemporaryFile(suffix='.csv', delete=False) as f:
            f.write(b'name,value\n1,2\n')
            csv_path = f.name

        try:
            result = detect_file_type(csv_path)
            assert result == FileType.CSV
        finally:
            os.unlink(csv_path)

    def test_detect_txt_by_extension(self):
        """测试通过扩展名检测 TXT 文件"""
        with tempfile.NamedTemporaryFile(suffix='.txt', delete=False) as f:
            f.write(b'hello world')
            txt_path = f.name

        try:
            result = detect_file_type(txt_path)
            assert result == FileType.TXT
        finally:
            os.unlink(txt_path)

    def test_detect_json_by_extension(self):
        """测试通过扩展名检测 JSON 文件"""
        with tempfile.NamedTemporaryFile(suffix='.json', delete=False) as f:
            f.write(b'{"key": "value"}')
            json_path = f.name

        try:
            result = detect_file_type(json_path)
            assert result == FileType.JSON
        finally:
            os.unlink(json_path)

    def test_detect_xlsx_by_magic_number(self):
        """测试通过 Magic Number 检测 XLSX 文件"""
        # XLSX 文件以 PK (ZIP) 开头
        xlsx_content = b'PK\x03\x04\x14\x00\x00\x00\x08\x00' + b'\x00' * 100
        with tempfile.NamedTemporaryFile(suffix='.xlsx', delete=False) as f:
            f.write(xlsx_content)
            xlsx_path = f.name

        try:
            result = detect_file_type(xlsx_path)
            assert result == FileType.XLSX
        finally:
            os.unlink(xlsx_path)

    def test_detect_pdf_by_magic_number(self):
        """测试通过 Magic Number 检测 PDF 文件"""
        pdf_content = b'%PDF-1.4\n%\xc7\xc1\xd0\xd2' + b'\x00' * 100
        with tempfile.NamedTemporaryFile(suffix='.pdf', delete=False) as f:
            f.write(pdf_content)
            pdf_path = f.name

        try:
            result = detect_file_type(pdf_path)
            assert result == FileType.PDF
        finally:
            os.unlink(pdf_path)

    def test_detect_unknown_type(self):
        """测试未知文件类型"""
        with tempfile.NamedTemporaryFile(suffix='.xyz', delete=False) as f:
            f.write(b'unknown content')
            xyz_path = f.name

        try:
            result = detect_file_type(xyz_path)
            assert result == FileType.UNKNOWN
        finally:
            os.unlink(xyz_path)

    def test_detect_file_not_found(self):
        """测试文件不存在时抛出异常"""
        with pytest.raises(FileNotFoundError):
            detect_file_type('/nonexistent/file.txt')


class TestGetPhiPatternsForType:
    """测试 get_phi_patterns_for_type 函数"""

    def test_csv_patterns(self):
        """测试 CSV 文件的 PHI 模式"""
        patterns = get_phi_patterns_for_type(FileType.CSV)
        assert 'id_card' in patterns
        assert 'mobile' in patterns
        assert 'medical_record_no' in patterns
        assert 'chinese_name' in patterns

    def test_xlsx_patterns(self):
        """测试 XLSX 文件的 PHI 模式"""
        patterns = get_phi_patterns_for_type(FileType.XLSX)
        assert 'id_card' in patterns
        assert 'mobile' in patterns
        assert 'medical_record_no' in patterns
        assert len(patterns) > len(get_phi_patterns_for_type(FileType.CSV))

    def test_pdf_patterns(self):
        """测试 PDF 文件的 PHI 模式"""
        patterns = get_phi_patterns_for_type(FileType.PDF)
        assert 'filename_phi' in patterns
        assert 'path_keywords' in patterns
        assert 'chinese_name' in patterns

    def test_txt_patterns(self):
        """测试 TXT 文件的 PHI 模式"""
        patterns = get_phi_patterns_for_type(FileType.TXT)
        assert 'id_card' in patterns
        assert 'mobile' in patterns
        assert 'chinese_name' in patterns

    def test_unknown_patterns(self):
        """测试未知文件的默认 PHI 模式"""
        patterns = get_phi_patterns_for_type(FileType.UNKNOWN)
        assert 'id_card' in patterns
        assert 'mobile' in patterns


class TestGetFileTypeInfo:
    """测试 get_file_type_info 函数"""

    def test_get_info_for_csv(self):
        """测试获取 CSV 文件信息"""
        with tempfile.NamedTemporaryFile(suffix='.csv', delete=False) as f:
            f.write(b'name,value\ntest,data\n')
            csv_path = f.name

        try:
            info = get_file_type_info(csv_path)
            assert info['file_type'] == FileType.CSV.value
            assert info['extension'] == '.csv'
            assert info['is_text_based'] is True
            assert info['is_zip_based'] is False
            assert 'id_card' in info['recommended_patterns']
            assert info['size_bytes'] > 0
        finally:
            os.unlink(csv_path)

    def test_get_info_for_xlsx(self):
        """测试获取 XLSX 文件信息"""
        xlsx_content = b'PK\x03\x04\x14\x00\x00\x00\x08\x00' + b'\x00' * 100
        with tempfile.NamedTemporaryFile(suffix='.xlsx', delete=False) as f:
            f.write(xlsx_content)
            xlsx_path = f.name

        try:
            info = get_file_type_info(xlsx_path)
            assert info['file_type'] == FileType.XLSX.value
            assert info['is_zip_based'] is True
            assert info['is_text_based'] is False
        finally:
            os.unlink(xlsx_path)


class TestSuggestDetectionStrategy:
    """测试 suggest_detection_strategy 函数"""

    def test_csv_strategy(self):
        """测试 CSV 检测策略"""
        strategy = suggest_detection_strategy(FileType.CSV)
        assert '字段' in strategy or 'field' in strategy.lower()
        assert '表头' in strategy

    def test_pdf_strategy(self):
        """测试 PDF 检测策略"""
        strategy = suggest_detection_strategy(FileType.PDF)
        assert 'PyPDF2' in strategy or 'pdfplumber' in strategy
        assert '元数据' in strategy

    def test_unknown_strategy(self):
        """测试未知文件类型的策略"""
        strategy = suggest_detection_strategy(FileType.UNKNOWN)
        assert '文本' in strategy or 'text' in strategy.lower()
        assert '人工' in strategy or 'manual' in strategy.lower()


class TestFileTypeEnum:
    """测试 FileType 枚举"""

    def test_file_type_values(self):
        """测试 FileType 枚举值"""
        assert FileType.XLSX.value == "xlsx"
        assert FileType.CSV.value == "csv"
        assert FileType.PDF.value == "pdf"
        assert FileType.DOCX.value == "docx"
        assert FileType.TXT.value == "txt"
        assert FileType.UNKNOWN.value == "unknown"

    def test_file_type_from_value(self):
        """测试通过值获取 FileType"""
        assert FileType("xlsx") == FileType.XLSX
        assert FileType("csv") == FileType.CSV
        assert FileType("unknown") == FileType.UNKNOWN
