"""
文件类型指纹识别模块
根据文件扩展名和 Magic Number 判断文件类型，对不同文件类型应用不同的 PHI 检测策略
"""

import os
import struct
from enum import Enum
from pathlib import Path
from typing import Optional, List


class FileType(Enum):
    """支持的文件类型枚举"""
    XLSX = "xlsx"
    CSV = "csv"
    PDF = "pdf"
    DOCX = "docx"
    TXT = "txt"
    JSON = "json"
    XML = "xml"
    UNKNOWN = "unknown"


# Magic Number 签名定义
MAGIC_SIGNATURES = {
    FileType.XLSX: [
        (b'PK\x03\x04', 0),  # ZIP-based Office documents
    ],
    FileType.PDF: [
        (b'%PDF-', 0),
    ],
    FileType.DOCX: [
        (b'PK\x03\x04', 0),  # Same as XLSX, ZIP-based
    ],
}

# 文件扩展名到 FileType 的映射
EXTENSION_MAP = {
    '.xlsx': FileType.XLSX,
    '.xls': FileType.XLSX,
    '.csv': FileType.CSV,
    '.pdf': FileType.PDF,
    '.docx': FileType.DOCX,
    '.doc': FileType.DOCX,
    '.txt': FileType.TXT,
    '.json': FileType.JSON,
    '.xml': FileType.XML,
}


def detect_file_type(filepath: str) -> FileType:
    """检测文件类型

    综合使用扩展名和 Magic Number 判断文件类型。
    优先使用 Magic Number（更准确），扩展名作为后备。

    Args:
        filepath: 文件路径

    Returns:
        FileType: 检测到的文件类型
    """
    path = Path(filepath)

    if not path.exists():
        raise FileNotFoundError(f"文件不存在: {filepath}")

    # 首先尝试通过 Magic Number 判断
    magic_type = _detect_by_magic_number(path)
    if magic_type != FileType.UNKNOWN:
        # 如果是 ZIP 类型（XLSX/DOCX），需要通过扩展名进一步区分
        if magic_type == FileType.XLSX:
            ext = path.suffix.lower()
            if ext == '.docx' or ext == '.doc':
                return FileType.DOCX
            return FileType.XLSX
        return magic_type

    # 通过扩展名判断
    ext = path.suffix.lower()
    return EXTENSION_MAP.get(ext, FileType.UNKNOWN)


def _detect_by_magic_number(path: Path) -> FileType:
    """通过 Magic Number 检测文件类型

    读取文件头部字节，与已知的 Magic Number 签名匹配。

    Args:
        path: 文件路径

    Returns:
        FileType: 检测到的文件类型，如果未识别则返回 UNKNOWN
    """
    try:
        with open(path, 'rb') as f:
            header = f.read(16)

        # 检查 PDF
        for signature, offset in MAGIC_SIGNATURES.get(FileType.PDF, []):
            if header.startswith(signature):
                return FileType.PDF

        # 检查 ZIP 类型（XLSX/DOCX）
        for signature, offset in MAGIC_SIGNATURES.get(FileType.XLSX, []):
            if header.startswith(signature):
                return FileType.XLSX  # 暂时返回 XLSX，后续通过扩展名区分

        return FileType.UNKNOWN

    except Exception:
        return FileType.UNKNOWN


def get_phi_patterns_for_type(file_type: FileType) -> List[str]:
    """根据文件类型获取应重点检测的 PHI 模式

    不同文件类型采用不同的 PHI 检测策略：
    - XLSX/CSV: 重点检测单元格内容中的 PHI
    - PDF/DOCX: 重点检测文件名和元数据
    - TXT: 全文检测

    Args:
        file_type: 文件类型

    Returns:
        List[str]: 应重点检测的模式名称列表
    """
    patterns = {
        FileType.XLSX: [
            'id_card',
            'mobile',
            'medical_record_no',
            'hospitalization_no',
            'outpatient_no',
            'health_card_no',
            'chinese_name',
            'date_name_combination',
            'email',
            'address',
        ],
        FileType.CSV: [
            'id_card',
            'mobile',
            'medical_record_no',
            'hospitalization_no',
            'outpatient_no',
            'chinese_name',
            'date_name_combination',
        ],
        FileType.PDF: [
            'filename_phi',  # 文件名中的 PHI
            'path_keywords',  # 路径中的 PHI 指示词
            'chinese_name',   # 文档内可能出现的姓名
        ],
        FileType.DOCX: [
            'filename_phi',
            'path_keywords',
            'chinese_name',
            'date_name_combination',
        ],
        FileType.TXT: [
            'id_card',
            'mobile',
            'medical_record_no',
            'hospitalization_no',
            'outpatient_no',
            'health_card_no',
            'chinese_name',
            'date_name_combination',
            'email',
            'address',
        ],
        FileType.JSON: [
            'id_card',
            'mobile',
            'medical_record_no',
            'chinese_name',
        ],
        FileType.XML: [
            'id_card',
            'mobile',
            'medical_record_no',
            'chinese_name',
        ],
        FileType.UNKNOWN: [
            'id_card',
            'mobile',
            'medical_record_no',
            'chinese_name',
            'path_keywords',
        ],
    }

    return patterns.get(file_type, patterns[FileType.UNKNOWN])


def get_file_type_info(filepath: str) -> dict:
    """获取文件的完整类型信息

    Args:
        filepath: 文件路径

    Returns:
        dict: 包含 file_type、extension、is_zip_based、recommended_patterns 等信息
    """
    path = Path(filepath)
    file_type = detect_file_type(filepath)

    info = {
        'filepath': str(path.absolute()),
        'filename': path.name,
        'extension': path.suffix.lower(),
        'file_type': file_type.value,
        'is_zip_based': file_type in [FileType.XLSX, FileType.DOCX],
        'is_text_based': file_type in [FileType.CSV, FileType.TXT, FileType.JSON, FileType.XML],
        'recommended_patterns': get_phi_patterns_for_type(file_type),
        'size_bytes': path.stat().st_size if path.exists() else 0,
    }

    return info


def suggest_detection_strategy(file_type: FileType) -> str:
    """根据文件类型建议检测策略

    Args:
        file_type: 文件类型

    Returns:
        str: 检测策略描述
    """
    strategies = {
        FileType.XLSX: (
            "使用 openpyxl 读取单元格内容，对每个单元格内容进行 PHI 检测。"
            "同时检查工作表名称和单元格公式中的路径引用。"
        ),
        FileType.CSV: (
            "直接读取文件内容，按行分割后对每个字段进行 PHI 检测。"
            "注意：第一行可能是表头，应单独处理。"
        ),
        FileType.PDF: (
            "使用 PyPDF2 或 pdfplumber 提取文本内容。"
            "重点检查文件元数据（作者、标题）和前3页内容。"
        ),
        FileType.DOCX: (
            "使用 python-docx 提取段落和表格内容。"
            "同时检查文档属性中的元数据。"
        ),
        FileType.TXT: (
            "直接读取全文内容进行 PHI 检测。"
            "对于大文件（>10MB），建议分块处理。"
        ),
        FileType.JSON: (
            "使用 json.loads 解析内容，递归遍历所有字符串值进行检测。"
            "忽略键名，只检测值内容。"
        ),
        FileType.XML: (
            "使用 xml.etree.ElementTree 解析，提取所有文本节点进行检测。"
            "忽略标签名称。"
        ),
        FileType.UNKNOWN: (
            "尝试按文本方式读取，检测文件名和前1KB内容。"
            "建议人工确认文件类型。"
        ),
    }

    return strategies.get(file_type, strategies[FileType.UNKNOWN])
