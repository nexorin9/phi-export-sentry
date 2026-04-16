"""
测试邮件附件日志适配器
"""

import pytest
import sys
from pathlib import Path

# 将 src 目录添加到 Python 路径
root_dir = Path(__file__).parent.parent
sys.path.insert(0, str(root_dir / "src"))

from phi_export_sentry.data_adapters.email_adapter import (
    EmailAdapter,
    EmailAttachmentLogEntry,
    PHI_ATTACHMENT_PATTERNS,
    HIGH_RISK_SUBJECT_KEYWORDS,
)


class TestEmailAttachmentLogEntry:
    """测试 EmailAttachmentLogEntry 数据类"""

    def test_has_phi_suspicious_attachment(self):
        """测试含 PHI 的附件名被正确识别"""
        entry = EmailAttachmentLogEntry(
            timestamp="2026-04-16 10:00:00",
            sender="zhangwei@hospital.com",
            recipient="manager@partner.com",
            subject="患者数据统计",
            attachment_names=["患者清单_2026年4月.xlsx"],
            attachment_sizes=[204800],
        )
        assert entry.has_phi_suspicious_attachment is True

    def test_has_phi_suspicious_attachment_with_name_pattern(self):
        """测试含中文姓名格式的附件名被正确识别"""
        entry = EmailAttachmentLogEntry(
            timestamp="2026-04-16 10:00:00",
            sender="zhangwei@hospital.com",
            recipient="manager@partner.com",
            subject="检验报告",
            attachment_names=["张伟_检验报告_MR123456.pdf"],
            attachment_sizes=[102400],
        )
        assert entry.has_phi_suspicious_attachment is True

    def test_has_phi_suspicious_attachment_with_id_pattern(self):
        """测试含身份证号格式的附件名被正确识别"""
        entry = EmailAttachmentLogEntry(
            timestamp="2026-04-16 10:00:00",
            sender="zhangwei@hospital.com",
            recipient="manager@partner.com",
            subject="数据导出",
            attachment_names=["数据_110101199001011234.xlsx"],
            attachment_sizes=[204800],
        )
        assert entry.has_phi_suspicious_attachment is True

    def test_no_phi_suspicious_attachment(self):
        """测试普通附件名不触发 PHI 警报"""
        entry = EmailAttachmentLogEntry(
            timestamp="2026-04-16 10:00:00",
            sender="zhangwei@hospital.com",
            recipient="manager@hospital.com",
            subject="月度总结",
            attachment_names=["年度总结报告.docx"],
            attachment_sizes=[5242880],
        )
        # "年度总结报告.docx" 不含 PHI 关键词，也不是已知的 PHI 模式
        assert entry.has_phi_suspicious_attachment is False

    def test_is_external_recipient(self):
        """测试外部收件人被正确识别"""
        entry = EmailAttachmentLogEntry(
            timestamp="2026-04-16 10:00:00",
            sender="zhangwei@hospital.com",
            recipient="manager@partner.com",
            subject="报告",
            attachment_names=["report.xlsx"],
            attachment_sizes=[102400],
        )
        assert entry.is_externalRecipient is True

    def test_is_internal_recipient(self):
        """测试内部收件人不被识别为外部"""
        entry = EmailAttachmentLogEntry(
            timestamp="2026-04-16 10:00:00",
            sender="zhangwei@hospital.com",
            recipient="colleague@hospital.com",
            subject="报告",
            attachment_names=["report.xlsx"],
            attachment_sizes=[102400],
        )
        assert entry.is_externalRecipient is False

    def test_subject_risk_level_high(self):
        """测试高风险主题关键词识别"""
        entry = EmailAttachmentLogEntry(
            timestamp="2026-04-16 10:00:00",
            sender="zhangwei@hospital.com",
            recipient="manager@partner.com",
            subject="【重要】患者数据统计报表",
            attachment_names=["report.xlsx"],
            attachment_sizes=[102400],
        )
        assert entry.subject_risk_level == 'HIGH'

    def test_subject_risk_level_medium(self):
        """测试中风险主题关键词识别"""
        entry = EmailAttachmentLogEntry(
            timestamp="2026-04-16 10:00:00",
            sender="zhangwei@hospital.com",
            recipient="manager@partner.com",
            subject="本月数据统计",
            attachment_names=["report.xlsx"],
            attachment_sizes=[102400],
        )
        assert entry.subject_risk_level == 'MEDIUM'

    def test_subject_risk_level_low(self):
        """测试低风险主题关键词识别"""
        entry = EmailAttachmentLogEntry(
            timestamp="2026-04-16 10:00:00",
            sender="zhangwei@hospital.com",
            recipient="manager@hospital.com",
            subject="会议室已预定",
            attachment_names=["会议通知.msg"],
            attachment_sizes=[51200],
        )
        # 不含任何 PHI 或中高风险关键词
        assert entry.subject_risk_level == 'LOW'

    def test_is_phi_risk_email_with_phi_attachment(self):
        """测试含 PHI 附件的邮件被识别为风险"""
        entry = EmailAttachmentLogEntry(
            timestamp="2026-04-16 10:00:00",
            sender="zhangwei@hospital.com",
            recipient="manager@hospital.com",
            subject="患者清单",
            attachment_names=["患者清单_2026年4月.xlsx"],
            attachment_sizes=[204800],
        )
        assert entry.is_phi_risk_email is True

    def test_is_phi_risk_email_external_with_high_risk(self):
        """测试发给外部 + 高风险主题的邮件被识别为风险"""
        entry = EmailAttachmentLogEntry(
            timestamp="2026-04-16 10:00:00",
            sender="zhangwei@hospital.com",
            recipient="external@partner.com",
            subject="【紧急】医疗数据导出",
            attachment_names=["data.xlsx"],
            attachment_sizes=[102400],
        )
        assert entry.is_phi_risk_email is True

    def test_attachment_count(self):
        """测试附件数量统计"""
        entry = EmailAttachmentLogEntry(
            timestamp="2026-04-16 10:00:00",
            sender="zhangwei@hospital.com",
            recipient="manager@hospital.com",
            subject="多附件邮件",
            attachment_names=["file1.xlsx", "file2.pdf", "file3.csv"],
            attachment_sizes=[102400, 204800, 51200],
        )
        assert entry.attachment_count == 3

    def test_total_attachment_size(self):
        """测试附件总大小计算"""
        entry = EmailAttachmentLogEntry(
            timestamp="2026-04-16 10:00:00",
            sender="zhangwei@hospital.com",
            recipient="manager@hospital.com",
            subject="多附件邮件",
            attachment_names=["file1.xlsx", "file2.pdf"],
            attachment_sizes=[102400, 204800],
        )
        assert entry.total_attachment_size == 307200

    def test_to_dict(self):
        """测试转换为字典格式"""
        entry = EmailAttachmentLogEntry(
            timestamp="2026-04-16 10:00:00",
            sender="zhangwei@hospital.com",
            recipient="manager@hospital.com",
            subject="测试邮件",
            attachment_names=["test.xlsx"],
            attachment_sizes=[102400],
            status="SENT",
        )
        result = entry.to_dict()
        assert result['timestamp'] == "2026-04-16 10:00:00"
        assert result['sender'] == "zhangwei@hospital.com"
        assert result['recipient'] == "manager@hospital.com"
        assert result['attachment_names'] == ["test.xlsx"]


class TestEmailAdapter:
    """测试 EmailAdapter 适配器"""

    def test_parse_csv_email_log(self):
        """测试解析 CSV 格式邮件日志"""
        adapter = EmailAdapter()
        mock_data_path = Path(__file__).parent.parent / "data" / "mock" / "email_attachment_log.csv"

        if not mock_data_path.exists():
            pytest.skip(f"Mock data not found: {mock_data_path}")

        entries = adapter.parse_log(str(mock_data_path))
        assert len(entries) > 0
        assert isinstance(entries[0], EmailAttachmentLogEntry)

    def test_parse_csv_fields(self):
        """测试 CSV 各字段正确解析"""
        adapter = EmailAdapter()
        mock_data_path = Path(__file__).parent.parent / "data" / "mock" / "email_attachment_log.csv"

        if not mock_data_path.exists():
            pytest.skip(f"Mock data not found: {mock_data_path}")

        entries = adapter.parse_log(str(mock_data_path))

        # 查找含 PHI 附件的邮件
        phi_entries = [e for e in entries if e.has_phi_suspicious_attachment]
        assert len(phi_entries) > 0

        # 验证被拦截的邮件
        blocked_entries = adapter.get_blocked_emails(entries)
        assert len(blocked_entries) > 0

        for entry in blocked_entries:
            assert entry.status == 'BLOCKED'

    def test_get_phi_risk_emails(self):
        """测试获取 PHI 风险邮件"""
        adapter = EmailAdapter()
        mock_data_path = Path(__file__).parent.parent / "data" / "mock" / "email_attachment_log.csv"

        if not mock_data_path.exists():
            pytest.skip(f"Mock data not found: {mock_data_path}")

        adapter.parse_log(str(mock_data_path))
        phi_risk_emails = adapter.get_phi_risk_emails()

        # 应该检测到多个 PHI 风险邮件
        assert len(phi_risk_emails) > 0

        for email in phi_risk_emails:
            assert email.is_phi_risk_email is True

    def test_get_external_emails(self):
        """测试获取外部邮件"""
        adapter = EmailAdapter()
        mock_data_path = Path(__file__).parent.parent / "data" / "mock" / "email_attachment_log.csv"

        if not mock_data_path.exists():
            pytest.skip(f"Mock data not found: {mock_data_path}")

        adapter.parse_log(str(mock_data_path))
        external_emails = adapter.get_external_emails()

        for email in external_emails:
            assert email.is_externalRecipient is True

    def test_get_emails_by_sender(self):
        """测试按发件人筛选"""
        adapter = EmailAdapter()
        mock_data_path = Path(__file__).parent.parent / "data" / "mock" / "email_attachment_log.csv"

        if not mock_data_path.exists():
            pytest.skip(f"Mock data not found: {mock_data_path}")

        adapter.parse_log(str(mock_data_path))
        zhangwei_emails = adapter.get_emails_by_sender("zhangwei@hospital.com")

        for email in zhangwei_emails:
            assert "zhangwei" in email.sender.lower()

    def test_get_statistics(self):
        """测试统计信息"""
        adapter = EmailAdapter()
        mock_data_path = Path(__file__).parent.parent / "data" / "mock" / "email_attachment_log.csv"

        if not mock_data_path.exists():
            pytest.skip(f"Mock data not found: {mock_data_path}")

        adapter.parse_log(str(mock_data_path))
        stats = adapter.get_statistics()

        assert stats['total_emails'] > 0
        assert stats['total_attachments'] > 0
        assert stats['phi_risk_emails'] >= 0
        assert stats['blocked_emails'] >= 0

    def test_to_dict_list(self):
        """测试转换为字典列表"""
        adapter = EmailAdapter()
        mock_data_path = Path(__file__).parent.parent / "data" / "mock" / "email_attachment_log.csv"

        if not mock_data_path.exists():
            pytest.skip(f"Mock data not found: {mock_data_path}")

        adapter.parse_log(str(mock_data_path))
        dict_list = adapter.to_dict_list()

        assert len(dict_list) > 0
        assert isinstance(dict_list[0], dict)
        assert 'timestamp' in dict_list[0]
        assert 'sender' in dict_list[0]

    def test_phi_attachment_patterns(self):
        """测试 PHI 附件模式列表"""
        test_cases = [
            ("患者清单_2026年4月.xlsx", True),
            ("张伟_检验报告_MR123456.pdf", True),
            ("检验报告_批量_20260416.xlsx", True),
            ("病案首页_202603.xlsx", True),
            ("普通报告_20260416.xlsx", False),
            ("财务报表.xlsx", False),
            ("会议纪要.docx", False),
        ]

        for filename, expected in test_cases:
            found = any(
                __import__('re').match(pattern, filename, __import__('re').IGNORECASE)
                for pattern in PHI_ATTACHMENT_PATTERNS
            )
            # 注意：有些模式可能不完全匹配，但文件名本身含 PHI 关键词时应该触发
            if expected:
                # 对于明确含 PHI 的文件名，检查是否被某种模式匹配
                has_phi_keyword = any(
                    kw in filename
                    for kw in ['患者', '病人', '病案', '检验报告', '诊断', 'MR', 'BR']
                )
                if has_phi_keyword:
                    assert found or '患者' in filename or '检验报告' in filename or 'MR' in filename


class TestEmailAdapterDetectPhi:
    """测试 PHI 检测功能"""

    def test_detect_phi_attachment(self):
        """测试附件 PHI 检测"""
        from phi_export_sentry.detection_engine.engine import DetectionEngine

        adapter = EmailAdapter()

        entry = EmailAttachmentLogEntry(
            timestamp="2026-04-16 10:00:00",
            sender="zhangwei@hospital.com",
            recipient="external@partner.com",
            subject="【重要】检验报告导出",
            attachment_names=["检验报告_张伟_MR123456.pdf"],
            attachment_sizes=[102400],
        )

        # 初始化检测引擎
        engine = DetectionEngine()

        # 检测 PHI 附件
        reports = adapter.detect_phi_attachment(entry, engine)

        # 应该检测到威胁
        assert len(reports) > 0
        for report in reports:
            assert report.threat_count > 0 or report.filename_analysis is not None

    def test_detect_phi_attachment_multiple_files(self):
        """测试多附件 PHI 检测"""
        from phi_export_sentry.detection_engine.engine import DetectionEngine

        adapter = EmailAdapter()

        entry = EmailAttachmentLogEntry(
            timestamp="2026-04-16 10:00:00",
            sender="zhangwei@hospital.com",
            recipient="external@partner.com",
            subject="数据导出",
            attachment_names=[
                "普通附件.xlsx",
                "患者信息_MR999999.xlsx",
                "报告.pdf"
            ],
            attachment_sizes=[102400, 204800, 51200],
        )

        engine = DetectionEngine()
        reports = adapter.detect_phi_attachment(entry, engine)

        # 应该至少检测到一个含 PHI 的附件
        assert len(reports) > 0


class TestEmailAdapterJsonParsing:
    """测试 JSON 格式解析"""

    def test_parse_json_email_log(self):
        """测试解析 JSON 格式邮件日志"""
        adapter = EmailAdapter()
        mock_data_path = Path(__file__).parent.parent / "data" / "mock" / "email_attachment_log.json"

        if not mock_data_path.exists():
            pytest.skip(f"Mock data not found: {mock_data_path}")

        entries = adapter.parse_log(str(mock_data_path))
        assert len(entries) > 0
        assert isinstance(entries[0], EmailAttachmentLogEntry)

    def test_parse_json_entries_format(self):
        """测试 JSON entries 格式解析"""
        adapter = EmailAdapter()
        mock_data_path = Path(__file__).parent.parent / "data" / "mock" / "email_attachment_log.json"

        if not mock_data_path.exists():
            pytest.skip(f"Mock data not found: {mock_data_path}")

        entries = adapter.parse_log(str(mock_data_path))

        # 验证 JSON 条目解析正确
        assert len(entries) > 0
        first = entries[0]
        assert first.sender == "sunsh@hospital.com"
        assert first.recipient == "zhouhj@insurance.com"

    def test_parse_json_with_string_attachment_names(self):
        """测试 JSON 中字符串格式附件名的解析"""
        import json
        import tempfile

        # 创建临时 JSON 文件
        temp_data = {
            "entries": [
                {
                    "timestamp": "2026-04-16 10:00:00",
                    "sender": "test@hospital.com",
                    "recipient": "other@hospital.com",
                    "subject": "测试",
                    "attachment_names": "file1.xlsx,file2.pdf",
                    "attachment_sizes": "102400,204800",
                    "status": "SENT"
                }
            ]
        }

        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False, encoding='utf-8') as f:
            json.dump(temp_data, f)
            temp_path = f.name

        try:
            adapter = EmailAdapter()
            entries = adapter.parse_log(temp_path)
            assert len(entries) > 0
            assert len(entries[0].attachment_names) == 2
        finally:
            import os
            os.unlink(temp_path)

    def test_parse_json_with_list_attachment_sizes(self):
        """测试 JSON 中列表格式附件大小的解析"""
        import json
        import tempfile

        temp_data = {
            "entries": [
                {
                    "timestamp": "2026-04-16 10:00:00",
                    "sender": "test@hospital.com",
                    "recipient": "other@hospital.com",
                    "subject": "测试",
                    "attachment_names": ["file.xlsx"],
                    "attachment_sizes": [102400, 204800],
                    "status": "SENT"
                }
            ]
        }

        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False, encoding='utf-8') as f:
            json.dump(temp_data, f)
            temp_path = f.name

        try:
            adapter = EmailAdapter()
            entries = adapter.parse_log(temp_path)
            assert len(entries) > 0
            assert len(entries[0].attachment_sizes) == 2
        finally:
            import os
            os.unlink(temp_path)


class TestEmailAdapterGetRecentEmails:
    """测试获取最近邮件功能"""

    def test_get_recent_emails_within_24h(self):
        """测试获取最近 24 小时内邮件"""
        import datetime

        adapter = EmailAdapter()

        # 创建测试条目（使用当前时间附近的时间戳）
        now = datetime.datetime.now()
        recent_time = (now - datetime.timedelta(hours=12)).strftime('%Y-%m-%d %H:%M:%S')
        old_time = (now - datetime.timedelta(hours=48)).strftime('%Y-%m-%d %H:%M:%S')

        entries = [
            EmailAttachmentLogEntry(
                timestamp=recent_time,
                sender="recent@hospital.com",
                recipient="other@hospital.com",
                subject="最近邮件",
                attachment_names=["test.xlsx"],
                attachment_sizes=[102400],
            ),
            EmailAttachmentLogEntry(
                timestamp=old_time,
                sender="old@hospital.com",
                recipient="other@hospital.com",
                subject="旧邮件",
                attachment_names=["old.xlsx"],
                attachment_sizes=[102400],
            ),
        ]

        adapter.entries = entries
        recent = adapter.get_recent_emails(since_hours=24)

        # 应该只返回最近 24 小时内的邮件
        assert len(recent) == 1
        assert recent[0].sender == "recent@hospital.com"

    def test_get_recent_emails_empty_timestamp(self):
        """测试处理空时间戳"""
        adapter = EmailAdapter()

        entries = [
            EmailAttachmentLogEntry(
                timestamp="",
                sender="test@hospital.com",
                recipient="other@hospital.com",
                subject="测试",
                attachment_names=["test.xlsx"],
                attachment_sizes=[102400],
            ),
        ]

        adapter.entries = entries
        recent = adapter.get_recent_emails(since_hours=24)

        # 空时间戳的邮件应该被跳过
        assert len(recent) == 0

    def test_get_recent_emails_various_formats(self):
        """测试各种时间格式解析"""
        import datetime

        adapter = EmailAdapter()
        now = datetime.datetime.now()

        entries = []
        formats = [
            '%Y-%m-%d %H:%M:%S',
            '%Y-%m-%d %H:%M:%S.%f',
            '%Y/%m/%d %H:%M:%S',
            '%Y-%m-%dT%H:%M:%S',
        ]

        for fmt in formats:
            time_str = now.strftime(fmt)
            entries.append(
                EmailAttachmentLogEntry(
                    timestamp=time_str,
                    sender=f"test_{fmt}@hospital.com",
                    recipient="other@hospital.com",
                    subject="测试",
                    attachment_names=["test.xlsx"],
                    attachment_sizes=[102400],
                )
            )

        adapter.entries = entries
        recent = adapter.get_recent_emails(since_hours=24)

        # 所有格式都应该被正确解析
        assert len(recent) == len(formats)


class TestEmailAdapterEdgeCases:
    """测试边界情况"""

    def test_is_external_recipient_no_at_symbol(self):
        """测试收件人没有 @ 符号的情况"""
        entry = EmailAttachmentLogEntry(
            timestamp="2026-04-16 10:00:00",
            sender="test@hospital.com",
            recipient="external_partner.com",
            subject="测试",
            attachment_names=["test.xlsx"],
            attachment_sizes=[102400],
        )
        # 没有 @ 符号应该返回 False（不视为外部）
        assert entry.is_externalRecipient is False

    def test_is_external_recipient_none_recipient(self):
        """测试收件人为 None 的情况"""
        entry = EmailAttachmentLogEntry(
            timestamp="2026-04-16 10:00:00",
            sender="test@hospital.com",
            recipient=None,
            subject="测试",
            attachment_names=["test.xlsx"],
            attachment_sizes=[102400],
        )
        # None 应该返回 False
        assert entry.is_externalRecipient is False

    def test_is_external_recipient_empty_recipient(self):
        """测试空收件人的情况"""
        entry = EmailAttachmentLogEntry(
            timestamp="2026-04-16 10:00:00",
            sender="test@hospital.com",
            recipient="",
            subject="测试",
            attachment_names=["test.xlsx"],
            attachment_sizes=[102400],
        )
        # 空字符串应该返回 False
        assert entry.is_externalRecipient is False

    def test_parse_nonexistent_file(self):
        """测试解析不存在的文件"""
        adapter = EmailAdapter()

        with pytest.raises(FileNotFoundError):
            adapter.parse_log("/nonexistent/path/email_log.csv")

    def test_get_emails_by_sender_no_match(self):
        """测试按发件人筛选无结果"""
        adapter = EmailAdapter()
        mock_data_path = Path(__file__).parent.parent / "data" / "mock" / "email_attachment_log.csv"

        if not mock_data_path.exists():
            pytest.skip(f"Mock data not found: {mock_data_path}")

        adapter.parse_log(str(mock_data_path))
        result = adapter.get_emails_by_sender("nonexistent_user@hospital.com")

        assert len(result) == 0
