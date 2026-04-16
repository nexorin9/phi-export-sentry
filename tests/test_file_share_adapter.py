"""
测试文件共享日志适配器
"""

import pytest
import sys
from pathlib import Path

# 将 src 目录添加到 Python 路径
root_dir = Path(__file__).parent.parent
sys.path.insert(0, str(root_dir / "src"))

from phi_export_sentry.data_adapters.file_share_adapter import (
    FileShareAdapter,
    FileShareLogEntry,
    PHI_PATH_KEYWORDS,
)


class TestFileShareLogEntry:
    """测试 FileShareLogEntry 数据类"""

    def test_is_external_destination_usb(self):
        """测试 U 盘路径被识别为外部设备"""
        entry = FileShareLogEntry(
            timestamp="2026-04-16 10:00:00",
            user="test_user",
            workstation="WS-01",
            ip_address="192.168.1.1",
            operation="COPY",
            src_path="/shared/data/file.csv",
            dest_path="U:/backup/file.csv",
        )
        assert entry.is_external_destination is True

    def test_is_external_destination_external(self):
        """测试 external 路径被识别为外部设备"""
        entry = FileShareLogEntry(
            timestamp="2026-04-16 10:00:00",
            user="test_user",
            workstation="WS-01",
            ip_address="192.168.1.1",
            operation="COPY",
            src_path="/shared/data/file.csv",
            dest_path="/mnt/external/backup/file.csv",
        )
        assert entry.is_external_destination is True

    def test_is_external_destination_internal(self):
        """测试内部路径不被识别为外部设备"""
        entry = FileShareLogEntry(
            timestamp="2026-04-16 10:00:00",
            user="test_user",
            workstation="WS-01",
            ip_address="192.168.1.1",
            operation="COPY",
            src_path="/shared/data/file.csv",
            dest_path="/mnt/nas/backup/file.csv",
        )
        assert entry.is_external_destination is False

    def test_is_phi_risk_file_by_extension(self):
        """测试 PHI 文件扩展名被识别"""
        entry = FileShareLogEntry(
            timestamp="2026-04-16 10:00:00",
            user="test_user",
            workstation="WS-01",
            ip_address="192.168.1.1",
            operation="COPY",
            file_name="patient_data.xlsx",
        )
        assert entry.is_phi_risk_file is True

    def test_is_phi_risk_file_by_keyword(self):
        """测试 PHI 路径关键词被识别"""
        entry = FileShareLogEntry(
            timestamp="2026-04-16 10:00:00",
            user="test_user",
            workstation="WS-01",
            ip_address="192.168.1.1",
            operation="COPY",
            file_name="report.pdf",
            src_path="/shared/patient_info/report.pdf",
        )
        assert entry.is_phi_risk_file is True

    def test_is_phi_risk_file_safe(self):
        """测试安全文件不被识别为 PHI"""
        entry = FileShareLogEntry(
            timestamp="2026-04-16 10:00:00",
            user="test_user",
            workstation="WS-01",
            ip_address="192.168.1.1",
            operation="READ",
            file_name="meeting_notes.pdf",
        )
        assert entry.is_phi_risk_file is False

    def test_is_suspicious_operation(self):
        """测试可疑操作识别"""
        entry = FileShareLogEntry(
            timestamp="2026-04-16 10:00:00",
            user="test_user",
            workstation="WS-01",
            ip_address="192.168.1.1",
            operation="COPY",
            dest_path="U:/backup/patient_data.xlsx",
            file_name="patient_data.xlsx",
        )
        assert entry.is_suspicious_operation is True

    def test_is_suspicious_operation_safe(self):
        """测试非可疑操作"""
        entry = FileShareLogEntry(
            timestamp="2026-04-16 10:00:00",
            user="test_user",
            workstation="WS-01",
            ip_address="192.168.1.1",
            operation="READ",
            file_name="patient_data.xlsx",
        )
        assert entry.is_suspicious_operation is False

    def test_to_dict(self):
        """测试转换为字典格式"""
        entry = FileShareLogEntry(
            timestamp="2026-04-16 10:00:00",
            user="test_user",
            workstation="WS-01",
            ip_address="192.168.1.1",
            operation="COPY",
            src_path="/shared/data/file.csv",
            dest_path="/backup/file.csv",
            file_size=1024,
            file_name="file.csv",
            status="SUCCESS",
            duration_ms=500,
        )
        d = entry.to_dict()
        assert d['timestamp'] == "2026-04-16 10:00:00"
        assert d['user'] == "test_user"
        assert d['operation'] == "COPY"
        assert d['file_size'] == 1024
        assert d['status'] == "SUCCESS"


class TestFileShareAdapter:
    """测试 FileShareAdapter 类"""

    def test_parse_csv(self):
        """测试解析 CSV 格式日志"""
        adapter = FileShareAdapter()
        csv_path = root_dir / "data" / "mock" / "file_share_log.csv"

        if not csv_path.exists():
            pytest.skip(f"Mock data not found: {csv_path}")

        entries = adapter.parse_log_file(str(csv_path))

        # 验证解析结果
        assert len(entries) > 0
        assert all(isinstance(e, FileShareLogEntry) for e in entries)

        # 验证第一个条目
        first = entries[0]
        assert first.timestamp is not None
        assert len(first.timestamp) > 0
        assert first.user is not None
        assert first.operation is not None
        assert first.file_name is not None

    def test_parse_csv_fields(self):
        """测试解析 CSV 各字段"""
        adapter = FileShareAdapter()
        csv_path = root_dir / "data" / "mock" / "file_share_log.csv"

        if not csv_path.exists():
            pytest.skip(f"Mock data not found: {csv_path}")

        entries = adapter.parse_log_file(str(csv_path))

        # 验证操作类型
        operations = set(e.operation for e in entries)
        assert 'COPY' in operations
        assert 'READ' in operations
        assert 'MOVE' in operations

        # 验证有用户操作
        users = set(e.user for e in entries)
        assert len(users) > 0

    def test_detect_external_destination(self):
        """测试外部目标检测"""
        adapter = FileShareAdapter()

        # USB 导出
        usb_entry = FileShareLogEntry(
            timestamp="2026-04-16 10:00:00",
            user="test_user",
            workstation="WS-01",
            ip_address="192.168.1.1",
            operation="COPY",
            dest_path="U:/backup/file.csv",
        )
        assert adapter.detect_external_destination(usb_entry) is True

        # 内部导出
        internal_entry = FileShareLogEntry(
            timestamp="2026-04-16 10:00:00",
            user="test_user",
            workstation="WS-01",
            ip_address="192.168.1.1",
            operation="COPY",
            dest_path="/mnt/nas/backup/file.csv",
        )
        assert adapter.detect_external_destination(internal_entry) is False

    def test_get_file_operations_by_user(self):
        """测试按用户筛选"""
        adapter = FileShareAdapter()
        csv_path = root_dir / "data" / "mock" / "file_share_log.csv"

        if not csv_path.exists():
            pytest.skip(f"Mock data not found: {csv_path}")

        adapter.parse_log_file(str(csv_path))

        user_ops = adapter.get_file_operations_by_user("zhangwei")
        assert len(user_ops) > 0
        assert all(e.user == "zhangwei" for e in user_ops)

    def test_get_suspicious_operations(self):
        """测试可疑操作筛选"""
        adapter = FileShareAdapter()
        csv_path = root_dir / "data" / "mock" / "file_share_log.csv"

        if not csv_path.exists():
            pytest.skip(f"Mock data not found: {csv_path}")

        adapter.parse_log_file(str(csv_path))

        suspicious = adapter.get_suspicious_operations()
        # 根据 mock 数据，有 COPY 到 U 盘且文件名为 patient_xxx.csv 的操作
        assert len(suspicious) > 0
        assert all(e.is_suspicious_operation for e in suspicious)

    def test_get_external_exports(self):
        """测试外部导出筛选"""
        adapter = FileShareAdapter()
        csv_path = root_dir / "data" / "mock" / "file_share_log.csv"

        if not csv_path.exists():
            pytest.skip(f"Mock data not found: {csv_path}")

        adapter.parse_log_file(str(csv_path))

        external = adapter.get_external_exports()
        assert len(external) > 0
        assert all(e.is_external_destination for e in external)

    def test_get_phi_risk_operations(self):
        """测试 PHI 风险操作筛选"""
        adapter = FileShareAdapter()
        csv_path = root_dir / "data" / "mock" / "file_share_log.csv"

        if not csv_path.exists():
            pytest.skip(f"Mock data not found: {csv_path}")

        adapter.parse_log_file(str(csv_path))

        phi_ops = adapter.get_phi_risk_operations()
        assert len(phi_ops) > 0
        assert all(e.is_phi_risk_file for e in phi_ops)

    def test_get_operations_by_workstation(self):
        """测试按工作站筛选"""
        adapter = FileShareAdapter()
        csv_path = root_dir / "data" / "mock" / "file_share_log.csv"

        if not csv_path.exists():
            pytest.skip(f"Mock data not found: {csv_path}")

        adapter.parse_log_file(str(csv_path))

        ws_ops = adapter.get_operations_by_workstation("WS-检验-02")
        assert len(ws_ops) > 0
        assert all(e.workstation == "WS-检验-02" for e in ws_ops)

    def test_get_recent_operations(self):
        """测试获取最近操作"""
        adapter = FileShareAdapter()
        csv_path = root_dir / "data" / "mock" / "file_share_log.csv"

        if not csv_path.exists():
            pytest.skip(f"Mock data not found: {csv_path}")

        adapter.parse_log_file(str(csv_path))

        # 获取最近 24 小时内操作
        recent = adapter.get_recent_operations(since_hours=24)
        # mock 数据都是今天的，应该都有
        assert len(recent) > 0

    def test_to_dict_list(self):
        """测试转换为字典列表"""
        adapter = FileShareAdapter()
        csv_path = root_dir / "data" / "mock" / "file_share_log.csv"

        if not csv_path.exists():
            pytest.skip(f"Mock data not found: {csv_path}")

        adapter.parse_log_file(str(csv_path))
        dict_list = adapter.to_dict_list()

        assert len(dict_list) == len(adapter.entries)
        assert all(isinstance(d, dict) for d in dict_list)

    def test_get_statistics(self):
        """测试统计信息"""
        adapter = FileShareAdapter()
        csv_path = root_dir / "data" / "mock" / "file_share_log.csv"

        if not csv_path.exists():
            pytest.skip(f"Mock data not found: {csv_path}")

        adapter.parse_log_file(str(csv_path))
        stats = adapter.get_statistics()

        assert stats['total_operations'] == len(adapter.entries)
        assert 'by_operation' in stats
        assert 'by_user' in stats
        assert stats['external_exports_count'] >= 0
        assert stats['phi_risk_count'] >= 0
        assert stats['suspicious_count'] >= 0

    def test_parse_json(self):
        """测试 JSON 格式解析"""
        import json
        import tempfile

        adapter = FileShareAdapter()

        # 创建临时 JSON 文件
        test_data = {
            "entries": [
                {
                    "timestamp": "2026-04-16 10:00:00",
                    "user": "test_user",
                    "workstation": "WS-TEST",
                    "ip_address": "192.168.1.100",
                    "operation": "COPY",
                    "src_path": "/shared/data/test.csv",
                    "dest_path": "/backup/test.csv",
                    "file_size": 1024,
                    "file_name": "test.csv",
                    "status": "SUCCESS",
                    "duration_ms": 500
                }
            ]
        }

        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False, encoding='utf-8') as f:
            json.dump(test_data, f)
            temp_path = f.name

        try:
            entries = adapter.parse_log_file(temp_path)
            assert len(entries) == 1
            assert entries[0].user == "test_user"
            assert entries[0].file_name == "test.csv"
        finally:
            Path(temp_path).unlink()

    def test_parse_json_single_object(self):
        """测试 JSON 单对象解析"""
        import json
        import tempfile

        adapter = FileShareAdapter()

        test_data = {
            "timestamp": "2026-04-16 10:00:00",
            "user": "single_user",
            "workstation": "WS-SINGLE",
            "operation": "READ",
            "file_name": "single.csv",
            "status": "SUCCESS"
        }

        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False, encoding='utf-8') as f:
            json.dump(test_data, f)
            temp_path = f.name

        try:
            entries = adapter.parse_log_file(temp_path)
            assert len(entries) == 1
            assert entries[0].user == "single_user"
        finally:
            Path(temp_path).unlink()

    def test_file_not_found(self):
        """测试文件不存在时抛出异常"""
        adapter = FileShareAdapter()

        with pytest.raises(FileNotFoundError):
            adapter.parse_log_file("/nonexistent/path/log.csv")


if __name__ == "__main__":
    pytest.main([__file__, "-v"])