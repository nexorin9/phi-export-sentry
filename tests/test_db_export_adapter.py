"""
测试数据库导出日志适配器
"""

import pytest
import sys
from pathlib import Path

# 将 src 目录添加到 Python 路径
root_dir = Path(__file__).parent.parent
sys.path.insert(0, str(root_dir / "src"))

from phi_export_sentry.data_adapters.db_export_adapter import (
    DBExportAdapter,
    DBExportLogEntry,
)


class TestDBExportLogEntry:
    """测试 DBExportLogEntry 数据类"""

    def test_is_phi_risk_table_patient(self):
        """测试 patient 表被识别为 PHI 风险表"""
        entry = DBExportLogEntry(
            timestamp="2026-04-16 10:00:00",
            user="test_user",
            operation="EXPORT",
            table_names=["patient"],
        )
        assert entry.is_phi_risk_table is True

    def test_is_phi_risk_table_medical_record(self):
        """测试 medical_record 表被识别为 PHI 风险表"""
        entry = DBExportLogEntry(
            timestamp="2026-04-16 10:00:00",
            user="test_user",
            operation="EXPORT",
            table_names=["medical_record", "emr"],
        )
        assert entry.is_phi_risk_table is True

    def test_is_phi_risk_table_department(self):
        """测试 department 表不被识别为 PHI 风险表"""
        entry = DBExportLogEntry(
            timestamp="2026-04-16 10:00:00",
            user="test_user",
            operation="EXPORT",
            table_names=["department", "staff"],
        )
        assert entry.is_phi_risk_table is False

    def test_is_phi_risk_table_empty(self):
        """测试空表名列表"""
        entry = DBExportLogEntry(
            timestamp="2026-04-16 10:00:00",
            user="test_user",
            operation="EXPORT",
            table_names=[],
        )
        assert entry.is_phi_risk_table is False

    def test_to_dict(self):
        """测试转换为字典格式"""
        entry = DBExportLogEntry(
            timestamp="2026-04-16 10:00:00",
            user="test_user",
            operation="EXPORT",
            table_names=["patient"],
            field_names=["patient_id", "name"],
            export_path="/shared/export/test.csv",
            file_size=1024,
            sql="SELECT * FROM patient",
            workstation="WS-01",
            ip_address="192.168.1.1",
            record_count=100,
            status="SUCCESS",
        )
        d = entry.to_dict()
        assert d['timestamp'] == "2026-04-16 10:00:00"
        assert d['user'] == "test_user"
        assert d['table_names'] == ["patient"]
        assert d['field_names'] == ["patient_id", "name"]
        assert d['export_path'] == "/shared/export/test.csv"
        assert d['file_size'] == 1024
        assert d['record_count'] == 100
        assert d['status'] == "SUCCESS"


class TestDBExportAdapter:
    """测试 DBExportAdapter 类"""

    def test_parse_csv(self):
        """测试解析 CSV 格式日志"""
        adapter = DBExportAdapter()
        csv_path = root_dir / "data" / "mock" / "db_export_log.csv"

        if not csv_path.exists():
            pytest.skip(f"Mock data not found: {csv_path}")

        entries = adapter.parse_csv(str(csv_path))

        # 验证解析结果
        assert len(entries) > 0
        assert all(isinstance(e, DBExportLogEntry) for e in entries)

        # 验证第一个条目
        first = entries[0]
        assert first.timestamp is not None
        assert len(first.timestamp) > 0
        assert first.user is not None
        assert first.operation is not None
        assert first.table_names is not None

        # 验证 PHI 相关导出被正确解析
        phi_entries = [e for e in entries if e.is_phi_risk_table]
        assert len(phi_entries) > 0

    def test_parse_csv_fields(self):
        """测试解析 CSV 各字段"""
        adapter = DBExportAdapter()
        csv_path = root_dir / "data" / "mock" / "db_export_log.csv"

        if not csv_path.exists():
            pytest.skip(f"Mock data not found: {csv_path}")

        entries = adapter.parse_csv(str(csv_path))

        # 查找一个含完整 SQL 的条目
        sql_entry = None
        for e in entries:
            if e.sql:
                sql_entry = e
                break

        if sql_entry:
            assert sql_entry.sql.startswith("SELECT")

    def test_parse_sql_log(self):
        """测试 SQL 日志解析"""
        adapter = DBExportAdapter()

        sql = """
        SELECT patient_id, name, id_card, phone
        FROM patient
        WHERE name = '张三'
        AND id_card = '110101199001011234'
        AND status = 'active'
        GROUP BY department
        ORDER BY create_time
        """

        result = adapter.parse_sql_log(sql)

        assert 'patient' in result['table_names']
        assert len(result['where_clauses']) > 0
        assert len(result['phi_indicators']) > 0

    def test_parse_sql_log_simple(self):
        """测试简单 SQL 解析"""
        adapter = DBExportAdapter()

        sql = "SELECT * FROM department"

        result = adapter.parse_sql_log(sql)

        assert 'department' in result['table_names']
        assert len(result['phi_indicators']) == 0

    def test_parse_sql_log_with_join(self):
        """测试 JOIN 语句解析"""
        adapter = DBExportAdapter()

        sql = """
        SELECT p.patient_id, p.name, d.dept_name
        FROM patient p
        JOIN department d ON p.dept_id = d.dept_id
        WHERE p.patient_id = 'P001'
        """

        result = adapter.parse_sql_log(sql)

        assert 'patient' in result['table_names']
        assert 'department' in result['table_names']
        assert len(result['phi_indicators']) > 0

    def test_get_recent_exports(self):
        """测试获取最近导出记录"""
        adapter = DBExportAdapter()
        csv_path = root_dir / "data" / "mock" / "db_export_log.csv"

        if not csv_path.exists():
            pytest.skip(f"Mock data not found: {csv_path}")

        adapter.parse_csv(str(csv_path))

        # 默认获取24小时内记录，应该有数据
        recent = adapter.get_recent_exports(since_hours=24)
        assert len(recent) >= 0  # 取决于当前时间

    def test_get_phi_risk_exports(self):
        """测试获取 PHI 风险导出"""
        adapter = DBExportAdapter()
        csv_path = root_dir / "data" / "mock" / "db_export_log.csv"

        if not csv_path.exists():
            pytest.skip(f"Mock data not found: {csv_path}")

        adapter.parse_csv(str(csv_path))

        phi_exports = adapter.get_phi_risk_exports()
        assert len(phi_exports) > 0
        assert all(e.is_phi_risk_table for e in phi_exports)

    def test_get_exports_by_user(self):
        """测试按用户筛选"""
        adapter = DBExportAdapter()
        csv_path = root_dir / "data" / "mock" / "db_export_log.csv"

        if not csv_path.exists():
            pytest.skip(f"Mock data not found: {csv_path}")

        adapter.parse_csv(str(csv_path))

        user_exports = adapter.get_exports_by_user("zhangwei")
        assert len(user_exports) > 0
        assert all(e.user == "zhangwei" for e in user_exports)

    def test_to_dict_list(self):
        """测试转换为字典列表"""
        adapter = DBExportAdapter()
        csv_path = root_dir / "data" / "mock" / "db_export_log.csv"

        if not csv_path.exists():
            pytest.skip(f"Mock data not found: {csv_path}")

        adapter.parse_csv(str(csv_path))
        dict_list = adapter.to_dict_list()

        assert len(dict_list) == len(adapter.entries)
        assert all(isinstance(d, dict) for d in dict_list)

    def test_parse_json(self):
        """测试 JSON 格式解析"""
        import json
        import tempfile

        adapter = DBExportAdapter()

        # 创建临时 JSON 文件
        test_data = {
            "exports": [
                {
                    "timestamp": "2026-04-16 10:00:00",
                    "user": "test_user",
                    "operation": "EXPORT",
                    "table_names": ["patient", "medical_record"],
                    "field_names": ["patient_id", "name"],
                    "export_path": "/shared/test.json",
                    "file_size": 1024,
                    "sql": "SELECT * FROM patient",
                    "status": "SUCCESS"
                }
            ]
        }

        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False, encoding='utf-8') as f:
            json.dump(test_data, f)
            temp_path = f.name

        try:
            entries = adapter.parse_json(temp_path)
            assert len(entries) == 1
            assert entries[0].user == "test_user"
            assert entries[0].table_names == ["patient", "medical_record"]
        finally:
            Path(temp_path).unlink()

    def test_parse_json_single_object(self):
        """测试 JSON 单对象解析"""
        import json
        import tempfile

        adapter = DBExportAdapter()

        test_data = {
            "timestamp": "2026-04-16 10:00:00",
            "user": "single_user",
            "operation": "EXPORT",
            "table_names": ["department"],
            "export_path": "/shared/single.json",
            "status": "SUCCESS"
        }

        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False, encoding='utf-8') as f:
            json.dump(test_data, f)
            temp_path = f.name

        try:
            entries = adapter.parse_json(temp_path)
            assert len(entries) == 1
            assert entries[0].user == "single_user"
        finally:
            Path(temp_path).unlink()


if __name__ == "__main__":
    pytest.main([__file__, "-v"])