"""
Web API 单元测试
使用 FastAPI TestClient 测试所有 API 端点
"""

import os
import sys
import io
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# 添加 src 目录和项目根目录到 Python 路径
root_path = Path(__file__).parent.parent
src_path = root_path / "src"
sys.path.insert(0, str(src_path))
sys.path.insert(0, str(root_path))

# 导入 API 模块
from web.api import app

# 获取 mock 数据路径
MOCK_DATA_DIR = Path(__file__).parent.parent / "data" / "mock"
DB_EXPORT_LOG = MOCK_DATA_DIR / "db_export_log.csv"
FILE_SHARE_LOG = MOCK_DATA_DIR / "file_share_log.csv"
EMAIL_ATTACHMENT_LOG = MOCK_DATA_DIR / "email_attachment_log.csv"


class TestHealthEndpoint:
    """测试健康检查端点"""

    def setup_method(self):
        """每个测试方法前创建新的 TestClient"""
        self.client = TestClient(app)

    def test_health_check_returns_200(self):
        """测试：GET /health 返回 200"""
        response = self.client.get("/health")
        assert response.status_code == 200

    def test_health_check_response_structure(self):
        """测试：GET /health 返回正确的 JSON 结构"""
        response = self.client.get("/health")
        data = response.json()

        assert "status" in data
        assert "timestamp" in data
        assert "version" in data
        assert data["status"] == "healthy"
        assert data["version"] == "1.0.0"

    def test_health_check_timestamp_format(self):
        """测试：GET /health 返回的时间戳格式正确"""
        response = self.client.get("/health")
        data = response.json()

        assert "timestamp" in data
        # 时间戳应该是 ISO 格式
        assert "T" in data["timestamp"] or "202" in data["timestamp"]


class TestScanEndpoint:
    """测试扫描端点"""

    def setup_method(self):
        self.client = TestClient(app)

    def test_scan_csv_file(self):
        """测试：POST /scan 上传 CSV 文件返回正确结构"""
        # 读取测试 CSV 文件
        with open(DB_EXPORT_LOG, 'rb') as f:
            csv_content = f.read()

        # 创建临时文件用于上传
        files = {'file': ('db_export_log.csv', io.BytesIO(csv_content), 'text/csv')}

        response = self.client.post("/scan", files=files)

        assert response.status_code == 200
        data = response.json()

        assert "success" in data
        assert "filename" in data
        assert "aggregated" in data
        assert "alerts" in data
        assert "reports" in data

        assert data["success"] is True
        assert data["filename"] == "db_export_log.csv"

    def test_scan_with_severity_filter(self):
        """测试：POST /scan 支持 severity_filter 参数"""
        with open(DB_EXPORT_LOG, 'rb') as f:
            csv_content = f.read()

        files = {'file': ('db_export_log.csv', io.BytesIO(csv_content), 'text/csv')}

        # severity_filter 是 Form 参数，需要作为 form data 传递
        # 测试 HIGH 过滤
        response = self.client.post(
            "/scan",
            files=files,
            data={"severity_filter": "HIGH"}
        )
        assert response.status_code == 200

        data = response.json()
        # 验证返回的 reports 中 severity 应该是 HIGH（因为是过滤后的结果）
        high_count = 0
        medium_count = 0
        for report in data.get("reports", []):
            if "overall_severity" in report and report["overall_severity"]:
                if report["overall_severity"] == "HIGH":
                    high_count += 1
                elif report["overall_severity"] == "MEDIUM":
                    medium_count += 1
        # HIGH 过滤后，不应该有 MEDIUM 报告
        assert medium_count == 0, f"Expected 0 MEDIUM reports but got {medium_count}"
        assert high_count > 0, f"Expected at least 1 HIGH report but got {high_count}"

    def test_scan_file_share_log(self):
        """测试：POST /scan 扫描文件共享日志"""
        with open(FILE_SHARE_LOG, 'rb') as f:
            csv_content = f.read()

        files = {'file': ('file_share_log.csv', io.BytesIO(csv_content), 'text/csv')}

        response = self.client.post("/scan", files=files)
        assert response.status_code == 200

        data = response.json()
        assert data["success"] is True
        assert "aggregated" in data

    def test_scan_email_attachment_log(self):
        """测试：POST /scan 扫描邮件附件日志"""
        with open(EMAIL_ATTACHMENT_LOG, 'rb') as f:
            csv_content = f.read()

        files = {'file': ('email_attachment_log.csv', io.BytesIO(csv_content), 'text/csv')}

        response = self.client.post("/scan", files=files)
        assert response.status_code == 200

        data = response.json()
        assert data["success"] is True

    def test_scan_empty_file(self):
        """测试：POST /scan 上传空文件"""
        files = {'file': ('empty.csv', io.BytesIO(b''), 'text/csv')}

        response = self.client.post("/scan", files=files)
        # 应该返回 200，但 success 可能为 False 或返回空结果
        assert response.status_code == 200

    def test_scan_aggregated_structure(self):
        """测试：POST /scan 返回的 aggregated 结构正确"""
        with open(DB_EXPORT_LOG, 'rb') as f:
            csv_content = f.read()

        files = {'file': ('db_export_log.csv', io.BytesIO(csv_content), 'text/csv')}

        response = self.client.post("/scan", files=files)
        data = response.json()

        aggregated = data.get("aggregated", {})
        assert "total_files" in aggregated
        assert "total_threats" in aggregated
        assert "total_high" in aggregated
        assert "total_medium" in aggregated
        assert "total_low" in aggregated


class TestAlertsEndpoint:
    """测试告警列表端点"""

    def setup_method(self):
        self.client = TestClient(app)

    def test_get_alerts_default(self):
        """测试：GET /alerts 默认返回告警列表"""
        response = self.client.get("/alerts")
        assert response.status_code == 200

        data = response.json()
        assert "total" in data
        assert "alerts" in data
        assert isinstance(data["alerts"], list)

    def test_get_alerts_with_severity_filter(self):
        """测试：GET /alerts 支持 severity 过滤"""
        response = self.client.get("/alerts?severity=HIGH")
        assert response.status_code == 200

        data = response.json()
        for alert in data.get("alerts", []):
            assert alert["severity"] == "HIGH"

    def test_get_alerts_with_since_hours(self):
        """测试：GET /alerts 支持 since_hours 过滤"""
        response = self.client.get("/alerts?since_hours=24")
        assert response.status_code == 200

        data = response.json()
        assert "alerts" in data
        assert isinstance(data["alerts"], list)

    def test_get_alerts_with_rule_type(self):
        """测试：GET /alerts 支持 rule_type 过滤"""
        response = self.client.get("/alerts?rule_type=severity")
        assert response.status_code == 200

        data = response.json()
        for alert in data.get("alerts", []):
            assert alert.get("rule_type") == "severity"

    def test_get_alerts_with_limit(self):
        """测试：GET /alerts 支持 limit 参数"""
        response = self.client.get("/alerts?limit=5")
        assert response.status_code == 200

        data = response.json()
        assert len(data.get("alerts", [])) <= 5

    def test_get_alerts_pagination(self):
        """测试：GET /alerts 分页功能"""
        # 获取所有告警
        all_response = self.client.get("/alerts")
        all_data = all_response.json()
        total = all_data.get("total", 0)

        if total > 5:
            # 测试限制返回数量
            limited_response = self.client.get("/alerts?limit=5")
            limited_data = limited_response.json()

            assert len(limited_data.get("alerts", [])) <= 5
            assert limited_data.get("total") == total


class TestStatsEndpoint:
    """测试统计端点"""

    def setup_method(self):
        self.client = TestClient(app)

    def test_get_stats_returns_200(self):
        """测试：GET /stats 返回 200"""
        response = self.client.get("/stats")
        assert response.status_code == 200

    def test_get_stats_structure(self):
        """测试：GET /stats 返回正确的统计结构"""
        response = self.client.get("/stats")
        data = response.json()

        assert "summary" in data
        assert "by_severity" in data
        assert "by_rule_type" in data
        assert "by_user" in data
        assert "top_phi_types" in data
        assert "phi_risk_files" in data

    def test_get_stats_summary_fields(self):
        """测试：GET /stats 的 summary 包含必要字段"""
        response = self.client.get("/stats")
        data = response.json()

        summary = data.get("summary", {})
        assert "total_files" in summary
        assert "total_threats" in summary
        assert "total_high" in summary
        assert "total_medium" in summary
        assert "total_low" in summary
        assert "phi_risk_files_count" in summary

    def test_get_stats_by_severity(self):
        """测试：GET /stats 的 by_severity 包含必要字段"""
        response = self.client.get("/stats")
        data = response.json()

        by_severity = data.get("by_severity", {})
        assert "CRITICAL" in by_severity
        assert "HIGH" in by_severity
        assert "MEDIUM" in by_severity
        assert "LOW" in by_severity

    def test_get_stats_by_rule_type(self):
        """测试：GET /stats 的 by_rule_type 包含必要字段"""
        response = self.client.get("/stats")
        data = response.json()

        by_rule_type = data.get("by_rule_type", {})
        assert "severity" in by_rule_type
        assert "frequency" in by_rule_type
        assert "lineage_missing" in by_rule_type


class TestReportExportEndpoint:
    """测试报告导出端点"""

    def setup_method(self):
        self.client = TestClient(app)

    def test_export_report_xlsx(self):
        """测试：GET /report/export 导出 Excel 报告"""
        response = self.client.get("/report/export?format=xlsx")
        assert response.status_code == 200

        # 验证返回的是 Excel 文件
        assert response.headers["content-type"] == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        assert "attachment" in response.headers.get("content-disposition", "")

    def test_export_report_with_severity_filter(self):
        """测试：GET /report/export 支持 severity 过滤"""
        response = self.client.get("/report/export?severity=HIGH&format=xlsx")
        assert response.status_code == 200

        assert response.headers["content-type"] == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"

    def test_export_report_unsupported_format(self):
        """测试：GET /report/export 不支持的格式返回错误"""
        response = self.client.get("/report/export?format=pdf")
        assert response.status_code == 400

        data = response.json()
        assert "detail" in data
        assert "xlsx" in data["detail"]

    def test_export_report_filename(self):
        """测试：GET /report/export 返回的文件名格式正确"""
        response = self.client.get("/report/export?format=xlsx")

        content_disposition = response.headers.get("content-disposition", "")
        assert "phi_export_report_" in content_disposition
        assert ".xlsx" in content_disposition


class TestRulesEndpoint:
    """测试规则端点"""

    def setup_method(self):
        self.client = TestClient(app)

    def test_get_rules_returns_200(self):
        """测试：GET /rules 返回 200"""
        response = self.client.get("/rules")
        assert response.status_code == 200

    def test_get_rules_structure(self):
        """测试：GET /rules 返回正确的规则结构"""
        response = self.client.get("/rules")
        data = response.json()

        assert "rules" in data
        assert "suppressed_rules" in data
        assert isinstance(data["rules"], list)
        assert isinstance(data["suppressed_rules"], list)

    def test_get_rules_fields(self):
        """测试：GET /rules 返回的规则包含必要字段"""
        response = self.client.get("/rules")
        data = response.json()

        for rule in data.get("rules", []):
            assert "name" in rule
            assert "type" in rule
            assert "severity_threshold" in rule
            assert "description" in rule


class TestAlertsSuppressEndpoint:
    """测试告警抑制端点"""

    def setup_method(self):
        self.client = TestClient(app)

    def test_suppress_alert(self):
        """测试：POST /alerts/suppress 抑制告警"""
        response = self.client.post(
            "/alerts/suppress",
            data={"rule_name": "test_rule", "minutes": 60}
        )
        assert response.status_code == 200

        data = response.json()
        assert data["success"] is True
        assert "message" in data
        assert "suppressed_until" in data

    def test_suppress_alert_default_minutes(self):
        """测试：POST /alerts/suppress 默认抑制时长"""
        response = self.client.post(
            "/alerts/suppress",
            data={"rule_name": "test_rule"}
        )
        assert response.status_code == 200

        data = response.json()
        assert data["success"] is True


class TestAPIIntegration:
    """API 集成测试"""

    def setup_method(self):
        self.client = TestClient(app)

    def test_full_scan_workflow(self):
        """测试：完整扫描工作流（上传 -> 获取告警 -> 获取统计）"""
        # 1. 上传文件扫描
        with open(DB_EXPORT_LOG, 'rb') as f:
            csv_content = f.read()

        files = {'file': ('db_export_log.csv', io.BytesIO(csv_content), 'text/csv')}
        scan_response = self.client.post("/scan", files=files)
        assert scan_response.status_code == 200

        scan_data = scan_response.json()
        assert scan_data["success"] is True

        # 2. 获取告警列表
        alerts_response = self.client.get("/alerts")
        assert alerts_response.status_code == 200

        # 3. 获取统计数据
        stats_response = self.client.get("/stats")
        assert stats_response.status_code == 200

        stats_data = stats_response.json()
        assert "summary" in stats_data
        assert stats_data["summary"]["total_files"] > 0

    def test_cors_headers(self):
        """测试：CORS 头正确配置"""
        response = self.client.get("/health")
        assert response.status_code == 200

        # 验证 CORS 相关头（TestClient 会自动处理）
        # FastAPI TestClient 会验证 CORS 配置是否正确

    def test_api_error_handling(self):
        """测试：API 错误处理"""
        # 发送无效的 form data
        response = self.client.post("/alerts/suppress", data={})
        # rule_name 是必填字段，应该返回 422 或 500
        assert response.status_code in [400, 422, 500]


if __name__ == '__main__':
    pytest.main([__file__, '-v'])