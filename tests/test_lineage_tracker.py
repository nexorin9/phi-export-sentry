"""
测试数据血缘追踪引擎
"""

import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from phi_export_sentry.data_lineage.lineage_tracker import (
    ExportNode,
    LineageGraph,
    UntrackedExportWarning,
    LineageTracker,
)


class TestExportNode:
    """测试 ExportNode 数据类"""

    def test_export_node_creation(self):
        node = ExportNode(
            export_id="EXP001",
            system="HIS",
            operation="EXPORT",
            export_path="/data/his/patient_data.csv",
            dest_path="/data/backup/his_export.csv",
            timestamp="2026-04-16T10:30:00",
            user="zhang_san",
            table_names=["patient_info", "diagnosis"],
            field_names=["name", "id_card", "phone"],
            file_size=102400,
            phi_detected=True,
            phi_severity="HIGH",
            safe_path=True,
        )
        assert node.export_id == "EXP001"
        assert node.system == "HIS"
        assert node.phi_detected is True
        assert node.phi_severity == "HIGH"
        assert node.safe_path is True

    def test_export_node_to_dict(self):
        node = ExportNode(
            export_id="EXP002",
            system="EMR",
            operation="SELECT",
            export_path="/data/emr/export.csv",
            dest_path="",
            timestamp="2026-04-16T11:00:00",
            user="li_si",
        )
        d = node.to_dict()
        assert d['export_id'] == "EXP002"
        assert d['system'] == "EMR"
        assert d['phi_detected'] is False
        assert d['phi_severity'] == "NONE"


class TestLineageGraph:
    """测试 LineageGraph 血缘图"""

    def test_add_and_retrieve_node(self):
        graph = LineageGraph()
        node = ExportNode(
            export_id="G001",
            system="LIS",
            operation="EXPORT",
            export_path="/data/lis/results.csv",
            dest_path="/reports/lis/daily/",
            timestamp="2026-04-16T09:00:00",
            user="operator1",
        )
        graph.add_node(node)

        retrieved = graph.get_by_id("G001")
        assert retrieved is not None
        assert retrieved.system == "LIS"

    def test_get_by_system(self):
        graph = LineageGraph()
        for i in range(3):
            node = ExportNode(
                export_id=f"HIS{i}",
                system="HIS",
                operation="EXPORT",
                export_path=f"/data/his/export{i}.csv",
                dest_path="/data/backup/",
                timestamp="2026-04-16T10:00:00",
                user="admin",
            )
            graph.add_node(node)

        node_lis = ExportNode(
            export_id="LIS001",
            system="LIS",
            operation="EXPORT",
            export_path="/data/lis/export.csv",
            dest_path="/data/backup/",
            timestamp="2026-04-16T10:00:00",
            user="admin",
        )
        graph.add_node(node_lis)

        his_nodes = graph.get_by_system("HIS")
        assert len(his_nodes) == 3

        lis_nodes = graph.get_by_system("LIS")
        assert len(lis_nodes) == 1

    def test_get_user_exports(self):
        graph = LineageGraph()
        for idx, user in enumerate(["zhang", "wang", "zhang"]):
            node = ExportNode(
                export_id=f"U_{user}_{idx}",
                system="HIS",
                operation="EXPORT",
                export_path=f"/data/{user}/export.csv",
                dest_path="/data/backup/",
                timestamp="2026-04-16T10:00:00",
                user=user,
            )
            graph.add_node(node)

        zhang_exports = graph.get_user_exports("zhang")
        assert len(zhang_exports) == 2

        wang_exports = graph.get_user_exports("wang")
        assert len(wang_exports) == 1

    def test_summary(self):
        graph = LineageGraph()
        for i in range(5):
            node = ExportNode(
                export_id=f"S{i}",
                system="EMR" if i < 3 else "LIS",
                operation="EXPORT",
                export_path=f"/data/export{i}.csv",
                dest_path="/data/backup/",
                timestamp="2026-04-16T10:00:00",
                user="admin",
                phi_detected=(i == 0),
            )
            graph.add_node(node)

        summary = graph.summary()
        assert summary['total_exports'] == 5
        assert summary['phi_exports'] == 1
        assert summary['by_system']['EMR'] == 3
        assert summary['by_system']['LIS'] == 2


class TestLineageTracker:
    """测试 LineageTracker 追踪器"""

    def test_safe_path_exact_match(self):
        tracker = LineageTracker(safe_paths=["/data/backup/", "/reports/archive/"])
        assert tracker.is_safe_path("/data/backup/") is True
        assert tracker.is_safe_path("/data/backup/export.csv") is True
        assert tracker.is_safe_path("/reports/archive/daily/") is True
        assert tracker.is_safe_path("/tmp/export.csv") is False

    def test_safe_path_with_wildcard(self):
        tracker = LineageTracker(safe_paths=["/data/backup/**", "/reports/*.xlsx"])
        assert tracker.is_safe_path("/data/backup/his/export.csv") is True
        assert tracker.is_safe_path("/data/backup/subdir/nested/data.csv") is True
        # 单层级 * 不匹配 /
        assert tracker.is_safe_path("/data/backup/") is True

    def test_safe_path_empty(self):
        tracker = LineageTracker(safe_paths=[])
        assert tracker.is_safe_path("/data/backup/") is False

    def test_add_and_retrieve_export(self):
        tracker = LineageTracker(safe_paths=["/data/backup/"])
        node = ExportNode(
            export_id="T001",
            system="HIS",
            operation="EXPORT",
            export_path="/data/his/patients.csv",
            dest_path="/data/backup/his_export.csv",
            timestamp="2026-04-16T10:00:00",
            user="zhang",
            phi_detected=True,
            phi_severity="HIGH",
        )
        tracker.add_export_record(node)

        retrieved = tracker.lineage_graph.get_by_id("T001")
        assert retrieved is not None
        assert retrieved.phi_severity == "HIGH"

    def test_trace_export_chain(self):
        tracker = LineageTracker()
        node = ExportNode(
            export_id="CHAIN001",
            system="EMR",
            operation="EXPORT",
            export_path="/data/emr/export.csv",
            dest_path="/reports/archive/",
            timestamp="2026-04-16T10:00:00",
            user="doctor_wang",
        )
        tracker.add_export_record(node)

        chain = tracker.trace_export_chain("CHAIN001")
        assert len(chain) == 1
        assert chain[0].export_id == "CHAIN001"

    def test_trace_export_chain_not_found(self):
        tracker = LineageTracker()
        chain = tracker.trace_export_chain("NONEXISTENT")
        assert chain == []

    def test_mark_safe_path(self):
        tracker = LineageTracker()
        node = ExportNode(
            export_id="MARK001",
            system="LIS",
            operation="EXPORT",
            export_path="/data/lis/results.csv",
            dest_path="/tmp/export.csv",
            timestamp="2026-04-16T10:00:00",
            user="li",
            phi_detected=True,
            phi_severity="MEDIUM",
        )
        tracker.add_export_record(node)
        assert tracker.lineage_graph.get_by_id("MARK001").safe_path is False

        tracker.mark_safe_path("MARK001")
        assert tracker.lineage_graph.get_by_id("MARK001").safe_path is True

    def test_mark_phi_detected(self):
        tracker = LineageTracker()
        node = ExportNode(
            export_id="PHI001",
            system="EMR",
            operation="EXPORT",
            export_path="/data/emr/phi.csv",
            dest_path="/tmp/phi.csv",
            timestamp="2026-04-16T10:00:00",
            user="wang",
        )
        tracker.add_export_record(node)
        assert tracker.lineage_graph.get_by_id("PHI001").phi_detected is False

        tracker.mark_phi_detected("PHI001", "HIGH")
        marked = tracker.lineage_graph.get_by_id("PHI001")
        assert marked.phi_detected is True
        assert marked.phi_severity == "HIGH"

    def test_get_phi_exports(self):
        tracker = LineageTracker()
        for i in range(4):
            node = ExportNode(
                export_id=f"PHI{i}",
                system="HIS",
                operation="EXPORT",
                export_path=f"/data/export{i}.csv",
                dest_path="/data/backup/",
                timestamp="2026-04-16T10:00:00",
                user="admin",
                phi_detected=(i % 2 == 0),
            )
            tracker.add_export_record(node)

        phi_exports = tracker.get_phi_exports()
        assert len(phi_exports) == 2

    def test_get_unsafe_phi_exports(self):
        tracker = LineageTracker(safe_paths=["/data/backup/"])
        for i in range(3):
            node = ExportNode(
                export_id=f"UNSAFE{i}",
                system="EMR",
                operation="EXPORT",
                export_path=f"/data/export{i}.csv",
                dest_path="/tmp/unsafe.csv" if i == 0 else "/data/backup/export.csv",
                timestamp="2026-04-16T10:00:00",
                user="admin",
                phi_detected=True,
                safe_path=(i > 0),
            )
            tracker.add_export_record(node)

        unsafe = tracker.get_unsafe_phi_exports()
        assert len(unsafe) == 1
        assert unsafe[0].export_id == "UNSAFE0"

    def test_detect_untracked_export_no_phi(self):
        tracker = LineageTracker(safe_paths=["/data/backup/"])

        class MockReport:
            def __init__(self, source_name, is_phi_risk=False, dest_path=""):
                self.source_name = source_name
                self.is_phi_risk = is_phi_risk
                self.dest_path = dest_path
                self.overall_severity = "NONE"
                self.source = "test"
                self.timestamp = ""
                self.user = "unknown"

        reports = [
            MockReport("safe_export.csv", is_phi_risk=False),
        ]
        warnings = tracker.detect_untracked_export(reports)
        assert len(warnings) == 0

    def test_detect_untracked_export_with_phi_safe_path(self):
        tracker = LineageTracker(safe_paths=["/data/backup/"])

        class MockReport:
            def __init__(self, dest_path):
                self.source_name = dest_path
                self.is_phi_risk = True
                self.dest_path = dest_path
                self.overall_severity = "HIGH"
                self.source = "HIS"
                self.timestamp = "2026-04-16T10:00:00"
                self.user = "zhang"

        # PHI 导出到安全路径 → 不告警
        reports = [MockReport("/data/backup/his_export.csv")]
        warnings = tracker.detect_untracked_export(reports)
        assert len(warnings) == 0

    def test_detect_untracked_export_with_phi_unsafe_path(self):
        tracker = LineageTracker(safe_paths=["/data/backup/"])

        class MockReport:
            def __init__(self, dest_path, severity="HIGH"):
                self.source_name = dest_path
                self.is_phi_risk = True
                self.dest_path = dest_path
                self.overall_severity = severity
                self.source = "EMR"
                self.timestamp = "2026-04-16T10:00:00"
                self.user = "li"

        # PHI 导出到非安全路径 → 告警
        reports = [MockReport("/tmp/phi_leak.csv")]
        warnings = tracker.detect_untracked_export(reports)
        assert len(warnings) == 1
        assert warnings[0].severity == "HIGH"
        assert "EMR" in warnings[0].warning_message

    def test_detect_untracked_export_med_severity(self):
        tracker = LineageTracker(safe_paths=["/data/backup/"])

        class MockReport:
            def __init__(self):
                self.source_name = "medium_risk.csv"
                self.is_phi_risk = True
                self.dest_path = "/tmp/medium.csv"
                self.overall_severity = "MEDIUM"
                self.source = "LIS"
                self.timestamp = "2026-04-16T10:00:00"
                self.user = "wang"

        reports = [MockReport()]
        warnings = tracker.detect_untracked_export(reports)
        assert len(warnings) == 1
        assert warnings[0].severity == "MEDIUM"

    def test_detect_untracked_export_multiple(self):
        tracker = LineageTracker(safe_paths=["/data/backup/"])

        class MockReport:
            def __init__(self, dest_path, is_phi=True):
                self.source_name = dest_path
                self.is_phi_risk = is_phi
                self.dest_path = dest_path
                self.overall_severity = "HIGH"
                self.source = "HIS"
                self.timestamp = "2026-04-16T10:00:00"
                self.user = "admin"

        reports = [
            MockReport("/data/backup/safe.csv"),
            MockReport("/tmp/unsafe1.csv"),
            MockReport("/tmp/unsafe2.csv"),
            MockReport("/tmp/unsafe3.csv"),
        ]
        warnings = tracker.detect_untracked_export(reports)
        # 只告警非安全路径
        assert len(warnings) == 3

    def test_get_exports_by_user(self):
        tracker = LineageTracker()
        for idx, user in enumerate(["alice", "bob", "alice"]):
            node = ExportNode(
                export_id=f"E_{user}_{idx}",
                system="HIS",
                operation="EXPORT",
                export_path=f"/data/{user}.csv",
                dest_path="/data/backup/",
                timestamp="2026-04-16T10:00:00",
                user=user,
            )
            tracker.add_export_record(node)

        alice_exports = tracker.get_exports_by_user("alice")
        assert len(alice_exports) == 2

    def test_get_exports_by_system(self):
        tracker = LineageTracker()
        for sys in ["HIS", "EMR", "LIS", "EMR"]:
            node = ExportNode(
                export_id=f"E_{sys}",
                system=sys,
                operation="EXPORT",
                export_path=f"/data/{sys}.csv",
                dest_path="/data/backup/",
                timestamp="2026-04-16T10:00:00",
                user="admin",
            )
            tracker.add_export_record(node)

        emr_exports = tracker.get_exports_by_system("EMR")
        assert len(emr_exports) == 2

    def test_to_dict(self):
        tracker = LineageTracker(safe_paths=["/data/backup/"])
        node = ExportNode(
            export_id="DICT001",
            system="EMR",
            operation="EXPORT",
            export_path="/data/emr/export.csv",
            dest_path="/tmp/phi.csv",
            timestamp="2026-04-16T10:00:00",
            user="zhang",
            phi_detected=True,
        )
        tracker.add_export_record(node)

        d = tracker.to_dict()
        assert d['safe_paths'] == ["/data/backup/"]
        assert d['total_exports'] == 1
        assert d['phi_exports'] == 1


class TestUntrackedExportWarning:
    """测试 UntrackedExportWarning 告警数据类"""

    def test_warning_creation(self):
        node = ExportNode(
            export_id="W001",
            system="EMR",
            operation="EXPORT",
            export_path="/data/emr/phi.csv",
            dest_path="/tmp/phi.csv",
            timestamp="2026-04-16T10:00:00",
            user="doctor",
        )
        warning = UntrackedExportWarning(
            export_node=node,
            warning_message="PHI 导出到非安全路径",
            severity="HIGH",
            recommended_action="立即核查",
        )
        assert warning.severity == "HIGH"
        assert "非安全路径" in warning.warning_message

    def test_warning_to_dict(self):
        node = ExportNode(
            export_id="W002",
            system="LIS",
            operation="EXPORT",
            export_path="/data/lis/results.csv",
            dest_path="/tmp/results.csv",
            timestamp="2026-04-16T10:00:00",
            user="lab_tech",
        )
        warning = UntrackedExportWarning(
            export_node=node,
            warning_message="检测到 PHI 导出",
            severity="MEDIUM",
            recommended_action="核实合规性",
        )
        d = warning.to_dict()
        assert d['export_id'] == "W002"
        assert d['system'] == "LIS"
        assert d['severity'] == "MEDIUM"
        assert d['warning_message'] == "检测到 PHI 导出"
