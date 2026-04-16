"""
增量扫描与缓存机制测试
"""

import json
import os
import tempfile
import time
from pathlib import Path
from datetime import datetime

import pytest

# 添加 src 目录到路径
import sys
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from phi_export_sentry.incremental_scanner import (
    IncrementalScanner,
    ThreatCache,
    ScanState,
    CacheEntry,
    SCAN_STATE_FILE,
    CACHE_DIR,
)
from phi_export_sentry.detection_engine.engine import DetectionEngine, UnifiedThreatReport


class TestThreatCache:
    """ThreatCache 测试"""

    def test_cache_initialization(self, tmp_path):
        """测试缓存初始化"""
        cache_dir = tmp_path / "cache"
        cache = ThreatCache(str(cache_dir))

        assert cache.cache_dir == cache_dir
        assert cache.cache_dir.exists()

    def test_cache_put_and_get(self, tmp_path):
        """测试缓存存取"""
        cache_dir = tmp_path / "cache"
        cache = ThreatCache(str(cache_dir))

        # 创建测试文件
        test_file = tmp_path / "test.txt"
        test_file.write_text("患者姓名：张三\n身份证号：110101199001011234")

        # 创建测试报告
        report = UnifiedThreatReport(
            source='file',
            source_name=str(test_file),
            timestamp=datetime.now().isoformat(),
            threats=[],
            overall_severity='NONE',
            threat_count=0,
        )

        # 放入缓存
        result = cache.put_cached(str(test_file), report)
        assert result is True

        # 获取缓存
        cached = cache.get_cached(str(test_file))
        assert cached is not None
        assert cached.source == 'file'
        assert cached.source_name == str(test_file)

    def test_cache_miss_on_modified_file(self, tmp_path):
        """测试文件修改后缓存失效"""
        cache_dir = tmp_path / "cache"
        cache = ThreatCache(str(cache_dir))

        # 创建测试文件
        test_file = tmp_path / "test.txt"
        test_file.write_text("original content")

        # 创建测试报告
        report = UnifiedThreatReport(
            source='file',
            source_name=str(test_file),
            timestamp=datetime.now().isoformat(),
            threats=[],
            overall_severity='NONE',
            threat_count=0,
        )

        # 放入缓存
        cache.put_cached(str(test_file), report)

        # 修改文件
        time.sleep(0.1)  # 确保 mtime 变化
        test_file.write_text("modified content")

        # 缓存应该失效
        cached = cache.get_cached(str(test_file))
        assert cached is None

    def test_cache_invalidate_all(self, tmp_path):
        """测试清空所有缓存"""
        cache_dir = tmp_path / "cache"
        cache = ThreatCache(str(cache_dir))

        # 创建测试文件并缓存
        for i in range(3):
            test_file = tmp_path / f"test{i}.txt"
            test_file.write_text(f"content {i}")
            report = UnifiedThreatReport(
                source='file',
                source_name=str(test_file),
                threats=[],
                overall_severity='NONE',
                threat_count=0,
            )
            cache.put_cached(str(test_file), report)

        # 验证缓存存在
        stats = cache.get_cache_stats()
        assert stats['entry_count'] == 3

        # 清空缓存
        cache.invalidate()

        # 验证缓存已清空
        stats = cache.get_cache_stats()
        assert stats['entry_count'] == 0

    def test_cache_stats(self, tmp_path):
        """测试缓存统计"""
        cache_dir = tmp_path / "cache"
        cache = ThreatCache(str(cache_dir))

        # 创建测试文件并缓存
        test_file = tmp_path / "test.txt"
        test_file.write_text("test content")
        report = UnifiedThreatReport(
            source='file',
            source_name=str(test_file),
            threats=[],
            overall_severity='NONE',
            threat_count=0,
        )
        cache.put_cached(str(test_file), report)

        stats = cache.get_cache_stats()
        assert stats['entry_count'] == 1
        assert stats['total_size_bytes'] > 0
        assert stats['cache_dir'] == str(cache_dir)


class TestIncrementalScanner:
    """IncrementalScanner 测试"""

    def test_scanner_initialization(self, tmp_path):
        """测试扫描器初始化"""
        state_file = tmp_path / ".scan_state.json"
        scanner = IncrementalScanner(state_file=str(state_file))

        assert scanner.state is None
        assert scanner.state_file == state_file

    def test_get_last_scan_timestamp_no_state(self, tmp_path):
        """测试无状态时获取时间戳"""
        state_file = tmp_path / ".scan_state.json"
        scanner = IncrementalScanner(state_file=str(state_file))

        assert scanner.get_last_scan_timestamp() is None

    def test_save_and_load_state(self, tmp_path):
        """测试状态保存和加载"""
        state_file = tmp_path / ".scan_state.json"
        scanner = IncrementalScanner(state_file=str(state_file))

        # 设置状态
        scanner.state = ScanState(
            last_scan_timestamp=datetime.now().isoformat(),
            last_scan_files={'file1.txt': '1234567890'},
            incremental=True,
        )
        scanner._save_state()

        # 重新创建扫描器验证状态已保存
        scanner2 = IncrementalScanner(state_file=str(state_file))
        assert scanner2.state is not None
        assert scanner2.state.incremental is True
        assert 'file1.txt' in scanner2.state.last_scan_files

    def test_get_new_files_first_scan(self, tmp_path):
        """测试首次扫描所有文件都是新的"""
        state_file = tmp_path / ".scan_state.json"
        scanner = IncrementalScanner(state_file=str(state_file))

        # 创建测试文件
        (tmp_path / "file1.txt").write_text("content1")
        (tmp_path / "file2.csv").write_text("content2")

        # 首次扫描应返回所有文件
        new_files = scanner.get_new_files(str(tmp_path))
        assert len(new_files) == 2

    def test_get_new_files_incremental(self, tmp_path):
        """测试增量扫描只返回新文件"""
        # 使用不同的目录存放状态文件，避免状态文件被扫描
        state_file = tmp_path / ".." / ".scan_state_test.json"
        scanner = IncrementalScanner(state_file=str(state_file))

        # 首次扫描
        file1 = tmp_path / "file1.txt"
        file1.write_text("content1")
        new_files_first = scanner.get_new_files(str(tmp_path))
        assert len(new_files_first) == 1

        # 保存状态
        scanner.state.last_scan_timestamp = datetime.now().isoformat()
        scanner._save_state()

        # 重新创建扫描器
        scanner2 = IncrementalScanner(state_file=str(state_file))

        # 创建新文件
        file2 = tmp_path / "file2.txt"
        file2.write_text("content2")

        # 增量扫描应只返回新文件
        new_files_second = scanner2.get_new_files(str(tmp_path))
        assert len(new_files_second) == 1
        assert str(file2) in new_files_second

    def test_scan_with_cache(self, tmp_path):
        """测试带缓存的扫描"""
        state_file = tmp_path / ".scan_state.json"
        cache_dir = tmp_path / "cache"

        scanner = IncrementalScanner(
            state_file=str(state_file),
            cache_dir=str(cache_dir),
        )

        # 创建测试文件
        test_file = tmp_path / "test.txt"
        test_file.write_text("患者姓名：张三\n身份证号：110101199001011234")

        # 首次扫描
        reports = scanner.scan_with_cache([str(test_file)], use_cache=True)
        assert len(reports) == 1
        assert reports[0].threat_count > 0  # 应该检测到 PHI

        # 第二次扫描应该使用缓存
        reports_cached = scanner.scan_with_cache([str(test_file)], use_cache=True)
        assert len(reports_cached) == 1

        # 验证报告内容一致
        assert reports_cached[0].source == reports[0].source

    def test_scan_with_cache_disabled(self, tmp_path):
        """测试禁用缓存的扫描"""
        state_file = tmp_path / ".scan_state.json"
        cache_dir = tmp_path / "cache"

        scanner = IncrementalScanner(
            state_file=str(state_file),
            cache_dir=str(cache_dir),
        )

        # 创建测试文件
        test_file = tmp_path / "test.txt"
        test_file.write_text("患者姓名：李四\n身份证号：110101199001015678")

        # 禁用缓存扫描
        reports = scanner.scan_with_cache([str(test_file)], use_cache=False)
        assert len(reports) == 1

        # 缓存中应该没有条目
        cache = scanner.cache
        cached = cache.get_cached(str(test_file))
        # 因为 use_cache=False，所以不会放入缓存
        assert cached is None

    def test_incremental_scan_directory(self, tmp_path):
        """测试增量扫描目录"""
        state_file = tmp_path / ".scan_state.json"
        cache_dir = tmp_path / "cache"

        scanner = IncrementalScanner(
            state_file=str(state_file),
            cache_dir=str(cache_dir),
        )

        # 创建测试文件
        (tmp_path / "data.txt").write_text("content")

        # 首次增量扫描
        reports, new_files = scanner.incremental_scan_directory(str(tmp_path))
        assert len(new_files) == 1
        assert len(reports) == 1

        # 验证状态已保存
        assert scanner.state is not None
        assert scanner.state.last_scan_timestamp != ""

    def test_get_new_log_entries(self, tmp_path):
        """测试获取新日志条目"""
        from phi_export_sentry.data_adapters.db_export_adapter import DBExportAdapter

        state_file = tmp_path / ".scan_state.json"
        scanner = IncrementalScanner(state_file=str(state_file))

        # 创建测试 CSV 文件
        csv_file = tmp_path / "db_export_log.csv"
        csv_content = """timestamp,user,operation,table_names,field_names,export_path,file_size,sql,workstation,ip_address,record_count,status
2026-04-16 10:00:00,user1,EXPORT,patient,id,name,/data/old.csv,1024,SELECT * FROM patient,WS01,192.168.1.1,100,SUCCESS
2026-04-16 11:00:00,user2,EXPORT,patient,name,id,/data/new.csv,2048,SELECT * FROM patient,WS02,192.168.1.2,200,SUCCESS
2026-04-16 12:00:00,user3,EXPORT,lab_result,patient_id,result,/data/latest.csv,3072,SELECT * FROM lab_result,WS03,192.168.1.3,300,SUCCESS"""
        csv_file.write_text(csv_content)

        # 解析日志
        adapter = DBExportAdapter()
        adapter.parse_csv(str(csv_file))

        # 设置上次扫描时间
        scanner.state = ScanState(
            last_scan_timestamp="2026-04-16 11:00:00",
            last_scan_files={},
            incremental=True,
        )

        # 获取新条目
        new_entries = scanner.get_new_log_entries(adapter)
        assert len(new_entries) == 1
        assert new_entries[0].user == "user3"


class TestScanState:
    """ScanState 测试"""

    def test_scan_state_creation(self):
        """测试 ScanState 创建"""
        state = ScanState(
            last_scan_timestamp="2026-04-16T10:00:00",
            last_scan_files={'file1.txt': '123'},
            incremental=True,
        )

        assert state.last_scan_timestamp == "2026-04-16T10:00:00"
        assert state.last_scan_files == {'file1.txt': '123'}
        assert state.incremental is True
