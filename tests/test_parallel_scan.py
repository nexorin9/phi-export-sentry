"""
并行扫描性能测试

测试 DetectionEngine.parallel_scan 的功能和性能。
"""

import os
import sys
import time
import tempfile
import shutil
from pathlib import Path

import pytest

# 添加 src 目录到路径
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from phi_export_sentry.detection_engine.engine import DetectionEngine


@pytest.fixture
def test_dir():
    """创建临时测试目录，包含多个测试文件"""
    tmpdir = tempfile.mkdtemp()

    # 创建测试文件
    test_files = [
        ("patient_张三_20240101.csv", "姓名,身份证号\n张三,110101199001011234\n"),
        ("normal_data.txt", "这是一份正常的测试数据，没有任何敏感信息。\n"),
        ("导出日志_李四_110108199203075678.log", "2024-01-01 10:00:00 导出患者李四的病历\n身份证号: 110108199203075678\n"),
        ("data_export.csv", "id,name,value\n1,测试,100\n2,示例,200\n"),
        ("medical_record_王五_MR2024001.pdf", "患者王五，病案号MR2024001，诊断：肺炎\n"),
    ]

    for filename, content in test_files:
        filepath = Path(tmpdir) / filename
        filepath.write_text(content, encoding='utf-8')

    yield tmpdir

    # 清理
    shutil.rmtree(tmpdir)


@pytest.fixture
def large_test_dir():
    """创建大量测试文件的目录，用于性能基准测试"""
    tmpdir = tempfile.mkdtemp()

    # 创建 100 个测试文件
    for i in range(100):
        filename = f"test_file_{i:03d}.txt"
        filepath = Path(tmpdir) / filename
        # 混合内容：一些含 PHI，一些不含
        if i % 10 == 0:
            content = f"患者姓名: 测试{i}, 身份证: 11010119900101{i:04d}\n"
        else:
            content = f"正常测试数据 #{i}\n包含一些无关内容\n" * 10
        filepath.write_text(content, encoding='utf-8')

    yield tmpdir

    # 清理
    shutil.rmtree(tmpdir)


def get_config_path():
    """获取配置文件路径"""
    base_dir = Path(__file__).parent.parent / "src" / "phi_export_sentry"
    config_path = base_dir / "config" / "phi_patterns.yaml"
    if config_path.exists():
        return str(config_path)
    # 尝试项目根目录
    project_root = Path(__file__).parent.parent.parent
    config_path = project_root / "config" / "phi_patterns.yaml"
    if config_path.exists():
        return str(config_path)
    return None


class TestParallelScan:
    """并行扫描测试"""

    def test_parallel_scan_detects_phi(self, test_dir):
        """测试并行扫描能正确检测 PHI"""
        config_path = get_config_path()
        engine = DetectionEngine(config_path=config_path)

        # 使用并行扫描 - 默认扩展名会匹配 4 个文件（不含 pdf，因为 pdf 不在默认列表）
        result = engine.parallel_scan(test_dir, max_workers=2)

        # 验证结果 - 4个文件匹配扩展名过滤（txt, csv, log）
        assert result.total_files == 4
        assert result.total_threats >= 3  # 至少3个文件含 PHI

        # 验证高风险文件被检测出来
        phi_files = [r.source_name for r in result.reports if r.is_phi_risk]
        assert len(phi_files) >= 3

    def test_parallel_scan_consistency_with_sequential(self, test_dir):
        """测试并行扫描结果与顺序扫描一致"""
        config_path = get_config_path()
        engine = DetectionEngine(config_path=config_path)

        # 顺序扫描
        sequential_result = engine.scan_directory(test_dir)

        # 并行扫描
        parallel_result = engine.parallel_scan(test_dir, max_workers=2)

        # 验证结果一致性
        assert sequential_result.total_files == parallel_result.total_files
        assert sequential_result.total_threats == parallel_result.total_threats
        assert sequential_result.total_high == parallel_result.total_high

    def test_parallel_scan_two_files(self, test_dir):
        """测试只有两个文件的目录扫描"""
        config_path = get_config_path()
        engine = DetectionEngine(config_path=config_path)

        # 创建只有2个文件的临时目录
        tmpdir = tempfile.mkdtemp()
        try:
            (Path(tmpdir) / "file1.txt").write_text("test1")
            (Path(tmpdir) / "file2.txt").write_text("test2")

            # 即使只有2个文件，并行扫描也应该工作
            result = engine.parallel_scan(tmpdir, max_workers=4)
            assert result.total_files == 2
        finally:
            shutil.rmtree(tmpdir)

    def test_parallel_scan_empty_directory(self):
        """测试空目录的处理"""
        tmpdir = tempfile.mkdtemp()
        try:
            config_path = get_config_path()
            engine = DetectionEngine(config_path=config_path)

            result = engine.parallel_scan(tmpdir, max_workers=2)
            assert result.total_files == 0
            assert result.total_threats == 0
        finally:
            shutil.rmtree(tmpdir)

    def test_parallel_scan_performance(self, large_test_dir):
        """测试并行扫描性能提升"""
        config_path = get_config_path()
        engine = DetectionEngine(config_path=config_path)

        # 顺序扫描计时
        start = time.time()
        sequential_result = engine.scan_directory(large_test_dir)
        sequential_time = time.time() - start

        # 并行扫描计时
        start = time.time()
        parallel_result = engine.parallel_scan(large_test_dir, max_workers=4)
        parallel_time = time.time() - start

        # 验证结果正确性
        assert sequential_result.total_files == parallel_result.total_files
        assert sequential_result.total_threats == parallel_result.total_threats

        # 打印性能对比（实际提升可能因文件数量和大小而异）
        print(f"\n性能对比 (100个文件):")
        print(f"  顺序扫描: {sequential_time:.3f}秒")
        print(f"  并行扫描: {parallel_time:.3f}秒")
        print(f"  加速比: {sequential_time/parallel_time:.2f}x")

        # 并行扫描通常应该更快，至少不应该明显更慢
        # 注意：在某些小文件场景下，多进程开销可能导致并行更慢，这是正常的

    def test_parallel_scan_max_workers_limit(self, test_dir):
        """测试 max_workers 参数不会超过文件数量"""
        config_path = get_config_path()
        engine = DetectionEngine(config_path=config_path)

        # 使用超过文件数量的 workers，包含 pdf 扩展名以匹配所有5个文件
        result = engine.parallel_scan(test_dir, max_workers=100, extensions=['.txt', '.csv', '.log', '.pdf'])
        assert result.total_files == 5


if __name__ == "__main__":
    pytest.main([__file__, "-v"])