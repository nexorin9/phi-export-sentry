"""
增量扫描与缓存机制

实现增量扫描：记录上次扫描的 max_timestamp，只扫描新产生的日志；
实现简单文件缓存避免重复检测。
"""

from __future__ import annotations

import json
import os
import hashlib
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Optional, List, Dict, Any, Union
import pickle

from .detection_engine.engine import DetectionEngine, UnifiedThreatReport, ThreatMatch


SCAN_STATE_FILE = "data/.scan_state.json"
CACHE_DIR = "data/.cache"


@dataclass
class ScanState:
    """扫描状态记录"""
    last_scan_timestamp: str
    last_scan_files: Dict[str, str] = field(default_factory=dict)  # filepath -> mtime
    incremental: bool = False


@dataclass
class CacheEntry:
    """缓存条目"""
    filepath: str
    mtime: float
    size: int
    content_hash: str
    report: Dict[str, Any]  # UnifiedThreatReport 的字典形式
    cached_at: str


class ThreatCache:
    """PHI 检测结果缓存

    基于文件修改时间 (mtime) 和内容哈希的缓存机制，
    避免对未变化文件重复检测。
    """

    def __init__(self, cache_dir: str = CACHE_DIR):
        """初始化缓存

        Args:
            cache_dir: 缓存目录路径
        """
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._cache_index: Dict[str, CacheEntry] = {}
        self._load_index()

    def _get_cache_key(self, filepath: str) -> str:
        """生成缓存键（文件路径的 MD5）

        Args:
            filepath: 文件路径

        Returns:
            str: MD5 哈希作为缓存键
        """
        return hashlib.md5(filepath.encode('utf-8')).hexdigest()

    def _cache_path(self, cache_key: str) -> Path:
        """获取缓存文件路径

        Args:
            cache_key: 缓存键

        Returns:
            Path: 缓存文件路径
        """
        return self.cache_dir / f"{cache_key}.cache"

    def _load_index(self):
        """从缓存目录加载缓存索引"""
        self._cache_index.clear()
        if not self.cache_dir.exists():
            return

        for cache_file in self.cache_dir.glob("*.cache"):
            try:
                with open(cache_file, 'rb') as f:
                    entry: CacheEntry = pickle.load(f)
                    self._cache_index[entry.filepath] = entry
            except (EOFError, pickle.UnpicklingError, AttributeError):
                # 损坏的缓存文件，跳过
                continue

    def _compute_content_hash(self, filepath: str) -> str:
        """计算文件内容的 MD5 哈希

        Args:
            filepath: 文件路径

        Returns:
            str: 文件内容的 MD5 哈希
        """
        hash_md5 = hashlib.md5()
        try:
            with open(filepath, 'rb') as f:
                for chunk in iter(lambda: f.read(8192), b''):
                    hash_md5.update(chunk)
            return hash_md5.hexdigest()
        except (IOError, OSError):
            return ""

    def get_cached(self, filepath: str, mtime: Optional[float] = None) -> Optional[UnifiedThreatReport]:
        """从缓存获取检测结果

        Args:
            filepath: 文件路径
            mtime: 文件修改时间（可选，如果不提供则从文件系统获取）

        Returns:
            UnifiedThreatReport 或 None：如果缓存命中且有效则返回报告，否则返回 None
        """
        if filepath not in self._cache_index:
            return None

        entry = self._cache_index[filepath]

        # 检查文件是否还存在
        path = Path(filepath)
        if not path.exists():
            # 文件已删除，移除缓存
            self._remove_cache_entry(filepath)
            return None

        # 如果未提供 mtime，从文件系统获取
        if mtime is None:
            try:
                mtime = path.stat().st_mtime
            except OSError:
                return None

        # 检查 mtime 是否变化
        if entry.mtime != mtime:
            return None

        # 可选：检查内容哈希是否变化（更严格的一致性）
        # current_hash = self._compute_content_hash(filepath)
        # if entry.content_hash != current_hash:
        #     return None

        # 加载缓存的完整报告
        cache_path = self._cache_path(self._get_cache_key(filepath))
        if not cache_path.exists():
            self._remove_cache_entry(filepath)
            return None

        try:
            with open(cache_path, 'rb') as f:
                entry: CacheEntry = pickle.load(f)

            # 反序列化 UnifiedThreatReport
            report = self._dict_to_report(entry.report)
            return report
        except (EOFError, pickle.UnpicklingError, AttributeError):
            self._remove_cache_entry(filepath)
            return None

    def put_cached(self, filepath: str, report: UnifiedThreatReport) -> bool:
        """将检测结果放入缓存

        Args:
            filepath: 文件路径
            report: 统一威胁报告

        Returns:
            bool: 是否成功缓存
        """
        path = Path(filepath)
        if not path.exists():
            return False

        try:
            stat = path.stat()
            mtime = stat.st_mtime
            size = stat.st_size
            content_hash = self._compute_content_hash(filepath)

            # 创建缓存条目
            entry = CacheEntry(
                filepath=filepath,
                mtime=mtime,
                size=size,
                content_hash=content_hash,
                report=self._report_to_dict(report),
                cached_at=datetime.now().isoformat(),
            )

            # 保存到缓存文件
            cache_key = self._get_cache_key(filepath)
            cache_path = self._cache_path(cache_key)
            with open(cache_path, 'wb') as f:
                pickle.dump(entry, f)

            # 更新索引
            self._cache_index[filepath] = entry
            return True

        except (IOError, OSError, PermissionError):
            return False

    def _remove_cache_entry(self, filepath: str):
        """移除缓存条目

        Args:
            filepath: 文件路径
        """
        if filepath in self._cache_index:
            del self._cache_index[filepath]

        cache_key = self._get_cache_key(filepath)
        cache_path = self._cache_path(cache_key)
        if cache_path.exists():
            try:
                cache_path.unlink()
            except OSError:
                pass

    def invalidate(self, filepath: Optional[str] = None):
        """使缓存失效

        Args:
            filepath: 要失效的文件路径，如果为 None 则清空所有缓存
        """
        if filepath is None:
            # 清空所有缓存
            for cache_file in self.cache_dir.glob("*.cache"):
                try:
                    cache_file.unlink()
                except OSError:
                    pass
            self._cache_index.clear()
        else:
            self._remove_cache_entry(filepath)

    def _report_to_dict(self, report: UnifiedThreatReport) -> Dict[str, Any]:
        """将 UnifiedThreatReport 转为字典（用于序列化）"""
        return report.to_dict()

    def _dict_to_report(self, data: Dict[str, Any]) -> UnifiedThreatReport:
        """将字典转为 UnifiedThreatReport"""
        # 重建 ThreatMatch 列表
        threats = []
        for t in data.get('threats', []):
            threat = ThreatMatch(
                source=t['source'],
                pattern_name=t['pattern_name'],
                label=t['label'],
                start=t['start'],
                end=t['end'],
                text=t['text'],
                severity=t['severity'],
                confidence=t['confidence'],
                context_before=t.get('context_before', ''),
                context_after=t.get('context_after', ''),
            )
            threats.append(threat)

        filename_analysis = None
        if data.get('filename_analysis'):
            fa = data['filename_analysis']
            from .detection_engine.filename_analyzer import ContextResult
            filename_analysis = ContextResult(
                is_phi=fa.get('is_phi', False),
                confidence=fa.get('confidence', 0.0),
                detected_patterns=fa.get('detected_patterns', []),
                token_types=fa.get('token_types', {}),
                risk_indicators=fa.get('risk_indicators', []),
                suggestion=fa.get('suggestion', ''),
            )

        report = UnifiedThreatReport(
            source=data['source'],
            source_name=data['source_name'],
            timestamp=data.get('timestamp'),
            threats=threats,
            filename_analysis=filename_analysis,
            overall_severity=data.get('overall_severity', 'NONE'),
            threat_count=data.get('threat_count', 0),
            high_count=data.get('high_count', 0),
            medium_count=data.get('medium_count', 0),
            low_count=data.get('low_count', 0),
            is_phi_risk=data.get('is_phi_risk', False),
            recommendations=data.get('recommendations', []),
        )
        return report

    def get_cache_stats(self) -> Dict[str, Any]:
        """获取缓存统计信息

        Returns:
            Dict: 缓存统计
        """
        total_size = 0
        for cache_file in self.cache_dir.glob("*.cache"):
            try:
                total_size += cache_file.stat().st_size
            except OSError:
                pass

        return {
            'entry_count': len(self._cache_index),
            'total_size_bytes': total_size,
            'cache_dir': str(self.cache_dir),
        }


class IncrementalScanner:
    """增量扫描器

    管理扫描状态，只扫描自上次扫描以来新产生的日志文件。
    支持基于时间戳的增量扫描和基于缓存的重复检测避免。
    """

    def __init__(
        self,
        state_file: str = SCAN_STATE_FILE,
        cache_dir: str = CACHE_DIR,
        config_path: Optional[str] = None,
    ):
        """初始化增量扫描器

        Args:
            state_file: 扫描状态文件路径
            cache_dir: 缓存目录路径
            config_path: PHI 检测配置文件路径
        """
        self.state_file = Path(state_file)
        self.cache_dir = cache_dir
        self.config_path = config_path
        self.state: Optional[ScanState] = None
        self.cache = ThreatCache(cache_dir)
        self.engine = DetectionEngine(config_path=config_path)
        self._load_state()

    def _load_state(self):
        """从文件加载扫描状态"""
        if not self.state_file.exists():
            self.state = None
            return

        try:
            with open(self.state_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
                self.state = ScanState(
                    last_scan_timestamp=data.get('last_scan_timestamp', ''),
                    last_scan_files=data.get('last_scan_files', {}),
                    incremental=data.get('incremental', False),
                )
        except (json.JSONDecodeError, IOError):
            self.state = None

    def _save_state(self):
        """保存扫描状态到文件"""
        if self.state is None:
            return

        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        with open(self.state_file, 'w', encoding='utf-8') as f:
            json.dump(asdict(self.state), f, ensure_ascii=False, indent=2)

    def get_last_scan_timestamp(self) -> Optional[str]:
        """获取上次扫描的时间戳

        Returns:
            str 或 None: 上次扫描的 ISO 格式时间戳
        """
        if self.state is None:
            return None
        return self.state.last_scan_timestamp

    def get_new_log_entries(
        self,
        adapter: Any,
        since_timestamp: Optional[str] = None
    ) -> List[Any]:
        """获取指定时间戳之后的新日志条目

        Args:
            adapter: 数据适配器（如 DBExportAdapter）
            since_timestamp: 时间戳字符串（ISO 格式），如果为 None 则使用上次扫描时间

        Returns:
            List: 新日志条目列表
        """
        if since_timestamp is None:
            since_timestamp = self.get_last_scan_timestamp()

        if since_timestamp is None:
            # 没有时间戳，返回所有条目
            return adapter.entries

        # 解析时间戳
        try:
            since_dt = datetime.fromisoformat(since_timestamp.replace('Z', '+00:00'))
        except ValueError:
            return adapter.entries

        # 过滤新条目
        new_entries = []
        for entry in adapter.entries:
            if not entry.timestamp:
                continue
            try:
                # 尝试解析条目时间戳
                entry_dt = None
                for fmt in [
                    '%Y-%m-%d %H:%M:%S',
                    '%Y-%m-%d %H:%M:%S.%f',
                    '%Y/%m/%d %H:%M:%S',
                    '%Y-%m-%dT%H:%M:%S',
                    '%Y-%m-%dT%H:%M:%S.%f',
                ]:
                    try:
                        entry_dt = datetime.strptime(entry.timestamp, fmt)
                        break
                    except ValueError:
                        continue

                if entry_dt and entry_dt > since_dt:
                    new_entries.append(entry)
            except Exception:
                continue

        return new_entries

    def get_new_files(
        self,
        directory: str,
        extensions: Optional[List[str]] = None,
        since_timestamp: Optional[str] = None
    ) -> List[str]:
        """获取目录中自指定时间戳以来新创建或修改的文件

        Args:
            directory: 目录路径
            extensions: 要扫描的文件扩展名列表
            since_timestamp: 时间戳字符串（ISO 格式），如果为 None 则使用上次扫描时间

        Returns:
            List[str]: 新文件路径列表
        """
        if extensions is None:
            extensions = ['.txt', '.csv', '.log', '.sql', '.xlsx', '.xls', '.json', '.xml']

        if since_timestamp is None:
            since_timestamp = self.get_last_scan_timestamp()

        dir_path = Path(directory)
        if not dir_path.exists() or not dir_path.is_dir():
            return []

        new_files: List[str] = []
        current_files_mtime: Dict[str, str] = {}

        for filepath in dir_path.rglob('*'):
            if not filepath.is_file():
                continue
            if filepath.suffix.lower() not in extensions:
                continue

            filepath_str = str(filepath)
            try:
                mtime = str(filepath.stat().st_mtime)
            except OSError:
                continue

            current_files_mtime[filepath_str] = mtime

            if self.state is None:
                # 首次扫描，所有文件都是新的
                new_files.append(filepath_str)
            else:
                # 检查文件是否新增或修改
                last_mtime = self.state.last_scan_files.get(filepath_str)
                if last_mtime is None:
                    # 新文件
                    new_files.append(filepath_str)
                elif last_mtime != mtime:
                    # 已修改的文件
                    new_files.append(filepath_str)

        # 更新状态中的文件列表
        if self.state is None:
            self.state = ScanState(
                last_scan_timestamp=datetime.now().isoformat(),
                last_scan_files=current_files_mtime,
                incremental=True,
            )
        else:
            # 合并文件列表（保留未变化的文件的时间戳）
            all_files = dict(self.state.last_scan_files)
            all_files.update(current_files_mtime)
            self.state.last_scan_files = all_files

        return new_files

    def scan_with_cache(
        self,
        filepaths: List[str],
        use_cache: bool = True
    ) -> List[UnifiedThreatReport]:
        """使用缓存扫描文件列表

        Args:
            filepaths: 文件路径列表
            use_cache: 是否使用缓存

        Returns:
            List[UnifiedThreatReport]: 扫描报告列表
        """
        reports: List[UnifiedThreatReport] = []

        for filepath in filepaths:
            path = Path(filepath)
            if not path.exists():
                continue

            try:
                mtime = path.stat().st_mtime
            except OSError:
                mtime = None

            # 尝试从缓存获取
            cached = None
            if use_cache and mtime is not None:
                cached = self.cache.get_cached(filepath, mtime)

            if cached is not None:
                reports.append(cached)
            else:
                # 执行实际扫描
                report = self.engine.scan_file(filepath)
                reports.append(report)

                # 放入缓存
                if use_cache and mtime is not None:
                    self.cache.put_cached(filepath, report)

        return reports

    def incremental_scan_directory(
        self,
        directory: str,
        extensions: Optional[List[str]] = None,
        use_cache: bool = True
    ) -> tuple[List[UnifiedThreatReport], List[str]]:
        """增量扫描目录

        Args:
            directory: 目录路径
            extensions: 要扫描的文件扩展名列表
            use_cache: 是否使用缓存

        Returns:
            Tuple[List[UnifiedThreatReport], List[str]]:
                - 扫描报告列表
                - 新扫描的文件路径列表（与缓存命中的文件区分）
        """
        # 获取新文件列表
        new_files = self.get_new_files(directory, extensions)

        # 使用缓存扫描
        reports = self.scan_with_cache(new_files, use_cache=use_cache)

        # 更新扫描状态
        self.state.last_scan_timestamp = datetime.now().isoformat()
        self._save_state()

        return reports, new_files

    def clear_cache(self):
        """清除所有缓存"""
        self.cache.invalidate()
