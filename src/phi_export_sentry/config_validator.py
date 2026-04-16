"""
配置文件验证器
验证 PHI 检测模式和安全路径配置的格式和内容
"""

import re
import sys
import yaml
import json
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, asdict


@dataclass
class ValidationIssue:
    """验证问题"""
    level: str  # ERROR, WARNING, INFO
    category: str  # regex, yaml, path, logic
    message: str
    location: Optional[str] = None  # e.g., "id_card.pattern"


@dataclass
class ValidationResult:
    """验证结果"""
    valid: bool
    file_path: str
    issues: List[ValidationIssue]

    def to_dict(self) -> Dict:
        return asdict(self)


def validate_regex_pattern(pattern: str, pattern_name: str) -> List[ValidationIssue]:
    """验证正则表达式是否合法

    Args:
        pattern: 正则表达式字符串
        pattern_name: 模式名称（用于错误信息）

    Returns:
        List[ValidationIssue]: 发现的问题列表
    """
    issues = []
    try:
        re.compile(pattern)
    except re.error as e:
        issues.append(ValidationIssue(
            level="ERROR",
            category="regex",
            message=f"正则表达式编译失败: {e}",
            location=f"{pattern_name}.pattern"
        ))
    return issues


def validate_phi_patterns(yaml_path: str) -> ValidationResult:
    """验证 PHI 检测模式配置文件

    Args:
        yaml_path: phi_patterns.yaml 文件路径

    Returns:
        ValidationResult: 验证结果
    """
    issues: List[ValidationIssue] = []
    path = Path(yaml_path)

    if not path.exists():
        return ValidationResult(
            valid=False,
            file_path=yaml_path,
            issues=[ValidationIssue(
                level="ERROR",
                category="yaml",
                message=f"文件不存在: {yaml_path}",
                location=None
            )]
        )

    # 解析 YAML
    try:
        with open(yaml_path, 'r', encoding='utf-8') as f:
            config = yaml.safe_load(f)
    except yaml.YAMLError as e:
        return ValidationResult(
            valid=False,
            file_path=yaml_path,
            issues=[ValidationIssue(
                level="ERROR",
                category="yaml",
                message=f"YAML 解析失败: {e}",
                location=None
            )]
        )

    if config is None:
        return ValidationResult(
            valid=False,
            file_path=yaml_path,
            issues=[ValidationIssue(
                level="ERROR",
                category="yaml",
                message="配置文件为空",
                location=None
            )]
        )

    # 定义已知模式字段（这些应该有 pattern）
    pattern_fields = [
        'id_card', 'mobile', 'medical_record_no', 'hospitalization_no',
        'outpatient_no', 'health_card_no', 'chinese_name',
        'date_name_combination', 'email', 'address', 'birth_date'
    ]

    for field in pattern_fields:
        if field in config:
            field_config = config[field]
            if isinstance(field_config, dict):
                # 检查是否有 pattern
                if 'pattern' in field_config:
                    pattern = field_config['pattern']
                    if isinstance(pattern, str):
                        # 移除 leading \b 用于验证（因为引擎会做同样处理）
                        clean_pattern = pattern
                        if clean_pattern.startswith(r'\b'):
                            clean_pattern = clean_pattern[2:]
                        issues.extend(validate_regex_pattern(clean_pattern, field))
                    else:
                        issues.append(ValidationIssue(
                            level="ERROR",
                            category="yaml",
                            message=f"pattern 必须是字符串",
                            location=f"{field}.pattern"
                        ))

                # 检查 severity 是否有效
                if 'severity' in field_config:
                    severity = field_config['severity']
                    if severity not in ['HIGH', 'MEDIUM', 'LOW']:
                        issues.append(ValidationIssue(
                            level="WARNING",
                            category="logic",
                            message=f"severity 必须是 HIGH/MEDIUM/LOW 之一",
                            location=f"{field}.severity"
                        ))

    # 检查 path_keywords 是否有 keywords 列表
    if 'path_keywords' in config:
        path_kw = config['path_keywords']
        if isinstance(path_kw, dict) and 'keywords' in path_kw:
            if not isinstance(path_kw['keywords'], list):
                issues.append(ValidationIssue(
                    level="ERROR",
                    category="yaml",
                    message="path_keywords.keywords 必须是列表",
                    location="path_keywords.keywords"
                ))

    # 检查 filename_phi_patterns
    if 'filename_phi_patterns' in config:
        fn_patterns = config['filename_phi_patterns']
        if isinstance(fn_patterns, dict) and 'patterns' in fn_patterns:
            if not isinstance(fn_patterns['patterns'], list):
                issues.append(ValidationIssue(
                    level="ERROR",
                    category="yaml",
                    message="filename_phi_patterns.patterns 必须是列表",
                    location="filename_phi_patterns.patterns"
                ))

    # 检查 sql_phi_keywords
    if 'sql_phi_keywords' in config:
        sql_kw = config['sql_phi_keywords']
        if isinstance(sql_kw, dict):
            if 'columns' in sql_kw and not isinstance(sql_kw['columns'], list):
                issues.append(ValidationIssue(
                    level="ERROR",
                    category="yaml",
                    message="sql_phi_keywords.columns 必须是列表",
                    location="sql_phi_keywords.columns"
                ))
            if 'where_values' in sql_kw and not isinstance(sql_kw['where_values'], list):
                issues.append(ValidationIssue(
                    level="ERROR",
                    category="yaml",
                    message="sql_phi_keywords.where_values 必须是列表",
                    location="sql_phi_keywords.where_values"
                ))

    valid = not any(issue.level == "ERROR" for issue in issues)
    return ValidationResult(valid=valid, file_path=yaml_path, issues=issues)


def validate_safe_paths(yaml_path: str) -> ValidationResult:
    """验证安全路径配置文件

    Args:
        yaml_path: safe_paths.yaml 文件路径

    Returns:
        ValidationResult: 验证结果
    """
    issues: List[ValidationIssue] = []
    path = Path(yaml_path)

    # 文件不存在不是错误（这是可选配置）
    if not path.exists():
        return ValidationResult(
            valid=True,
            file_path=yaml_path,
            issues=[ValidationIssue(
                level="INFO",
                category="yaml",
                message=f"安全路径配置文件不存在（可选）: {yaml_path}",
                location=None
            )]
        )

    # 解析 YAML
    try:
        with open(yaml_path, 'r', encoding='utf-8') as f:
            config = yaml.safe_load(f)
    except yaml.YAMLError as e:
        return ValidationResult(
            valid=False,
            file_path=yaml_path,
            issues=[ValidationIssue(
                level="ERROR",
                category="yaml",
                message=f"YAML 解析失败: {e}",
                location=None
            )]
        )

    if config is None:
        return ValidationResult(
            valid=True,
            file_path=yaml_path,
            issues=[ValidationIssue(
                level="INFO",
                category="yaml",
                message="配置文件为空",
                location=None
            )]
        )

    # 检查 safe_paths 结构
    if 'safe_paths' not in config:
        issues.append(ValidationIssue(
            level="WARNING",
            category="logic",
            message="配置中缺少 safe_paths 字段",
            location=None
        ))
        return ValidationResult(valid=True, file_path=yaml_path, issues=issues)

    safe_paths = config['safe_paths']
    if not isinstance(safe_paths, list):
        return ValidationResult(
            valid=False,
            file_path=yaml_path,
            issues=[ValidationIssue(
                level="ERROR",
                category="yaml",
                message="safe_paths 必须是列表",
                location="safe_paths"
            )]
        )

    # 验证每个路径的格式
    dangerous_patterns = ['.exe', '.dll', '.so', '/tmp/', '/var/', '/usr/']
    for idx, safe_path in enumerate(safe_paths):
        if not isinstance(safe_path, str):
            issues.append(ValidationIssue(
                level="ERROR",
                category="yaml",
                message=f"safe_paths 中的每个条目必须是字符串",
                location=f"safe_paths[{idx}]"
            ))
            continue

        # 检查是否为空
        if not safe_path.strip():
            issues.append(ValidationIssue(
                level="ERROR",
                category="path",
                message=f"safe_paths 中存在空路径",
                location=f"safe_paths[{idx}]"
            ))
            continue

        # 检查危险路径模式（可能误配置为安全路径的外部/临时路径）
        for dangerous in dangerous_patterns:
            if dangerous in safe_path.lower():
                issues.append(ValidationIssue(
                    level="WARNING",
                    category="logic",
                    message=f"路径可能不应被标记为安全路径: {safe_path}",
                    location=f"safe_paths[{idx}]"
                ))

    valid = not any(issue.level == "ERROR" for issue in issues)
    return ValidationResult(valid=valid, file_path=yaml_path, issues=issues)


def validate_alert_rules(yaml_path: str) -> ValidationResult:
    """验证告警规则配置文件

    Args:
        yaml_path: alert_rules.yaml 文件路径

    Returns:
        ValidationResult: 验证结果
    """
    issues: List[ValidationIssue] = []
    path = Path(yaml_path)

    # 文件不存在不是错误
    if not path.exists():
        return ValidationResult(
            valid=True,
            file_path=yaml_path,
            issues=[ValidationIssue(
                level="INFO",
                category="yaml",
                message=f"告警规则配置文件不存在（可选）: {yaml_path}",
                location=None
            )]
        )

    # 解析 YAML
    try:
        with open(yaml_path, 'r', encoding='utf-8') as f:
            config = yaml.safe_load(f)
    except yaml.YAMLError as e:
        return ValidationResult(
            valid=False,
            file_path=yaml_path,
            issues=[ValidationIssue(
                level="ERROR",
                category="yaml",
                message=f"YAML 解析失败: {e}",
                location=None
            )]
        )

    return ValidationResult(valid=True, file_path=yaml_path, issues=issues)


def main():
    """命令行入口"""
    if len(sys.argv) < 2:
        print("用法: python -m phi_export_sentry.config_validator <config_dir>")
        sys.exit(1)

    config_dir = sys.argv[1]
    results = {
        "phi_patterns": None,
        "safe_paths": None,
        "alert_rules": None
    }

    # 验证 PHI 模式配置
    phi_patterns_path = Path(config_dir) / "phi_patterns.yaml"
    if phi_patterns_path.exists():
        result = validate_phi_patterns(str(phi_patterns_path))
        results["phi_patterns"] = result.to_dict()

    # 验证安全路径配置
    safe_paths_path = Path(config_dir) / "safe_paths.yaml"
    if safe_paths_path.exists():
        result = validate_safe_paths(str(safe_paths_path))
        results["safe_paths"] = result.to_dict()
    else:
        # 尝试 .example 文件
        safe_paths_example = Path(config_dir) / "safe_paths.yaml.example"
        if safe_paths_example.exists():
            result = validate_safe_paths(str(safe_paths_example))
            results["safe_paths"] = result.to_dict()

    # 验证告警规则配置
    alert_rules_path = Path(config_dir) / "alert_rules.yaml"
    if alert_rules_path.exists():
        result = validate_alert_rules(str(alert_rules_path))
        results["alert_rules"] = result.to_dict()

    # 输出 JSON 结果
    print(json.dumps(results, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()