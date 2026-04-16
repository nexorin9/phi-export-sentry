/**
 * PHI Export Sentry - TypeScript API Client
 *
 * Web API TypeScript SDK 封装
 * 调用 Python FastAPI 的 /scan、/alerts、/stats、/report/export 等接口
 */

import * as fs from 'fs';
import * as path from 'path';
import { Readable } from 'stream';

/**
 * 匹配结果
 */
export interface MatchResult {
  pattern_name: string;
  label: string;
  start: number;
  end: number;
  text: string;
  severity: string;
  confidence: number;
}

/**
 * 统一威胁报告
 */
export interface UnifiedThreatReport {
  source: string;
  source_name: string;
  overall_severity: string;
  is_phi_risk: boolean;
  matches: MatchResult[];
  timestamp: string;
  dest_path?: string;
  user?: string;
  to_dict: () => Record<string, unknown>;
}

/**
 * 聚合威胁报告
 */
export interface AggregatedThreatReport {
  total_files: number;
  total_threats: number;
  total_high: number;
  total_medium: number;
  total_low: number;
  phi_risk_files: string[];
  phi_type_summary: Record<string, number>;
}

/**
 * 告警记录
 */
export interface AlertRecord {
  rule_name: string;
  rule_type: string;
  severity: string;
  message: string;
  user?: string;
  timestamp?: string;
  recommended_action: string;
  source?: string;
}

/**
 * 扫描结果
 */
export interface ScanResult {
  success: boolean;
  filename: string;
  aggregated: AggregatedThreatReport;
  alerts: AlertRecord[];
  reports: UnifiedThreatReport[];
}

/**
 * 告警列表响应
 */
export interface AlertsResponse {
  total: number;
  alerts: AlertRecord[];
}

/**
 * 统计摘要
 */
export interface StatsSummary {
  summary: {
    total_files: number;
    total_threats: number;
    total_high: number;
    total_medium: number;
    total_low: number;
    phi_risk_files_count: number;
  };
  by_severity: Record<string, number>;
  by_rule_type: Record<string, number>;
  by_user: Record<string, number>;
  top_phi_types: Record<string, number>;
  phi_risk_files: string[];
}

/**
 * 规则信息
 */
export interface RuleInfo {
  name: string;
  type: string;
  severity_threshold: string;
  description: string;
}

/**
 * 规则列表响应
 */
export interface RulesResponse {
  rules: RuleInfo[];
  suppressed_rules: string[];
}

/**
 * 抑制告警响应
 */
export interface SuppressAlertResponse {
  success: boolean;
  message: string;
  suppressed_until?: string;
}

/**
 * API 客户端配置
 */
export interface ApiClientConfig {
  baseUrl: string;
  timeout?: number;
}

/**
 * 告警查询参数
 */
export interface GetAlertsParams {
  severity?: 'HIGH' | 'MEDIUM' | 'LOW' | 'CRITICAL' | 'ALL';
  since_hours?: number;
  rule_type?: 'severity' | 'frequency' | 'lineage_missing';
  limit?: number;
}

/**
 * PHI Export Sentry API 客户端
 *
 * 提供对 FastAPI 后端的类型安全调用
 */
export class ApiClient {
  private baseUrl: string;
  private timeout: number;

  constructor(config: ApiClientConfig) {
    this.baseUrl = config.baseUrl.replace(/\/$/, ''); // 移除末尾斜杠
    this.timeout = config.timeout || 30000; // 默认 30 秒超时
  }

  /**
   * 创建默认配置的客户端（连接本地服务）
   */
  static createDefault(port: number = 8080): ApiClient {
    return new ApiClient({
      baseUrl: `http://127.0.0.1:${port}`,
      timeout: 30000,
    });
  }

  /**
   * 执行 API 请求
   */
  private async request<T>(
    method: string,
    endpoint: string,
    options: RequestInit = {}
  ): Promise<T> {
    const url = `${this.baseUrl}${endpoint}`;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeout);

    try {
      const response = await fetch(url, {
        method,
        ...options,
        signal: controller.signal,
        headers: {
          'Content-Type': 'application/json',
          ...options.headers,
        },
      });

      if (!response.ok) {
        const errorText = await response.text();
        throw new Error(`API 请求失败 (${response.status}): ${errorText}`);
      }

      return await response.json() as T;
    } catch (error: any) {
      if (error.name === 'AbortError') {
        throw new Error(`API 请求超时 (${this.timeout}ms): ${url}`);
      }
      throw error;
    } finally {
      clearTimeout(timeoutId);
    }
  }

  /**
   * 健康检查
   */
  async healthCheck(): Promise<{ status: string; timestamp: string; version: string }> {
    return this.request<{ status: string; timestamp: string; version: string }>(
      'GET',
      '/health'
    );
  }

  /**
   * 扫描文件
   *
   * @param filePath 要扫描的文件路径
   * @param severityFilter 严重级别过滤（HIGH, MEDIUM, LOW, ALL）
   * @returns 扫描结果
   */
  async scan(filePath: string, severityFilter?: string): Promise<ScanResult> {
    if (!fs.existsSync(filePath)) {
      throw new Error(`文件不存在: ${filePath}`);
    }

    const fileContent = fs.readFileSync(filePath);
    const fileName = path.basename(filePath);

    const formData = new FormData();
    const blob = new Blob([fileContent]);
    formData.append('file', blob, fileName);

    if (severityFilter) {
      formData.append('severity_filter', severityFilter);
    }

    // 使用 fetch 上传文件
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeout);

    try {
      const response = await fetch(`${this.baseUrl}/scan`, {
        method: 'POST',
        body: formData,
        signal: controller.signal,
        headers: {
          // 不设置 Content-Type，让 fetch 自动设置包含 boundary 的 Content-Type
        },
      });

      if (!response.ok) {
        const errorText = await response.text();
        throw new Error(`扫描失败 (${response.status}): ${errorText}`);
      }

      return await response.json() as ScanResult;
    } catch (error: any) {
      if (error.name === 'AbortError') {
        throw new Error(`扫描请求超时 (${this.timeout}ms)`);
      }
      throw error;
    } finally {
      clearTimeout(timeoutId);
    }
  }

  /**
   * 获取告警列表
   *
   * @param params 查询参数
   * @returns 告警列表响应
   */
  async getAlerts(params: GetAlertsParams = {}): Promise<AlertsResponse> {
    const queryParams = new URLSearchParams();

    if (params.severity && params.severity !== 'ALL') {
      queryParams.append('severity', params.severity);
    }
    if (params.since_hours) {
      queryParams.append('since_hours', String(params.since_hours));
    }
    if (params.rule_type) {
      queryParams.append('rule_type', params.rule_type);
    }
    if (params.limit) {
      queryParams.append('limit', String(params.limit));
    }

    const query = queryParams.toString();
    const endpoint = query ? `/alerts?${query}` : '/alerts';

    return this.request<AlertsResponse>('GET', endpoint);
  }

  /**
   * 获取统计摘要
   *
   * @returns 统计摘要
   */
  async getStats(): Promise<StatsSummary> {
    return this.request<StatsSummary>('GET', '/stats');
  }

  /**
   * 导出 Excel 报告
   *
   * @param severity 严重级别过滤
   * @returns Excel 文件 Buffer
   */
  async downloadExcel(severity?: string): Promise<Buffer> {
    const queryParams = new URLSearchParams();
    queryParams.append('format', 'xlsx');
    if (severity) {
      queryParams.append('severity', severity);
    }

    const query = queryParams.toString();
    const endpoint = query ? `/report/export?${query}` : '/report/export';

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 60000); // Excel 导出可能较慢

    try {
      const response = await fetch(`${this.baseUrl}${endpoint}`, {
        method: 'GET',
        signal: controller.signal,
      });

      if (!response.ok) {
        const errorText = await response.text();
        throw new Error(`导出失败 (${response.status}): ${errorText}`);
      }

      const arrayBuffer = await response.arrayBuffer();
      return Buffer.from(arrayBuffer);
    } catch (error: any) {
      if (error.name === 'AbortError') {
        throw new Error(`导出请求超时 (60000ms)`);
      }
      throw error;
    } finally {
      clearTimeout(timeoutId);
    }
  }

  /**
   * 保存 Excel 报告到文件
   *
   * @param severity 严重级别过滤
   * @param outputPath 输出文件路径
   * @returns 输出的文件路径
   */
  async downloadExcelToFile(severity: string | undefined, outputPath: string): Promise<string> {
    const buffer = await this.downloadExcel(severity);
    fs.writeFileSync(outputPath, buffer);
    return outputPath;
  }

  /**
   * 抑制告警
   *
   * @param ruleName 规则名称
   * @param minutes 抑制时长（分钟）
   * @returns 抑制结果
   */
  async suppressAlert(ruleName: string, minutes: number = 60): Promise<SuppressAlertResponse> {
    const formData = new URLSearchParams();
    formData.append('rule_name', ruleName);
    formData.append('minutes', String(minutes));

    const response = await fetch(`${this.baseUrl}/alerts/suppress`, {
      method: 'POST',
      body: formData,
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
      },
    });

    if (!response.ok) {
      const errorText = await response.text();
      throw new Error(`抑制告警失败 (${response.status}): ${errorText}`);
    }

    return await response.json() as SuppressAlertResponse;
  }

  /**
   * 获取规则列表
   *
   * @returns 规则列表
   */
  async getRules(): Promise<RulesResponse> {
    return this.request<RulesResponse>('GET', '/rules');
  }

  /**
   * 检查 API 服务是否可用
   *
   * @returns 是否可用
   */
  async isAvailable(): Promise<boolean> {
    try {
      await this.healthCheck();
      return true;
    } catch {
      return false;
    }
  }

  /**
   * 等待 API 服务就绪
   *
   * @param maxWaitTime 最大等待时间（毫秒）
   * @param interval 轮询间隔（毫秒）
   * @returns 是否在等待时间内就绪
   */
  async waitForReady(
    maxWaitTime: number = 30000,
    interval: number = 1000
  ): Promise<boolean> {
    const startTime = Date.now();

    while (Date.now() - startTime < maxWaitTime) {
      if (await this.isAvailable()) {
        return true;
      }
      await new Promise(resolve => setTimeout(resolve, interval));
    }

    return false;
  }
}

/**
 * 从环境变量创建 API 客户端
 *
 * 读取 PHI_EXPORT_SENTRY_API_URL 环境变量
 * 格式: http://127.0.0.1:8080
 */
export function createApiClientFromEnv(): ApiClient {
  const baseUrl = process.env.PHI_EXPORT_SENTRY_API_URL || 'http://127.0.0.1:8080';
  const timeout = parseInt(process.env.PHI_EXPORT_SENTRY_TIMEOUT || '30000', 10);

  return new ApiClient({ baseUrl, timeout });
}

// 导出默认客户端工厂函数
export default ApiClient;