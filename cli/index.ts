#!/usr/bin/env node
/**
 * PHI Export Sentry - TypeScript CLI
 *
 * 数据脱敏出口巡查与PHI泄露预警系统
 * CLI主程序，支持 scan、config、serve 命令
 */

import { Command } from 'commander';
import chalk from 'chalk';
import { execSync, spawn } from 'child_process';
import * as path from 'path';
import * as fs from 'fs';

// 获取项目根目录
function getProjectRoot(): string {
  // __dirname when running from dist/cli/index.js is dist/cli/
  // So we need to go up two levels to get the project root
  return path.resolve(__dirname, '..', '..');
}

// 获取Python命令（优先python3）
function getPythonCmd(): string {
  try {
    execSync('python3 --version', { stdio: 'ignore' });
    return 'python3';
  } catch {
    return 'python';
  }
}

// 执行Python命令时设置PYTHONPATH
function execPython(cmd: string, cwd: string): string {
  const env = { ...process.env };
  // 确保PYTHONPATH包含src目录
  const pythonPath = path.join(cwd, 'src');
  env.PYTHONPATH = pythonPath + (env.PYTHONPATH ? path.delimiter + env.PYTHONPATH : '');
  return execSync(cmd, {
    cwd,
    encoding: 'utf-8',
    stdio: 'pipe',
    env,
  });
}

const program = new Command();

// 全局选项
program.option('--json', '输出JSON格式', false);

// scan 命令
program
  .command('scan <path>')
  .description('扫描指定路径的日志文件或目录，检测PHI泄露风险')
  .option('-f, --format <type>', '输出格式 (colored|plain|html)', 'colored')
  .option('-o, --output <file>', '输出文件路径（HTML格式时必需）')
  .option('-s, --severity-filter <level>', '严重级别过滤 (HIGH|MEDIUM|LOW|ALL)', 'ALL')
  .option('-c, --config <path>', 'PHI检测配置文件路径')
  .action(async (scanPath: string, options: Record<string, string | boolean>) => {
    try {
      const projectRoot = getProjectRoot();
      const pythonCmd = getPythonCmd();

      // 构建Python CLI命令参数
      const args: string[] = ['-m', 'phi_export_sentry.cli', 'scan', scanPath];

      if (options.format) args.push('--format', String(options.format));
      if (options.output) args.push('--output', String(options.output));
      if (options.severityFilter) args.push('--severity-filter', String(options.severityFilter));
      if (options.config) args.push('--config', String(options.config));

      // 检查路径是否存在
      if (!fs.existsSync(scanPath)) {
        console.error(chalk.red(`错误: 路径不存在: ${scanPath}`));
        process.exit(1);
      }

      if (program.opts().json) {
        args.push('--format', 'plain');
      }

      // 执行Python扫描
      const result = execPython(`${pythonCmd} ${args.join(' ')}`, projectRoot);

      if (program.opts().json) {
        // JSON输出模式
        try {
          const jsonOutput = JSON.parse(result);
          console.log(JSON.stringify(jsonOutput, null, 2));
        } catch {
          // 如果不是JSON，直接输出
          console.log(result);
        }
      } else {
        // 彩色输出
        console.log(result);
      }

    } catch (error: any) {
      if (error.stdout) console.log(error.stdout);
      if (error.stderr) console.error(chalk.red(error.stderr));
      console.error(chalk.red(`扫描失败: ${error.message}`));
      process.exit(1);
    }
  });

// config 命令
program
  .command('config')
  .description('查看和验证配置信息')
  .option('--validate', '验证配置文件格式是否正确')
  .option('--phi-patterns', '显示PHI检测模式配置')
  .option('--alert-rules', '显示告警规则配置')
  .action(async (options: Record<string, boolean>) => {
    try {
      const projectRoot = getProjectRoot();
      const pythonCmd = getPythonCmd();

      if (options.validate) {
        // 验证配置文件
        console.log(chalk.cyan('正在验证配置文件...'));

        const configDir = path.join(projectRoot, 'config');
        const phiPatternsPath = path.join(configDir, 'phi_patterns.yaml');

        if (!fs.existsSync(phiPatternsPath)) {
          console.error(chalk.red(`PHI检测配置文件不存在: ${phiPatternsPath}`));
          process.exit(1);
        }

        // 尝试读取并解析YAML
        try {
          execSync(`${pythonCmd} -c "import yaml; yaml.safe_load(open('${phiPatternsPath}'))"`, {
            cwd: projectRoot,
            encoding: 'utf-8',
          });
          console.log(chalk.green('✓ PHI检测配置文件格式正确'));
        } catch {
          console.error(chalk.red('✗ PHI检测配置文件格式错误'));
          process.exit(1);
        }

        const alertRulesPath = path.join(configDir, 'alert_rules.yaml');
        if (fs.existsSync(alertRulesPath)) {
          try {
            execSync(`${pythonCmd} -c "import yaml; yaml.safe_load(open('${alertRulesPath}'))"`, {
              cwd: projectRoot,
              encoding: 'utf-8',
            });
            console.log(chalk.green('✓ 告警规则配置文件格式正确'));
          } catch {
            console.error(chalk.red('✗ 告警规则配置文件格式错误'));
            process.exit(1);
          }
        }

        console.log(chalk.green('\n配置验证通过！'));
        return;
      }

      // 显示配置
      const configDir = path.join(projectRoot, 'config');

      if (options.phiPatterns) {
        const phiPatternsPath = path.join(configDir, 'phi_patterns.yaml');
        if (fs.existsSync(phiPatternsPath)) {
          console.log(chalk.cyan('\n=== PHI检测模式配置 ===\n'));
          const content = fs.readFileSync(phiPatternsPath, 'utf-8');
          console.log(content);
        } else {
          console.error(chalk.red(`配置文件不存在: ${phiPatternsPath}`));
        }
        return;
      }

      if (options.alertRules) {
        const alertRulesPath = path.join(configDir, 'alert_rules.yaml');
        if (fs.existsSync(alertRulesPath)) {
          console.log(chalk.cyan('\n=== 告警规则配置 ===\n'));
          const content = fs.readFileSync(alertRulesPath, 'utf-8');
          console.log(content);
        } else {
          console.error(chalk.red(`配置文件不存在: ${alertRulesPath}`));
        }
        return;
      }

      // 默认显示所有配置
      console.log(chalk.cyan('\n=== PHI Export Sentry 配置信息 ===\n'));

      const phiPatternsPath = path.join(configDir, 'phi_patterns.yaml');
      if (fs.existsSync(phiPatternsPath)) {
        console.log(chalk.green('✓ PHI检测模式配置: config/phi_patterns.yaml'));
        const content = fs.readFileSync(phiPatternsPath, 'utf-8');
        console.log(content);
      } else {
        console.error(chalk.red('✗ PHI检测模式配置不存在'));
      }

      const alertRulesPath = path.join(configDir, 'alert_rules.yaml');
      if (fs.existsSync(alertRulesPath)) {
        console.log(chalk.green('\n✓ 告警规则配置: config/alert_rules.yaml'));
        const content = fs.readFileSync(alertRulesPath, 'utf-8');
        console.log(content);
      } else {
        console.log(chalk.yellow('\n⚠ 告警规则配置不存在'));
      }

      const safePathsPath = path.join(configDir, 'safe_paths.yaml.example');
      if (fs.existsSync(safePathsPath)) {
        console.log(chalk.green('\n✓ 安全路径配置: config/safe_paths.yaml.example'));
      }

    } catch (error: any) {
      console.error(chalk.red(`错误: ${error.message}`));
      process.exit(1);
    }
  });

// config-validate 命令
program
  .command('config-validate')
  .description('验证配置文件的格式和规则是否正确')
  .option('--phi-patterns', '仅验证 PHI 检测模式配置')
  .option('--safe-paths', '仅验证安全路径配置')
  .option('--alert-rules', '仅验证告警规则配置')
  .option('--all', '验证所有配置文件')
  .action(async (options: Record<string, boolean>) => {
    try {
      const projectRoot = getProjectRoot();
      const pythonCmd = getPythonCmd();
      const configDir = path.join(projectRoot, 'config');

      console.log(chalk.cyan('\n=== PHI Export Sentry 配置验证 ===\n'));

      // 执行 Python 验证脚本（需要正确设置 PYTHONPATH）
      // 注意：getProjectRoot() 可能返回 round 目录或 phi-export-sentry 目录，需要检测
      let pythonProjectRoot = projectRoot;
      const possibleSubdir = path.join(projectRoot, 'phi-export-sentry');
      if (require('fs').existsSync(possibleSubdir)) {
        // projectRoot 是 round 目录，phi-export-sentry 是子目录
        pythonProjectRoot = possibleSubdir;
      }
      const pythonPath = path.join(pythonProjectRoot, 'src');
      const configDirInProject = path.join(pythonProjectRoot, 'config');
      const env = { ...process.env };
      env.PYTHONPATH = pythonPath + (env.PYTHONPATH ? path.delimiter + env.PYTHONPATH : '');
      const validationScript = `from phi_export_sentry.config_validator import main; main()`;
      const result = execSync(`${pythonCmd} -c "${validationScript}" "${configDirInProject}"`, {
        cwd: pythonProjectRoot,
        encoding: 'utf-8',
        stdio: 'pipe',
        env,
      });

      // 解析 JSON 结果
      try {
        const validationData = JSON.parse(result);

        let hasErrors = false;
        let totalErrors = 0;
        let totalWarnings = 0;
        let totalInfos = 0;

        // 处理单个验证结果
        const processValidationData = (data: any, configName: string) => {
          if (!data) return;
          console.log(chalk.cyan(`${configName}:`));
          console.log(chalk.gray(`  文件: ${data.file_path}`));

          if (data.issues && data.issues.length > 0) {
            for (const issue of data.issues) {
              if (issue.level === 'ERROR') {
                totalErrors++;
                hasErrors = true;
              } else if (issue.level === 'WARNING') {
                totalWarnings++;
              } else {
                totalInfos++;
              }

              const levelColor = issue.level === 'ERROR' ? chalk.red :
                                issue.level === 'WARNING' ? chalk.yellow : chalk.gray;
              const prefix = issue.level === 'ERROR' ? '✗' : issue.level === 'WARNING' ? '⚠' : 'ℹ';
              console.log(levelColor(`  ${prefix} [${issue.level}] ${issue.message}`));
              if (issue.location) {
                console.log(chalk.gray(`    位置: ${issue.location}`));
              }
            }
          } else {
            console.log(chalk.green('  ✓ 配置正确'));
          }
          console.log('');
        };

        // 验证 PHI 模式配置
        if (options.all || options.phiPatterns) {
          if (validationData.phi_patterns) {
            processValidationData(validationData.phi_patterns, 'PHI 检测模式配置');
          }
        }

        // 验证安全路径配置
        if (options.all || options.safePaths) {
          if (validationData.safe_paths) {
            processValidationData(validationData.safe_paths, '安全路径配置');
          }
        }

        // 验证告警规则配置
        if (options.all || options.alertRules) {
          if (validationData.alert_rules) {
            processValidationData(validationData.alert_rules, '告警规则配置');
          }
        }

        // 如果没有指定具体选项，验证所有
        if (!options.phiPatterns && !options.safePaths && !options.alertRules && !options.all) {
          processValidationData(validationData.phi_patterns, 'PHI 检测模式配置');
          processValidationData(validationData.safe_paths, '安全路径配置');
          processValidationData(validationData.alert_rules, '告警规则配置');
        }

        // 输出汇总
        console.log(chalk.cyan('=== 验证汇总 ==='));
        if (totalErrors > 0) {
          console.log(chalk.red(`  错误: ${totalErrors}`));
        }
        if (totalWarnings > 0) {
          console.log(chalk.yellow(`  警告: ${totalWarnings}`));
        }
        if (totalInfos > 0) {
          console.log(chalk.gray(`  信息: ${totalInfos}`));
        }
        console.log('');

        if (hasErrors) {
          console.log(chalk.red('✗ 配置验证失败，请修复上述错误'));
          process.exit(1);
        } else if (totalWarnings > 0) {
          console.log(chalk.yellow('⚠ 配置验证通过，但有警告'));
        } else {
          console.log(chalk.green('✓ 所有配置验证通过'));
        }

      } catch (parseError) {
        // 如果不是 JSON，直接输出
        console.log(result);
      }

    } catch (error: any) {
      if (error.stdout) console.log(error.stdout);
      if (error.stderr) console.error(chalk.red(error.stderr));
      console.error(chalk.red(`验证失败: ${error.message}`));
      process.exit(1);
    }
  });

// serve 命令
program
  .command('serve')
  .description('启动Web API服务和可视化看板')
  .option('-p, --port <port>', '服务端口', '8080')
  .option('-h, --host <host>', '服务地址', '127.0.0.1')
  .option('--no-web', '仅启动Python FastAPI服务，不启动Web前端')
  .action(async (options: Record<string, string | boolean>) => {
    try {
      const projectRoot = getProjectRoot();
      const port = String(options.port);
      const host = String(options.host);
      const startWeb = options.web !== false;

      console.log(chalk.cyan('启动 PHI Export Sentry Web 服务...'));
      console.log(chalk.gray(`端口: ${port}, 地址: ${host}`));

      // 启动FastAPI服务
      const pythonCmd = getPythonCmd();
      const apiProcess = spawn(pythonCmd, [
        '-m', 'uvicorn',
        'phi_export_sentry.web.api:app',
        '--reload',
        '--host', host,
        '--port', port,
      ], {
        cwd: path.join(projectRoot, 'src'),
        stdio: 'inherit',
      });

      apiProcess.on('error', (error) => {
        console.error(chalk.red(`API服务启动失败: ${error.message}`));
      });

      // 如果需要启动Web前端
      if (startWeb) {
        console.log(chalk.cyan('\n启动Web前端...'));

        // 检查npm依赖
        const nodeModulesPath = path.join(projectRoot, 'node_modules');
        if (!fs.existsSync(nodeModulesPath)) {
          console.log(chalk.yellow('安装npm依赖...'));
          execSync('npm install', { cwd: projectRoot, stdio: 'inherit' });
        }

        const webProcess = spawn('npm', ['run', 'dev'], {
          cwd: projectRoot,
          stdio: 'inherit',
          shell: true,
        });

        webProcess.on('error', (error) => {
          console.error(chalk.red(`Web前端启动失败: ${error.message}`));
        });
      }

      console.log(chalk.green('\n✓ 服务已启动'));
      console.log(chalk.cyan(`API文档: http://${host}:${port}/docs`));
      if (startWeb) {
        console.log(chalk.cyan(`Web界面: http://localhost:3000`));
      }

      // 处理退出信号
      process.on('SIGINT', () => {
        console.log(chalk.yellow('\n正在停止服务...'));
        apiProcess.kill();
        process.exit(0);
      });

    } catch (error: any) {
      console.error(chalk.red(`启动失败: ${error.message}`));
      process.exit(1);
    }
  });

// 版本信息
program
  .version('1.0.0', '-v, --version', '显示版本信息')
  .description('PHI Export Sentry - 数据脱敏出口巡查与PHI泄露预警系统\n\n' +
    '用于在医院数据出口（数据库导出、文件共享、邮件附件）部署轻量 NLP 巡查层，\n' +
    '检测文件名、路径、SQL 日志中疑似 PHI 的模式，输出 CLI 告警报告和 Web 可视化看板。');

// 添加默认帮助信息
program.on('--help', () => {
  console.log('\n' + chalk.cyan('╔══════════════════════════════════════════════════════════════════════════════╗'));
  console.log(chalk.cyan('║') + chalk.white('                    PHI Export Sentry 使用指南                          ') + chalk.cyan('║'));
  console.log(chalk.cyan('╚══════════════════════════════════════════════════════════════════════════════╝'));
  console.log('');

  console.log(chalk.cyan('【快速开始】'));
  console.log(chalk.gray('  1. 安装依赖:'));
  console.log(chalk.white('     pip install -r requirements.txt'));
  console.log(chalk.white('     npm install'));
  console.log(chalk.gray('  2. 运行扫描:'));
  console.log(chalk.white('     phi-export-sentry scan ./data/mock'));
  console.log(chalk.gray('  3. 启动 Web 服务:'));
  console.log(chalk.white('     phi-export-sentry serve --port 8080'));
  console.log('');

  console.log(chalk.cyan('【scan 命令 - 扫描日志文件】'));
  console.log(chalk.gray('  $ ') + chalk.white('phi-export-sentry scan ./data/mock'));
  console.log(chalk.gray('     ') + chalk.white('扫描指定目录，输出彩色告警报告'));
  console.log(chalk.gray('  $ ') + chalk.white('phi-export-sentry scan ./data/mock --format html --output report.html'));
  console.log(chalk.gray('     ') + chalk.white('生成 HTML 格式报告，可用于存档'));
  console.log(chalk.gray('  $ ') + chalk.white('phi-export-sentry scan ./data/mock --severity-filter HIGH'));
  console.log(chalk.gray('     ') + chalk.white('只显示高严重级别告警'));
  console.log(chalk.gray('  $ ') + chalk.white('phi-export-sentry scan ./data/mock --format colored --json > result.json'));
  console.log(chalk.gray('     ') + chalk.white('输出 JSON 格式，便于与其他工具集成'));
  console.log(chalk.gray('  $ ') + chalk.white('phi-export-sentry scan ./logs --config ./config/my_patterns.yaml'));
  console.log(chalk.gray('     ') + chalk.white('使用自定义 PHI 检测配置'));
  console.log('');

  console.log(chalk.cyan('【config-validate 命令 - 验证配置文件】'));
  console.log(chalk.gray('  $ ') + chalk.white('phi-export-sentry config-validate'));
  console.log(chalk.gray('     ') + chalk.white('验证所有配置文件（PHI模式、安全路径、告警规则）'));
  console.log(chalk.gray('  $ ') + chalk.white('phi-export-sentry config-validate --phi-patterns'));
  console.log(chalk.gray('     ') + chalk.white('仅验证 PHI 检测模式配置'));
  console.log(chalk.gray('  $ ') + chalk.white('phi-export-sentry config-validate --safe-paths'));
  console.log(chalk.gray('     ') + chalk.white('仅验证安全路径配置'));
  console.log(chalk.gray('  $ ') + chalk.white('phi-export-sentry config-validate --alert-rules'));
  console.log(chalk.gray('     ') + chalk.white('仅验证告警规则配置'));
  console.log('');

  console.log(chalk.cyan('【config 命令 - 查看配置】'));
  console.log(chalk.gray('  $ ') + chalk.white('phi-export-sentry config'));
  console.log(chalk.gray('     ') + chalk.white('显示所有配置信息'));
  console.log(chalk.gray('  $ ') + chalk.white('phi-export-sentry config --phi-patterns'));
  console.log(chalk.gray('     ') + chalk.white('显示 PHI 检测模式配置'));
  console.log(chalk.gray('  $ ') + chalk.white('phi-export-sentry config --alert-rules'));
  console.log(chalk.gray('     ') + chalk.white('显示告警规则配置'));
  console.log(chalk.gray('  $ ') + chalk.white('phi-export-sentry config --validate'));
  console.log(chalk.gray('     ') + chalk.white('验证配置文件格式'));
  console.log('');

  console.log(chalk.cyan('【serve 命令 - 启动 Web 服务】'));
  console.log(chalk.gray('  $ ') + chalk.white('phi-export-sentry serve'));
  console.log(chalk.gray('     ') + chalk.white('启动 Web 服务（默认端口 8080）'));
  console.log(chalk.gray('  $ ') + chalk.white('phi-export-sentry serve --port 3000'));
  console.log(chalk.gray('     ') + chalk.white('指定端口启动服务'));
  console.log(chalk.gray('  $ ') + chalk.white('phi-export-sentry serve --host 0.0.0.0'));
  console.log(chalk.gray('     ') + chalk.white('允许外部访问'));
  console.log(chalk.gray('  $ ') + chalk.white('phi-export-sentry serve --no-web'));
  console.log(chalk.gray('     ') + chalk.white('仅启动 API 服务，不启动 Web 前端'));
  console.log('');

  console.log(chalk.cyan('【全局选项】'));
  console.log(chalk.gray('  -v, --version   ') + chalk.white('显示版本信息'));
  console.log(chalk.gray('  --json          ') + chalk.white('输出 JSON 格式'));
  console.log(chalk.gray('  -h, --help      ') + chalk.white('显示帮助信息'));
  console.log('');

  console.log(chalk.cyan('【PHI 严重级别】'));
  console.log(chalk.red('    HIGH          ') + chalk.white('高风险 - 身份证号、手机号、病案号等直接可识别信息'));
  console.log(chalk.yellow('    MEDIUM        ') + chalk.white('中风险 - 姓名等需结合上下文判断的信息'));
  console.log(chalk.gray('    LOW           ') + chalk.white('低风险 - 可能的泄露指示词'));
  console.log('');

  console.log(chalk.cyan('【输出示例说明】'));
  console.log(chalk.gray('  Colored 输出: '));
  console.log(chalk.gray('    ├── [HIGH] 身份证号检测  文件: patient_data.xlsx'));
  console.log(chalk.gray('    ├── [HIGH] 手机号检测    文件: contact_list.csv'));
  console.log(chalk.gray('    └── [MEDIUM] 姓名检测   文件: names.txt'));
  console.log('');
  console.log(chalk.gray('  HTML 报告: '));
  console.log(chalk.gray('    生成包含统计图表和告警详情的交互式报告'));
  console.log('');
  console.log(chalk.cyan('【更多信息】'));
  console.log(chalk.white('    项目地址: https://github.com/your-repo/phi-export-sentry'));
  console.log('');
});

// 解析命令行参数
program.parse(process.argv);

// 如果没有任何命令，显示帮助
if (!process.argv.slice(2).length) {
  program.outputHelp();
}