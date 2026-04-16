.PHONY: install test lint build run clean help

PYTHON := python3
PYTHON_SRC := src
PYTHON_PACKAGE := phi_export_sentry
NODE_modules := node_modules
DIST := dist

help:
	@echo "phi-export-sentry - PHI泄露巡查与预警系统"
	@echo ""
	@echo "可用命令:"
	@echo "  make install   安装所有依赖 (Python + Node.js)"
	@echo "  make test      运行 Python 单元测试"
	@echo "  make lint      运行代码检查 (Python + Node.js)"
	@echo "  make build     构建项目 (TypeScript 编译)"
	@echo "  make run       启动 FastAPI Web 服务"
	@echo "  make clean     清理缓存和构建产物"
	@echo ""

install:
	@echo "安装 Python 依赖..."
	$(PYTHON) -m pip install -r requirements.txt
	@echo "安装 Node.js 依赖..."
	npm install

test:
	@echo "运行 Python 测试..."
	pytest tests/ -v

lint:
	@echo "运行 Python lint..."
	@which pylint > /dev/null 2>&1 && pylint $(PYTHON_SRC)/$(PYTHON_PACKAGE) || echo "pylint 未安装，跳过"
	@echo "运行 Node.js lint..."
	npm run lint 2>/dev/null || echo "npm run lint 未配置，跳过"

build:
	@echo "构建 TypeScript..."
	npm run build
	@echo "验证 Python 源码..."
	$(PYTHON) -m py_compile $(PYTHON_SRC)/$(PYTHON_PACKAGE)/*.py
	$(PYTHON) -m py_compile $(PYTHON_SRC)/$(PYTHON_PACKAGE)/*/*.py

run:
	@echo "启动 FastAPI 服务..."
	uvicorn web.api:app --host 0.0.0.0 --port 8080 --reload

clean:
	@echo "清理 Python 缓存..."
	rm -rf __pycache__/
	rm -rf $(PYTHON_SRC)/$(PYTHON_PACKAGE)/__pycache__/
	rm -rf $(PYTHON_SRC)/$(PYTHON_PACKAGE)/*/__pycache__/
	rm -rf .pytest_cache/
	rm -rf .mypy_cache/
	rm -rf .ruff_cache/
	find . -name "*.pyc" -delete
	find . -name "*.pyo" -delete
	@echo "清理 Node.js 缓存..."
	rm -rf $(NODE_modules)/
	rm -rf $(DIST)/
	rm -rf build/
	rm -rf coverage/
	@echo "清理完成"
