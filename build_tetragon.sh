#!/bin/bash
# Tetragon编译脚本
# 用于ML恶意模型检测沙箱系统

echo "=== 开始编译Tetragon ==="
cd /workspace/tetragon/tetragon

# 检查依赖
echo "检查构建依赖..."
command -v make >/dev/null 2>&1 || { echo "需要安装make"; exit 1; }
command -v go >/dev/null 2>&1 || { echo "需要安装Go"; exit 1; }

# 设置构建环境
export TARGET_ARCH=amd64
export JOBS=$(nproc)
export GOFLAGS=-mod=vendor

# 检查系统权限（某些功能需要sudo）
if sudo -n true 2>/dev/null; then
    echo "检测到sudo权限，可以编译完整功能"
    SUDO=sudo
else
    echo "无sudo权限，将限制性编译"
    SUDO=""
fi

# 编译Tetragon（用户权限下）
echo "开始编译Tetragon（用户权限）..."
make V=1 || {
    echo "完整编译失败，尝试最小编译..."
    make tetra-cli || {
        echo "CLI编译失败，检查可用目标..."
        make help
    }
}

# 检查构建结果
if [ -f "./tetra" ] || [ -f "./dist/tetra" ]; then
    echo "✅ Tetragon编译成功！"
    echo "版本信息："
    if [ -f "./tetra" ]; then
        ./tetra version
        cp ./tetra /workspace/ml-sandbox/ 2>/dev/null || true
    fi
else
    echo "❌ Tetragon编译失败"
    echo "可用构建目标："
    make help
fi

echo "=== Tetragon编译完成 ==="