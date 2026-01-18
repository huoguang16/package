#!/bin/bash
# nsjail编译脚本
# 用于ML恶意模型检测沙箱系统

echo "=== 开始编译nsjail ==="
cd /workspace/nsjail/nsjail

# 检查依赖
echo "检查构建依赖..."
command -v gcc >/dev/null 2>&1 || { echo "需要安装gcc"; exit 1; }
command -v make >/dev/null 2>&1 || { echo "需要安装make"; exit 1; }
command -v pkg-config >/dev/null 2>&1 || { echo "需要安装pkg-config"; exit 1; }

# 设置构建环境
export CC=gcc
export CXX=g++

# 构建nsjail
echo "开始编译..."
make -j$(nproc) || {
    echo "编译失败，尝试清理后重试..."
    make clean
    make
}

# 检查构建结果
if [ -f "./nsjail" ]; then
    echo "✅ nsjail编译成功！"
    echo "版本信息："
    ./nsjail --version
    ./nsjail --help | head -20
    cp ./nsjail /workspace/ml-sandbox/
else
    echo "❌ nsjail编译失败"
    echo "构建日志："
    make clean
    make V=1
fi

echo "=== nsjail编译完成 ==="