#!/bin/bash
# ML恶意模型检测沙箱系统自动化部署脚本
# 基于Tetragon + nsjail的ML恶意模型检测解决方案

set -e

# 颜色输出
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# 日志函数
log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

log_step() {
    echo -e "${BLUE}[STEP]${NC} $1"
}

# 检查系统要求
check_system_requirements() {
    log_step "检查系统要求..."
    
    # 检查操作系统
    if [[ ! -f /etc/os-release ]]; then
        log_error "无法检测操作系统"
        exit 1
    fi
    
    # 检查Linux内核版本
    KERNEL_VERSION=$(uname -r)
    REQUIRED_VERSION="5.8"
    if [[ $(echo "$KERNEL_VERSION" | cut -d'.' -f1-2 | tr -d ' ') -lt $(echo "$REQUIRED_VERSION" | tr -d '.') ]]; then
        log_warn "Linux内核版本 $KERNEL_VERSION 低于推荐版本 $REQUIRED_VERSION"
        log_warn "某些功能可能无法正常工作"
    else
        log_info "Linux内核版本检查通过: $KERNEL_VERSION"
    fi
    
    # 检查权限
    if [[ $EUID -ne 0 ]]; then
        log_warn "当前用户非root，某些功能需要sudo权限"
        log_info "建议使用sudo运行此脚本或以root用户执行"
    fi
    
    # 检查可用磁盘空间 (至少5GB)
    AVAILABLE_SPACE=$(df / | awk 'NR==2 {print $4}')
    if [[ $AVAILABLE_SPACE -lt 5242880 ]]; then  # 5GB in KB
        log_error "可用磁盘空间不足5GB，当前可用: $((AVAILABLE_SPACE/1024/1024))GB"
        exit 1
    fi
    
    log_info "系统要求检查完成"
}

# 安装依赖
install_dependencies() {
    log_step "安装系统依赖..."
    
    # 更新包管理器
    log_info "更新软件包列表..."
    if command -v apt-get &> /dev/null; then
        sudo apt-get update
        DEPS="build-essential cmake clang llvm-dev llvm libclang-dev linux-headers-$(uname -r) pkg-config libbpf-dev python3-dev python3-pip git wget curl protobuf-compiler libprotobuf-dev"
        log_info "安装依赖包: $DEPS"
        sudo apt-get install -y $DEPS
    elif command -v yum &> /dev/null; then
        sudo yum update -y
        DEPS="gcc gcc-c++ make cmake clang llvm-devel llvm libclang-devel kernel-devel pkg-config libbpf-devel python3-devel python3-pip git wget curl protobuf-compiler protobuf-devel"
        log_info "安装依赖包: $DEPS"
        sudo yum install -y $DEPS
    else
        log_warn "未识别的包管理器，请手动安装依赖"
    fi
    
    log_info "系统依赖安装完成"
}

# 设置工作目录
setup_workspace() {
    log_step "设置工作目录..."
    
    WORKSPACE_DIR="/opt/ml-security-sandbox"
    if [[ ! -d "$WORKSPACE_DIR" ]]; then
        sudo mkdir -p "$WORKSPACE_DIR"
        sudo chown $USER:$USER "$WORKSPACE_DIR"
        log_info "创建工作目录: $WORKSPACE_DIR"
    fi
    
    # 创建必要的子目录
    mkdir -p "$WORKSPACE_DIR"/{tetragon,nsjail,ml-sandbox,configs,logs,models,scripts,docs}
    log_info "工作目录结构创建完成"
    
    # 复制配置文件
    if [[ -d "./configs" ]]; then
        cp ./configs/* "$WORKSPACE_DIR/configs/"
        log_info "配置文件已复制到工作目录"
    fi
}

# 编译并安装Tetragon
build_tetragon() {
    log_step "构建Tetragon..."
    
    TETRAGON_DIR="$WORKSPACE_DIR/tetragon"
    
    if [[ ! -d "$TETRAGON_DIR" ]]; then
        log_info "下载Tetragon源码..."
        git clone --depth 1 https://github.com/cilium/tetragon.git "$TETRAGON_DIR"
    fi
    
    cd "$TETRAGON_DIR"
    
    # 构建Tetragon
    log_info "编译Tetragon..."
    if [[ $EUID -eq 0 ]] || sudo -n true 2>/dev/null; then
        # 有权限时构建完整版本
        make V=1
        sudo make install
        log_info "Tetragon已安装到系统"
    else
        # 无权限时构建用户版本
        make tetra-cli
        log_info "Tetragon CLI已构建完成"
    fi
    
    cd - > /dev/null
}

# 编译并安装nsjail
build_nsjail() {
    log_step "构建nsjail..."
    
    NSJAIL_DIR="$WORKSPACE_DIR/nsjail"
    
    if [[ ! -d "$NSJAIL_DIR" ]]; then
        log_info "下载nsjail源码..."
        git clone --depth 1 https://github.com/google/nsjail.git "$NSJAIL_DIR"
    fi
    
    cd "$NSJAIL_DIR"
    
    # 构建nsjail
    log_info "编译nsjail..."
    make -j$(nproc)
    
    if [[ $EUID -eq 0 ]] || sudo -n true 2>/dev/null; then
        sudo make install
        log_info "nsjail已安装到系统"
    else
        # 复制到工作目录
        cp nsjail "$WORKSPACE_DIR/scripts/"
        log_info "nsjail已复制到脚本目录"
    fi
    
    cd - > /dev/null
}

# 设置Python环境
setup_python_env() {
    log_step "设置Python环境..."
    
    # 创建Python虚拟环境
    VENV_DIR="$WORKSPACE_DIR/venv"
    if [[ ! -d "$VENV_DIR" ]]; then
        python3 -m venv "$VENV_DIR"
        log_info "Python虚拟环境已创建"
    fi
    
    # 激活虚拟环境并安装依赖
    source "$VENV_DIR/bin/activate"
    
    log_info "安装Python依赖包..."
    pip install --upgrade pip
    
    # 安装ML相关依赖
    pip install numpy scipy matplotlib pandas scikit-learn joblib
    pip install tensorflow torch  # 如果可用
    
    # 安装检测引擎依赖
    pip install watchdog requests
    
    log_info "Python环境设置完成"
}

# 配置系统服务
configure_services() {
    log_step "配置系统服务..."
    
    if [[ $EUID -eq 0 ]] || sudo -n true 2>/dev/null; then
        # 创建systemd服务文件
        cat << EOF | sudo tee /etc/systemd/system/ml-security-detector.service > /dev/null
[Unit]
Description=ML Security Sandbox Detector
After=network.target

[Service]
Type=simple
User=ml-detector
WorkingDirectory=$WORKSPACE_DIR
ExecStart=$WORKSPACE_DIR/scripts/detector.sh start
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
        
        # 创建用户
        if ! id "ml-detector" &>/dev/null; then
            sudo useradd -r -s /bin/false ml-detector
            log_info "创建专用用户: ml-detector"
        fi
        
        # 重新加载systemd
        sudo systemctl daemon-reload
        sudo systemctl enable ml-security-detector
        
        log_info "系统服务配置完成"
    else
        log_warn "无权限创建系统服务，跳过此步骤"
    fi
}

# 创建启动脚本
create_startup_scripts() {
    log_step "创建启动脚本..."
    
    # 主启动脚本
    cat << 'EOF' > "$WORKSPACE_DIR/scripts/detector.sh"
#!/bin/bash

# ML检测引擎启动脚本

WORKSPACE_DIR="/opt/ml-security-sandbox"
VENV_DIR="$WORKSPACE_DIR/venv"
CONFIG_DIR="$WORKSPACE_DIR/configs"
LOG_DIR="$WORKSPACE_DIR/logs"

# 激活Python环境
source "$VENV_DIR/bin/activate"

# 切换到工作目录
cd "$WORKSPACE_DIR"

case "$1" in
    start)
        echo "启动ML安全检测服务..."
        python3 ml-sandbox/sandbox_launcher.py "$@" &
        echo "服务已启动，PID: $!"
        ;;
    stop)
        echo "停止ML安全检测服务..."
        pkill -f "sandbox_launcher.py"
        echo "服务已停止"
        ;;
    status)
        echo "检查服务状态..."
        if pgrep -f "sandbox_launcher.py" > /dev/null; then
            echo "服务正在运行"
        else
            echo "服务未运行"
        fi
        ;;
    detect)
        echo "执行模型检测..."
        python3 ml-sandbox/sandbox_launcher.py --model "$2"
        ;;
    batch-detect)
        echo "执行批量模型检测..."
        python3 ml-sandbox/sandbox_launcher.py --model-dir "$2" --pattern "$3"
        ;;
    *)
        echo "用法: $0 {start|stop|status|detect|batch-detect}"
        exit 1
        ;;
esac
EOF

    chmod +x "$WORKSPACE_DIR/scripts/detector.sh"
    
    # 创建快速检测脚本
    cat << 'EOF' > "$WORKSPACE_DIR/scripts/quick-detect.sh"
#!/bin/bash

# 快速模型检测脚本

WORKSPACE_DIR="/opt/ml-security-sandbox"
VENV_DIR="$WORKSPACE_DIR/venv"

source "$VENV_DIR/bin/activate"
cd "$WORKSPACE_DIR"

echo "=== ML模型安全检测 ==="
echo "工作目录: $WORKSPACE_DIR"
echo "Python环境: $VENV_DIR"
echo

if [[ $# -eq 0 ]]; then
    echo "用法: $0 <模型文件路径>"
    exit 1
fi

MODEL_PATH="$1"
echo "检测模型: $MODEL_PATH"

# 运行检测
python3 ml-sandbox/sandbox_launcher.py --model "$MODEL_PATH"

echo
echo "检测完成！结果保存在: $WORKSPACE_DIR/logs/"
EOF

    chmod +x "$WORKSPACE_DIR/scripts/quick-detect.sh"
    
    log_info "启动脚本创建完成"
}

# 创建配置文件
create_config_files() {
    log_step "创建配置文件..."
    
    # 环境变量配置
    cat << EOF > "$WORKSPACE_DIR/configs/environment.env"
# ML安全检测沙箱环境配置

# 基础路径
WORKSPACE_DIR="$WORKSPACE_DIR"
CONFIG_DIR="\$WORKSPACE_DIR/configs"
LOG_DIR="\$WORKSPACE_DIR/logs"
MODELS_DIR="\$WORKSPACE_DIR/models"

# 检测配置
MAX_MODEL_SIZE=500MB
MAX_EXECUTION_TIME=300s
DEFAULT_CONFIDENCE_THRESHOLD=0.5
ENABLE_MONITORING=true

# 日志配置
LOG_LEVEL=INFO
LOG_ROTATION_SIZE=100M
LOG_RETENTION_DAYS=30

# 沙箱配置
SANDBOX_TIMEOUT=600s
MAX_SANDBOX_PROCESSES=10
ISOLATION_LEVEL=STRICT

# 网络配置
ALLOW_LOCALHOST=true
BLOCK_EXTERNAL_NETWORK=true
ALLOWED_LOCAL_NETS="127.0.0.0/8 10.0.0.0/8 192.168.0.0/16"
EOF

    # 创建默认配置文件
    if [[ ! -f "$WORKSPACE_DIR/configs/detector.conf" ]]; then
        cat << EOF > "$WORKSPACE_DIR/configs/detector.conf"
[detection]
max_model_size = 500MB
confidence_threshold = 0.5
enable_dynamic_analysis = true
enable_static_analysis = true
enable_behavioral_monitoring = true

[logging]
level = INFO
rotation_size = 100M
retention_days = 30
format = %(asctime)s - %(name)s - %(levelname)s - %(message)s

[sandbox]
timeout = 600s
max_processes = 10
isolation_level = strict
network_isolation = true

[threats]
pickle_rce_detection = true
tensorflow_malware_detection = true
joblib_payload_detection = true
system_call_monitoring = true
file_access_monitoring = true
network_activity_monitoring = true
EOF
    fi
    
    log_info "配置文件创建完成"
}

# 创建文档
create_documentation() {
    log_step "创建文档..."
    
    # 安装指南
    cat << 'EOF' > "$WORKSPACE_DIR/docs/INSTALLATION.md"
# ML恶意模型检测沙箱安装指南

## 系统要求

### 硬件要求
- CPU: 至少2核心
- 内存: 至少4GB RAM
- 磁盘: 至少10GB可用空间
- 网络: 可选（离线模式支持）

### 软件要求
- 操作系统: Linux (推荐Ubuntu 20.04+, CentOS 8+)
- Linux内核: ≥5.8
- Python: ≥3.8
- 编译工具: GCC, Make, CMake
- 版本控制: Git

## 安装步骤

### 1. 自动安装
```bash
chmod +x deploy.sh
sudo ./deploy.sh
```

### 2. 手动安装
```bash
# 1. 检查系统要求
bash deploy.sh --check-only

# 2. 安装依赖
bash deploy.sh --install-deps

# 3. 构建组件
bash deploy.sh --build

# 4. 配置环境
bash deploy.sh --setup

# 5. 验证安装
bash deploy.sh --verify
```

## 验证安装

### 检查服务状态
```bash
sudo systemctl status ml-security-detector
```

### 运行测试
```bash
$WORKSPACE_DIR/scripts/quick-detect.sh /path/to/test/model.pkl
```

## 故障排除

### 常见问题

1. **权限不足**
   - 使用sudo运行部署脚本
   - 确保用户有系统管理权限

2. **编译失败**
   - 检查系统依赖是否完整安装
   - 确保Linux内核版本满足要求

3. **检测失败**
   - 检查Python环境和依赖包
   - 查看日志文件获取详细信息

## 联系支持

如有问题，请查看日志文件或联系技术支持。
EOF

    # 使用指南
    cat << 'EOF' > "$WORKSPACE_DIR/docs/USAGE.md"
# ML恶意模型检测沙箱使用指南

## 快速开始

### 单个模型检测
```bash
# 使用快速检测脚本
$WORKSPACE_DIR/scripts/quick-detect.sh /path/to/model.pkl

# 使用完整启动脚本
$WORKSPACE_DIR/scripts/detector.sh detect /path/to/model.pkl
```

### 批量模型检测
```bash
# 检测目录中的所有模型
$WORKSPACE_DIR/scripts/detector.sh batch-detect /path/to/models/ "*.pkl"

# 检测特定格式的模型
$WORKSPACE_DIR/scripts/detector.sh batch-detect /path/to/models/ "*.joblib"
```

## 详细用法

### 检测引擎选项

```bash
python3 ml-sandbox/sandbox_launcher.py --help
```

### 高级配置

1. **修改检测阈值**
   编辑 `$WORKSPACE_DIR/configs/detector.conf` 文件

2. **自定义日志级别**
   修改环境变量 `$WORKSPACE_DIR/configs/environment.env`

3. **调整沙箱参数**
   编辑nsjail配置文件 `$WORKSPACE_DIR/configs/nsjail-config.cfg`

## 检测结果解读

### 威胁等级
- **BENIGN**: 良性模型
- **LOW**: 低风险
- **MEDIUM**: 中等风险  
- **HIGH**: 高风险
- **CRITICAL**: 极高风险

### 置信度
- 0.0-0.3: 低置信度
- 0.3-0.7: 中等置信度
- 0.7-1.0: 高置信度

### 威胁类型
- **pickle_rce**: Pickle反序列化RCE攻击
- **pickle_file_access**: 文件访问攻击
- **pickle_network**: 网络连接攻击
- **tensorflow_malware**: TensorFlow恶意操作
- **joblib_payload**: joblib载荷

## 最佳实践

1. **定期更新**
   - 定期更新威胁检测规则
   - 保持系统依赖最新

2. **监控日志**
   - 定期检查检测日志
   - 关注高风险警报

3. **备份配置**
   - 备份自定义配置文件
   - 保存检测历史记录

## 扩展开发

### 添加新的检测器
1. 继承 `ThreatDetector` 基类
2. 实现 `detect` 方法
3. 注册到检测引擎

### 自定义威胁规则
1. 修改检测器配置
2. 更新威胁模式库
3. 测试新的检测规则
EOF

    log_info "文档创建完成"
}

# 验证安装
verify_installation() {
    log_step "验证安装..."
    
    # 检查工作目录
    if [[ ! -d "$WORKSPACE_DIR" ]]; then
        log_error "工作目录不存在: $WORKSPACE_DIR"
        return 1
    fi
    
    # 检查Python环境
    if [[ -f "$WORKSPACE_DIR/venv/bin/activate" ]]; then
        log_info "Python虚拟环境已创建"
    else
        log_warn "Python虚拟环境可能未正确创建"
    fi
    
    # 检查脚本
    if [[ -x "$WORKSPACE_DIR/scripts/quick-detect.sh" ]]; then
        log_info "启动脚本已创建并可执行"
    else
        log_error "启动脚本不可执行"
        return 1
    fi
    
    # 测试快速检测
    log_info "运行快速功能测试..."
    source "$WORKSPACE_DIR/venv/bin/activate"
    
    cd "$WORKSPACE_DIR"
    if python3 -c "import ml_detector; print('✅ 检测引擎模块导入成功')" 2>/dev/null; then
        log_info "检测引擎模块测试通过"
    else
        log_warn "检测引擎模块测试失败"
    fi
    
    log_info "安装验证完成"
}

# 主函数
main() {
    echo "=== ML恶意模型检测沙箱自动化部署 ==="
    echo "基于Tetragon + nsjail的ML恶意模型检测解决方案"
    echo
    
    # 解析命令行参数
    case "${1:-}" in
        --check-only)
            check_system_requirements
            exit 0
            ;;
        --install-deps)
            check_system_requirements
            install_dependencies
            exit 0
            ;;
        --build)
            setup_workspace
            build_tetragon
            build_nsjail
            exit 0
            ;;
        --setup)
            setup_workspace
            setup_python_env
            create_startup_scripts
            create_config_files
            create_documentation
            exit 0
            ;;
        --verify)
            verify_installation
            exit 0
            ;;
        --help|-h)
            echo "用法: $0 [选项]"
            echo
            echo "选项:"
            echo "  --check-only     仅检查系统要求"
            echo "  --install-deps   仅安装系统依赖"
            echo "  --build          仅构建组件"
            echo "  --setup          仅设置环境"
            echo "  --verify         仅验证安装"
            echo "  --help|-h        显示帮助信息"
            echo
            echo "如果无参数，将执行完整安装流程"
            exit 0
            ;;
    esac
    
    # 执行完整安装流程
    log_info "开始ML恶意模型检测沙箱部署..."
    
    check_system_requirements
    install_dependencies
    setup_workspace
    build_tetragon
    build_nsjail
    setup_python_env
    create_startup_scripts
    create_config_files
    create_documentation
    verify_installation
    
    echo
    log_info "🎉 ML恶意模型检测沙箱部署完成！"
    echo
    echo "=== 使用指南 ==="
    echo "工作目录: $WORKSPACE_DIR"
    echo "快速检测: $WORKSPACE_DIR/scripts/quick-detect.sh <model_file>"
    echo "服务管理: sudo systemctl {start|stop|status} ml-security-detector"
    echo "详细文档: $WORKSPACE_DIR/docs/"
    echo
    echo "🚀 开始使用:"
    echo "  $WORKSPACE_DIR/scripts/quick-detect.sh /path/to/model.pkl"
    echo
}

# 错误处理
trap 'log_error "部署过程中发生错误，请检查日志"; exit 1' ERR

# 运行主函数
main "$@"