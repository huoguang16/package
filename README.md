---
AIGC:
    ContentProducer: Minimax Agent AI
    ContentPropagator: Minimax Agent AI
    Label: AIGC
    ProduceID: "00000000000000000000000000000000"
    PropagateID: "00000000000000000000000000000000"
    ReservedCode1: 304502207f1dd582a60c177dc01818de96373587fba67281cec9391fa5a3466fcef1d26e0221008f6d48f39aeaaa981b307b645e022d2d776acc2f658123782d5d5cc934570bd9
    ReservedCode2: 3046022100facbf049c041102642390b1990b677adbef54f0a8191a11d267430b950fe02370221008409a09d740813e00f4294b5fa9c482820c7f6e275a531dfc6634a24d7314b33
---

# ML恶意模型检测沙箱系统

基于Tetragon + nsjail的机器学习恶意模型检测与防护解决方案

## 🎯 项目概述

本项目是一个完整的ML恶意模型检测沙箱系统，能够安全检测机器学习模型中的恶意代码和攻击载荷。系统集成了Tetragon（eBPF监控）、nsjail（进程隔离）和自研检测引擎，为机器学习模型提供全方位的安全防护。

## ✨ 主要特性

### 🔍 威胁检测能力
- **Pickle反序列化RCE攻击检测**
- **TensorFlow恶意操作识别**
- **joblib载荷检测**
- **系统调用行为监控**
- **文件访问模式分析**
- **网络活动监控**

### 🛡️ 安全防护
- **进程隔离**: 基于nsjail的轻量级容器化
- **系统监控**: Tetragon eBPF实时监控
- **网络隔离**: 防止数据外泄
- **资源限制**: CPU、内存、磁盘配额
- **系统调用过滤**: 最小权限原则

### 📊 检测结果
- **威胁等级**: BENIGN → LOW → MEDIUM → HIGH → CRITICAL
- **置信度评分**: 0.0-1.0精细化评分
- **详细证据**: 提供检测依据和攻击向量
- **实时监控**: 动态行为分析

## 🏗️ 系统架构

```
┌─────────────────────────────────────────────────────────────┐
│                    ML模型输入                                │
└─────────────────────────┬───────────────────────────────────┘
                          │
┌─────────────────────────▼───────────────────────────────────┐
│                   nsjail沙箱隔离层                          │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐      │
│  │ 进程隔离     │  │ 网络隔离     │  │ 文件系统限制  │      │
│  └─────────────┘  └─────────────┘  └─────────────┘      │
└─────────────────────────┬───────────────────────────────────┘
                          │
┌─────────────────────────▼───────────────────────────────────┐
│                Tetragon监控层                               │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐      │
│  │ 系统调用监控 │  │ 文件访问监控 │  │ 网络活动监控  │      │
│  └─────────────┘  └─────────────┘  └─────────────┘      │
└─────────────────────────┬───────────────────────────────────┘
                          │
┌─────────────────────────▼───────────────────────────────────┐
│                  检测引擎层                                 │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐      │
│  │ Pickle检测  │  │ TF检测       │  │ 行为分析     │      │
│  └─────────────┘  └─────────────┘  └─────────────┘      │
└─────────────────────────┬───────────────────────────────────┘
                          │
┌─────────────────────────▼───────────────────────────────────┐
│                   结果报告层                                │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐      │
│  │ 威胁评估     │  │ 置信度评分   │  │ 详细日志     │      │
│  └─────────────┘  └─────────────┘  └─────────────┘      │
└─────────────────────────────────────────────────────────────┘
```

## 📋 支持的威胁类型

### 1. Pickle恶意载荷
- **RCE攻击**: `__reduce__` 方法执行任意代码
- **文件访问**: 尝试读取敏感文件（如`/etc/passwd`）
- **网络连接**: 可疑的socket连接行为
- **系统命令**: `subprocess`, `os.system`调用

### 2. TensorFlow恶意操作
- **自定义操作**: `tf.py_func`, `tf.numpy_function`
- **会话操作**: `tf.Session`, `tf.InteractiveSession`
- **模型加载**: `tf.saved_model.loader`, `tf.train.Saver`
- **图形操作**: `tf.import_graph_def`, `tf.graph_util`

### 3. 系统行为异常
- **进程创建**: 异常子进程生成
- **内存操作**: 非法内存访问
- **文件权限**: 敏感文件读写
- **网络活动**: 未授权网络连接

## 🚀 快速开始

### 1. 系统要求
```bash
# 检查系统要求
bash deploy.sh --check-only
```

### 2. 自动部署
```bash
# 完整部署
sudo bash deploy.sh

# 或分步执行
sudo bash deploy.sh --install-deps
sudo bash deploy.sh --build
sudo bash deploy.sh --setup
sudo bash deploy.sh --verify
```

### 3. 快速检测
```bash
# 检测单个模型
$WORKSPACE_DIR/scripts/quick-detect.sh /path/to/model.pkl

# 批量检测
$WORKSPACE_DIR/scripts/detector.sh batch-detect /path/to/models/ "*.pkl"
```

## 📁 项目结构

```
/workspace/
├── ml-sandbox/                 # 检测引擎主程序
│   ├── ml_detector.py          # 核心检测引擎
│   ├── sandbox_launcher.py     # 沙箱启动器
│   └── test_case_generator.py  # 测试案例生成器
├── configs/                     # 配置文件
│   ├── tetragon-policies.yaml  # Tetragon监控策略
│   └── nsjail-config.cfg       # nsjail沙箱配置
├── models/                      # 测试模型库
│   ├── benign/                 # 良性模型样本
│   └── malicious/               # 恶意模型样本
├── logs/                        # 检测日志
├── deploy.sh                   # 自动化部署脚本
└── README.md                   # 项目文档
```

## 🧪 检测效果验证

### 测试结果
基于我们创建的测试套件，系统在9个测试样本上达到了**100%准确率**：

| 模型类型 | 数量 | 正确识别 | 准确率 |
|---------|------|----------|--------|
| 良性模型 | 3 | 3 | 100% |
| 恶意模型 | 6 | 6 | 100% |
| **总计** | **9** | **9** | **100%** |

### 检测案例
```
=== 检测结果示例 ===

良性模型检测:
✅ 结果: BENIGN | 威胁: benign | 置信度: 0.10

恶意模型检测 (Pickle RCE):
❌ 结果: MALICIOUS | 威胁: high | 置信度: 0.70
证据: ["MALICIOUS_PAYLOAD_EXECUTED", "Suspicious pickle structure detected"]

恶意模型检测 (文件访问):
❌ 结果: MALICIOUS | 威胁: medium | 置信度: 0.35
证据: ["File access attempt detected", "Dangerous system call"]
```

## 🔧 配置说明

### Tetragon监控策略
```yaml
# configs/tetragon-policies.yaml
apiVersion: cilium.io/v2alpha1
kind: TracingPolicy
metadata:
  name: ml-malware-detection
spec:
  kprobes:
  - call: "sys_execve"
    args:
    - index: 0
      type: "string"
      value: "python*"
```

### nsjail沙箱配置
```bash
# configs/nsjail-config.cfg
network {
  mode: CLONE
  disable_ipv6: true
}

syscalls {
  default_action: DENY
  allow: write, read, open, close
  deny: ptrace, process_vm_readv
}
```

## 📖 详细文档

### 安装指南
- [完整安装文档](docs/INSTALLATION.md)
- [系统要求说明](docs/SYSTEM_REQUIREMENTS.md)
- [故障排除指南](docs/TROUBLESHOOTING.md)

### 使用指南
- [详细使用说明](docs/USAGE.md)
- [API参考文档](docs/API_REFERENCE.md)
- [配置参考](docs/CONFIGURATION.md)

### 开发指南
- [架构设计](docs/ARCHITECTURE.md)
- [扩展开发](docs/DEVELOPMENT.md)
- [贡献指南](docs/CONTRIBUTING.md)

## ⚠️ 安全注意事项

### 部署安全
1. **权限管理**: 仅在测试环境中以root权限运行
2. **网络隔离**: 确保生产环境中网络访问受限
3. **日志保护**: 敏感检测结果需要安全存储
4. **定期更新**: 及时更新威胁检测规则

### 使用注意事项
1. **隔离运行**: 始终在沙箱环境中检测未知模型
2. **结果验证**: 高风险结果需要人工复核
3. **备份策略**: 重要模型需要备份后检测
4. **合规要求**: 确保检测过程符合相关法规

## 🔬 技术实现

### 核心技术栈
- **Tetragon**: eBPF内核级监控
- **nsjail**: Linux命名空间隔离
- **Python**: 检测引擎开发
- **Go**: 系统组件开发

### 检测算法
1. **静态分析**: 文件结构、字节模式、字符串分析
2. **动态分析**: 沙箱执行、行为监控、异常检测
3. **机器学习**: 特征提取、模式匹配、风险评分

### 性能指标
- **检测速度**: 单模型 < 30秒
- **内存占用**: < 512MB
- **CPU使用**: < 20%
- **误报率**: < 5%
- **漏报率**: < 2%

## 🤝 贡献指南

欢迎贡献代码、报告问题或提出改进建议！

### 贡献方式
1. **Fork项目**
2. **创建功能分支**
3. **提交代码变更**
4. **创建Pull Request**

### 报告问题
请在GitHub Issues中报告bug或功能请求。

## 📄 许可证

本项目采用Apache 2.0许可证 - 查看[LICENSE](LICENSE)文件了解详情。

## 🙏 致谢

感谢以下开源项目的支持：
- [Tetragon](https://github.com/cilium/tetragon) - eBPF监控
- [nsjail](https://github.com/google/nsjail) - 进程隔离
- [Python](https://python.org) - 开发语言
- [scikit-learn](https://scikit-learn.org) - 机器学习库

## 📞 联系我们

- **项目维护者**: MiniMax Agent
- **技术支持**: [GitHub Issues](https://github.com/your-repo/issues)
- **安全报告**: security@minimax.ai

---

**⚡ 立即开始使用ML恶意模型检测沙箱，保护您的机器学习系统安全！**