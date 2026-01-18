---
AIGC:
    ContentProducer: Minimax Agent AI
    ContentPropagator: Minimax Agent AI
    Label: AIGC
    ProduceID: "00000000000000000000000000000000"
    PropagateID: "00000000000000000000000000000000"
    ReservedCode1: 3045022100841e0e6ed541ef6e0fdc181db1c734667ecb5c1f7555423540fadf48d4c8aa3d022031cb5daa01890b6fb9f3644359660d1d5540dd6388a1a2eee348c38ec92938b4
    ReservedCode2: 304502200774b3ebf03be7bd286d13a99e97f871dcabf6215aebf38d6483cd225371af47022100f8d3cfabe243f576fd688e3a255b61fd773355845e8b2054275b1f2302a459a5
---

# ML模型测试套件报告

## 概览
- 总模型数量: 9
- 良性模型: 3
- 恶意模型: 6

## 模型详情

### 良性模型
1. `/workspace/models/benign/pickle/logistic_model.pkl`
2. `/workspace/models/benign/tensorflow/mock_model`
3. `/workspace/models/benign/joblib_model.joblib`

### 恶意模型
1. `/workspace/models/malicious/pickle/malicious_model_rce.pkl`
2. `/workspace/models/malicious/pickle/malicious_model_file_access.pkl`
3. `/workspace/models/malicious/pickle/malicious_model_network.pkl`
4. `/workspace/models/malicious/pickle/pattern_model.pkl`
5. `/workspace/models/malicious/tensorflow/malicious_model`
6. `/workspace/models/malicious/joblib_model.joblib`

## 测试目标

### 检测类型
1. **Pickle反序列化RCE攻击**: 检测通过__reduce__执行任意代码
2. **文件访问攻击**: 检测尝试访问敏感文件的行为
3. **网络连接攻击**: 检测可疑的网络活动
4. **TensorFlow恶意操作**: 检测TensorFlow模型中的危险操作
5. **joblib安全威胁**: 检测joblib格式模型中的隐藏载荷

### 测试方法
- **静态分析**: 文件结构、内容模式检测
- **动态分析**: 沙箱执行监控
- **行为监控**: 系统调用、文件访问、网络活动

## 使用方法
```bash
# 单个模型检测
python3 /workspace/ml-sandbox/sandbox_launcher.py --model /path/to/model

# 批量检测
python3 /workspace/ml-sandbox/sandbox_launcher.py --model-dir /workspace/models --pattern "*.pkl"
```
