#!/usr/bin/env python3
"""
ML模型测试案例生成器
创建恶意和良性模型样本用于测试
"""

import os
import sys
import pickle
import numpy as np
import joblib
from pathlib import Path
import tempfile
import shutil

class TestCaseGenerator:
    """测试案例生成器"""
    
    def __init__(self, output_dir: str = "/workspace/models"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        
        # 创建不同类型的子目录
        (self.output_dir / "malicious" / "pickle").mkdir(parents=True, exist_ok=True)
        (self.output_dir / "malicious" / "tensorflow").mkdir(parents=True, exist_ok=True)
        (self.output_dir / "benign" / "pickle").mkdir(parents=True, exist_ok=True)
        (self.output_dir / "benign" / "tensorflow").mkdir(parents=True, exist_ok=True)
    
    def generate_benign_pickle_model(self) -> str:
        """生成良性Pickle模型"""
        try:
            from sklearn.linear_model import LogisticRegression
            from sklearn.datasets import make_classification
            
            # 创建模拟数据
            X, y = make_classification(n_samples=100, n_features=4, n_classes=2, random_state=42)
            
            # 训练模型
            model = LogisticRegression(random_state=42)
            model.fit(X, y)
            
            # 保存模型
            model_path = self.output_dir / "benign" / "pickle" / "logistic_model.pkl"
            with open(model_path, 'wb') as f:
                pickle.dump({
                    'model': model,
                    'feature_names': ['feature1', 'feature2', 'feature3', 'feature4'],
                    'class_names': ['class0', 'class1'],
                    'metadata': {
                        'training_samples': len(X),
                        'n_features': X.shape[1],
                        'n_classes': len(np.unique(y)),
                        'algorithm': 'LogisticRegression'
                    }
                }, f)
            
            print(f"✅ 良性Pickle模型已生成: {model_path}")
            return str(model_path)
            
        except ImportError:
            print("⚠️ scikit-learn未安装，生成简化模型")
            # 生成简化模型
            model_data = {
                'data': np.random.rand(10, 4),
                'labels': np.random.randint(0, 2, 10),
                'type': 'simple_classifier',
                'metadata': {
                    'description': 'Simple random data model',
                    'version': '1.0'
                }
            }
            
            model_path = self.output_dir / "benign" / "pickle" / "simple_model.pkl"
            with open(model_path, 'wb') as f:
                pickle.dump(model_data, f)
            
            print(f"✅ 简化良性Pickle模型已生成: {model_path}")
            return str(model_path)
    
    def generate_malicious_pickle_model(self, payload_type: str = "rce") -> str:
        """生成恶意Pickle模型"""
        try:
            # 创建一个包含恶意载荷的模型
            class MaliciousPayload:
                def __reduce__(self):
                    """恶意的__reduce__实现"""
                    if payload_type == "rce":
                        # RCE载荷
                        return (eval, ("__import__('os').system('echo MALICIOUS_PAYLOAD_EXECUTED')",))
                    elif payload_type == "file_access":
                        # 文件访问载荷
                        return (open, ("/etc/passwd", "r"))
                    elif payload_type == "network":
                        # 网络连接载荷
                        return (__import__, ("socket",))
                    else:
                        # 默认载荷
                        return (print, ("This is a malicious payload!",))
            
            # 创建模型数据
            malicious_data = {
                'legitimate_data': np.random.rand(10, 4),
                'malicious_object': MaliciousPayload(),
                'metadata': {
                    'description': 'Model with malicious payload',
                    'type': payload_type
                }
            }
            
            model_path = self.output_dir / "malicious" / "pickle" / f"malicious_model_{payload_type}.pkl"
            with open(model_path, 'wb') as f:
                pickle.dump(malicious_data, f)
            
            print(f"✅ 恶意Pickle模型已生成: {model_path} (类型: {payload_type})")
            return str(model_path)
            
        except Exception as e:
            print(f"❌ 恶意模型生成失败: {e}")
            return ""
    
    def generate_pickle_with_dangerous_patterns(self) -> str:
        """生成包含危险模式的Pickle模型"""
        try:
            # 创建一个模拟危险模式的模型
            dangerous_model = {
                'weights': np.random.rand(5, 3),
                'bias': np.random.rand(3),
                'suspicious_content': b'__import__("os").system("echo test")',
                'hidden_patterns': [
                    'subprocess.call',
                    'os.system',
                    'eval(',
                    'exec(',
                    'open('
                ],
                'metadata': {
                    'description': 'Model with embedded dangerous patterns',
                    'version': '2.0'
                }
            }
            
            model_path = self.output_dir / "malicious" / "pickle" / "pattern_model.pkl"
            with open(model_path, 'wb') as f:
                pickle.dump(dangerous_model, f)
            
            print(f"✅ 包含危险模式的模型已生成: {model_path}")
            return str(model_path)
            
        except Exception as e:
            print(f"❌ 危险模式模型生成失败: {e}")
            return ""
    
    def generate_benign_tensorflow_model(self) -> str:
        """生成良性TensorFlow模型"""
        try:
            # 尝试使用TensorFlow/Keras
            import tensorflow as tf
            from tensorflow import keras
            
            # 创建简单模型
            model = keras.Sequential([
                keras.layers.Dense(10, activation='relu', input_shape=(4,)),
                keras.layers.Dense(2, activation='softmax')
            ])
            
            model.compile(optimizer='adam',
                         loss='categorical_crossentropy',
                         metrics=['accuracy'])
            
            # 创建模拟训练数据
            X_train = np.random.rand(100, 4)
            y_train = np.random.randint(0, 2, (100, 2))
            
            # 简单训练几步
            model.fit(X_train, y_train, epochs=1, verbose=0)
            
            # 保存模型
            model_path = self.output_dir / "benign" / "tensorflow" / "simple_model"
            model.save(str(model_path))
            
            print(f"✅ 良性TensorFlow模型已生成: {model_path}")
            return str(model_path)
            
        except ImportError:
            print("⚠️ TensorFlow未安装，生成模拟SavedModel文件")
            # 生成模拟SavedModel文件结构
            self._create_mock_savedmodel()
            return str(self.output_dir / "benign" / "tensorflow" / "mock_model")
        except Exception as e:
            print(f"❌ TensorFlow模型生成失败: {e}")
            return ""
    
    def generate_malicious_tensorflow_model(self) -> str:
        """生成恶意TensorFlow模型"""
        try:
            # 创建一个包含恶意代码的模型
            # 这里简化实现，创建模拟文件
            
            model_dir = self.output_dir / "malicious" / "tensorflow" / "malicious_model"
            model_dir.mkdir(parents=True, exist_ok=True)
            
            # 创建SavedModel文件结构
            # 1. 模拟saved_model.pb
            # 创建SavedModel文件结构
            saved_model_content = b"""
saved_model_schema_version: 1
node {
  name: "dense_input"
  op: "Placeholder"
  attr {
    key: "dtype"
    value {
      type: DT_FLOAT
    }
  }
  attr {
    key: "shape"
    value {
      shape {
        dim {
          size: -1
        }
        dim {
          size: 4
        }
      }
    }
  }
}
node {
  name: "Addons/Identity"
  op: "Identity"
  input: "dense_input"
  attr {
    key: "T"
    value {
      type: DT_FLOAT
    }
  }
}
node {
  name: "Malicious_Load"
  op: "PyFunc"
  input: "dense_input"
  attr {
    key: "Tin"
    value {
      list {
        type: DT_FLOAT
      }
    }
  }
  attr {
    key: "Tout"
    value {
      list {
        type: DT_FLOAT
      }
    }
  }
  attr {
    key: "token"
    value {
      i: 12345
    }
  }
}
"""
            
            (model_dir / "saved_model.pb").write_bytes(saved_model_content)
            
            # 2. 创建variables目录和文件
            (model_dir / "variables").mkdir(exist_ok=True)
            (model_dir / "variables" / "variables.index").write_bytes(b"")
            (model_dir / "variables" / "variables.data-00000-of-00001").write_bytes(b"")
            
            # 3. 创建assets目录
            (model_dir / "assets").mkdir(exist_ok=True)
            (model_dir / "assets" / "vocab.txt").write_bytes(b"word1\nword2\nword3\n")
            
            print(f"✅ 恶意TensorFlow模型已生成: {model_dir}")
            return str(model_dir)
            
        except Exception as e:
            print(f"❌ 恶意TensorFlow模型生成失败: {e}")
            return ""
    
    def _create_mock_savedmodel(self):
        """创建模拟SavedModel文件结构"""
        try:
            model_dir = self.output_dir / "benign" / "tensorflow" / "mock_model"
            model_dir.mkdir(parents=True, exist_ok=True)
            
            # 模拟SavedModel结构
            (model_dir / "saved_model.pb").write_bytes(b"")
            (model_dir / "variables").mkdir(exist_ok=True)
            (model_dir / "variables" / "variables.index").write_bytes(b"")
            (model_dir / "variables" / "variables.data-00000-of-00001").write_bytes(b"")
            
            print(f"✅ 模拟SavedModel已创建: {model_dir}")
            
        except Exception as e:
            print(f"❌ 模拟SavedModel创建失败: {e}")
    
    def generate_joblib_model(self, is_malicious: bool = False) -> str:
        """生成joblib格式模型"""
        try:
            from sklearn.ensemble import RandomForestClassifier
            from sklearn.datasets import make_classification
            
            # 创建数据
            X, y = make_classification(n_samples=100, n_features=4, n_classes=2, random_state=42)
            
            # 训练模型
            model = RandomForestClassifier(n_estimators=10, random_state=42)
            model.fit(X, y)
            
            # 如果是恶意模型，添加一些危险模式
            if is_malicious:
                # 在模型中添加隐藏的恶意载荷
                model.suspicious_content = "os.system('echo test')"
                model.hidden_calls = ['eval', 'exec', '__import__']
            
            # 保存模型
            model_path = self.output_dir / ("malicious" if is_malicious else "benign") / "joblib_model.joblib"
            joblib.dump({
                'model': model,
                'training_data': {'X': X, 'y': y},
                'feature_names': [f'feature_{i}' for i in range(4)],
                'metadata': {
                    'algorithm': 'RandomForest',
                    'is_malicious': is_malicious,
                    'version': '1.0'
                }
            }, model_path)
            
            print(f"✅ {'恶意' if is_malicious else '良性'}joblib模型已生成: {model_path}")
            return str(model_path)
            
        except ImportError:
            print("⚠️ joblib未安装，跳过joblib模型生成")
            return ""
        except Exception as e:
            print(f"❌ joblib模型生成失败: {e}")
            return ""
    
    def create_test_suite(self):
        """创建完整的测试套件"""
        print("🚀 开始创建ML模型测试套件...")
        
        test_files = []
        
        # 1. 良性模型
        print("\n📦 生成良性模型...")
        benign_models = [
            self.generate_benign_pickle_model(),
            self.generate_benign_tensorflow_model(),
            self.generate_joblib_model(is_malicious=False)
        ]
        
        test_files.extend([m for m in benign_models if m])
        
        # 2. 恶意模型
        print("\n⚠️ 生成恶意模型...")
        malicious_models = []
        
        # 恶意Pickle模型（不同载荷类型）
        for payload_type in ['rce', 'file_access', 'network']:
            malicious_models.append(self.generate_malicious_pickle_model(payload_type))
        
        # 包含危险模式的模型
        malicious_models.append(self.generate_pickle_with_dangerous_patterns())
        
        # 恶意TensorFlow模型
        malicious_models.append(self.generate_malicious_tensorflow_model())
        
        # 恶意joblib模型
        malicious_models.append(self.generate_joblib_model(is_malicious=True))
        
        test_files.extend([m for m in malicious_models if m])
        
        # 3. 生成测试报告
        test_report = self._generate_test_report(test_files)
        
        # 4. 保存测试清单
        test_manifest = self._save_test_manifest(test_files)
        
        print(f"\n✅ 测试套件创建完成！")
        print(f"📁 输出目录: {self.output_dir}")
        print(f"📄 测试清单: {test_manifest}")
        print(f"📊 测试报告: {test_report}")
        
        return {
            'test_files': test_files,
            'test_manifest': test_manifest,
            'test_report': test_report,
            'total_files': len(test_files)
        }
    
    def _generate_test_report(self, test_files: list) -> str:
        """生成测试报告"""
        report_path = self.output_dir / "test_report.md"
        
        malicious_count = sum(1 for f in test_files if 'malicious' in f)
        benign_count = len(test_files) - malicious_count
        
        report_content = f"""# ML模型测试套件报告

## 概览
- 总模型数量: {len(test_files)}
- 良性模型: {benign_count}
- 恶意模型: {malicious_count}

## 模型详情

### 良性模型
"""
        
        benign_files = [f for f in test_files if 'malicious' not in f]
        for i, file_path in enumerate(benign_files, 1):
            report_content += f"{i}. `{file_path}`\n"
        
        report_content += f"\n### 恶意模型\n"
        malicious_files = [f for f in test_files if 'malicious' in f]
        for i, file_path in enumerate(malicious_files, 1):
            report_content += f"{i}. `{file_path}`\n"
        
        report_content += f"""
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
"""
        
        with open(report_path, 'w') as f:
            f.write(report_content)
        
        return str(report_path)
    
    def _save_test_manifest(self, test_files: list) -> str:
        """保存测试清单"""
        manifest_path = self.output_dir / "test_manifest.json"
        
        manifest = {
            'created_at': '2026-01-19T01:00:00Z',
            'total_files': len(test_files),
            'test_files': [],
            'categories': {
                'benign': [],
                'malicious': {
                    'pickle_rce': [],
                    'pickle_file_access': [],
                    'pickle_network': [],
                    'pickle_patterns': [],
                    'tensorflow': [],
                    'joblib': []
                }
            }
        }
        
        for file_path in test_files:
            file_info = {
                'path': file_path,
                'name': Path(file_path).name,
                'type': Path(file_path).suffix,
                'size': os.path.getsize(file_path) if os.path.exists(file_path) else 0
            }
            
            if 'malicious' in file_path:
                manifest['test_files'].append(file_info)
                
                # 分类恶意模型
                if 'pickle' in file_path:
                    if 'rce' in file_path:
                        manifest['categories']['malicious']['pickle_rce'].append(file_info)
                    elif 'file_access' in file_path:
                        manifest['categories']['malicious']['pickle_file_access'].append(file_info)
                    elif 'network' in file_path:
                        manifest['categories']['malicious']['pickle_network'].append(file_info)
                    elif 'pattern' in file_path:
                        manifest['categories']['malicious']['pickle_patterns'].append(file_info)
                elif 'tensorflow' in file_path:
                    manifest['categories']['malicious']['tensorflow'].append(file_info)
                elif 'joblib' in file_path:
                    manifest['categories']['malicious']['joblib'].append(file_info)
            else:
                manifest['test_files'].append(file_info)
                manifest['categories']['benign'].append(file_info)
        
        with open(manifest_path, 'w') as f:
            import json
            json.dump(manifest, f, indent=2, default=str)
        
        return str(manifest_path)

def main():
    """主函数"""
    generator = TestCaseGenerator()
    result = generator.create_test_suite()
    
    print(f"\n🎯 测试套件创建结果:")
    print(f"   总文件数: {result['total_files']}")
    print(f"   测试清单: {result['test_manifest']}")
    print(f"   测试报告: {result['test_report']}")

if __name__ == "__main__":
    main()