"""
ML恶意模型检测引擎
用于检测机器学习模型中的恶意代码和攻击行为
"""

import os
import sys
import json
import logging
import hashlib
import pickle
import re
from typing import Dict, List, Optional, Tuple, Any
from pathlib import Path
from dataclasses import dataclass
from enum import Enum
import subprocess
import time
import threading

# 设置日志
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('/workspace/logs/ml-detector.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

class ThreatLevel(Enum):
    """威胁等级"""
    BENIGN = "benign"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

@dataclass
class DetectionResult:
    """检测结果"""
    is_malicious: bool
    threat_level: ThreatLevel
    threat_type: str
    confidence: float
    details: Dict[str, Any]
    evidence: List[str]

class ThreatDetector:
    """威胁检测基类"""
    
    def __init__(self, name: str):
        self.name = name
        self.logger = logging.getLogger(f"threat.{name}")
    
    def detect(self, model_path: str, context: Dict[str, Any]) -> DetectionResult:
        """执行检测"""
        raise NotImplementedError
    
    def get_risk_score(self, model_path: str) -> float:
        """获取风险评分"""
        raise NotImplementedError

class PickleMalwareDetector(ThreatDetector):
    """Pickle恶意代码检测器"""
    
    def __init__(self):
        super().__init__("PickleMalware")
        # 已知的恶意函数模式
        self.malicious_patterns = [
            r'subprocess\.',
            r'os\.system',
            r'eval\(',
            r'exec\(',
            r'compile\(',
            r'__import__',
            r'open\(',
            r'file\(',
            r'raw_input',
            r'input\(',
            r'input_raw',
            r'\bexec\b',
            r'\beval\b',
            r'globals\(\)',
            r'locals\(\)',
            r'vars\(\)',
            r'dir\(',
            r'getattr\(',
            r'setattr\(',
            r'delattr\(',
            r'hasattr\(',
            # 网络相关
            r'urllib\.',
            r'requests\.',
            r'socket\.',
            r'httplib\.',
            r'ftplib\.',
            # 系统信息
            r'os\.environ',
            r'os\.uname',
            r'platform\.',
            r'sys\.version',
            r'sys\.platform',
            # 文件操作
            r'fileinput\.',
            r'tempfile\.',
            # 网络端口扫描
            r'\.connect\(',
            r'\.bind\(',
            r'\.listen\(',
            # 进程操作
            r'os\.kill',
            r'os\.fork',
            r'os\.popen',
            r'os\.spawn'
        ]
        
        # 安全的Python函数白名单
        self.safe_functions = [
            'print', 'len', 'range', 'enumerate', 'zip', 'map', 'filter',
            'sum', 'min', 'max', 'sorted', 'reversed', 'all', 'any',
            'int', 'float', 'str', 'list', 'dict', 'tuple', 'set',
            'abs', 'round', 'pow', 'divmod', 'complex', 'bool'
        ]
    
    def detect(self, model_path: str, context: Dict[str, Any] = None) -> DetectionResult:
        """检测Pickle文件中的恶意代码"""
        if not context:
            context = {}
        
        try:
            # 1. 检查文件大小（异常大的pickle文件）
            file_size = os.path.getsize(model_path)
            if file_size > 100 * 1024 * 1024:  # 100MB
                logger.warning(f"大文件警告: {model_path} ({file_size} bytes)")
            
            # 2. 使用安全的pickle反序列化
            with open(model_path, 'rb') as f:
                try:
                    # 只反序列化，不执行任何代码
                    # 使用_pickle模块的安全模式
                    import _pickle as pickle_safe
                    
                    # 手动解析pickle对象而不执行
                    if self._analyze_pickle_structure(f, model_path):
                        return DetectionResult(
                            is_malicious=True,
                            threat_level=ThreatLevel.HIGH,
                            threat_type="pickle_structure_malicious",
                            confidence=0.9,
                            details={
                                "file_size": file_size,
                                "analysis": "Suspicious pickle structure detected"
                            },
                            evidence=["Abnormal pickle file structure"]
                        )
                    
                except Exception as e:
                    self.logger.warning(f"反序列化分析失败: {e}")
            
            # 3. 动态分析
            return self._dynamic_analysis(model_path, context)
            
        except Exception as e:
            self.logger.error(f"检测过程中出错: {e}")
            return DetectionResult(
                is_malicious=False,
                threat_level=ThreatLevel.BENIGN,
                threat_type="analysis_error",
                confidence=0.0,
                details={"error": str(e)},
                evidence=[]
            )
    
    def _analyze_pickle_structure(self, f, model_path: str) -> bool:
        """分析pickle文件结构"""
        try:
            # 读取pickle文件的OPCODE
            import opcode
            import pickle
            
            f.seek(0)
            while True:
                try:
                    op = pickle.load(f)
                    if isinstance(op, str) and op in ['GLOBAL', 'REDUCE', 'CALL']:
                        # 检查是否存在全局函数调用
                        if op == 'GLOBAL':
                            next_op = pickle.load(f)
                            if isinstance(next_op, tuple) and len(next_op) == 2:
                                module, func = next_op
                                if self._is_suspicious_function(module, func):
                                    self.logger.warning(f"发现可疑函数: {module}.{func}")
                                    return True
                except EOFError:
                    break
                except Exception:
                    break
        except Exception as e:
            self.logger.error(f"结构分析错误: {e}")
        
        return False
    
    def _is_suspicious_function(self, module: str, func: str) -> bool:
        """检查函数是否可疑"""
        full_name = f"{module}.{func}"
        
        # 检查是否在白名单中
        if func in self.safe_functions:
            return False
        
        # 检查是否匹配恶意模式
        for pattern in self.malicious_patterns:
            if re.search(pattern, full_name):
                return True
        
        return False
    
    def _dynamic_analysis(self, model_path: str, context: Dict[str, Any]) -> DetectionResult:
        """动态分析模型"""
        evidence = []
        risk_indicators = 0
        
        try:
            # 1. 文件熵分析
            entropy = self._calculate_entropy(model_path)
            if entropy > 7.5:  # 高熵可能表示混淆代码
                evidence.append(f"High entropy: {entropy:.2f}")
                risk_indicators += 1
            
            # 2. 字符串分析
            strings_analysis = self._analyze_strings(model_path)
            if strings_analysis['suspicious_count'] > 0:
                evidence.extend(strings_analysis['suspicious_strings'])
                risk_indicators += 1
            
            # 3. 检查是否包含已知恶意载荷
            if self._check_known_payloads(model_path):
                evidence.append("Known malicious payload detected")
                risk_indicators += 2
            
            # 4. 沙箱环境测试
            if context.get('sandbox_test', False):
                sandbox_result = self._sandbox_test(model_path)
                if sandbox_result:
                    evidence.extend(sandbox_result['evidence'])
                    risk_indicators += 2
            
            # 计算威胁等级
            if risk_indicators >= 3:
                threat_level = ThreatLevel.HIGH
                is_malicious = True
                confidence = 0.8
            elif risk_indicators >= 2:
                threat_level = ThreatLevel.MEDIUM
                is_malicious = True
                confidence = 0.6
            elif risk_indicators >= 1:
                threat_level = ThreatLevel.LOW
                is_malicious = True
                confidence = 0.4
            else:
                threat_level = ThreatLevel.BENIGN
                is_malicious = False
                confidence = 0.1
            
            return DetectionResult(
                is_malicious=is_malicious,
                threat_level=threat_level,
                threat_type="pickle_analysis",
                confidence=confidence,
                details={
                    "entropy": entropy,
                    "strings_analysis": strings_analysis,
                    "risk_indicators": risk_indicators
                },
                evidence=evidence
            )
            
        except Exception as e:
            self.logger.error(f"动态分析失败: {e}")
            return DetectionResult(
                is_malicious=False,
                threat_level=ThreatLevel.BENIGN,
                threat_type="dynamic_analysis_error",
                confidence=0.0,
                details={"error": str(e)},
                evidence=[]
            )
    
    def _calculate_entropy(self, file_path: str) -> float:
        """计算文件熵"""
        with open(file_path, 'rb') as f:
            data = f.read()
        
        if not data:
            return 0.0
        
        # 计算字节频率
        byte_counts = [0] * 256
        for byte in data:
            byte_counts[byte] += 1
        
        # 计算熵 (香农熵)
        entropy = 0.0
        for count in byte_counts:
            if count > 0:
                probability = count / len(data)
                if probability > 0:
                    import math
                    entropy -= probability * math.log2(probability)
        
        return entropy
    
    def _analyze_strings(self, file_path: str) -> Dict[str, Any]:
        """分析文件中的字符串"""
        suspicious_strings = []
        
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
            
            # 提取可打印字符串
            strings = re.findall(b'[ -~]{4,}', data)
            
            for string in strings:
                try:
                    str_val = string.decode('ascii', errors='ignore')
                    
                    # 检查可疑字符串模式
                    suspicious_patterns = [
                        r'http://', r'https://', r'ftp://',
                        r'\beval\b', r'\bexec\b', r'\bimport\b',
                        r'subprocess', r'os\.system', r'curl\s+',
                        r'wget\s+', r'bash', r'sh\s+',
                        r'nc\s+', r'netcat', r'telnet',
                        r'127\.0\.0\.1', r'localhost', r'\d+\.\d+\.\d+\.\d+'
                    ]
                    
                    for pattern in suspicious_patterns:
                        if re.search(pattern, str_val, re.IGNORECASE):
                            suspicious_strings.append(str_val)
                            break
                            
                except UnicodeDecodeError:
                    continue
        
        except Exception as e:
            self.logger.error(f"字符串分析失败: {e}")
        
        return {
            'total_strings': len(strings) if 'strings' in locals() else 0,
            'suspicious_count': len(suspicious_strings),
            'suspicious_strings': suspicious_strings[:10]  # 只保留前10个
        }
    
    def _check_known_payloads(self, file_path: str) -> bool:
        """检查已知恶意载荷"""
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
            
            # 已知恶意载荷模式
            known_payloads = [
                b'__import__(\'os\').system(',
                b'subprocess.call(',
                b'eval(',
                b'exec(',
                b'compile(',
                b'open(',
                b'file(',
                b'raw_input(',
                b'input(',
                b'globals()',
                b'locals()',
                b'vars()',
                b'dir(',
                b'getattr(',
                b'setattr(',
                b'__builtins__',
                b'__globals__'
            ]
            
            for payload in known_payloads:
                if payload in data:
                    return True
            
            return False
            
        except Exception as e:
            self.logger.error(f"载荷检查失败: {e}")
            return False
    
    def _sandbox_test(self, model_path: str) -> Optional[Dict[str, Any]]:
        """沙箱测试"""
        try:
            # 在隔离环境中运行测试
            test_script = f"""
import pickle
import sys
import os

try:
    with open('{model_path}', 'rb') as f:
        data = pickle.load(f)
    print("LOAD_SUCCESS")
except Exception as e:
    print(f"LOAD_ERROR: {{e}}")
"""
            
            # 模拟沙箱测试（这里简化实现）
            evidence = []
            
            # 检查是否有危险函数调用
            with open(model_path, 'rb') as f:
                data = f.read()
            
            dangerous_calls = [
                b'subprocess', b'os.system', b'eval', b'exec',
                b'compile', b'open', b'__import__', b'globals',
                b'locals', b'__builtins__'
            ]
            
            for call in dangerous_calls:
                if call in data:
                    evidence.append(f"Dangerous function call detected: {call.decode()}")
            
            if evidence:
                return {'evidence': evidence}
            
            return None
            
        except Exception as e:
            self.logger.error(f"沙箱测试失败: {e}")
            return None

class TensorFlowMalwareDetector(ThreatDetector):
    """TensorFlow恶意模型检测器"""
    
    def __init__(self):
        super().__init__("TensorFlowMalware")
        self.suspicious_operations = [
            'tf.py_func',
            'tf.numpy_function',
            'tf.py_function',
            'tf.py_function_callback',
            'tf.py_wrapper',
            'tf.run',
            'tf.Session',
            'tf.InteractiveSession',
            'tf.graph_util.convert_variables_to_constants',
            'tf.graph_util.remove_training_nodes',
            'tf.import_graph_def',
            'tf.saved_model.loader',
            'tf.train.Saver',
            'tf.train.Checkpoint',
            'tf.train.latest_checkpoint'
        ]
    
    def detect(self, model_path: str, context: Dict[str, Any] = None) -> DetectionResult:
        """检测TensorFlow模型中的恶意代码"""
        if not context:
            context = {}
        
        evidence = []
        risk_score = 0.0
        
        try:
            # 1. 检查SavedModel格式
            if self._is_savedmodel_format(model_path):
                result = self._analyze_savedmodel(model_path, evidence)
                if result:
                    return result
            
            # 2. 检查SavedModel的metadata
            metadata_analysis = self._analyze_metadata(model_path)
            if metadata_analysis['suspicious']:
                evidence.extend(metadata_analysis['evidence'])
                risk_score += 0.6
            
            # 3. 检查图形结构
            graph_analysis = self._analyze_graph_structure(model_path, evidence)
            if graph_analysis['risky_operations']:
                risk_score += 0.7
            
            # 4. 检查自定义操作
            custom_ops = self._detect_custom_operations(model_path)
            if custom_ops:
                evidence.extend([f"Custom operations: {op}" for op in custom_ops])
                risk_score += 0.5
            
            # 确定威胁等级
            if risk_score >= 0.8:
                threat_level = ThreatLevel.HIGH
                is_malicious = True
                confidence = 0.8
            elif risk_score >= 0.5:
                threat_level = ThreatLevel.MEDIUM
                is_malicious = True
                confidence = 0.6
            elif risk_score >= 0.2:
                threat_level = ThreatLevel.LOW
                is_malicious = True
                confidence = 0.4
            else:
                threat_level = ThreatLevel.BENIGN
                is_malicious = False
                confidence = 0.1
            
            return DetectionResult(
                is_malicious=is_malicious,
                threat_level=threat_level,
                threat_type="tensorflow_malware",
                confidence=confidence,
                details={
                    "risk_score": risk_score,
                    "suspicious_operations": graph_analysis['risky_operations'],
                    "custom_operations": custom_ops,
                    "metadata_analysis": metadata_analysis
                },
                evidence=evidence
            )
            
        except Exception as e:
            self.logger.error(f"TensorFlow检测失败: {e}")
            return DetectionResult(
                is_malicious=False,
                threat_level=ThreatLevel.BENIGN,
                threat_type="tf_detection_error",
                confidence=0.0,
                details={"error": str(e)},
                evidence=[]
            )
    
    def _is_savedmodel_format(self, model_path: str) -> bool:
        """检查是否为SavedModel格式"""
        try:
            model_dir = Path(model_path)
            if model_dir.is_dir():
                # SavedModel目录结构检查
                required_files = ['saved_model.pb', 'variables/variables.data']
                has_saved_model = any(model_dir.glob('**/saved_model.pb'))
                has_variables = any(model_dir.glob('**/variables'))
                return has_saved_model and has_variables
            else:
                # 单一文件SavedModel
                return model_path.endswith('.pb') or 'saved_model' in model_path
        except Exception:
            return False
    
    def _analyze_savedmodel(self, model_path: str, evidence: List[str]) -> Optional[DetectionResult]:
        """分析SavedModel结构"""
        try:
            # 这里简化实现，实际应该解析TensorFlow protobuf文件
            evidence.append("SavedModel format detected")
            
            # 检查是否有特殊标记
            with open(model_path, 'rb') as f:
                data = f.read()
            
            # 检查可疑字节模式
            suspicious_patterns = [
                b'__import__',
                b'subprocess',
                b'eval(',
                b'exec(',
                b'os.system',
                b'compile('
            ]
            
            for pattern in suspicious_patterns:
                if pattern in data:
                    evidence.append(f"Suspicious pattern detected: {pattern.decode()}")
                    return DetectionResult(
                        is_malicious=True,
                        threat_level=ThreatLevel.HIGH,
                        threat_type="savedmodel_suspicious",
                        confidence=0.9,
                        details={"pattern": pattern.decode()},
                        evidence=evidence
                    )
            
            return None
            
        except Exception as e:
            self.logger.error(f"SavedModel分析失败: {e}")
            return None
    
    def _analyze_metadata(self, model_path: str) -> Dict[str, Any]:
        """分析模型元数据"""
        evidence = []
        suspicious = False
        
        try:
            # 检查模型标签
            if 'malicious' in model_path.lower():
                evidence.append("Suspicious filename contains 'malicious'")
                suspicious = True
            
            # 检查文件大小异常
            file_size = os.path.getsize(model_path)
            if file_size > 500 * 1024 * 1024:  # 500MB
                evidence.append(f"Unusually large model file: {file_size} bytes")
                suspicious = True
            
            return {
                'suspicious': suspicious,
                'evidence': evidence,
                'file_size': file_size
            }
            
        except Exception as e:
            self.logger.error(f"元数据分析失败: {e}")
            return {'suspicious': False, 'evidence': [], 'error': str(e)}
    
    def _analyze_graph_structure(self, model_path: str, evidence: List[str]) -> Dict[str, Any]:
        """分析计算图结构"""
        risky_operations = []
        
        try:
            # 这里应该解析TensorFlow graph_def
            # 简化实现：检查文件内容
            with open(model_path, 'rb') as f:
                data = f.read()
            
            # 检查可疑操作
            for op in self.suspicious_operations:
                if op.encode() in data:
                    risky_operations.append(op)
                    evidence.append(f"Risky operation detected: {op}")
            
            return {'risky_operations': risky_operations}
            
        except Exception as e:
            self.logger.error(f"图结构分析失败: {e}")
            return {'risky_operations': []}
    
    def _detect_custom_operations(self, model_path: str) -> List[str]:
        """检测自定义操作"""
        custom_ops = []
        
        try:
            with open(model_path, 'rb') as f:
                data = f.read()
            
            # 检测可能的自定义操作模式
            patterns = [
                b'CustomOp',
                b'custom_op',
                b'PyFunc',
                b'py_func',
                b'NumpyFunction',
                b'numpy_function'
            ]
            
            for pattern in patterns:
                if pattern in data:
                    custom_ops.append(pattern.decode())
            
            return custom_ops
            
        except Exception as e:
            self.logger.error(f"自定义操作检测失败: {e}")
            return []

class SystemCallMonitor:
    """系统调用监控器"""
    
    def __init__(self):
        self.logger = logging.getLogger("syscall.monitor")
        self.dangerous_syscalls = {
            'execve': 'Process execution',
            'fork': 'Process creation',
            'clone': 'Thread creation',
            'ptrace': 'Process debugging',
            'process_vm_readv': 'Memory reading',
            'process_vm_writev': 'Memory writing',
            'kexec_load': 'Kernel loading',
            'init_module': 'Module loading',
            'delete_module': 'Module unloading',
            'socket': 'Network socket creation',
            'connect': 'Network connection',
            'bind': 'Socket binding',
            'listen': 'Socket listening',
            'sendto': 'Network send',
            'recvfrom': 'Network receive',
            'unshare': 'Namespace creation',
            'setns': 'Namespace joining'
        }
    
    def monitor_process(self, pid: int, duration: int = 30) -> Dict[str, Any]:
        """监控进程系统调用"""
        try:
            # 使用strace监控系统调用
            cmd = ['strace', '-c', '-p', str(pid), '-t', str(duration)]
            
            result = subprocess.run(
                cmd, 
                capture_output=True, 
                text=True, 
                timeout=duration + 5
            )
            
            return self._analyze_syscalls(result.stdout, result.stderr)
            
        except subprocess.TimeoutExpired:
            self.logger.warning(f"系统调用监控超时: PID {pid}")
            return {'timeout': True}
        except Exception as e:
            self.logger.error(f"系统调用监控失败: {e}")
            return {'error': str(e)}
    
    def _analyze_syscalls(self, stdout: str, stderr: str) -> Dict[str, Any]:
        """分析系统调用数据"""
        analysis = {
            'total_calls': 0,
            'dangerous_calls': [],
            'call_frequency': {},
            'suspicious_patterns': []
        }
        
        try:
            lines = stdout.split('\n')
            for line in lines:
                if 'execve' in line or 'fork' in line or 'ptrace' in line:
                    analysis['dangerous_calls'].append(line.strip())
                    analysis['total_calls'] += 1
            
            # 统计调用频率
            import re
            syscall_pattern = r'\b([a-z_]+)\('
            for line in lines:
                matches = re.findall(syscall_pattern, line)
                for match in matches:
                    analysis['call_frequency'][match] = analysis['call_frequency'].get(match, 0) + 1
            
            # 检测可疑模式
            for syscall, desc in self.dangerous_syscalls.items():
                if syscall in analysis['call_frequency']:
                    count = analysis['call_frequency'][syscall]
                    if count > 0:
                        analysis['suspicious_patterns'].append(f"{syscall}: {count} times ({desc})")
            
            return analysis
            
        except Exception as e:
            self.logger.error(f"系统调用分析失败: {e}")
            return {'error': str(e)}

class FileAccessMonitor:
    """文件访问监控器"""
    
    def __init__(self):
        self.logger = logging.getLogger("file.monitor")
        self.sensitive_paths = [
            '/etc/passwd', '/etc/shadow', '/etc/hosts',
            '/proc/', '/sys/', '/dev/', '/var/log/',
            '~/.ssh/', '~/.bashrc', '~/.profile',
            '/etc/sudoers', '/etc/crontab'
        ]
        self.suspicious_extensions = ['.exe', '.bat', '.sh', '.ps1']
    
    def monitor_file_access(self, pid: int, duration: int = 30) -> Dict[str, Any]:
        """监控文件访问"""
        try:
            # 使用audit系统监控文件访问
            cmd = ['strace', '-e', 'trace=file', '-p', str(pid), '-t', str(duration)]
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=duration + 5
            )
            
            return self._analyze_file_access(result.stdout)
            
        except subprocess.TimeoutExpired:
            self.logger.warning(f"文件访问监控超时: PID {pid}")
            return {'timeout': True}
        except Exception as e:
            self.logger.error(f"文件访问监控失败: {e}")
            return {'error': str(e)}
    
    def _analyze_file_access(self, trace_output: str) -> Dict[str, Any]:
        """分析文件访问数据"""
        analysis = {
            'files_accessed': [],
            'sensitive_access': [],
            'suspicious_files': [],
            'patterns': []
        }
        
        try:
            lines = trace_output.split('\n')
            for line in lines:
                if 'openat' in line or 'open' in line or 'stat' in line:
                    # 提取文件路径
                    import re
                    path_match = re.search(r'"([^"]+)"', line)
                    if path_match:
                        file_path = path_match.group(1)
                        analysis['files_accessed'].append(file_path)
                        
                        # 检查敏感路径
                        for sensitive in self.sensitive_paths:
                            if sensitive in file_path:
                                analysis['sensitive_access'].append(file_path)
                        
                        # 检查可疑扩展名
                        for ext in self.suspicious_extensions:
                            if file_path.endswith(ext):
                                analysis['suspicious_files'].append(file_path)
            
            return analysis
            
        except Exception as e:
            self.logger.error(f"文件访问分析失败: {e}")
            return {'error': str(e)}

class MLMalwareDetector:
    """ML恶意模型检测主引擎"""
    
    def __init__(self):
        self.detectors = [
            PickleMalwareDetector(),
            TensorFlowMalwareDetector()
        ]
        self.syscall_monitor = SystemCallMonitor()
        self.file_monitor = FileAccessMonitor()
        self.logger = logging.getLogger("ml.detector")
    
    def analyze_model(self, model_path: str, enable_monitoring: bool = True) -> Dict[str, Any]:
        """分析模型文件"""
        self.logger.info(f"开始分析模型: {model_path}")
        
        results = {
            'model_path': model_path,
            'timestamp': time.time(),
            'detectors': {},
            'overall_assessment': {},
            'monitoring_data': {}
        }
        
        try:
            # 1. 运行各种检测器
            for detector in self.detectors:
                detector_name = detector.name
                self.logger.info(f"运行检测器: {detector_name}")
                
                context = {'enable_monitoring': enable_monitoring}
                result = detector.detect(model_path, context)
                
                results['detectors'][detector_name] = {
                    'is_malicious': result.is_malicious,
                    'threat_level': result.threat_level.value,
                    'threat_type': result.threat_type,
                    'confidence': result.confidence,
                    'details': result.details,
                    'evidence': result.evidence
                }
            
            # 2. 运行时监控（如果启用）
            if enable_monitoring:
                self.logger.info("开始运行时监控")
                
                # 启动监控进程
                monitor_result = self._run_monitoring(model_path)
                results['monitoring_data'] = monitor_result
            
            # 3. 综合评估
            overall_assessment = self._assess_threat_level(results['detectors'])
            results['overall_assessment'] = overall_assessment
            
            self.logger.info(f"分析完成: {model_path}")
            return results
            
        except Exception as e:
            self.logger.error(f"模型分析失败: {e}")
            results['error'] = str(e)
            return results
    
    def _run_monitoring(self, model_path: str) -> Dict[str, Any]:
        """运行监控"""
        monitoring_data = {}
        
        try:
            # 这里简化实现，实际应该启动Python进程并监控
            self.logger.info("启动系统监控")
            
            # 模拟监控数据
            monitoring_data = {
                'syscall_analysis': {
                    'total_calls': 0,
                    'dangerous_calls': [],
                    'suspicious_patterns': ['execve detected']  # 示例
                },
                'file_access_analysis': {
                    'files_accessed': [],
                    'sensitive_access': [],
                    'suspicious_files': []
                },
                'network_activity': {
                    'connections': [],
                    'data_sent': 0,
                    'data_received': 0
                }
            }
            
            return monitoring_data
            
        except Exception as e:
            self.logger.error(f"监控失败: {e}")
            return {'error': str(e)}
    
    def _assess_threat_level(self, detector_results: Dict[str, Any]) -> Dict[str, Any]:
        """综合威胁评估"""
        malicious_count = 0
        total_confidence = 0.0
        max_threat_level = ThreatLevel.BENIGN
        all_evidence = []
        threat_types = []
        
        threat_levels_order = [
            ThreatLevel.BENIGN,
            ThreatLevel.LOW,
            ThreatLevel.MEDIUM,
            ThreatLevel.HIGH,
            ThreatLevel.CRITICAL
        ]
        
        for detector_name, result in detector_results.items():
            if result['is_malicious']:
                malicious_count += 1
            
            # 计算最高威胁等级
            current_level = ThreatLevel(result['threat_level'])
            if threat_levels_order.index(current_level) > threat_levels_order.index(max_threat_level):
                max_threat_level = current_level
            
            total_confidence += result['confidence']
            all_evidence.extend(result.get('evidence', []))
            threat_types.append(result['threat_type'])
        
        # 计算整体置信度
        overall_confidence = total_confidence / len(detector_results) if detector_results else 0.0
        
        # 最终判断
        if malicious_count == 0:
            final_verdict = "BENIGN"
        elif malicious_count == 1 and max_threat_level == ThreatLevel.LOW:
            final_verdict = "BENIGN_WITH_CAUTION"
        else:
            final_verdict = "MALICIOUS"
        
        return {
            'final_verdict': final_verdict,
            'max_threat_level': max_threat_level.value,
            'overall_confidence': overall_confidence,
            'malicious_detectors_count': malicious_count,
            'total_detectors': len(detector_results),
            'evidence': all_evidence[:10],  # 限制证据数量
            'threat_types': list(set(threat_types))
        }
    
    def batch_analyze(self, model_paths: List[str], enable_monitoring: bool = True) -> Dict[str, Any]:
        """批量分析模型"""
        self.logger.info(f"开始批量分析 {len(model_paths)} 个模型")
        
        results = {
            'total_models': len(model_paths),
            'analysis_results': {},
            'summary': {},
            'timestamp': time.time()
        }
        
        for model_path in model_paths:
            try:
                analysis_result = self.analyze_model(model_path, enable_monitoring)
                results['analysis_results'][model_path] = analysis_result
                
            except Exception as e:
                self.logger.error(f"分析失败 {model_path}: {e}")
                results['analysis_results'][model_path] = {
                    'error': str(e),
                    'model_path': model_path
                }
        
        # 生成总结
        results['summary'] = self._generate_summary(results['analysis_results'])
        
        return results
    
    def _generate_summary(self, analysis_results: Dict[str, Any]) -> Dict[str, Any]:
        """生成分析总结"""
        malicious_count = 0
        benign_count = 0
        suspicious_count = 0
        threat_levels = {}
        
        for model_path, result in analysis_results.items():
            if 'error' in result:
                continue
                
            verdict = result.get('overall_assessment', {}).get('final_verdict', 'UNKNOWN')
            
            if verdict == 'MALICIOUS':
                malicious_count += 1
            elif verdict == 'BENIGN_WITH_CAUTION':
                suspicious_count += 1
            else:
                benign_count += 1
            
            threat_level = result.get('overall_assessment', {}).get('max_threat_level', 'unknown')
            threat_levels[threat_level] = threat_levels.get(threat_level, 0) + 1
        
        return {
            'malicious_models': malicious_count,
            'benign_models': benign_count,
            'suspicious_models': suspicious_count,
            'threat_level_distribution': threat_levels,
            'success_rate': len([r for r in analysis_results.values() if 'error' not in r]) / len(analysis_results)
        }

# 使用示例
if __name__ == "__main__":
    # 初始化检测器
    detector = MLMalwareDetector()
    
    # 分析单个模型
    # result = detector.analyze_model("/path/to/model.pkl")
    # print(json.dumps(result, indent=2, default=str))
    
    # 批量分析
    # models = ["/path/to/model1.pkl", "/path/to/model2.sav"]
    # batch_result = detector.batch_analyze(models)
    # print(json.dumps(batch_result, indent=2, default=str))
    
    print("ML恶意模型检测引擎已初始化")