#!/usr/bin/env python3
"""
ML沙箱环境启动器
集成Tetragon、nsjail和检测引擎
"""

import os
import sys
import subprocess
import time
import json
import argparse
from pathlib import Path
from typing import Dict, List, Optional
import logging

# 设置日志
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class MLSandboxLauncher:
    """ML沙箱环境启动器"""
    
    def __init__(self):
        self.workspace_dir = Path("/workspace")
        self.configs_dir = self.workspace_dir / "configs"
        self.ml_sandbox_dir = self.workspace_dir / "ml-sandbox"
        self.logs_dir = self.workspace_dir / "logs"
        self.models_dir = self.workspace_dir / "models"
        
        # 确保目录存在
        for directory in [self.logs_dir, self.ml_sandbox_dir]:
            directory.mkdir(exist_ok=True)
    
    def launch_detection(self, model_path: str, model_name: str = None) -> Dict:
        """启动检测流程"""
        if not model_name:
            model_name = Path(model_path).stem
        
        logger.info(f"开始检测模型: {model_path}")
        
        result = {
            'model_path': model_path,
            'model_name': model_name,
            'timestamp': time.time(),
            'detection_result': {},
            'status': 'running'
        }
        
        try:
            # 1. 检查模型文件
            if not self._check_model_file(model_path):
                result['status'] = 'error'
                result['error'] = 'Model file not found or invalid'
                return result
            
            # 2. 启动nsjail沙箱环境（如果可用）
            sandbox_process = self._launch_sandbox(model_name, model_path)
            
            # 3. 运行ML检测引擎
            detection_result = self._run_detection_engine(model_path, model_name)
            result['detection_result'] = detection_result
            
            # 4. 收集监控数据（如果可用）
            if sandbox_process:
                monitoring_data = self._collect_monitoring_data(sandbox_process)
                result['monitoring_data'] = monitoring_data
            
            result['status'] = 'completed'
            
        except Exception as e:
            logger.error(f"检测过程出错: {e}")
            result['status'] = 'error'
            result['error'] = str(e)
        
        finally:
            # 保存结果
            self._save_result(result)
        
        return result
    
    def _check_model_file(self, model_path: str) -> bool:
        """检查模型文件"""
        try:
            path = Path(model_path)
            if not path.exists():
                return False
            
            # 检查文件大小
            file_size = path.stat().st_size
            if file_size == 0:
                logger.warning(f"模型文件为空: {model_path}")
                return False
            
            logger.info(f"模型文件检查通过: {model_path} ({file_size} bytes)")
            return True
            
        except Exception as e:
            logger.error(f"模型文件检查失败: {e}")
            return False
    
    def _launch_sandbox(self, model_name: str, model_path: str) -> Optional[subprocess.Popen]:
        """启动nsjail沙箱"""
        try:
            nsjail_config = self.configs_dir / "nsjail-config.cfg"
            
            if not nsjail_config.exists():
                logger.warning("nsjail配置文件不存在，跳过沙箱启动")
                return None
            
            # 创建模型工作目录
            work_dir = self.ml_sandbox_dir / f"workspace_{model_name}"
            work_dir.mkdir(exist_ok=True)
            
            # 准备nsjail命令
            cmd = [
                "nsjail",
                "-f", str(nsjail_config),
                "-M",  # 独立模式
                "--chroot", "/",
                "--user", "1000",
                "--group", "1000",
                "--"
            ]
            
            # 如果nsjail不可用，返回None
            try:
                subprocess.run(["which", "nsjail"], check=True, capture_output=True)
            except subprocess.CalledProcessError:
                logger.info("nsjail未安装，跳过沙箱启动")
                return None
            
            logger.info(f"启动沙箱环境: {work_dir}")
            
            # 启动沙箱进程
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(work_dir)
            )
            
            return process
            
        except Exception as e:
            logger.error(f"沙箱启动失败: {e}")
            return None
    
    def _run_detection_engine(self, model_path: str, model_name: str) -> Dict:
        """运行检测引擎"""
        try:
            detector_script = self.ml_sandbox_dir / "ml_detector.py"
            
            # 准备检测命令
            cmd = [
                sys.executable,
                str(detector_script),
                "--model", model_path,
                "--output", str(self.logs_dir / f"{model_name}_detection.json"),
                "--verbose"
            ]
            
            logger.info(f"运行检测引擎: {detector_script}")
            
            # 运行检测
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300  # 5分钟超时
            )
            
            if result.returncode == 0:
                # 读取检测结果
                output_file = self.logs_dir / f"{model_name}_detection.json"
                if output_file.exists():
                    with open(output_file, 'r') as f:
                        detection_data = json.load(f)
                    return detection_data
                else:
                    logger.warning("检测结果文件不存在")
                    return {"status": "completed", "output": result.stdout}
            else:
                logger.error(f"检测引擎运行失败: {result.stderr}")
                return {"status": "error", "error": result.stderr}
                
        except subprocess.TimeoutExpired:
            logger.error("检测引擎运行超时")
            return {"status": "timeout", "error": "Detection timeout"}
        except Exception as e:
            logger.error(f"检测引擎运行异常: {e}")
            return {"status": "error", "error": str(e)}
    
    def _collect_monitoring_data(self, sandbox_process) -> Dict:
        """收集监控数据"""
        try:
            # 等待一段时间收集监控数据
            time.sleep(10)
            
            # 检查进程状态
            if sandbox_process.poll() is not None:
                stdout, stderr = sandbox_process.communicate()
                return {
                    "process_exited": True,
                    "returncode": sandbox_process.returncode,
                    "stdout": stdout.decode() if stdout else "",
                    "stderr": stderr.decode() if stderr else ""
                }
            else:
                return {
                    "process_running": True,
                    "pid": sandbox_process.pid
                }
                
        except Exception as e:
            logger.error(f"监控数据收集失败: {e}")
            return {"error": str(e)}
    
    def _save_result(self, result: Dict):
        """保存检测结果"""
        try:
            model_name = result.get('model_name', 'unknown')
            result_file = self.logs_dir / f"{model_name}_analysis.json"
            
            with open(result_file, 'w') as f:
                json.dump(result, f, indent=2, default=str)
            
            logger.info(f"结果已保存: {result_file}")
            
        except Exception as e:
            logger.error(f"结果保存失败: {e}")
    
    def batch_detect(self, model_directory: str, pattern: str = "*") -> Dict:
        """批量检测模型"""
        logger.info(f"开始批量检测: {model_directory}")
        
        results = {
            'model_directory': model_directory,
            'pattern': pattern,
            'timestamp': time.time(),
            'total_models': 0,
            'successful_detections': 0,
            'failed_detections': 0,
            'results': []
        }
        
        try:
            model_dir = Path(model_directory)
            if not model_dir.exists():
                results['error'] = f"目录不存在: {model_directory}"
                return results
            
            # 查找模型文件
            model_files = list(model_dir.glob(pattern))
            results['total_models'] = len(model_files)
            
            logger.info(f"找到 {len(model_files)} 个模型文件")
            
            for model_file in model_files:
                try:
                    detection_result = self.launch_detection(str(model_file))
                    results['results'].append(detection_result)
                    
                    if detection_result['status'] == 'completed':
                        results['successful_detections'] += 1
                    else:
                        results['failed_detections'] += 1
                        
                except Exception as e:
                    logger.error(f"检测失败 {model_file}: {e}")
                    results['failed_detections'] += 1
                    results['results'].append({
                        'model_path': str(model_file),
                        'status': 'error',
                        'error': str(e)
                    })
            
            # 保存批量检测结果
            batch_result_file = self.logs_dir / f"batch_detection_{int(time.time())}.json"
            with open(batch_result_file, 'w') as f:
                json.dump(results, f, indent=2, default=str)
            
            logger.info(f"批量检测完成: {batch_result_file}")
            
        except Exception as e:
            logger.error(f"批量检测失败: {e}")
            results['error'] = str(e)
        
        return results

def main():
    """主函数"""
    parser = argparse.ArgumentParser(description="ML恶意模型检测沙箱")
    parser.add_argument("--model", help="单个模型文件路径")
    parser.add_argument("--model-dir", help="模型目录路径")
    parser.add_argument("--pattern", default="*", help="文件匹配模式")
    parser.add_argument("--verbose", action="store_true", help="详细输出")
    
    args = parser.parse_args()
    
    launcher = MLSandboxLauncher()
    
    if args.model:
        # 单个模型检测
        result = launcher.launch_detection(args.model)
        print(json.dumps(result, indent=2, default=str))
        
    elif args.model_dir:
        # 批量检测
        result = launcher.batch_detect(args.model_dir, args.pattern)
        print(json.dumps(result, indent=2, default=str))
        
    else:
        parser.print_help()

if __name__ == "__main__":
    main()