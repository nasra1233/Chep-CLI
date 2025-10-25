import os
import re
from typing import List, Dict, Any
from colorama import Fore, Style

class StaticCodeAnalyzer:
    def __init__(self):
        self.findings = []
        
        self.python_patterns = {
            'SQL Injection': [
                r'execute\([^)]*%s',
                r'execute\([^)]*\+\s*\w+',
                r'cursor\.execute\([^)]*format\(',
            ],
            'Command Injection': [
                r'os\.system\([^)]*\+',
                r'subprocess\.call\([^)]*\+',
                r'eval\(',
                r'exec\(',
            ],
            'Path Traversal': [
                r'open\([^)]*\+',
                r'file\([^)]*\+',
            ],
            'Hardcoded Secrets': [
                r'password\s*=\s*["\'][^"\']+["\']',
                r'api_key\s*=\s*["\'][^"\']+["\']',
                r'secret\s*=\s*["\'][^"\']+["\']',
                r'token\s*=\s*["\'][^"\']+["\']',
            ],
            'Insecure Deserialization': [
                r'pickle\.loads\(',
                r'yaml\.load\(',
            ],
        }
        
        self.javascript_patterns = {
            'XSS': [
                r'innerHTML\s*=',
                r'document\.write\(',
                r'eval\(',
            ],
            'SQL Injection': [
                r'execute\([^)]*\+',
                r'query\([^)]*\+',
            ],
            'Hardcoded Secrets': [
                r'password\s*:\s*["\'][^"\']+["\']',
                r'apiKey\s*:\s*["\'][^"\']+["\']',
                r'secret\s*:\s*["\'][^"\']+["\']',
            ],
            'Insecure Random': [
                r'Math\.random\(',
            ],
        }
        
        self.php_patterns = {
            'SQL Injection': [
                r'mysql_query\([^)]*\$',
                r'mysqli_query\([^)]*\$',
                r'\$wpdb->query\([^)]*\$',
            ],
            'Command Injection': [
                r'exec\([^)]*\$',
                r'system\([^)]*\$',
                r'shell_exec\([^)]*\$',
                r'passthru\([^)]*\$',
            ],
            'File Inclusion': [
                r'include\([^)]*\$',
                r'require\([^)]*\$',
                r'include_once\([^)]*\$',
                r'require_once\([^)]*\$',
            ],
            'XSS': [
                r'echo\s+\$',
                r'print\s+\$',
            ],
        }
    
    def analyze_file(self, file_path: str) -> List[Dict[str, Any]]:
        file_findings = []
        
        if not os.path.exists(file_path):
            print(f"{Fore.RED}[!] File not found: {file_path}{Style.RESET_ALL}")
            return file_findings
        
        ext = os.path.splitext(file_path)[1].lower()
        
        if ext == '.py':
            patterns = self.python_patterns
        elif ext in ['.js', '.jsx', '.ts', '.tsx']:
            patterns = self.javascript_patterns
        elif ext == '.php':
            patterns = self.php_patterns
        else:
            print(f"{Fore.YELLOW}[!] Unsupported file type: {ext}{Style.RESET_ALL}")
            return file_findings
        
        print(f"{Fore.CYAN}[*] Analyzing: {file_path}{Style.RESET_ALL}")
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                lines = content.split('\n')
            
            for vuln_type, pattern_list in patterns.items():
                for pattern in pattern_list:
                    for line_num, line in enumerate(lines, 1):
                        if re.search(pattern, line, re.IGNORECASE):
                            finding = {
                                'type': vuln_type,
                                'severity': self.get_severity(vuln_type),
                                'file': file_path,
                                'line': line_num,
                                'code': line.strip(),
                                'pattern': pattern,
                                'description': f'Potential {vuln_type} vulnerability detected in code'
                            }
                            file_findings.append(finding)
                            print(f"{Fore.YELLOW}[!] {vuln_type} at line {line_num}: {line.strip()[:50]}{Style.RESET_ALL}")
        
        except Exception as e:
            print(f"{Fore.RED}[!] Error analyzing {file_path}: {str(e)}{Style.RESET_ALL}")
        
        return file_findings
    
    def analyze_directory(self, directory: str) -> List[Dict[str, Any]]:
        all_findings = []
        
        print(f"{Fore.CYAN}[*] Scanning directory: {directory}{Style.RESET_ALL}")
        
        supported_extensions = ['.py', '.js', '.jsx', '.ts', '.tsx', '.php']
        
        for root, dirs, files in os.walk(directory):
            for file in files:
                ext = os.path.splitext(file)[1].lower()
                if ext in supported_extensions:
                    file_path = os.path.join(root, file)
                    findings = self.analyze_file(file_path)
                    all_findings.extend(findings)
        
        return all_findings
    
    def get_severity(self, vuln_type: str) -> str:
        critical = ['SQL Injection', 'Command Injection', 'Insecure Deserialization']
        high = ['XSS', 'Path Traversal', 'File Inclusion']
        medium = ['Hardcoded Secrets', 'Insecure Random']
        
        if vuln_type in critical:
            return 'Critical'
        elif vuln_type in high:
            return 'High'
        elif vuln_type in medium:
            return 'Medium'
        else:
            return 'Low'
