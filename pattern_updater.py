import requests
import json
import os
from datetime import datetime, timedelta
from typing import Dict, Any, List
from colorama import Fore, Style

class PatternUpdater:
    def __init__(self, patterns_file='vulnerability_patterns.json'):
        self.patterns_file = patterns_file
        self.patterns = self.load_patterns()
        self.update_sources = [
            "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/XSS%20Injection/README.md",
            "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/SQL%20Injection/README.md",
        ]
    
    def load_patterns(self) -> Dict[str, Any]:
        if os.path.exists(self.patterns_file):
            try:
                with open(self.patterns_file, 'r') as f:
                    return json.load(f)
            except:
                pass
        
        return self.get_default_patterns()
    
    def get_default_patterns(self) -> Dict[str, Any]:
        return {
            "last_updated": datetime.now().isoformat(),
            "version": "1.0",
            "xss_patterns": [
                r'<script[^>]*>.*?</script>',
                r'javascript:',
                r'on\w+\s*=',
                r'<iframe',
                r'<img[^>]+src',
                r'<svg[^>]*on\w+',
                r'<body[^>]*on\w+',
            ],
            "sqli_patterns": [
                r"(?:'\s*(?:OR|AND)\s*'?\d)",
                r'(?:--|\#|/\*)',
                r'(?:UNION\s+SELECT)',
                r"(?:'\s*=\s*')",
                r'(?:;\s*DROP\s+TABLE)',
                r'(?:SLEEP\(\d+\))',
                r'(?:BENCHMARK\()',
            ],
            "command_injection_patterns": [
                r';\s*(?:ls|cat|wget|curl|nc|sh|bash)',
                r'\|\s*(?:ls|cat|wget|curl)',
                r'`.*?`',
                r'\$\(.*?\)',
            ],
            "path_traversal_patterns": [
                r'\.\./\.\.',
                r'\.\.\\\.\.\\',
                r'%2e%2e%2f',
                r'%252e%252e%252f',
            ],
            "ssrf_patterns": [
                r'(?:file|dict|gopher|ftp)://',
                r'(?:localhost|127\.0\.0\.1|0\.0\.0\.0)',
                r'(?:169\.254\.169\.254)',
            ],
            "ssti_patterns": [
                r'\{\{.*?\}\}',
                r'\$\{.*?\}',
                r'<%.*?%>',
            ],
            "xxe_patterns": [
                r'<!DOCTYPE[^>]*\[',
                r'<!ENTITY',
                r'SYSTEM\s+["\']',
            ],
            "xss_payloads": [
                "<script>alert('XSS')</script>",
                '"><script>alert(1)</script>',
                "<img src=x onerror=alert('XSS')>",
                "<svg/onload=alert('XSS')>",
                "<iframe src='javascript:alert(1)'>",
            ],
            "sqli_payloads": [
                "' OR '1'='1",
                "' OR '1'='1' --",
                "' OR '1'='1' #",
                "1' AND '1'='1",
                "' UNION SELECT NULL--",
                "'; DROP TABLE users--",
            ],
            "command_injection_payloads": [
                "; whoami",
                "| whoami",
                "` whoami`",
                "$( whoami )",
                "; cat /etc/passwd",
            ],
            "path_traversal_payloads": [
                "../../../etc/passwd",
                "..\\..\\..\\windows\\win.ini",
                "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
            ],
        }
    
    def save_patterns(self):
        try:
            with open(self.patterns_file, 'w') as f:
                json.dump(self.patterns, f, indent=2)
            print(f"{Fore.GREEN}[+] Patterns saved to {self.patterns_file}{Style.RESET_ALL}")
        except Exception as e:
            print(f"{Fore.RED}[!] Error saving patterns: {str(e)}{Style.RESET_ALL}")
    
    def check_for_updates(self, force: bool = False) -> bool:
        if not force:
            last_updated = datetime.fromisoformat(self.patterns.get('last_updated', '2020-01-01T00:00:00'))
            
            if datetime.now() - last_updated < timedelta(days=7):
                print(f"{Fore.CYAN}[*] Patterns are up to date (checked {last_updated.date()}){Style.RESET_ALL}")
                return False
        
        print(f"{Fore.CYAN}[*] Checking for pattern updates...{Style.RESET_ALL}")
        return self.update_patterns()
    
    def update_patterns(self) -> bool:
        updated = False
        
        try:
            print(f"{Fore.CYAN}[*] Fetching latest vulnerability patterns...{Style.RESET_ALL}")
            
            new_xss_patterns = self.fetch_xss_patterns()
            if new_xss_patterns:
                self.patterns['xss_payloads'].extend(new_xss_patterns)
                self.patterns['xss_payloads'] = list(set(self.patterns['xss_payloads']))
                updated = True
            
            new_sqli_patterns = self.fetch_sqli_patterns()
            if new_sqli_patterns:
                self.patterns['sqli_payloads'].extend(new_sqli_patterns)
                self.patterns['sqli_payloads'] = list(set(self.patterns['sqli_payloads']))
                updated = True
            
            if updated:
                self.patterns['last_updated'] = datetime.now().isoformat()
                self.patterns['version'] = str(float(self.patterns.get('version', '1.0')) + 0.1)
                self.save_patterns()
                print(f"{Fore.GREEN}[+] Patterns updated successfully!{Style.RESET_ALL}")
            else:
                print(f"{Fore.YELLOW}[!] No new patterns found{Style.RESET_ALL}")
        
        except Exception as e:
            print(f"{Fore.RED}[!] Error updating patterns: {str(e)}{Style.RESET_ALL}")
            return False
        
        return updated
    
    def fetch_xss_patterns(self) -> List[str]:
        new_patterns = []
        
        try:
            response = requests.get(self.update_sources[0], timeout=10)
            
            if response.status_code == 200:
                content = response.text
                
                code_blocks = content.split('```')
                for i, block in enumerate(code_blocks):
                    if i % 2 == 1:
                        lines = block.split('\n')
                        for line in lines:
                            line = line.strip()
                            if '<script' in line or 'onerror' in line or 'onload' in line:
                                if line not in self.patterns.get('xss_payloads', []):
                                    new_patterns.append(line)
                
                print(f"{Fore.GREEN}[+] Found {len(new_patterns)} new XSS patterns{Style.RESET_ALL}")
        
        except Exception as e:
            print(f"{Fore.YELLOW}[!] Could not fetch XSS patterns: {str(e)}{Style.RESET_ALL}")
        
        return new_patterns[:20]
    
    def fetch_sqli_patterns(self) -> List[str]:
        new_patterns = []
        
        try:
            response = requests.get(self.update_sources[1], timeout=10)
            
            if response.status_code == 200:
                content = response.text
                
                code_blocks = content.split('```')
                for i, block in enumerate(code_blocks):
                    if i % 2 == 1:
                        lines = block.split('\n')
                        for line in lines:
                            line = line.strip()
                            if any(keyword in line.upper() for keyword in ['SELECT', 'UNION', 'OR', 'AND']):
                                if line not in self.patterns.get('sqli_payloads', []):
                                    new_patterns.append(line)
                
                print(f"{Fore.GREEN}[+] Found {len(new_patterns)} new SQLi patterns{Style.RESET_ALL}")
        
        except Exception as e:
            print(f"{Fore.YELLOW}[!] Could not fetch SQLi patterns: {str(e)}{Style.RESET_ALL}")
        
        return new_patterns[:20]
    
    def get_patterns(self, vuln_type: str | None = None) -> Dict[str, Any] | List[str]:
        if vuln_type:
            return self.patterns.get(f"{vuln_type}_patterns", [])
        return self.patterns
    
    def get_payloads(self, vuln_type: str) -> List[str]:
        return self.patterns.get(f"{vuln_type}_payloads", [])
