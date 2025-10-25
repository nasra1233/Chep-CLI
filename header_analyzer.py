import requests
from typing import Dict, List, Any
from colorama import Fore, Style

class HeaderAnalyzer:
    def __init__(self):
        self.security_headers = {
            'Strict-Transport-Security': {
                'description': 'Enforces secure HTTPS connections',
                'recommendation': 'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains'
            },
            'Content-Security-Policy': {
                'description': 'Prevents XSS and data injection attacks',
                'recommendation': 'Add CSP header with appropriate directives'
            },
            'X-Frame-Options': {
                'description': 'Prevents clickjacking attacks',
                'recommendation': 'Add: X-Frame-Options: DENY or SAMEORIGIN'
            },
            'X-Content-Type-Options': {
                'description': 'Prevents MIME type sniffing',
                'recommendation': 'Add: X-Content-Type-Options: nosniff'
            },
            'X-XSS-Protection': {
                'description': 'Enables browser XSS filter',
                'recommendation': 'Add: X-XSS-Protection: 1; mode=block'
            },
            'Referrer-Policy': {
                'description': 'Controls referrer information',
                'recommendation': 'Add: Referrer-Policy: no-referrer or strict-origin-when-cross-origin'
            },
            'Permissions-Policy': {
                'description': 'Controls browser features and APIs',
                'recommendation': 'Add Permissions-Policy header with appropriate directives'
            }
        }
    
    def analyze(self, url: str) -> List[Dict[str, Any]]:
        findings = []
        
        try:
            print(f"{Fore.CYAN}[*] Analyzing security headers for: {url}{Style.RESET_ALL}")
            response = requests.get(url, timeout=10, verify=True, allow_redirects=True)
            
            headers = response.headers
            
            for header_name, header_info in self.security_headers.items():
                if header_name not in headers:
                    findings.append({
                        'url': url,
                        'header_name': header_name,
                        'header_value': None,
                        'status': 'missing',
                        'recommendation': header_info['recommendation']
                    })
                    print(f"{Fore.YELLOW}[!] Missing: {header_name}{Style.RESET_ALL}")
                else:
                    header_value = headers[header_name]
                    findings.append({
                        'url': url,
                        'header_name': header_name,
                        'header_value': header_value,
                        'status': 'present',
                        'recommendation': f'Header present: {header_value}'
                    })
                    print(f"{Fore.GREEN}[+] Present: {header_name}: {header_value}{Style.RESET_ALL}")
            
            insecure_headers = ['Server', 'X-Powered-By']
            for header in insecure_headers:
                if header in headers:
                    findings.append({
                        'url': url,
                        'header_name': header,
                        'header_value': headers[header],
                        'status': 'information_disclosure',
                        'recommendation': f'Remove {header} header to avoid information disclosure'
                    })
                    print(f"{Fore.YELLOW}[!] Information Disclosure: {header}: {headers[header]}{Style.RESET_ALL}")
            
        except requests.exceptions.RequestException as e:
            print(f"{Fore.RED}[!] Error analyzing headers: {str(e)}{Style.RESET_ALL}")
            findings.append({
                'url': url,
                'header_name': 'ERROR',
                'header_value': str(e),
                'status': 'error',
                'recommendation': 'Unable to analyze headers'
            })
        
        return findings
