import re
import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin, parse_qs
from typing import Set, List, Dict
from colorama import Fore, Style

class EndpointDiscovery:
    def __init__(self):
        self.endpoints = set()
        self.parameters = set()
        self.file_patterns = [
            r'["\']([^"\']*\.(?:js|json|xml|txt|log|bak|sql|zip|tar|gz|rar|pdf|doc|xls|csv))["\']',
            r'href=["\']([^"\']+)["\']',
            r'src=["\']([^"\']+)["\']',
            r'action=["\']([^"\']+)["\']',
            r'data-url=["\']([^"\']+)["\']',
        ]
        
        self.api_patterns = [
            r'/api/v?\d*/[^"\'\s]+',
            r'/rest/[^"\'\s]+',
            r'/graphql[^"\'\s]*',
            r'/ws/[^"\'\s]+',
            r'/service/[^"\'\s]+',
        ]
        
        self.sensitive_patterns = [
            r'/admin[^"\'\s]*',
            r'/login[^"\'\s]*',
            r'/auth[^"\'\s]*',
            r'/user[^"\'\s]*',
            r'/password[^"\'\s]*',
            r'/register[^"\'\s]*',
            r'/upload[^"\'\s]*',
            r'/download[^"\'\s]*',
            r'/backup[^"\'\s]*',
            r'/config[^"\'\s]*',
            r'/debug[^"\'\s]*',
            r'/test[^"\'\s]*',
            r'/\.git[^"\'\s]*',
            r'/\.env[^"\'\s]*',
            r'/phpinfo[^"\'\s]*',
            r'/swagger[^"\'\s]*',
            r'/console[^"\'\s]*',
        ]
    
    def discover_from_html(self, url: str, html_content: str) -> Set[str]:
        discovered = set()
        base_domain = urlparse(url).netloc
        
        all_patterns = self.file_patterns + self.api_patterns + self.sensitive_patterns
        
        for pattern in all_patterns:
            matches = re.findall(pattern, html_content, re.IGNORECASE)
            for match in matches:
                if isinstance(match, tuple):
                    match = match[0]
                
                full_url = urljoin(url, match)
                
                if urlparse(full_url).netloc == base_domain:
                    discovered.add(full_url)
                    self.endpoints.add(full_url)
        
        return discovered
    
    def discover_from_javascript(self, js_content: str, base_url: str) -> Set[str]:
        discovered = set()
        
        js_patterns = [
            r'["\']/(api|rest|graphql|ws|service)/[^"\']+["\']',
            r'url\s*:\s*["\']([^"\']+)["\']',
            r'endpoint\s*:\s*["\']([^"\']+)["\']',
            r'fetch\(["\']([^"\']+)["\']',
            r'axios\.[^(]+\(["\']([^"\']+)["\']',
            r'\.get\(["\']([^"\']+)["\']',
            r'\.post\(["\']([^"\']+)["\']',
            r'\.put\(["\']([^"\']+)["\']',
            r'\.delete\(["\']([^"\']+)["\']',
        ]
        
        for pattern in js_patterns:
            matches = re.findall(pattern, js_content, re.IGNORECASE)
            for match in matches:
                if isinstance(match, tuple):
                    match = match[0] if match[0] else match[1]
                
                full_url = urljoin(base_url, match)
                discovered.add(full_url)
                self.endpoints.add(full_url)
        
        return discovered
    
    def extract_parameters(self, url: str) -> Set[str]:
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        
        for param in params.keys():
            self.parameters.add(param)
        
        return set(params.keys())
    
    def scan_for_endpoints(self, url: str) -> Dict[str, Set[str]]:
        print(f"{Fore.CYAN}[*] Discovering endpoints from: {url}{Style.RESET_ALL}")
        
        results = {
            'html_endpoints': set(),
            'js_endpoints': set(),
            'parameters': set(),
            'sensitive_paths': set()
        }
        
        try:
            response = requests.get(url, timeout=10, verify=True)
            html_content = response.text
            
            results['html_endpoints'] = self.discover_from_html(url, html_content)
            results['parameters'] = self.extract_parameters(url)
            
            soup = BeautifulSoup(html_content, 'html.parser')
            
            for script in soup.find_all('script', src=True):
                js_url = urljoin(url, str(script['src']))
                
                try:
                    js_response = requests.get(js_url, timeout=5)
                    js_endpoints = self.discover_from_javascript(js_response.text, url)
                    results['js_endpoints'].update(js_endpoints)
                except:
                    pass
            
            for inline_script in soup.find_all('script'):
                if inline_script.string:
                    js_endpoints = self.discover_from_javascript(inline_script.string, url)
                    results['js_endpoints'].update(js_endpoints)
            
            for endpoint in results['html_endpoints'].union(results['js_endpoints']):
                for pattern in self.sensitive_patterns:
                    if re.search(pattern, endpoint, re.IGNORECASE):
                        results['sensitive_paths'].add(endpoint)
            
            total = len(results['html_endpoints']) + len(results['js_endpoints'])
            print(f"{Fore.GREEN}[+] Discovered {total} endpoints{Style.RESET_ALL}")
            
            if results['sensitive_paths']:
                print(f"{Fore.YELLOW}[!] Found {len(results['sensitive_paths'])} sensitive paths{Style.RESET_ALL}")
            
        except Exception as e:
            print(f"{Fore.RED}[!] Error during endpoint discovery: {str(e)}{Style.RESET_ALL}")
        
        return results
    
    def get_all_discovered(self) -> Dict[str, Set[str]]:
        return {
            'endpoints': self.endpoints,
            'parameters': self.parameters
        }
