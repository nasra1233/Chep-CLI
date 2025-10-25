import requests
import socket
from urllib.parse import urlparse
from typing import Dict, Any, List
from colorama import Fore, Style
import re

class ReconModule:
    def __init__(self):
        self.info = {}
    
    def gather_info(self, url: str) -> Dict[str, Any]:
        print(f"{Fore.CYAN}[*] Gathering reconnaissance information for: {url}{Style.RESET_ALL}")
        
        parsed = urlparse(url)
        domain = parsed.netloc
        
        self.info = {
            'url': url,
            'domain': domain,
            'ip_address': self.get_ip(domain),
            'server_info': self.get_server_info(url),
            'technologies': self.detect_technologies(url),
            'robots_txt': self.check_robots_txt(url),
            'sitemap': self.check_sitemap(url),
            'subdomain_hints': self.find_subdomain_hints(url),
        }
        
        return self.info
    
    def get_ip(self, domain: str) -> str:
        try:
            ip = socket.gethostbyname(domain)
            print(f"{Fore.GREEN}[+] IP Address: {ip}{Style.RESET_ALL}")
            return ip
        except socket.gaierror:
            print(f"{Fore.RED}[!] Could not resolve IP for {domain}{Style.RESET_ALL}")
            return 'Unknown'
    
    def get_server_info(self, url: str) -> Dict[str, Any]:
        server_info = {}
        
        try:
            response = requests.get(url, timeout=10)
            
            server_info['server'] = response.headers.get('Server', 'Unknown')
            server_info['powered_by'] = response.headers.get('X-Powered-By', 'Unknown')
            server_info['status_code'] = response.status_code
            
            print(f"{Fore.GREEN}[+] Server: {server_info['server']}{Style.RESET_ALL}")
            print(f"{Fore.GREEN}[+] Powered By: {server_info['powered_by']}{Style.RESET_ALL}")
            
        except requests.exceptions.RequestException as e:
            print(f"{Fore.RED}[!] Error getting server info: {str(e)}{Style.RESET_ALL}")
        
        return server_info
    
    def detect_technologies(self, url: str) -> List[str]:
        technologies = []
        
        try:
            response = requests.get(url, timeout=10)
            content = response.text.lower()
            headers = response.headers
            
            tech_patterns = {
                'WordPress': [r'wp-content', r'wp-includes'],
                'Drupal': [r'/sites/default/', r'drupal'],
                'Joomla': [r'/components/com_', r'joomla'],
                'React': [r'react', r'__react'],
                'Angular': [r'ng-app', r'angular'],
                'Vue.js': [r'vue', r'v-if', r'v-for'],
                'jQuery': [r'jquery'],
                'Bootstrap': [r'bootstrap'],
                'PHP': [r'\.php'],
                'ASP.NET': [r'__viewstate', r'asp.net'],
            }
            
            for tech, patterns in tech_patterns.items():
                for pattern in patterns:
                    if re.search(pattern, content):
                        if tech not in technologies:
                            technologies.append(tech)
                            print(f"{Fore.GREEN}[+] Detected: {tech}{Style.RESET_ALL}")
                        break
            
            if 'X-Powered-By' in headers:
                powered_by = headers['X-Powered-By']
                if powered_by not in technologies:
                    technologies.append(powered_by)
                    print(f"{Fore.GREEN}[+] Detected: {powered_by}{Style.RESET_ALL}")
        
        except requests.exceptions.RequestException as e:
            print(f"{Fore.RED}[!] Error detecting technologies: {str(e)}{Style.RESET_ALL}")
        
        return technologies
    
    def check_robots_txt(self, url: str) -> Dict[str, Any]:
        parsed = urlparse(url)
        robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
        
        try:
            response = requests.get(robots_url, timeout=10)
            
            if response.status_code == 200:
                print(f"{Fore.GREEN}[+] robots.txt found{Style.RESET_ALL}")
                
                disallowed = re.findall(r'Disallow:\s*(.+)', response.text)
                
                return {
                    'exists': True,
                    'content': response.text[:500],
                    'disallowed_paths': disallowed[:10]
                }
            else:
                print(f"{Fore.YELLOW}[!] robots.txt not found{Style.RESET_ALL}")
                return {'exists': False}
        
        except requests.exceptions.RequestException:
            return {'exists': False}
    
    def check_sitemap(self, url: str) -> Dict[str, Any]:
        parsed = urlparse(url)
        sitemap_url = f"{parsed.scheme}://{parsed.netloc}/sitemap.xml"
        
        try:
            response = requests.get(sitemap_url, timeout=10)
            
            if response.status_code == 200:
                print(f"{Fore.GREEN}[+] sitemap.xml found{Style.RESET_ALL}")
                
                urls = re.findall(r'<loc>([^<]+)</loc>', response.text)
                
                return {
                    'exists': True,
                    'urls': urls[:20]
                }
            else:
                print(f"{Fore.YELLOW}[!] sitemap.xml not found{Style.RESET_ALL}")
                return {'exists': False}
        
        except requests.exceptions.RequestException:
            return {'exists': False}
    
    def find_subdomain_hints(self, url: str) -> List[str]:
        subdomains = []
        
        try:
            response = requests.get(url, timeout=10)
            content = response.text
            
            parsed = urlparse(url)
            domain = parsed.netloc
            
            subdomain_pattern = rf'https?://([a-zA-Z0-9-]+\.{re.escape(domain)})'
            
            matches = re.findall(subdomain_pattern, content)
            subdomains = list(set(matches))[:10]
            
            if subdomains:
                print(f"{Fore.GREEN}[+] Found subdomain hints: {len(subdomains)}{Style.RESET_ALL}")
        
        except requests.exceptions.RequestException:
            pass
        
        return subdomains
