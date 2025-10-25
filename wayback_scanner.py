import requests
import re
from urllib.parse import urlparse, urljoin
from typing import List, Set, Dict, Any
from colorama import Fore, Style
import time

class WaybackScanner:
    def __init__(self):
        self.cdx_api = "http://web.archive.org/cdx/search/cdx"
        self.availability_api = "http://archive.org/wayback/available"
        self.discovered_endpoints = set()
        
    def scan_wayback_urls(self, target_url: str, limit: int = 1000) -> List[Dict[str, Any]]:
        print(f"{Fore.CYAN}[*] Scanning Wayback Machine for archived URLs...{Style.RESET_ALL}")
        
        parsed_url = urlparse(target_url)
        domain = parsed_url.netloc
        
        params = {
            "url": f"{domain}/*",
            "output": "json",
            "fl": "original,timestamp,statuscode",
            "filter": "statuscode:200",
            "collapse": "urlkey",
            "limit": limit
        }
        
        try:
            response = requests.get(self.cdx_api, params=params, timeout=30)
            
            if response.status_code != 200:
                print(f"{Fore.RED}[!] Wayback API error: {response.status_code}{Style.RESET_ALL}")
                return []
            
            data = response.json()
            
            if not data:
                print(f"{Fore.YELLOW}[!] No archived URLs found{Style.RESET_ALL}")
                return []
            
            fields = data[0]
            results = []
            
            for row in data[1:]:
                url_data = dict(zip(fields, row))
                results.append(url_data)
                self.discovered_endpoints.add(url_data['original'])
            
            print(f"{Fore.GREEN}[+] Found {len(results)} archived URLs{Style.RESET_ALL}")
            return results
            
        except Exception as e:
            print(f"{Fore.RED}[!] Error accessing Wayback Machine: {str(e)}{Style.RESET_ALL}")
            return []
    
    def extract_endpoints_from_wayback(self, target_url: str) -> Set[str]:
        print(f"{Fore.CYAN}[*] Extracting endpoints from Wayback Machine...{Style.RESET_ALL}")
        
        archived_urls = self.scan_wayback_urls(target_url, limit=500)
        endpoints = set()
        
        for url_data in archived_urls:
            url = url_data.get('original', '')
            
            endpoint_patterns = [
                r'/api/[^?#\s]+',
                r'/v\d+/[^?#\s]+',
                r'/admin/[^?#\s]+',
                r'/login[^?#\s]*',
                r'/user[^?#\s]*',
                r'/auth[^?#\s]*',
                r'/upload[^?#\s]*',
                r'/download[^?#\s]*',
                r'/config[^?#\s]*',
                r'/dashboard[^?#\s]*',
                r'\.(json|xml|txt|log|bak|sql|zip)$',
                r'/\.git/',
                r'/\.env',
                r'/backup/',
                r'/test/',
                r'/debug/',
            ]
            
            for pattern in endpoint_patterns:
                matches = re.findall(pattern, url, re.IGNORECASE)
                for match in matches:
                    endpoints.add(match)
        
        print(f"{Fore.GREEN}[+] Discovered {len(endpoints)} unique endpoints{Style.RESET_ALL}")
        
        for endpoint in list(endpoints)[:20]:
            print(f"{Fore.YELLOW}    {endpoint}{Style.RESET_ALL}")
        
        if len(endpoints) > 20:
            print(f"{Fore.YELLOW}    ... and {len(endpoints) - 20} more{Style.RESET_ALL}")
        
        return endpoints
    
    def check_if_archived(self, url: str) -> Dict[str, Any]:
        try:
            response = requests.get(self.availability_api, params={"url": url}, timeout=10)
            data = response.json()
            
            if data.get('archived_snapshots'):
                closest = data['archived_snapshots']['closest']
                return {
                    'archived': True,
                    'url': closest['url'],
                    'timestamp': closest['timestamp'],
                    'status': closest['status']
                }
            else:
                return {'archived': False}
        except Exception as e:
            return {'archived': False, 'error': str(e)}
