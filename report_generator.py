from datetime import datetime
from typing import Dict, Any, List
from colorama import Fore, Style
import json

class ReportGenerator:
    def __init__(self):
        pass
    
    def generate_terminal_report(self, scan_results: Dict[str, Any]):
        print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}CHEP SECURITY ASSESSMENT REPORT{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}\n")
        
        scan = scan_results['scan']
        vulnerabilities = scan_results['vulnerabilities']
        headers = scan_results['headers']
        
        print(f"{Fore.YELLOW}Scan Information:{Style.RESET_ALL}")
        print(f"  Target: {scan['target']}")
        print(f"  Scan Type: {scan['scan_type']}")
        print(f"  Timestamp: {scan['timestamp']}")
        print(f"  Status: {scan['status']}\n")
        
        print(f"{Fore.YELLOW}Summary:{Style.RESET_ALL}")
        print(f"  Total Vulnerabilities: {len(vulnerabilities)}")
        print(f"  Header Issues: {len([h for h in headers if h['status'] in ['missing', 'information_disclosure']])}\n")
        
        if vulnerabilities:
            severity_counts = {
                'Critical': len([v for v in vulnerabilities if v['severity'] == 'Critical']),
                'High': len([v for v in vulnerabilities if v['severity'] == 'High']),
                'Medium': len([v for v in vulnerabilities if v['severity'] == 'Medium']),
                'Low': len([v for v in vulnerabilities if v['severity'] == 'Low']),
            }
            
            print(f"{Fore.RED}Vulnerabilities by Severity:{Style.RESET_ALL}")
            for severity, count in severity_counts.items():
                if count > 0:
                    color = self.get_severity_color(severity)
                    print(f"  {color}{severity}: {count}{Style.RESET_ALL}")
            
            print(f"\n{Fore.RED}Detailed Vulnerabilities:{Style.RESET_ALL}")
            for i, vuln in enumerate(vulnerabilities, 1):
                color = self.get_severity_color(vuln['severity'])
                print(f"\n  [{i}] {color}{vuln['vuln_type']}{Style.RESET_ALL}")
                print(f"      Severity: {color}{vuln['severity']}{Style.RESET_ALL}")
                print(f"      URL: {vuln['url']}")
                if vuln['parameter']:
                    print(f"      Parameter: {vuln['parameter']}")
                if vuln['payload']:
                    print(f"      Payload: {vuln['payload'][:100]}")
                print(f"      Description: {vuln['description']}")
                if vuln['evidence']:
                    print(f"      Evidence: {vuln['evidence'][:100]}")
        
        if headers:
            missing_headers = [h for h in headers if h['status'] == 'missing']
            if missing_headers:
                print(f"\n{Fore.YELLOW}Missing Security Headers:{Style.RESET_ALL}")
                for header in missing_headers:
                    print(f"  - {header['header_name']}")
                    print(f"    Recommendation: {header['recommendation']}")
            
            info_disclosure = [h for h in headers if h['status'] == 'information_disclosure']
            if info_disclosure:
                print(f"\n{Fore.YELLOW}Information Disclosure Headers:{Style.RESET_ALL}")
                for header in info_disclosure:
                    print(f"  - {header['header_name']}: {header['header_value']}")
                    print(f"    Recommendation: {header['recommendation']}")
        
        print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}\n")
    
    def generate_json_report(self, scan_results: Dict[str, Any], output_file: str):
        try:
            with open(output_file, 'w') as f:
                json.dump(scan_results, f, indent=2)
            print(f"{Fore.GREEN}[+] JSON report saved to: {output_file}{Style.RESET_ALL}")
        except Exception as e:
            print(f"{Fore.RED}[!] Error saving JSON report: {str(e)}{Style.RESET_ALL}")
    
    def generate_text_report(self, scan_results: Dict[str, Any], output_file: str):
        try:
            with open(output_file, 'w') as f:
                scan = scan_results['scan']
                vulnerabilities = scan_results['vulnerabilities']
                headers = scan_results['headers']
                
                f.write("="*80 + "\n")
                f.write("CHEP SECURITY ASSESSMENT REPORT\n")
                f.write("="*80 + "\n\n")
                
                f.write("Scan Information:\n")
                f.write(f"  Target: {scan['target']}\n")
                f.write(f"  Scan Type: {scan['scan_type']}\n")
                f.write(f"  Timestamp: {scan['timestamp']}\n")
                f.write(f"  Status: {scan['status']}\n\n")
                
                f.write("Summary:\n")
                f.write(f"  Total Vulnerabilities: {len(vulnerabilities)}\n")
                f.write(f"  Header Issues: {len([h for h in headers if h['status'] in ['missing', 'information_disclosure']])}\n\n")
                
                if vulnerabilities:
                    f.write("Detailed Vulnerabilities:\n")
                    for i, vuln in enumerate(vulnerabilities, 1):
                        f.write(f"\n[{i}] {vuln['vuln_type']}\n")
                        f.write(f"    Severity: {vuln['severity']}\n")
                        f.write(f"    URL: {vuln['url']}\n")
                        if vuln['parameter']:
                            f.write(f"    Parameter: {vuln['parameter']}\n")
                        if vuln['payload']:
                            f.write(f"    Payload: {vuln['payload']}\n")
                        f.write(f"    Description: {vuln['description']}\n")
                        if vuln['evidence']:
                            f.write(f"    Evidence: {vuln['evidence']}\n")
                
                if headers:
                    missing_headers = [h for h in headers if h['status'] == 'missing']
                    if missing_headers:
                        f.write("\nMissing Security Headers:\n")
                        for header in missing_headers:
                            f.write(f"  - {header['header_name']}\n")
                            f.write(f"    Recommendation: {header['recommendation']}\n")
                
                f.write("\n" + "="*80 + "\n")
            
            print(f"{Fore.GREEN}[+] Text report saved to: {output_file}{Style.RESET_ALL}")
        except Exception as e:
            print(f"{Fore.RED}[!] Error saving text report: {str(e)}{Style.RESET_ALL}")
    
    def get_severity_color(self, severity: str) -> str:
        colors = {
            'Critical': Fore.RED,
            'High': Fore.RED,
            'Medium': Fore.YELLOW,
            'Low': Fore.CYAN
        }
        return colors.get(severity, Fore.WHITE)
