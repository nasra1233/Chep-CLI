#!/usr/bin/env python3

import argparse
import sys
from colorama import Fore, Style, init
from database import Database
from header_analyzer import HeaderAnalyzer
from vulnerability_scanner import VulnerabilityScanner
from static_analyzer import StaticCodeAnalyzer
from reconnaissance import ReconModule
from report_generator import ReportGenerator
from wayback_scanner import WaybackScanner
from endpoint_discovery import EndpointDiscovery
from poc_generator import POCGenerator
from pattern_updater import PatternUpdater
from ai_enhancer import AIEnhancer

init(autoreset=True)

BANNER = f"""
{Fore.CYAN}
 ██████╗██╗  ██╗███████╗██████╗ 
██╔════╝██║  ██║██╔════╝██╔══██╗
██║     ███████║█████╗  ██████╔╝
██║     ██╔══██║██╔══╝  ██╔═══╝ 
╚██████╗██║  ██║███████╗██║     
 ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝     
{Style.RESET_ALL}
{Fore.YELLOW}CHEP Security Assessment Toolkit{Style.RESET_ALL}
{Fore.RED}[!] FOR AUTHORIZED SECURITY TESTING ONLY{Style.RESET_ALL}
{Fore.RED}[!] Unauthorized access is illegal and unethical{Style.RESET_ALL}
"""

def show_authorization_warning():
    print(BANNER)
    print(f"\n{Fore.RED}{'='*80}{Style.RESET_ALL}")
    print(f"{Fore.RED}WARNING: AUTHORIZATION REQUIRED{Style.RESET_ALL}")
    print(f"{Fore.RED}{'='*80}{Style.RESET_ALL}\n")
    print(f"{Fore.YELLOW}This tool is designed for authorized security assessment ONLY.{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}You must have explicit written permission to test the target.{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}Unauthorized testing is illegal and may result in criminal prosecution.{Style.RESET_ALL}\n")
    
    response = input(f"{Fore.CYAN}Do you have authorization to test the target? (yes/no): {Style.RESET_ALL}")
    
    if response.lower() != 'yes':
        print(f"\n{Fore.RED}[!] Authorization not confirmed. Exiting.{Style.RESET_ALL}\n")
        sys.exit(1)
    
    print(f"\n{Fore.GREEN}[+] Authorization confirmed. Proceeding with scan...{Style.RESET_ALL}\n")

def scan_url(args):
    show_authorization_warning()
    
    db = Database()
    scan_id = db.create_scan(args.url, 'web_scan')
    
    print(f"{Fore.CYAN}[*] Starting web application scan{Style.RESET_ALL}")
    print(f"{Fore.CYAN}[*] Scan ID: {scan_id}{Style.RESET_ALL}\n")
    
    ai_enhancer = AIEnhancer()
    discovered_tech = []
    
    if args.wayback:
        print(f"{Fore.CYAN}[*] Phase 1: Wayback Machine Historical Scan{Style.RESET_ALL}")
        wayback = WaybackScanner()
        endpoints = wayback.extract_endpoints_from_wayback(args.url)
        print()
    
    if args.endpoints:
        print(f"{Fore.CYAN}[*] Phase 2: Advanced Endpoint Discovery{Style.RESET_ALL}")
        endpoint_disc = EndpointDiscovery()
        discovered = endpoint_disc.scan_for_endpoints(args.url)
        print()
    
    if args.recon:
        print(f"{Fore.CYAN}[*] Phase 3: Reconnaissance{Style.RESET_ALL}")
        recon = ReconModule()
        recon_info = recon.gather_info(args.url)
        discovered_tech = recon_info.get('technologies', [])
        print()
    
    if args.headers or args.all:
        print(f"{Fore.CYAN}[*] Phase 4: Security Headers Analysis{Style.RESET_ALL}")
        header_analyzer = HeaderAnalyzer()
        header_findings = header_analyzer.analyze(args.url)
        
        for finding in header_findings:
            db.add_header_finding(scan_id, finding)
        print()
    
    if args.vulnerabilities or args.all:
        print(f"{Fore.CYAN}[*] Phase 5: Vulnerability Scanning{Style.RESET_ALL}")
        vuln_scanner = VulnerabilityScanner()
        vulnerabilities = vuln_scanner.scan_url(args.url, args.depth)
        
        for vuln in vulnerabilities:
            db.add_vulnerability(scan_id, vuln)
            
            if args.ai:
                import requests
                try:
                    vuln_url = vuln.get('url', args.url) or args.url
                    vuln_type = vuln.get('type') or 'Unknown'
                    response = requests.get(vuln_url, timeout=5)
                    analysis = ai_enhancer.analyze_response(vuln_url, response.text, vuln_type)
                    if analysis:
                        print(f"{Fore.CYAN}[AI] Confidence: {analysis.get('confidence')}{Style.RESET_ALL}")
                except:
                    pass
        print()
    
    db.update_scan_status(scan_id, 'completed')
    
    print(f"{Fore.GREEN}[+] Scan completed!{Style.RESET_ALL}\n")
    
    scan_results = db.get_scan_results(scan_id)
    report_gen = ReportGenerator()
    report_gen.generate_terminal_report(scan_results)
    
    if args.generate_poc:
        print(f"\n{Fore.CYAN}[*] Generating Proof-of-Concept Scripts...{Style.RESET_ALL}\n")
        poc_gen = POCGenerator()
        
        for vuln in scan_results['vulnerabilities']:
            if vuln['severity'] in ['Critical', 'High']:
                poc_gen.save_pocs(vuln)
        
        print()
    
    if args.output:
        if args.output.endswith('.json'):
            report_gen.generate_json_report(scan_results, args.output)
        else:
            report_gen.generate_text_report(scan_results, args.output)

def analyze_code(args):
    print(f"{Fore.CYAN}[*] Starting static code analysis{Style.RESET_ALL}\n")
    
    db = Database()
    scan_id = db.create_scan(args.path, 'static_analysis')
    
    analyzer = StaticCodeAnalyzer()
    
    if args.file:
        findings = analyzer.analyze_file(args.path)
    else:
        findings = analyzer.analyze_directory(args.path)
    
    print(f"\n{Fore.GREEN}[+] Analysis completed!{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}[*] Total findings: {len(findings)}{Style.RESET_ALL}\n")
    
    for finding in findings:
        vuln_data = {
            'type': finding['type'],
            'severity': finding['severity'],
            'url': finding['file'],
            'parameter': f"Line {finding['line']}",
            'payload': finding['pattern'],
            'description': finding['description'],
            'evidence': finding['code']
        }
        db.add_vulnerability(scan_id, vuln_data)
    
    db.update_scan_status(scan_id, 'completed')
    
    if args.output:
        scan_results = db.get_scan_results(scan_id)
        report_gen = ReportGenerator()
        if args.output.endswith('.json'):
            report_gen.generate_json_report(scan_results, args.output)
        else:
            report_gen.generate_text_report(scan_results, args.output)

def list_scans(args):
    db = Database()
    scans = db.get_all_scans()
    
    print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}PREVIOUS SCANS{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}\n")
    
    if not scans:
        print(f"{Fore.YELLOW}[!] No scans found{Style.RESET_ALL}\n")
        return
    
    for scan in scans:
        print(f"Scan ID: {scan['id']}")
        print(f"  Target: {scan['target']}")
        print(f"  Type: {scan['scan_type']}")
        print(f"  Timestamp: {scan['timestamp']}")
        print(f"  Status: {scan['status']}\n")

def show_scan(args):
    db = Database()
    scan_results = db.get_scan_results(args.scan_id)
    
    report_gen = ReportGenerator()
    report_gen.generate_terminal_report(scan_results)
    
    if args.generate_poc:
        print(f"\n{Fore.CYAN}[*] Generating Proof-of-Concept Scripts...{Style.RESET_ALL}\n")
        poc_gen = POCGenerator()
        
        for vuln in scan_results['vulnerabilities']:
            if vuln['severity'] in ['Critical', 'High']:
                poc_gen.save_pocs(vuln)
        
        print()
    
    if args.output:
        if args.output.endswith('.json'):
            report_gen.generate_json_report(scan_results, args.output)
        else:
            report_gen.generate_text_report(scan_results, args.output)

def update_patterns(args):
    print(f"{Fore.CYAN}[*] Updating Vulnerability Patterns{Style.RESET_ALL}\n")
    
    updater = PatternUpdater()
    
    if args.force:
        print(f"{Fore.YELLOW}[*] Forcing pattern update...{Style.RESET_ALL}")
        updater.update_patterns()
    else:
        updater.check_for_updates()
    
    patterns = updater.get_patterns()
    if isinstance(patterns, dict):
        print(f"\n{Fore.GREEN}[+] Current pattern version: {patterns.get('version')}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}[+] Last updated: {patterns.get('last_updated')}{Style.RESET_ALL}\n")
    else:
        print(f"\n{Fore.GREEN}[+] Patterns loaded successfully{Style.RESET_ALL}\n")

def main():
    parser = argparse.ArgumentParser(
        description='CHEP - Security Assessment Toolkit (For Authorized Testing Only)',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Commands')
    
    scan_parser = subparsers.add_parser('scan', help='Scan a URL for vulnerabilities')
    scan_parser.add_argument('url', help='Target URL to scan')
    scan_parser.add_argument('-d', '--depth', type=int, default=1, help='Crawl depth (default: 1)')
    scan_parser.add_argument('-H', '--headers', action='store_true', help='Analyze security headers only')
    scan_parser.add_argument('-v', '--vulnerabilities', action='store_true', help='Scan for vulnerabilities only')
    scan_parser.add_argument('-r', '--recon', action='store_true', help='Perform reconnaissance')
    scan_parser.add_argument('-w', '--wayback', action='store_true', help='Use Wayback Machine for historical endpoints')
    scan_parser.add_argument('-e', '--endpoints', action='store_true', help='Advanced endpoint discovery with regex')
    scan_parser.add_argument('--ai', action='store_true', help='Enable AI-enhanced vulnerability analysis')
    scan_parser.add_argument('--generate-poc', action='store_true', help='Generate POC scripts for findings')
    scan_parser.add_argument('-a', '--all', action='store_true', help='Perform all checks (default)')
    scan_parser.add_argument('-o', '--output', help='Save report to file (txt or json)')
    
    code_parser = subparsers.add_parser('analyze', help='Analyze source code for vulnerabilities')
    code_parser.add_argument('path', help='File or directory to analyze')
    code_parser.add_argument('-f', '--file', action='store_true', help='Analyze single file')
    code_parser.add_argument('-o', '--output', help='Save report to file (txt or json)')
    
    list_parser = subparsers.add_parser('list', help='List all previous scans')
    
    show_parser = subparsers.add_parser('show', help='Show results of a specific scan')
    show_parser.add_argument('scan_id', type=int, help='Scan ID to display')
    show_parser.add_argument('--generate-poc', action='store_true', help='Generate POC scripts for findings')
    show_parser.add_argument('-o', '--output', help='Save report to file (txt or json)')
    
    update_parser = subparsers.add_parser('update', help='Update vulnerability patterns')
    update_parser.add_argument('--force', action='store_true', help='Force pattern update')
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        sys.exit(1)
    
    if args.command == 'scan':
        scan_url(args)
    elif args.command == 'analyze':
        analyze_code(args)
    elif args.command == 'list':
        list_scans(args)
    elif args.command == 'show':
        show_scan(args)
    elif args.command == 'update':
        update_patterns(args)

if __name__ == '__main__':
    main()
