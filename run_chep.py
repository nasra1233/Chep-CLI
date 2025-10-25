#!/usr/bin/env python3

from colorama import Fore, Style, init
import subprocess
import sys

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
"""

def print_menu():
    print(BANNER)
    print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}CHEP - Security Assessment Toolkit{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}\n")
    
    print(f"{Fore.YELLOW}Available Commands:{Style.RESET_ALL}\n")
    
    print(f"{Fore.GREEN}1. Scan URL for Vulnerabilities{Style.RESET_ALL}")
    print(f"   python chep.py scan <URL> [options]")
    print(f"   Options:")
    print(f"     -a, --all              Perform all security checks")
    print(f"     -H, --headers          Analyze security headers only")
    print(f"     -v, --vulnerabilities  Scan for vulnerabilities only")
    print(f"     -r, --recon            Perform reconnaissance")
    print(f"     -w, --wayback          Use Wayback Machine for historical endpoints")
    print(f"     -e, --endpoints        Advanced endpoint discovery with regex")
    print(f"     --ai                   Enable AI-enhanced vulnerability analysis")
    print(f"     --generate-poc         Generate POC scripts (Python/Java/Bash)")
    print(f"     -d, --depth N          Set crawl depth (default: 1)")
    print(f"     -o, --output FILE      Save report to file\n")
    
    print(f"{Fore.GREEN}2. Analyze Source Code{Style.RESET_ALL}")
    print(f"   python chep.py analyze <PATH> [options]")
    print(f"   Options:")
    print(f"     -f, --file       Analyze single file")
    print(f"     -o, --output     Save report to file\n")
    
    print(f"{Fore.GREEN}3. List Previous Scans{Style.RESET_ALL}")
    print(f"   python chep.py list\n")
    
    print(f"{Fore.GREEN}4. Show Scan Results{Style.RESET_ALL}")
    print(f"   python chep.py show <SCAN_ID> [--generate-poc] [-o OUTPUT]\n")
    
    print(f"{Fore.GREEN}5. Update Vulnerability Patterns{Style.RESET_ALL}")
    print(f"   python chep.py update [--force]\n")
    
    print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}\n")
    
    print(f"{Fore.YELLOW}Example Usage:{Style.RESET_ALL}\n")
    print(f"  {Fore.WHITE}# Scan with all features (Wayback + Endpoints + AI + POC):{Style.RESET_ALL}")
    print(f"  python chep.py scan https://example.com -a -w -e --ai --generate-poc\n")
    
    print(f"  {Fore.WHITE}# Use Wayback Machine for historical endpoint discovery:{Style.RESET_ALL}")
    print(f"  python chep.py scan https://example.com -w -e\n")
    
    print(f"  {Fore.WHITE}# Generate POC scripts for vulnerabilities:{Style.RESET_ALL}")
    print(f"  python chep.py scan https://example.com -v --generate-poc\n")
    
    print(f"  {Fore.WHITE}# Update vulnerability patterns from online sources:{Style.RESET_ALL}")
    print(f"  python chep.py update\n")
    
    print(f"  {Fore.WHITE}# Analyze source code in a directory:{Style.RESET_ALL}")
    print(f"  python chep.py analyze ./src\n")
    
    print(f"  {Fore.WHITE}# Export results to JSON:{Style.RESET_ALL}")
    print(f"  python chep.py scan https://example.com -a -o report.json\n")
    
    print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}\n")
    
    print(f"{Fore.YELLOW}Features:{Style.RESET_ALL}\n")
    print(f"  {Fore.GREEN}✓{Style.RESET_ALL} Security Header Analysis")
    print(f"  {Fore.GREEN}✓{Style.RESET_ALL} Pattern-Based Vulnerability Scanning")
    print(f"  {Fore.GREEN}✓{Style.RESET_ALL} XSS, SQLi, SSRF, CSRF, SSTI Detection")
    print(f"  {Fore.GREEN}✓{Style.RESET_ALL} Path Traversal & Command Injection Detection")
    print(f"  {Fore.GREEN}✓{Style.RESET_ALL} IDOR, CORS, XXE Vulnerability Detection")
    print(f"  {Fore.GREEN}✓{Style.RESET_ALL} Static Code Analysis (Python, JS, PHP)")
    print(f"  {Fore.GREEN}✓{Style.RESET_ALL} Wayback Machine Integration")
    print(f"  {Fore.GREEN}✓{Style.RESET_ALL} Advanced Regex-Based Endpoint Discovery")
    print(f"  {Fore.GREEN}✓{Style.RESET_ALL} AI-Enhanced Vulnerability Analysis (Local)")
    print(f"  {Fore.GREEN}✓{Style.RESET_ALL} POC Script Generation (Python, Java, Bash)")
    print(f"  {Fore.GREEN}✓{Style.RESET_ALL} Self-Updating Vulnerability Patterns")
    print(f"  {Fore.GREEN}✓{Style.RESET_ALL} Reconnaissance Module")
    print(f"  {Fore.GREEN}✓{Style.RESET_ALL} SQLite Database for Scan Results")
    print(f"  {Fore.GREEN}✓{Style.RESET_ALL} Detailed Report Generation")
    print(f"  {Fore.GREEN}✓{Style.RESET_ALL} JSON & Text Export\n")
    
    print(f"{Fore.RED}{'='*80}{Style.RESET_ALL}")
    print(f"{Fore.RED}IMPORTANT LEGAL NOTICE{Style.RESET_ALL}")
    print(f"{Fore.RED}{'='*80}{Style.RESET_ALL}\n")
    print(f"{Fore.YELLOW}This tool is designed for AUTHORIZED security testing only.{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}You MUST have explicit written permission before testing any target.{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}Unauthorized access to computer systems is illegal.{Style.RESET_ALL}\n")
    
    print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}\n")
    
    print(f"{Fore.GREEN}CHEP is ready to use! Run commands above to start scanning.{Style.RESET_ALL}\n")

if __name__ == '__main__':
    try:
        print_menu()
        
        print(f"{Fore.CYAN}To get started, use one of the commands shown above.{Style.RESET_ALL}")
        print(f"{Fore.CYAN}For detailed help on any command, run:{Style.RESET_ALL}")
        print(f"{Fore.WHITE}  python chep.py <command> --help{Style.RESET_ALL}\n")
        
    except KeyboardInterrupt:
        print(f"\n\n{Fore.YELLOW}[!] Exiting...{Style.RESET_ALL}\n")
        sys.exit(0)
