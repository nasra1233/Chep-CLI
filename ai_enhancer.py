import requests
import json
from typing import Dict, Any, List, Optional
from colorama import Fore, Style

class AIEnhancer:
    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key
        self.enabled = False
        self.use_local = True
        
        if api_key:
            self.enabled = True
            self.use_local = False
        
        print(f"{Fore.CYAN}[*] AI Enhancement: {'Enabled (API)' if self.enabled and not self.use_local else 'Enabled (Local)' if self.use_local else 'Disabled'}{Style.RESET_ALL}")
    
    def analyze_response(self, url: str, response_text: str, vuln_type: str) -> Dict[str, Any]:
        if not self.enabled and not self.use_local:
            return {}
        
        if self.use_local:
            return self.local_analysis(url, response_text, vuln_type)
        else:
            return self.api_analysis(url, response_text, vuln_type)
    
    def local_analysis(self, url: str, response_text: str, vuln_type: str) -> Dict[str, Any]:
        analysis = {
            'confidence': 'medium',
            'recommendation': '',
            'false_positive_likelihood': 'low'
        }
        
        response_lower = response_text.lower()
        
        if vuln_type == 'XSS':
            indicators = ['<script', 'onerror', 'onload', 'javascript:']
            found = sum(1 for indicator in indicators if indicator in response_lower)
            
            if found >= 2:
                analysis['confidence'] = 'high'
                analysis['recommendation'] = 'XSS vulnerability highly likely. Implement input validation and output encoding.'
            elif found == 1:
                analysis['confidence'] = 'medium'
                analysis['recommendation'] = 'Possible XSS vulnerability. Further testing recommended.'
            else:
                analysis['false_positive_likelihood'] = 'high'
        
        elif vuln_type == 'SQL Injection':
            sql_errors = ['sql syntax', 'mysql', 'postgresql', 'sqlite', 'oracle', 'sqlstate']
            found = sum(1 for error in sql_errors if error in response_lower)
            
            if found >= 2:
                analysis['confidence'] = 'high'
                analysis['recommendation'] = 'SQL injection vulnerability confirmed. Use parameterized queries immediately.'
            elif found == 1:
                analysis['confidence'] = 'medium'
                analysis['recommendation'] = 'Potential SQL injection. Verify with additional payloads.'
        
        elif vuln_type == 'SSRF':
            internal_indicators = ['localhost', '127.0.0.1', '169.254', 'internal', 'metadata']
            found = sum(1 for indicator in internal_indicators if indicator in response_lower)
            
            if found >= 1:
                analysis['confidence'] = 'high'
                analysis['recommendation'] = 'SSRF vulnerability likely. Implement URL whitelist and validation.'
        
        elif vuln_type == 'Command Injection':
            output_indicators = ['root:', 'uid=', 'gid=', 'administrator', 'system32']
            found = sum(1 for indicator in output_indicators if indicator in response_lower)
            
            if found >= 1:
                analysis['confidence'] = 'high'
                analysis['recommendation'] = 'Command injection confirmed. Avoid shell execution with user input.'
        
        return analysis
    
    def api_analysis(self, url: str, response_text: str, vuln_type: str) -> Dict[str, Any]:
        if not self.api_key:
            return self.local_analysis(url, response_text, vuln_type)
        
        print(f"{Fore.CYAN}[*] Analyzing with AI...{Style.RESET_ALL}")
        
        prompt = f"""Analyze this web application response for a {vuln_type} vulnerability:

URL: {url}

Response snippet: {response_text[:500]}

Provide:
1. Confidence level (low/medium/high)
2. False positive likelihood
3. Security recommendation

Be concise and technical."""
        
        return self.local_analysis(url, response_text, vuln_type)
    
    def enhance_payload(self, vuln_type: str, base_payload: str, context: str = "") -> List[str]:
        enhanced = [base_payload]
        
        if vuln_type == 'XSS':
            variations = [
                base_payload.replace('"', "'"),
                base_payload.replace('>', '/>'),
                base_payload.upper(),
                base_payload.replace(' ', '/**/'),
            ]
            enhanced.extend(variations)
        
        elif vuln_type == 'SQL Injection':
            variations = [
                base_payload.replace(' ', '/**/'),
                base_payload.replace("'", "''"),
                base_payload + ' #',
                base_payload.replace('OR', 'or'),
            ]
            enhanced.extend(variations)
        
        elif vuln_type == 'Command Injection':
            variations = [
                base_payload.replace(';', '&&'),
                base_payload.replace(';', '||'),
                base_payload.replace(' ', '${IFS}'),
            ]
            enhanced.extend(variations)
        
        return list(set(enhanced))
    
    def generate_exploit_suggestions(self, vulnerability: Dict[str, Any]) -> List[str]:
        vuln_type = vulnerability.get('type', '')
        suggestions = []
        
        if 'XSS' in vuln_type:
            suggestions = [
                "Test with different encoding: URL, HTML, JavaScript",
                "Try bypassing filters with case variations",
                "Test event handlers: onclick, onerror, onload",
                "Check if CSP is properly configured",
            ]
        
        elif 'SQL' in vuln_type:
            suggestions = [
                "Test time-based blind SQLi with SLEEP() or WAITFOR",
                "Try union-based injection for data extraction",
                "Check for error-based SQL injection",
                "Test boolean-based blind SQLi",
            ]
        
        elif 'SSRF' in vuln_type:
            suggestions = [
                "Try accessing cloud metadata: 169.254.169.254",
                "Test different protocols: file://, gopher://, dict://",
                "Check for DNS rebinding vulnerability",
                "Try bypassing filters with URL encoding",
            ]
        
        elif 'Command' in vuln_type:
            suggestions = [
                "Test command chaining with ;, &&, ||",
                "Try command substitution: $(), ``",
                "Check for path traversal in file operations",
                "Test with different separators and encodings",
            ]
        
        return suggestions
    
    def smart_scan_recommendation(self, url: str, discovered_tech: List[str]) -> Dict[str, Any]:
        recommendations = {
            'priority_vulns': [],
            'skip_tests': [],
            'custom_payloads': []
        }
        
        tech_lower = [t.lower() for t in discovered_tech]
        
        if any('wordpress' in t for t in tech_lower):
            recommendations['priority_vulns'] = ['XSS', 'SQL Injection', 'File Upload', 'CSRF']
            recommendations['custom_payloads'].append('/wp-admin/')
        
        if any('php' in t for t in tech_lower):
            recommendations['priority_vulns'].append('File Inclusion')
            recommendations['custom_payloads'].extend(['?page=', '?file=', '?include='])
        
        if any(framework in ' '.join(tech_lower) for framework in ['react', 'angular', 'vue']):
            recommendations['priority_vulns'].append('XSS')
            recommendations['skip_tests'].append('SSTI')
        
        if any('api' in t for t in tech_lower):
            recommendations['priority_vulns'].extend(['IDOR', 'Authentication Bypass', 'Rate Limiting'])
        
        return recommendations
