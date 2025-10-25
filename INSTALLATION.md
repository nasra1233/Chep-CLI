# CHEP Installation Guide

## Quick Start

CHEP is designed to be easy to install and run with minimal dependencies.

### Prerequisites

- Python 3.8 or higher
- pip (Python package manager)

### Installation

1. **Clone or download the repository**
   ```bash
   git clone <repository-url>
   cd chep
   ``` 
   python -m venv Chep_AI
   source Chep_AI/bin/activate

2. **Install dependencies**
   ```bash
   pip install requests beautifulsoup4 lxml colorama
   ```

3. **Run CHEP**
   ```bash
   python run_chep.py
   ```

That's it! CHEP is ready to use.

## Features

✓ Security Header Analysis  
✓ Vulnerability Scanning (XSS, SQLi, SSRF, CSRF, SSTI, etc.)  
✓ Static Code Analysis (Python, JavaScript, PHP)  
✓ **Wayback Machine Integration** - Discover historical endpoints  
✓ **Advanced Endpoint Discovery** - Regex-based crawling  
✓ **AI-Enhanced Analysis** - Optional local ML models  
✓ **POC Script Generation** - Python, Java, and Bash exploits  
✓ **Self-Updating Patterns** - Fetch latest vulnerability patterns online  

## Basic Usage

### Scan a website with all features
```bash
python chep.py scan https://example.com -a -w -e --ai --generate-poc
```

### Use Wayback Machine for endpoint discovery
```bash
python chep.py scan https://example.com -w -e
```

### Generate POC scripts
```bash
python chep.py scan https://example.com -v --generate-poc
```

### Update vulnerability patterns
```bash
python chep.py update
```

### Analyze source code
```bash
python chep.py analyze ./src
```

### View previous scans
```bash
python chep.py list
python chep.py show <SCAN_ID> --generate-poc
```

## Available Commands

- `scan` - Scan URLs for vulnerabilities
- `analyze` - Analyze source code
- `list` - List all previous scans
- `show` - Display detailed scan results
- `update` - Update vulnerability patterns

## Command Options

### Scan Options
- `-a, --all` - Perform all security checks
- `-H, --headers` - Analyze security headers only
- `-v, --vulnerabilities` - Scan for vulnerabilities
- `-r, --recon` - Perform reconnaissance
- `-w, --wayback` - Use Wayback Machine
- `-e, --endpoints` - Advanced endpoint discovery
- `--ai` - Enable AI-enhanced analysis
- `--generate-poc` - Generate POC scripts
- `-d, --depth N` - Set crawl depth
- `-o, --output FILE` - Save report

### Analyze Options
- `-f, --file` - Analyze single file
- `-o, --output` - Save report

## Legal Notice

⚠️ **IMPORTANT**: This tool is for AUTHORIZED security testing ONLY.  
You MUST have explicit written permission before testing any target.  
Unauthorized access to computer systems is illegal.

## Troubleshooting

### Missing dependencies
If you get import errors, ensure all packages are installed:
```bash
pip install requests beautifulsoup4 lxml colorama
```

### Database errors
The SQLite database is created automatically. If you encounter issues, delete `chep.db` and rerun.

### Network timeouts
For Wayback Machine or pattern updates, ensure you have internet connectivity.

## Advanced Features

### AI-Enhanced Analysis
The `--ai` flag enables optional AI-powered vulnerability detection using local models (no API key required). This provides additional confidence scoring for findings.

### POC Script Generation
Use `--generate-poc` to automatically generate proof-of-concept exploit scripts in Python, Java, and Bash for discovered vulnerabilities. Scripts are saved to the `pocs/` directory.

### Self-Updating Patterns
Run `python chep.py update` to fetch the latest vulnerability detection patterns from online sources, keeping CHEP up-to-date with emerging threats.

## Support

For issues or questions, please check the documentation in `replit.md` or review the source code comments.
