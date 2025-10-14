# Snyk Demo - Vulnerable Application

This repository contains intentionally vulnerable code for testing Snyk security scanning capabilities. **DO NOT USE IN PRODUCTION**.

## 📁 Files Overview (5 files total)

### 1. `vulnerable-app.py` - Python Flask App
Contains 12+ security vulnerabilities including SQL injection, XSS, command injection, insecure deserialization, hard-coded secrets, weak crypto, and more.

### 2. `vulnerable-server.js` - Node.js Express Server  
Features 13+ security issues like SQL injection, command injection, prototype pollution, eval injection, open redirects, and various input validation flaws.

### 3. `package.json` - Vulnerable Dependencies
Intentionally outdated Node.js packages with known CVEs for dependency scanning demos.

### 4. `simple_security_tests.py` - Demo Test Suite
Simple test script that demonstrates vulnerability testing and simulates Snyk scan results.

### 5. `README.md` - This documentation

## 🚀 Quick Start

### Prerequisites
```bash
# Install Snyk CLI
npm install -g snyk
snyk auth
```

### Run Demo Tests
```bash
# Simple security test demo
python simple_security_tests.py

# Snyk scans
snyk test                    # Dependency vulnerabilities  
snyk code test             # Code analysis
snyk monitor               # Continuous monitoring
```

## 🎯 Expected Findings

**Snyk will detect:**
- 🔴 **High**: SQL Injection, Command Injection, XSS, Hard-coded secrets
- 🟡 **Medium**: Path traversal, Weak crypto, Open redirects, Prototype pollution  
- 🟢 **Low**: Missing security headers, Debug mode, Weak random generation
- 📦 **Dependencies**: 15+ vulnerable packages in package.json

## 🔧 CI/CD Integration

```yaml
# .github/workflows/security.yml
name: Snyk Security Scan
on: [push, pull_request]
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
    - uses: actions/checkout@v3
    - name: Run Snyk
      uses: snyk/actions/node@master
      env:
        SNYK_TOKEN: ${{ secrets.SNYK_TOKEN }}
```

## Disclaimer

⚠️ **WARNING**: This code contains intentional security vulnerabilities and should never be deployed to production environments. Use only for educational and testing purposes in isolated environments.

## License

MIT License - See LICENSE file for details.