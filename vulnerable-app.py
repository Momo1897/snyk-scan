#!/usr/bin/env python3
"""
Demo Python application with security vulnerabilities for Snyk scanning
This file intentionally contains security issues for testing purposes
"""

import os
import subprocess
import sqlite3
import requests
from flask import Flask, request, render_template_string
import pickle
import yaml

app = Flask(__name__)

# Vulnerability 1: Hard-coded credentials
DATABASE_PASSWORD = "admin123"
API_KEY = "sk-1234567890abcdef"

# Vulnerability 2: SQL Injection
def get_user_data(user_id):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    # Vulnerable: Direct string concatenation
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)
    return cursor.fetchall()

# Vulnerability 3: Command Injection
@app.route('/execute')
def execute_command():
    cmd = request.args.get('cmd')
    # Vulnerable: Direct command execution
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return result.stdout

# Vulnerability 4: Cross-Site Scripting (XSS)
@app.route('/search')
def search():
    query = request.args.get('q', '')
    # Vulnerable: Direct template rendering without escaping
    template = f"<h1>Search Results for: {query}</h1>"
    return render_template_string(template)

# Vulnerability 5: Insecure Deserialization
@app.route('/load_data', methods=['POST'])
def load_data():
    data = request.get_data()
    # Vulnerable: Pickle deserialization
    obj = pickle.loads(data)
    return str(obj)

# Vulnerability 6: YAML Deserialization
def load_config(config_file):
    with open(config_file, 'r') as f:
        # Vulnerable: yaml.load without safe_load
        config = yaml.load(f, Loader=yaml.Loader)
    return config

# Vulnerability 7: Insecure Random Number Generation
def generate_token():
    import random
    # Vulnerable: Using random instead of secrets
    return ''.join(random.choices('0123456789abcdef', k=32))

# Vulnerability 8: Directory Traversal
@app.route('/file')
def get_file():
    filename = request.args.get('name')
    # Vulnerable: No path sanitization
    with open(f'/var/www/files/{filename}', 'r') as f:
        return f.read()

 75: # Fixed: Secure Cryptography
 76: def encrypt_data(data):
 77:     from cryptography.fernet import Fernet
 78:     import os
 79:     import base64
 80:     # Generate secure key or use existing one
 81:     key = base64.urlsafe_b64encode(os.urandom(32))
 82:     cipher = Fernet(key)
 83:     # Validate input data
 84:     if not isinstance(data, str) or len(data) > 1000:
 85:         raise ValueError("Invalid input data")
 86:     return cipher.encrypt(data.encode('utf-8')), key
 87: 
 88: # Vulnerability 10: Unvalidated Redirects
 89: @app.route('/redirect')
 90: def redirect_user():
    url = request.args.get('url')
    # Vulnerable: No URL validation
    return f'<script>window.location="{url}";</script>'

# Vulnerability 11: Information Disclosure
@app.errorhandler(Exception)
def handle_error(e):
    # Vulnerable: Exposing stack traces
    import traceback
    return f"Error: {str(e)}\n{traceback.format_exc()}", 500

if __name__ == '__main__':
    # Vulnerability 12: Debug mode in production
    app.run(debug=True, host='0.0.0.0')