const express = require('express');
const mysql = require('mysql');
const exec = require('child_process').exec;
const fs = require('fs');
const crypto = require('crypto');
const path = require('path');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Vulnerability 1: Hard-coded secrets
const DB_PASSWORD = 'root123';
const JWT_SECRET = 'my-secret-key';
const API_TOKEN = 'abc123xyz789';

// Vulnerability 2: SQL Injection
const db = mysql.createConnection({
  host: 'localhost',
  user: 'root',
  password: DB_PASSWORD,
  database: 'myapp'
});

app.get('/users/:id', (req, res) => {
  const userId = req.params.id;
  // Vulnerable: Direct string interpolation in SQL
  const query = `SELECT * FROM users WHERE id = ${userId}`;
  db.query(query, (err, results) => {
    if (err) throw err;
    res.json(results);
  });
});

// Vulnerability 3: Command Injection
app.post('/backup', (req, res) => {
  const filename = req.body.filename;
  // Vulnerable: Direct command execution
  exec(`tar -czf /backups/${filename}.tar.gz /data/`, (error, stdout, stderr) => {
    res.json({ success: true, output: stdout });
  });
});

// Vulnerability 4: Path Traversal
app.get('/files/:filename', (req, res) => {
  const filename = req.params.filename;
  // Vulnerable: No path sanitization
  const filePath = path.join('/var/www/uploads/', filename);
  fs.readFile(filePath, 'utf8', (err, data) => {
    if (err) {
      return res.status(404).json({ error: 'File not found' });
    }
    res.send(data);
  });
});

// Vulnerability 5: Cross-Site Scripting (XSS)
app.get('/search', (req, res) => {
  const query = req.query.q || '';
  // Vulnerable: Direct HTML injection
  const html = `
    <html>
      <head><title>Search Results</title></head>
      <body>
        <h1>Search Results for: ${query}</h1>
        <p>No results found for "${query}"</p>
      </body>
    </html>
  `;
  res.send(html);
});

// Vulnerability 6: Weak Random Number Generation
function generateSessionId() {
  // Vulnerable: Using Math.random() for security-sensitive operations
  return Math.random().toString(36).substring(2, 15);
}

// Vulnerability 7: Insecure Direct Object Reference
app.get('/profile/:userId', (req, res) => {
  const userId = req.params.userId;
  // Vulnerable: No authorization check
  const query = `SELECT * FROM profiles WHERE user_id = '${userId}'`;
  db.query(query, (err, results) => {
    res.json(results[0]);
  });
});

// Vulnerability 8: Information Disclosure
app.use((err, req, res, next) => {
  // Vulnerable: Exposing error details
  res.status(500).json({
    error: err.message,
    stack: err.stack,
    details: process.env
  });
});

// Vulnerability 9: Weak Cryptography
function encryptPassword(password) {
  // Vulnerable: Using MD5 for password hashing
  return crypto.createHash('md5').update(password).digest('hex');
}

// Vulnerability 10: Insecure Cookie Configuration
app.post('/login', (req, res) => {
  const { username, password } = req.body;
  // Vulnerable authentication logic
  if (username === 'admin' && password === 'admin') {
    // Vulnerable: Insecure cookie settings
    res.cookie('session', generateSessionId(), {
      httpOnly: false,
      secure: false,
      sameSite: 'none'
    });
    res.json({ success: true });
  } else {
    res.status(401).json({ error: 'Invalid credentials' });
  }
});

// Vulnerability 11: Open Redirect
app.get('/redirect', (req, res) => {
  const url = req.query.url;
  // Vulnerable: No URL validation
  res.redirect(url);
});

// Vulnerability 12: Eval Injection - FIXED
app.post('/calculate', (req, res) => {
  const expression = req.body.expression;
  try {
    // Security Fix: Input validation and sanitization
    // 1. Validate input exists and is a string
    if (!expression || typeof expression !== 'string') {
      return res.status(400).json({ error: 'Invalid expression: must be a non-empty string' });
    }

    // 2. Check expression length to prevent DoS
    if (expression.length > 100) {
      return res.status(400).json({ error: 'Expression too long (max 100 characters)' });
    }

    // 3. Whitelist allowed characters for mathematical expressions
    const allowedPattern = /^[0-9+\-*/().\s]+$/;
    if (!allowedPattern.test(expression)) {
      return res.status(400).json({ error: 'Invalid characters in expression. Only numbers and operators (+, -, *, /, parentheses) are allowed' });
    }

    // 4. Additional validation: prevent prototype pollution attempts
    if (expression.includes('__proto__') || expression.includes('constructor') || expression.includes('prototype')) {
      return res.status(400).json({ error: 'Invalid expression: restricted keywords detected' });
    }

    // 5. Use Function constructor instead of eval (safer but still sandboxed)
    const safeEval = new Function('return (' + expression + ')')();

    // 6. Validate result is a number
    if (typeof safeEval !== 'number' || !isFinite(safeEval)) {
      return res.status(400).json({ error: 'Expression must evaluate to a valid number' });
    }

    res.json({ result: safeEval });
  } catch (error) {
    res.status(400).json({ error: 'Invalid mathematical expression' });
  }
});

// Vulnerability 13: Prototype Pollution
app.post('/settings', (req, res) => {
  const settings = req.body;
  const config = {};
  
  // Vulnerable: No prototype pollution protection
  function merge(target, source) {
    for (let key in source) {
      if (typeof source[key] === 'object' && source[key] !== null) {
        if (!target[key]) target[key] = {};
        merge(target[key], source[key]);
      } else {
        target[key] = source[key];
      }
    }
    return target;
  }
  
  merge(config, settings);
  res.json({ success: true, config: config });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server running on port ${PORT}`);
});