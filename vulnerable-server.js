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

129: // Fixed: Safe mathematical expression evaluation
130: app.post('/calculate', (req, res) => {
131:   const expression = req.body.expression;
132:   
133:   // Input validation
134:   if (!expression || typeof expression !== 'string') {
135:     return res.status(400).json({ error: 'Invalid expression format' });
136:   }
137:   
138:   // Whitelist allowed characters (numbers, operators, parentheses, decimal points, spaces)
139:   const allowedPattern = /^[0-9+\-*/().\s]+$/;
140:   if (!allowedPattern.test(expression)) {
141:     return res.status(400).json({ error: 'Expression contains invalid characters' });
142:   }
143:   
144:   // Additional validation to prevent function calls or property access
145:   if (expression.includes('__') || expression.includes('constructor') || expression.includes('prototype')) {
146:     return res.status(400).json({ error: 'Invalid expression' });
147:   }
148:   
149:   try {
150:     // Use Function constructor with restricted scope instead of eval
151:     const safeEval = new Function('return (' + expression + ')');
152:     const result = safeEval();
153:     
154:     // Validate result is a number
155:     if (typeof result !== 'number' || !isFinite(result)) {
156:       return res.status(400).json({ error: 'Invalid calculation result' });
157:     }
158:     
159:     res.json({ result: result });
160:   } catch (error) {
161:     res.status(400).json({ error: 'Invalid expression' });
162:   }
163: });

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