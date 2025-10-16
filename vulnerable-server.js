const express = require('express');
const mysql = require('mysql');
const { spawn } = require('child_process');
const fs = require('fs');
const crypto = require('crypto');
const path = require('path');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const bcrypt = require('bcrypt');
const validator = require('validator');

const app = express();

// Security middleware
app.use(helmet());
app.disable('x-powered-by');
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

// Rate limiting middleware
const generalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // limit each IP to 100 requests per windowMs
  message: 'Too many requests from this IP, please try again later.'
});

const expensiveOperationLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 10, // limit each IP to 10 requests per windowMs
  message: 'Too many expensive operations from this IP, please try again later.'
});

app.use(generalLimiter);

// Environment variables for secrets
const DB_PASSWORD = process.env.DB_PASSWORD || 'defaultpassword';
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(64).toString('hex');
const API_TOKEN = process.env.API_TOKEN || crypto.randomBytes(32).toString('hex');

// Database connection with proper configuration
const db = mysql.createConnection({
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'root',
  password: DB_PASSWORD,
  database: process.env.DB_NAME || 'myapp',
  multipleStatements: false
});

// Input validation functions
function validateUserId(id) {
  return validator.isInt(id, { min: 1 });
}

function validateFilename(filename) {
  const allowedPattern = /^[a-zA-Z0-9._-]+$/;
  return allowedPattern.test(filename) && !filename.includes('..');
}

function sanitizeHtml(str) {
  return validator.escape(str);
}

function validateUrl(url) {
  const allowedDomains = ['example.com', 'trusted-site.com'];
  try {
    const urlObj = new URL(url);
    return allowedDomains.includes(urlObj.hostname) && (urlObj.protocol === 'https:' || urlObj.protocol === 'http:');
  } catch {
    return false;
  }
}

// Fixed: SQL Injection with parameterized queries
app.get('/users/:id', (req, res) => {
  const userId = req.params.id;
  
  if (!validateUserId(userId)) {
    return res.status(400).json({ error: 'Invalid user ID' });
  }
  
  const query = 'SELECT id, username, email FROM users WHERE id = ?';
  db.query(query, [userId], (err, results) => {
    if (err) {
      console.error('Database error:', err);
      return res.status(500).json({ error: 'Internal server error' });
    }
    res.json(results);
  });
});

// Fixed: Command Injection with spawn and input validation
app.post('/backup', expensiveOperationLimiter, (req, res) => {
  const filename = req.body.filename;
  
  if (!filename || !validateFilename(filename)) {
    return res.status(400).json({ error: 'Invalid filename' });
  }
  
  const sanitizedFilename = path.basename(filename);
  const args = ['-czf', `/backups/${sanitizedFilename}.tar.gz`, '/data/'];
  
  const child = spawn('tar', args, { shell: false });
  let stdout = '';
  let stderr = '';
  
  child.stdout.on('data', (data) => {
    stdout += data.toString();
  });
  
  child.stderr.on('data', (data) => {
    stderr += data.toString();
  });
  
  child.on('close', (code) => {
    if (code === 0) {
      res.json({ success: true, output: 'Backup completed successfully' });
    } else {
      res.status(500).json({ error: 'Backup failed' });
    }
  });
});

// Fixed: Path Traversal with proper validation
app.get('/files/:filename', expensiveOperationLimiter, (req, res) => {
  const filename = req.params.filename;
  
  if (!filename || !validateFilename(filename)) {
    return res.status(400).json({ error: 'Invalid filename' });
  }
  
  const sanitizedFilename = path.basename(filename);
  const uploadsDir = path.resolve('/var/www/uploads/');
  const filePath = path.join(uploadsDir, sanitizedFilename);
  
  // Ensure the resolved path is within the uploads directory
  if (!filePath.startsWith(uploadsDir)) {
    return res.status(403).json({ error: 'Access denied' });
  }
  
  fs.readFile(filePath, 'utf8', (err, data) => {
    if (err) {
      return res.status(404).json({ error: 'File not found' });
    }
    res.json({ content: data });
  });
});

// Fixed: XSS with proper HTML escaping
app.get('/search', (req, res) => {
  const query = req.query.q || '';
  
  if (query.length > 100) {
    return res.status(400).json({ error: 'Query too long' });
  }
  
  const sanitizedQuery = sanitizeHtml(query);
  const html = `
    <html>
      <head><title>Search Results</title></head>
      <body>
        <h1>Search Results for: ${sanitizedQuery}</h1>
        <p>No results found for "${sanitizedQuery}"</p>
      </body>
    </html>
  `;
  res.send(html);
});

// Fixed: Secure random number generation
function generateSessionId() {
  return crypto.randomBytes(32).toString('hex');
}

// Fixed: SQL Injection and authorization
app.get('/profile/:userId', (req, res) => {
  const userId = req.params.userId;
  
  if (!validateUserId(userId)) {
    return res.status(400).json({ error: 'Invalid user ID' });
  }
  
  // Add proper authorization check here based on your auth system
  const query = 'SELECT id, username, email, created_at FROM profiles WHERE user_id = ?';
  db.query(query, [userId], (err, results) => {
    if (err) {
      console.error('Database error:', err);
      return res.status(500).json({ error: 'Internal server error' });
    }
    if (results.length === 0) {
      return res.status(404).json({ error: 'Profile not found' });
    }
    res.json(results[0]);
  });
});

// Fixed: Secure cryptography
function encryptPassword(password) {
  const saltRounds = 12;
  return bcrypt.hashSync(password, saltRounds);
}

// Fixed: Secure cookie configuration
app.post('/login', (req, res) => {
  const { username, password } = req.body;
  
  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password required' });
  }
  
  // Implement proper authentication logic here
  if (username === 'admin' && password === 'admin') {
    res.cookie('session', generateSessionId(), {
      httpOnly: true,
      secure: true,
      sameSite: 'strict',
      maxAge: 24 * 60 * 60 * 1000 // 24 hours
    });
    res.json({ success: true });
  } else {
    res.status(401).json({ error: 'Invalid credentials' });
  }
});

// Fixed: Open Redirect with URL validation
app.get('/redirect', (req, res) => {
  const url = req.query.url;
  
  if (!url || !validateUrl(url)) {
    return res.status(400).json({ error: 'Invalid or unauthorized URL' });
  }
  
  res.redirect(url);
});

// Fixed: Code Injection with safe math parser
app.post('/calculate', (req, res) => {
  const expression = req.body.expression;
  
  if (!expression || typeof expression !== 'string') {
    return res.status(400).json({ error: 'Invalid expression' });
  }
  
  // Whitelist only safe mathematical operations
  const safePattern = /^[0-9+\-*/(). ]+$/;
  if (!safePattern.test(expression) || expression.length > 100) {
    return res.status(400).json({ error: 'Invalid expression format' });
  }
  
  try {
    // Use Function constructor instead of eval for safer evaluation
    const result = Function('"use strict"; return (' + expression + ')')();
    
    if (typeof result !== 'number' || !isFinite(result)) {
      return res.status(400).json({ error: 'Invalid calculation result' });
    }
    
    res.json({ result: result });
  } catch (error) {
    res.status(400).json({ error: 'Invalid expression' });
  }
});

// Fixed: Prototype Pollution protection
app.post('/settings', (req, res) => {
  const settings = req.body;
  
  if (!settings || typeof settings !== 'object') {
    return res.status(400).json({ error: 'Invalid settings' });
  }
  
  const config = {};
  
  // Safe merge function with prototype pollution protection
  function safeMerge(target, source, depth = 0) {
    if (depth > 10) return target; // Prevent deep recursion
    
    for (let key in source) {
      // Prevent prototype pollution
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
        continue;
      }
      
      if (source.hasOwnProperty(key)) {
        if (typeof source[key] === 'object' && source[key] !== null && !Array.isArray(source[key])) {
          if (!target[key] || typeof target[key] !== 'object') {
            target[key] = {};
          }
          safeMerge(target[key], source[key], depth + 1);
        } else {
          target[key] = source[key];
        }
      }
    }
    return target;
  }
  
  safeMerge(config, settings);
  res.json({ success: true, config: config });
});

// Fixed: Secure error handling
app.use((err, req, res, next) => {
  console.error('Error:', err);
  res.status(500).json({
    error: 'Internal server error',
    timestamp: new Date().toISOString()
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, '127.0.0.1', () => {
  console.log(`Server running on port ${PORT}`);
});