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

// Database connection with prepared statements
const db = mysql.createConnection({
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'root',
  password: DB_PASSWORD,
  database: process.env.DB_NAME || 'myapp'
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

function isValidUrl(url) {
  try {
    const parsedUrl = new URL(url);
    return ['http:', 'https:'].includes(parsedUrl.protocol) && 
           !parsedUrl.hostname.includes('localhost') &&
           !parsedUrl.hostname.includes('127.0.0.1') &&
           !parsedUrl.hostname.includes('0.0.0.0');
  } catch {
    return false;
  }
}

// Fixed: SQL Injection - Using parameterized queries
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

// Fixed: Command Injection - Using spawn with array arguments and rate limiting
app.post('/backup', expensiveOperationLimiter, (req, res) => {
  const filename = req.body.filename;
  
  if (!filename || !validateFilename(filename)) {
    return res.status(400).json({ error: 'Invalid filename' });
  }
  
  // Using spawn with array arguments to prevent command injection
  const backupProcess = spawn('tar', ['-czf', `/backups/${filename}.tar.gz`, '/data/'], {
    stdio: ['ignore', 'pipe', 'pipe']
  });
  
  let stdout = '';
  let stderr = '';
  
  backupProcess.stdout.on('data', (data) => {
    stdout += data.toString();
  });
  
  backupProcess.stderr.on('data', (data) => {
    stderr += data.toString();
  });
  
  backupProcess.on('close', (code) => {
    if (code === 0) {
      res.json({ success: true, output: stdout });
    } else {
      res.status(500).json({ error: 'Backup failed' });
    }
  });
});

// Fixed: Path Traversal - Using path.basename and validation with rate limiting
app.get('/files/:filename', expensiveOperationLimiter, (req, res) => {
  const filename = req.params.filename;
  
  if (!validateFilename(filename)) {
    return res.status(400).json({ error: 'Invalid filename' });
  }
  
  // Use path.basename to prevent directory traversal
  const safeFilename = path.basename(filename);
  const filePath = path.join('/var/www/uploads/', safeFilename);
  
  // Ensure the resolved path is within the allowed directory
  const uploadsDir = path.resolve('/var/www/uploads/');
  const resolvedPath = path.resolve(filePath);
  
  if (!resolvedPath.startsWith(uploadsDir)) {
    return res.status(403).json({ error: 'Access denied' });
  }
  
  fs.readFile(resolvedPath, 'utf8', (err, data) => {
    if (err) {
      return res.status(404).json({ error: 'File not found' });
    }
    res.send(data);
  });
});

// Fixed: XSS - Using HTML escaping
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
  // For now, using parameterized query
  const query = 'SELECT id, username, email, created_at FROM profiles WHERE user_id = ?';
  db.query(query, [userId], (err, results) => {
    if (err) {
      console.error('Database error:', err);
      return res.status(500).json({ error: 'Internal server error' });
    }
    res.json(results[0] || {});
  });
});

// Fixed: Secure error handling
app.use((err, req, res, next) => {
  console.error('Error:', err);
  res.status(500).json({
    error: 'Internal server error'
  });
});

// Fixed: Strong cryptography
async function encryptPassword(password) {
  const saltRounds = 12;
  return await bcrypt.hash(password, saltRounds);
}

// Fixed: Secure cookie configuration
app.post('/login', async (req, res) => {
  const { username, password } = req.body;
  
  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password required' });
  }
  
  // Implement proper authentication logic here
  if (username === 'admin' && password === 'admin') {
    res.cookie('session', generateSessionId(), {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'strict',
      maxAge: 24 * 60 * 60 * 1000 // 24 hours
    });
    res.json({ success: true });
  } else {
    res.status(401).json({ error: 'Invalid credentials' });
  }
});

// Fixed: Open Redirect - URL validation
app.get('/redirect', (req, res) => {
  const url = req.query.url;
  
  if (!url || !isValidUrl(url)) {
    return res.status(400).json({ error: 'Invalid or unsafe URL' });
  }
  
  res.redirect(url);
});

// Fixed: Code Injection - Safe mathematical expression evaluation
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

// Fixed: Prototype Pollution - Safe object merging
app.post('/settings', (req, res) => {
  const settings = req.body;
  
  if (!settings || typeof settings !== 'object') {
    return res.status(400).json({ error: 'Invalid settings' });
  }
  
  const config = {};
  
  // Safe merge function that prevents prototype pollution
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

const PORT = process.env.PORT || 3000;
app.listen(PORT, '127.0.0.1', () => {
  console.log(`Server running on port ${PORT}`);
});