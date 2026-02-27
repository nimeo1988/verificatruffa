/**
 * VerificaTruffa - Backend Server
 * Professional Anti-Phishing API with Real Data
 * 
 * Stack: Express.js + PostgreSQL + Redis
 * Deploy: Railway.app (free)
 */

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const dotenv = require('dotenv');
const rateLimit = require('express-rate-limit');
const pino = require('pino');
const pinoHttp = require('pino-http');

// Load environment variables
dotenv.config();

// Initialize app
const app = express();
const logger = pino();
const httpLogger = pinoHttp({ logger });

// ════════════════════════════════════════
// MIDDLEWARE
// ════════════════════════════════════════

app.use(helmet());
app.use(cors({
  origin: process.env.CORS_ORIGIN || '*',
  credentials: true
}));
app.use(express.json({ limit: '10kb' }));
app.use(httpLogger);

// Global rate limiter
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minuti
  max: 100, // 100 requests per IP
  message: 'Troppi tentativi, riprova più tardi',
  standardHeaders: true,
  legacyHeaders: false,
  skip: (req) => req.path === '/health'
});

app.use('/api/', limiter);

// Analysis-specific rate limiter (stricter)
const analyzeLimit = rateLimit({
  windowMs: 60 * 1000, // 1 minuto
  max: 20, // 20 analisi per minuto
  message: 'Limite di analisi raggiunto'
});

// ════════════════════════════════════════
// DATABASE & CACHE
// ════════════════════════════════════════

const { Pool } = require('pg');
const redis = require('redis');

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
});

const redisClient = redis.createClient({
  url: process.env.REDIS_URL || 'redis://localhost:6379'
});

redisClient.on('error', (err) => logger.error('Redis Error:', err));
redisClient.connect().catch(err => logger.warn('Redis not available:', err.message));

// ════════════════════════════════════════
// SERVICES
// ════════════════════════════════════════

const PhishingAnalyzer = require('./services/PhishingAnalyzer');
const ExternalAPIs = require('./services/ExternalAPIs');

const phishingAnalyzer = new PhishingAnalyzer(pool, redisClient);
const externalAPIs = new ExternalAPIs(redisClient);

// ════════════════════════════════════════
// ROUTES
// ════════════════════════════════════════

// Health check
app.get('/health', (req, res) => {
  res.json({
    status: 'ok',
    timestamp: new Date().toISOString(),
    uptime: process.uptime()
  });
});

// Analizza SMS
app.post('/api/analyze/sms', analyzeLimit, async (req, res) => {
  try {
    const { text } = req.body;

    if (!text || text.trim().length === 0) {
      return res.status(400).json({
        error: 'SMS text required'
      });
    }

    const result = await phishingAnalyzer.analyzeSMS(text);

    // Log per statistiche
    await pool.query(
      'INSERT INTO analysis_logs (type, input_text, result, risk_score, is_phishing) VALUES ($1, $2, $3, $4, $5)',
      ['sms', text.substring(0, 500), JSON.stringify(result), result.riskScore, result.isPhishing]
    ).catch(err => logger.warn('DB log error:', err));

    res.json(result);
  } catch (error) {
    logger.error('SMS Analysis Error:', error);
    res.status(500).json({
      error: 'Analysis failed',
      message: error.message
    });
  }
});

// Analizza Email
app.post('/api/analyze/email', analyzeLimit, async (req, res) => {
  try {
    const { subject, body, from } = req.body;

    if (!subject && !body) {
      return res.status(400).json({
        error: 'Email subject or body required'
      });
    }

    const result = await phishingAnalyzer.analyzeEmail({ subject, body, from });

    await pool.query(
      'INSERT INTO analysis_logs (type, input_text, result, risk_score, is_phishing) VALUES ($1, $2, $3, $4, $5)',
      ['email', subject?.substring(0, 200) || 'unknown', JSON.stringify(result), result.riskScore, result.isPhishing]
    ).catch(err => logger.warn('DB log error:', err));

    res.json(result);
  } catch (error) {
    logger.error('Email Analysis Error:', error);
    res.status(500).json({
      error: 'Analysis failed',
      message: error.message
    });
  }
});

// Controlla URL
app.post('/api/analyze/url', analyzeLimit, async (req, res) => {
  try {
    const { url } = req.body;

    if (!url) {
      return res.status(400).json({
        error: 'URL required'
      });
    }

    const result = await phishingAnalyzer.checkURL(url);

    res.json(result);
  } catch (error) {
    logger.error('URL Check Error:', error);
    res.status(500).json({
      error: 'URL check failed',
      message: error.message
    });
  }
});

// Report user phishing
app.post('/api/report', analyzeLimit, async (req, res) => {
  try {
    const { text, type, assessment, source } = req.body;

    if (!text || !type || !assessment) {
      return res.status(400).json({
        error: 'Missing required fields'
      });
    }

    await pool.query(
      'INSERT INTO user_reports (text, type, user_assessment, source) VALUES ($1, $2, $3, $4)',
      [text.substring(0, 1000), type, assessment, source || 'web_app']
    );

    res.json({
      success: true,
      message: 'Grazie per il report! Aiuta a proteggere altri utenti.'
    });
  } catch (error) {
    logger.error('Report Error:', error);
    res.status(500).json({
      error: 'Report failed',
      message: error.message
    });
  }
});

// Get statistics
app.get('/api/stats', async (req, res) => {
  try {
    const stats = await pool.query(
      `SELECT 
        type, 
        COUNT(*) as total,
        ROUND(AVG(risk_score)::numeric, 2) as avg_risk,
        COUNT(CASE WHEN is_phishing THEN 1 END) as phishing_count
       FROM analysis_logs 
       WHERE created_at > NOW() - INTERVAL '24 hours'
       GROUP BY type`
    );

    res.json({
      data: stats.rows,
      period: '24h'
    });
  } catch (error) {
    logger.error('Stats Error:', error);
    res.status(500).json({
      error: 'Statistics failed'
    });
  }
});

// Get recent threats
app.get('/api/threats', async (req, res) => {
  try {
    const threats = await pool.query(
      `SELECT url, type, source, times_reported, risk_level 
       FROM phishing_urls 
       WHERE active = true 
       ORDER BY last_seen DESC 
       LIMIT 50`
    );

    res.json({
      data: threats.rows,
      count: threats.rowCount
    });
  } catch (error) {
    logger.error('Threats Error:', error);
    res.status(500).json({
      error: 'Threats fetch failed'
    });
  }
});

// ════════════════════════════════════════
// STARTUP
// ════════════════════════════════════════

const PORT = process.env.PORT || 3000;

async function startServer() {
  try {
    // Test database connection
    await pool.query('SELECT NOW()');
    logger.info('✅ Database connected');

    // Start server
    app.listen(PORT, () => {
      logger.info(`
╔═══════════════════════════════════════╗
║  🛡️  VERIFICATRUFFA BACKEND           ║
║      Professional Anti-Phishing API   ║
╚═══════════════════════════════════════╝

📡 Server running on port ${PORT}
✅ Database: Connected
✅ Redis: ${redisClient.isOpen ? 'Connected' : 'Disabled (will use fallback)'}

🔗 API Endpoints:
   POST /api/analyze/sms
   POST /api/analyze/email
   POST /api/analyze/url
   POST /api/report
   GET  /api/stats
   GET  /api/threats
   GET  /health
      `);
    });

    // Handle graceful shutdown
    process.on('SIGTERM', async () => {
      logger.info('SIGTERM received, shutting down gracefully');
      await pool.end();
      process.exit(0);
    });

  } catch (error) {
    logger.error('Failed to start server:', error);
    process.exit(1);
  }
}

startServer();

module.exports = app;
