/**
 * Database Schema Setup
 * Run once to initialize all tables
 * 
 * npm run migrate
 */

const { Pool } = require('pg');
require('dotenv').config();

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
});

async function migrate() {
  try {
    console.log('🔧 Starting database setup...\n');

    // 1. Phishing URLs Table
    console.log('📋 Creating phishing_urls table...');
    await pool.query(`
      CREATE TABLE IF NOT EXISTS phishing_urls (
        id SERIAL PRIMARY KEY,
        url VARCHAR(2048) UNIQUE NOT NULL,
        domain VARCHAR(255) INDEXED,
        type VARCHAR(50), -- 'phishing', 'malware', 'scam', 'unwanted'
        source VARCHAR(100), -- 'openphish', 'phishtank', 'google-safe-browsing', 'user_report'
        risk_level INT DEFAULT 80,
        first_seen TIMESTAMP DEFAULT NOW(),
        last_seen TIMESTAMP DEFAULT NOW(),
        times_reported INT DEFAULT 1,
        active BOOLEAN DEFAULT true,
        description TEXT
      );
      
      CREATE INDEX IF NOT EXISTS idx_phishing_domain ON phishing_urls(domain);
      CREATE INDEX IF NOT EXISTS idx_phishing_active ON phishing_urls(active);
      CREATE INDEX IF NOT EXISTS idx_phishing_last_seen ON phishing_urls(last_seen DESC);
    `);

    // 2. SMS Patterns Table
    console.log('📋 Creating sms_patterns table...');
    await pool.query(`
      CREATE TABLE IF NOT EXISTS sms_patterns (
        id SERIAL PRIMARY KEY,
        name VARCHAR(255) NOT NULL,
        pattern VARCHAR(1000),
        keywords TEXT[],
        severity VARCHAR(50), -- 'critical', 'high', 'medium'
        weight INT DEFAULT 20,
        examples TEXT[],
        advice TEXT,
        source VARCHAR(100), -- 'system', 'cert', 'crowdsourced'
        active BOOLEAN DEFAULT true,
        created_at TIMESTAMP DEFAULT NOW()
      );
    `);

    // 3. Email Patterns Table
    console.log('📋 Creating email_patterns table...');
    await pool.query(`
      CREATE TABLE IF NOT EXISTS email_patterns (
        id SERIAL PRIMARY KEY,
        name VARCHAR(255) NOT NULL,
        pattern VARCHAR(1000),
        keywords TEXT[],
        target_brands TEXT[], -- 'PayPal', 'Amazon', etc
        severity VARCHAR(50),
        weight INT DEFAULT 20,
        examples TEXT[],
        advice TEXT,
        source VARCHAR(100),
        active BOOLEAN DEFAULT true,
        created_at TIMESTAMP DEFAULT NOW()
      );
    `);

    // 4. Analysis Logs Table
    console.log('📋 Creating analysis_logs table...');
    await pool.query(`
      CREATE TABLE IF NOT EXISTS analysis_logs (
        id SERIAL PRIMARY KEY,
        type VARCHAR(50), -- 'sms', 'email', 'url'
        input_text TEXT,
        result JSONB,
        risk_score INT,
        is_phishing BOOLEAN,
        created_at TIMESTAMP DEFAULT NOW(),
        INDEX idx_type (type),
        INDEX idx_risk_score (risk_score),
        INDEX idx_created_at (created_at DESC)
      );
    `);

    // 5. User Reports Table
    console.log('📋 Creating user_reports table...');
    await pool.query(`
      CREATE TABLE IF NOT EXISTS user_reports (
        id SERIAL PRIMARY KEY,
        text TEXT,
        type VARCHAR(50), -- 'sms', 'email', 'url'
        user_assessment VARCHAR(50), -- 'phishing', 'scam', 'clean'
        our_assessment VARCHAR(50),
        match BOOLEAN,
        source VARCHAR(100), -- 'web_app', 'mobile', 'extension'
        user_ip INET,
        created_at TIMESTAMP DEFAULT NOW(),
        INDEX idx_user_assessment (user_assessment),
        INDEX idx_created_at (created_at DESC)
      );
    `);

    // 6. CERT Alerts Table
    console.log('📋 Creating cert_alerts table...');
    await pool.query(`
      CREATE TABLE IF NOT EXISTS cert_alerts (
        id SERIAL PRIMARY KEY,
        alert_id VARCHAR(255) UNIQUE,
        title VARCHAR(500),
        description TEXT,
        severity VARCHAR(50), -- 'critical', 'high', 'medium'
        affected_systems TEXT[],
        indicators JSONB,
        source VARCHAR(100), -- 'CERT-IT', 'CISA', etc
        published_date TIMESTAMP,
        updated_date TIMESTAMP,
        reference_url VARCHAR(2048),
        created_at TIMESTAMP DEFAULT NOW(),
        INDEX idx_severity (severity),
        INDEX idx_published_date (published_date DESC)
      );
    `);

    // 7. Statistics Table
    console.log('📋 Creating statistics table...');
    await pool.query(`
      CREATE TABLE IF NOT EXISTS statistics (
        id SERIAL PRIMARY KEY,
        date DATE DEFAULT CURRENT_DATE UNIQUE,
        sms_analyzed INT DEFAULT 0,
        email_analyzed INT DEFAULT 0,
        urls_checked INT DEFAULT 0,
        phishing_detected INT DEFAULT 0,
        avg_risk_score DECIMAL(5,2) DEFAULT 0,
        total_reports INT DEFAULT 0,
        created_at TIMESTAMP DEFAULT NOW()
      );
    `);

    console.log('\n✅ Database setup complete!\n');
    console.log('Tables created:');
    console.log('  ✓ phishing_urls');
    console.log('  ✓ sms_patterns');
    console.log('  ✓ email_patterns');
    console.log('  ✓ analysis_logs');
    console.log('  ✓ user_reports');
    console.log('  ✓ cert_alerts');
    console.log('  ✓ statistics\n');

    await pool.end();
  } catch (error) {
    console.error('❌ Migration failed:', error.message);
    process.exit(1);
  }
}

migrate();
