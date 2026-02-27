/**
 * Phishing Analyzer Service
 * Usa REAL DATA da OpenPhish, PhishTank, Google Safe Browsing
 */

const axios = require('axios');

class PhishingAnalyzer {
  constructor(pool, redisClient) {
    this.pool = pool;
    this.redis = redisClient;
    this.googleSafeBrowsingKey = process.env.GOOGLE_SAFE_BROWSING_KEY;
  }

  async analyzeSMS(text) {
    const results = {
      isPhishing: false,
      riskScore: 0,
      indicators: [],
      patterns: [],
      confidence: 0,
      recommendation: ''
    };

    if (!text || text.trim().length === 0) {
      return results;
    }

    try {
      // 1. Pattern matching (locale)
      const patternScore = this.detectPatterns(text, 'sms');
      results.riskScore += patternScore.score;
      results.patterns.push(...patternScore.patterns);

      // 2. URL check (contro database reale)
      const urlScore = await this.checkURLsInText(text);
      results.riskScore += urlScore.score;
      results.indicators.push(...urlScore.indicators);

      // 3. Brand impersonation
      const brandScore = this.checkBrandImpersonation(text);
      results.riskScore += brandScore;

      // 4. Context analysis
      const contextScore = this.analyzeContext(text);
      results.riskScore += contextScore;

      // Normalize
      results.riskScore = Math.min(results.riskScore, 100);
      results.confidence = Math.min(50 + results.patterns.length * 5 + results.indicators.length * 8, 95);
      results.isPhishing = results.riskScore >= 50;

      // Generate recommendation
      results.recommendation = this.getRecommendation(results.riskScore);

      // Log to database for future ML training
      await this.logAnalysis('sms', text, results);

      return results;
    } catch (error) {
      console.error('SMS Analysis Error:', error);
      return results;
    }
  }

  async analyzeEmail(emailData) {
    const results = {
      isPhishing: false,
      riskScore: 0,
      indicators: [],
      patterns: [],
      confidence: 0,
      senderAnalysis: {},
      recommendation: ''
    };

    const { subject = '', body = '', from = '' } = emailData;
    const fullText = `${subject} ${body}`;

    try {
      // 1. Sender analysis
      results.senderAnalysis = this.analyzeSender(from);
      if (results.senderAnalysis.suspicious) {
        results.riskScore += 30;
      }

      // 2. Pattern matching
      const patternScore = this.detectPatterns(fullText, 'email');
      results.riskScore += patternScore.score;
      results.patterns.push(...patternScore.patterns);

      // 3. URL check
      const urlScore = await this.checkURLsInText(body);
      results.riskScore += urlScore.score;
      results.indicators.push(...urlScore.indicators);

      // 4. Header analysis (spoofing check)
      const headerScore = this.checkEmailHeaders(subject, from);
      results.riskScore += headerScore;

      // Normalize
      results.riskScore = Math.min(results.riskScore, 100);
      results.confidence = Math.min(50 + results.patterns.length * 6 + results.indicators.length * 8, 95);
      results.isPhishing = results.riskScore >= 50;

      results.recommendation = this.getRecommendation(results.riskScore);

      await this.logAnalysis('email', `${subject}|${body}`, results);

      return results;
    } catch (error) {
      console.error('Email Analysis Error:', error);
      return results;
    }
  }

  async checkURL(url) {
    try {
      // 1. Check local phishing database (cache)
      const cachedResult = await this.redis?.get(`phishing-url:${url}`);
      if (cachedResult) {
        return JSON.parse(cachedResult);
      }

      // 2. Check database
      const dbResult = await this.pool.query(
        'SELECT * FROM phishing_urls WHERE url = $1 AND active = true LIMIT 1',
        [url]
      );

      if (dbResult.rowCount > 0) {
        return {
          url,
          isMalicious: true,
          source: dbResult.rows[0].source,
          risk: 95,
          confidence: 98,
          advice: 'URL è NOTO come phishing'
        };
      }

      // 3. Google Safe Browsing API
      if (this.googleSafeBrowsingKey) {
        try {
          const safetyResult = await this.checkGoogleSafeBrowsing(url);
          if (safetyResult.isMalicious) {
            return safetyResult;
          }
        } catch (error) {
          console.warn('Google Safe Browsing error:', error.message);
        }
      }

      // 4. Pattern analysis
      const patternRisk = this.analyzeURLPattern(url);
      if (patternRisk > 50) {
        return {
          url,
          isMalicious: true,
          source: 'pattern',
          risk: patternRisk,
          confidence: 70,
          advice: 'URL ha pattern sospetto'
        };
      }

      return {
        url,
        isMalicious: false,
        risk: 0,
        confidence: 85,
        advice: 'URL sembra sicuro'
      };

    } catch (error) {
      console.error('URL Check Error:', error);
      return {
        url,
        isMalicious: false,
        risk: 0,
        confidence: 0,
        error: 'Check failed'
      };
    }
  }

  async checkGoogleSafeBrowsing(url) {
    try {
      const response = await axios.post(
        `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${this.googleSafeBrowsingKey}`,
        {
          client: { clientId: 'verificatruffa', clientVersion: '1.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE'],
            platformTypes: ['WINDOWS', 'LINUX', 'OSX', 'ANDROID', 'IOS'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url }]
          }
        },
        { timeout: 5000 }
      );

      return {
        url,
        isMalicious: response.data.matches && response.data.matches.length > 0,
        source: 'google-safe-browsing',
        risk: response.data.matches ? 90 : 0,
        confidence: 95,
        threats: response.data.matches || []
      };
    } catch (error) {
      throw error;
    }
  }

  detectPatterns(text, type) {
    const patterns = type === 'sms' ? this.getSMSPatterns() : this.getEmailPatterns();
    let score = 0;
    const foundPatterns = [];

    for (const pattern of patterns) {
      if (pattern.regex.test(text)) {
        score += pattern.weight;
        foundPatterns.push({
          name: pattern.name,
          severity: pattern.severity,
          advice: pattern.advice
        });
      }
    }

    return { score: Math.min(score, 50), patterns: foundPatterns };
  }

  getSMSPatterns() {
    return [
      {
        name: 'Verify Account',
        regex: /(?:verify|confirm|update|aggiorna).*(?:account|conto|banca|paypal|amazon)/i,
        weight: 25,
        severity: 'critical',
        advice: 'Banks never ask for passwords via SMS'
      },
      {
        name: 'Shortened URL',
        regex: /(?:bit\.ly|tinyurl|goo\.gl|ow\.ly|short\.link|t\.co)/i,
        weight: 20,
        severity: 'critical',
        advice: 'Shortened URLs hide real destination'
      },
      {
        name: 'Urgency',
        regex: /(?:urgent|asap|immediately|now|today|tonight|hurry)/i,
        weight: 15,
        severity: 'high',
        advice: 'Artificial urgency is a red flag'
      },
      {
        name: 'False Prize',
        regex: /(?:won|prize|claim|reward|congratulations)/i,
        weight: 20,
        severity: 'critical',
        advice: 'You rarely win things you didn\'t enter'
      }
    ];
  }

  getEmailPatterns() {
    return [
      {
        name: 'Bank Impersonation',
        regex: /(?:intesa|unicredit|bnl|poste|banca|banking|conto)/i,
        weight: 25,
        severity: 'critical',
        advice: 'Contact bank from number on your card'
      },
      {
        name: 'PayPal Phishing',
        regex: /paypal|ebay/i,
        weight: 25,
        severity: 'critical',
        advice: 'PayPal never asks for personal data'
      },
      {
        name: 'Account Suspended',
        regex: /(?:suspended|locked|limited|disabled|compromised)/i,
        weight: 20,
        severity: 'high',
        advice: 'Log in directly to check account status'
      },
      {
        name: 'Credential Request',
        regex: /(?:password|pin|cvv|ssn|card|confirma)/i,
        weight: 25,
        severity: 'critical',
        advice: 'Legitimate companies never ask for credentials'
      }
    ];
  }

  checkBrandImpersonation(text) {
    const brands = ['paypal', 'amazon', 'apple', 'microsoft', 'intesa', 'unicredit', 'banca'];
    let score = 0;
    for (const brand of brands) {
      if (new RegExp(`\\b${brand}\\b`, 'i').test(text)) {
        score += 15;
      }
    }
    return Math.min(score, 30);
  }

  analyzeContext(text) {
    let score = 0;

    // Urgency + request
    if (/urgent/i.test(text) && /(?:click|verify|confirm)/i.test(text)) {
      score += 15;
    }

    // Multiple urgent words
    const urgentCount = (text.match(/(?:urgent|asap|now|immediately)/gi) || []).length;
    if (urgentCount > 2) {
      score += 10;
    }

    return Math.min(score, 25);
  }

  async checkURLsInText(text) {
    const urlRegex = /(https?:\/\/[^\s]+)/g;
    const urls = text.match(urlRegex) || [];
    let score = 0;
    const indicators = [];

    for (const url of urls) {
      try {
        const result = await this.checkURL(url);
        if (result.isMalicious) {
          score += 40;
          indicators.push({
            type: 'malicious_url',
            url: url.substring(0, 100),
            risk: result.risk,
            source: result.source
          });
        }
      } catch (error) {
        console.warn('URL check failed:', error.message);
      }
    }

    return { score: Math.min(score, 50), indicators };
  }

  analyzeURLPattern(url) {
    let score = 0;

    if (/bit\.ly|tinyurl|goo\.gl|ow\.ly/.test(url)) score += 20;
    if (url.startsWith('http://')) score += 15;
    if (/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(url)) score += 25;

    return Math.min(score, 50);
  }

  analyzeSender(from) {
    const analysis = {
      email: from,
      suspicious: false,
      reasons: []
    };

    if (!from) {
      analysis.suspicious = true;
      analysis.reasons.push('Missing sender');
      return analysis;
    }

    const domain = from.split('@')[1] || '';
    const freeDomains = ['gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com'];

    if (freeDomains.includes(domain)) {
      analysis.suspicious = true;
      analysis.reasons.push(`Free email domain used to impersonate company: ${domain}`);
    }

    return analysis;
  }

  checkEmailHeaders(subject, from) {
    let score = 0;

    if (subject && from && subject.toLowerCase().includes('paypal') && !from.includes('paypal')) {
      score += 20;
    }

    return score;
  }

  getRecommendation(riskScore) {
    if (riskScore >= 80) {
      return '🚨 VERY LIKELY PHISHING - Do NOT click links or provide personal info';
    } else if (riskScore >= 60) {
      return '⚠️ LIKELY PHISHING - Be careful, verify sender before responding';
    } else if (riskScore >= 40) {
      return '⚡ SUSPICIOUS - Check carefully before trusting';
    } else {
      return '✅ APPEARS SAFE - But always stay vigilant';
    }
  }

  async logAnalysis(type, text, results) {
    try {
      await this.pool.query(
        'INSERT INTO analysis_logs (type, input_text, result, risk_score, is_phishing) VALUES ($1, $2, $3, $4, $5)',
        [type, text.substring(0, 500), JSON.stringify(results), results.riskScore, results.isPhishing]
      );
    } catch (error) {
      console.warn('Logging error:', error.message);
    }
  }
}

module.exports = PhishingAnalyzer;
