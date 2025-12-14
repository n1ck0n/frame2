const express = require('express');
const cors = require('cors');
const axios = require('axios');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const { v4: uuidv4 } = require('uuid');
const pino = require('pino');

const app = express();
const PORT = process.env.PORT || 8000;
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-change-in-production';

// Service URLs
const USERS_SERVICE_URL = process.env.USERS_SERVICE_URL || 'http://service_users:8001';
const ORDERS_SERVICE_URL = process.env.ORDERS_SERVICE_URL || 'http://service_orders:8002';

// Logger setup
const logger = pino({
  level: process.env.LOG_LEVEL || 'info',
  transport: {
    target: 'pino-pretty',
    options: {
      colorize: true,
      translateTime: 'SYS:standard',
      ignore: 'pid,hostname'
    }
  }
});

// CORS configuration
const corsOptions = {
  origin: process.env.ALLOWED_ORIGINS ? process.env.ALLOWED_ORIGINS.split(',') : '*',
  credentials: true,
  exposedHeaders: ['X-Request-ID']
};

console.log('CORS Options:', corsOptions);

app.use(cors(corsOptions));
app.use(express.json());

// Request ID middleware
app.use((req, res, next) => {
  req.id = req.headers['x-request-id'] || uuidv4();
  res.setHeader('X-Request-ID', req.id);
  logger.info({ 
    requestId: req.id, 
    method: req.method, 
    url: req.url,
    ip: req.ip 
  }, 'Gateway: Incoming request');
  next();
});

// Rate limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 1000, // limit each IP to 100 requests per windowMs
  message: {
    success: false,
    error: {
      code: 'RATE_LIMIT_EXCEEDED',
      message: 'Too many requests, please try again later'
    }
  },
  standardHeaders: true,
  legacyHeaders: false,
  handler: (req, res) => {
    logger.warn({ requestId: req.id, ip: req.ip }, 'Rate limit exceeded');
    res.status(429).json({
      success: false,
      error: {
        code: 'RATE_LIMIT_EXCEEDED',
        message: 'Too many requests, please try again later'
      }
    });
  }
});

// Apply rate limiting to all routes
app.use(limiter);

// Strict rate limiting for auth endpoints
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 50,
  message: {
    success: false,
    error: {
      code: 'AUTH_RATE_LIMIT_EXCEEDED',
      message: 'Too many authentication attempts, please try again later'
    }
  }
});

// JWT verification middleware
const verifyToken = (req, res, next) => {
  const authHeader = req.headers.authorization;
  
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    logger.warn({ requestId: req.id }, 'Gateway: Missing or invalid authorization header');
    return res.status(401).json({
      success: false,
      error: {
        code: 'UNAUTHORIZED',
        message: 'Authorization token required'
      }
    });
  }

  const token = authHeader.substring(7);
  
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    logger.info({ requestId: req.id, userId: decoded.userId }, 'Gateway: Token verified');
    next();
  } catch (error) {
    logger.error({ requestId: req.id, error: error.message }, 'Gateway: Token verification failed');
    return res.status(401).json({
      success: false,
      error: {
        code: 'INVALID_TOKEN',
        message: 'Invalid or expired token'
      }
    });
  }
};

// Proxy helper function
const proxyRequest = async (serviceUrl, req, requireAuth = true) => {
  try {
    const headers = {
      'Content-Type': 'application/json',
      'X-Request-ID': req.id
    };

    // Forward auth token if present
    if (req.headers.authorization) {
      headers.Authorization = req.headers.authorization;
    }

    const config = {
      method: req.method,
      url: `${serviceUrl}${req.path}`,
      headers,
      params: req.query,
      timeout: 5000
    };

    if (['POST', 'PUT', 'PATCH'].includes(req.method)) {
      config.data = req.body;
    }

    logger.info({ 
      requestId: req.id, 
      targetUrl: config.url,
      method: req.method 
    }, 'Gateway: Proxying request');

    const response = await axios(config);
    return response;
  } catch (error) {
    logger.error({ 
      requestId: req.id, 
      error: error.message,
      service: serviceUrl 
    }, 'Gateway: Proxy request failed');
    
    if (error.response) {
      return error.response;
    }
    
    throw error;
  }
};

// Public routes - No authentication required

// Register
app.post('/api/v1/auth/register', authLimiter, async (req, res) => {
  try {
    const response = await proxyRequest(USERS_SERVICE_URL, req, false);
    res.status(response.status).json(response.data);
  } catch (error) {
    logger.error({ requestId: req.id, error: error.message }, 'Gateway: Registration failed');
    res.status(503).json({
      success: false,
      error: {
        code: 'SERVICE_UNAVAILABLE',
        message: 'Users service is temporarily unavailable'
      }
    });
  }
});

// Login
app.post('/api/v1/auth/login', authLimiter, async (req, res) => {
  try {
    const response = await proxyRequest(USERS_SERVICE_URL, req, false);
    res.status(response.status).json(response.data);
  } catch (error) {
    logger.error({ requestId: req.id, error: error.message }, 'Gateway: Login failed');
    res.status(503).json({
      success: false,
      error: {
        code: 'SERVICE_UNAVAILABLE',
        message: 'Users service is temporarily unavailable'
      }
    });
  }
});

// Protected routes - Authentication required

// Users routes
app.get('/api/v1/users/profile', verifyToken, async (req, res) => {
  try {
    const response = await proxyRequest(USERS_SERVICE_URL, req);
    res.status(response.status).json(response.data);
  } catch (error) {
    res.status(503).json({
      success: false,
      error: {
        code: 'SERVICE_UNAVAILABLE',
        message: 'Users service is temporarily unavailable'
      }
    });
  }
});

app.put('/api/v1/users/profile', verifyToken, async (req, res) => {
  try {
    const response = await proxyRequest(USERS_SERVICE_URL, req);
    res.status(response.status).json(response.data);
  } catch (error) {
    res.status(503).json({
      success: false,
      error: {
        code: 'SERVICE_UNAVAILABLE',
        message: 'Users service is temporarily unavailable'
      }
    });
  }
});

app.get('/api/v1/users', verifyToken, async (req, res) => {
  try {
    const response = await proxyRequest(USERS_SERVICE_URL, req);
    res.status(response.status).json(response.data);
  } catch (error) {
    res.status(503).json({
      success: false,
      error: {
        code: 'SERVICE_UNAVAILABLE',
        message: 'Users service is temporarily unavailable'
      }
    });
  }
});

// Orders routes
app.post('/api/v1/orders', verifyToken, async (req, res) => {
  try {
    const response = await proxyRequest(ORDERS_SERVICE_URL, req);
    res.status(response.status).json(response.data);
  } catch (error) {
    res.status(503).json({
      success: false,
      error: {
        code: 'SERVICE_UNAVAILABLE',
        message: 'Orders service is temporarily unavailable'
      }
    });
  }
});

app.get('/api/v1/orders/:orderId', verifyToken, async (req, res) => {
  try {
    const response = await proxyRequest(ORDERS_SERVICE_URL, req);
    res.status(response.status).json(response.data);
  } catch (error) {
    res.status(503).json({
      success: false,
      error: {
        code: 'SERVICE_UNAVAILABLE',
        message: 'Orders service is temporarily unavailable'
      }
    });
  }
});

app.get('/api/v1/orders', verifyToken, async (req, res) => {
  try {
    const response = await proxyRequest(ORDERS_SERVICE_URL, req);
    res.status(response.status).json(response.data);
  } catch (error) {
    res.status(503).json({
      success: false,
      error: {
        code: 'SERVICE_UNAVAILABLE',
        message: 'Orders service is temporarily unavailable'
      }
    });
  }
});

app.put('/api/v1/orders/:orderId/status', verifyToken, async (req, res) => {
  try {
    const response = await proxyRequest(ORDERS_SERVICE_URL, req);
    res.status(response.status).json(response.data);
  } catch (error) {
    res.status(503).json({
      success: false,
      error: {
        code: 'SERVICE_UNAVAILABLE',
        message: 'Orders service is temporarily unavailable'
      }
    });
  }
});

app.delete('/api/v1/orders/:orderId', verifyToken, async (req, res) => {
  try {
    const response = await proxyRequest(ORDERS_SERVICE_URL, req);
    res.status(response.status).json(response.data);
  } catch (error) {
    res.status(503).json({
      success: false,
      error: {
        code: 'SERVICE_UNAVAILABLE',
        message: 'Orders service is temporarily unavailable'
      }
    });
  }
});

// Health check
app.get('/health', async (req, res) => {
  const checks = {
    gateway: 'healthy',
    users: 'unknown',
    orders: 'unknown'
  };

  try {
    await axios.get(`${USERS_SERVICE_URL}/health`, { timeout: 2000 });
    checks.users = 'healthy';
  } catch (error) {
    checks.users = 'unhealthy';
    logger.error({ error: error.message }, 'Users service health check failed');
  }

  try {
    await axios.get(`${ORDERS_SERVICE_URL}/health`, { timeout: 2000 });
    checks.orders = 'healthy';
  } catch (error) {
    checks.orders = 'unhealthy';
    logger.error({ error: error.message }, 'Orders service health check failed');
  }

  const isHealthy = checks.users === 'healthy' && checks.orders === 'healthy';

  res.status(isHealthy ? 200 : 503).json({
    success: isHealthy,
    data: {
      status: isHealthy ? 'healthy' : 'degraded',
      services: checks,
      timestamp: new Date().toISOString()
    }
  });
});

// 404 handler
app.use((req, res) => {
  logger.warn({ requestId: req.id, url: req.url }, 'Gateway: Route not found');
  res.status(404).json({
    success: false,
    error: {
      code: 'NOT_FOUND',
      message: 'Route not found'
    }
  });
});

// Error handler
app.use((err, req, res, next) => {
  logger.error({ requestId: req.id, error: err.message, stack: err.stack }, 'Gateway: Unhandled error');
  res.status(500).json({
    success: false,
    error: {
      code: 'INTERNAL_ERROR',
      message: 'Internal server error'
    }
  });
});

// Start server
app.listen(PORT, () => {
  logger.info({ port: PORT }, 'API Gateway started');
});