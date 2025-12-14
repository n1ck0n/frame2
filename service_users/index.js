const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
const z = require('zod');
const pino = require('pino');

const app = express();
const PORT = process.env.PORT || 8001;
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-change-in-production';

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

// Middleware
app.use(cors());
app.use(express.json());

// Request ID middleware
app.use((req, res, next) => {
  req.id = req.headers['x-request-id'] || uuidv4();
  res.setHeader('X-Request-ID', req.id);
  logger.info({ requestId: req.id, method: req.method, url: req.url }, 'Incoming request');
  next();
});

// In-memory database
let usersDb = {};

// Validation schemas
const registerSchema = z.object({
  email: z.string().email('Invalid email format'),
  password: z.string().min(6, 'Password must be at least 6 characters'),
  name: z.string().min(2, 'Name must be at least 2 characters')
});

const loginSchema = z.object({
  email: z.string().email('Invalid email format'),
  password: z.string().min(1, 'Password is required')
});

const updateProfileSchema = z.object({
  name: z.string().min(2).optional(),
  email: z.string().email().optional()
});

// Auth middleware
const authenticate = (req, res, next) => {
  const authHeader = req.headers.authorization;
  
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    logger.warn({ requestId: req.id }, 'Missing or invalid authorization header');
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
    logger.info({ requestId: req.id, userId: decoded.userId }, 'User authenticated');
    next();
  } catch (error) {
    logger.error({ requestId: req.id, error: error.message }, 'Token verification failed');
    return res.status(401).json({
      success: false,
      error: {
        code: 'INVALID_TOKEN',
        message: 'Invalid or expired token'
      }
    });
  }
};

// Role check middleware
const requireRole = (...roles) => {
  return (req, res, next) => {
    if (!req.user || !req.user.roles || !req.user.roles.some(role => roles.includes(role))) {
      logger.warn({ requestId: req.id, userId: req.user?.userId, requiredRoles: roles }, 'Access denied');
      return res.status(403).json({
        success: false,
        error: {
          code: 'FORBIDDEN',
          message: 'Insufficient permissions'
        }
      });
    }
    next();
  };
};

// Routes

// POST /api/v1/auth/register - Public
app.post('/api/v1/auth/register', async (req, res) => {
  try {
    const validation = registerSchema.safeParse(req.body);
    
    if (!validation.success) {
      logger.warn({ requestId: req.id, errors: validation.error.errors }, 'Validation failed');
      return res.status(400).json({
        success: false,
        error: {
          code: 'VALIDATION_ERROR',
          message: validation.error.errors[0].message
        }
      });
    }

    const { email, password, name } = validation.data;

    // Check if user exists
    const existingUser = Object.values(usersDb).find(u => u.email === email);
    if (existingUser) {
      logger.warn({ requestId: req.id, email }, 'User already exists');
      return res.status(400).json({
        success: false,
        error: {
          code: 'USER_EXISTS',
          message: 'User with this email already exists'
        }
      });
    }

    // Hash password
    const passwordHash = await bcrypt.hash(password, 10);

    // Create user
    const userId = uuidv4();
    const now = new Date().toISOString();
    const newUser = {
      id: userId,
      email,
      passwordHash,
      name,
      roles: ['user'],
      createdAt: now,
      updatedAt: now
    };

    usersDb[userId] = newUser;

    logger.info({ requestId: req.id, userId }, 'User registered successfully');

    const { passwordHash: _, ...userWithoutPassword } = newUser;

    res.status(201).json({
      success: true,
      data: userWithoutPassword
    });
  } catch (error) {
    logger.error({ requestId: req.id, error: error.message }, 'Registration error');
    res.status(500).json({
      success: false,
      error: {
        code: 'INTERNAL_ERROR',
        message: 'Internal server error'
      }
    });
  }
});

// POST /api/v1/auth/login - Public
app.post('/api/v1/auth/login', async (req, res) => {
  try {
    const validation = loginSchema.safeParse(req.body);
    
    if (!validation.success) {
      return res.status(400).json({
        success: false,
        error: {
          code: 'VALIDATION_ERROR',
          message: validation.error.errors[0].message
        }
      });
    }

    const { email, password } = validation.data;

    const user = Object.values(usersDb).find(u => u.email === email);
    
    if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
      logger.warn({ requestId: req.id, email }, 'Invalid credentials');
      return res.status(401).json({
        success: false,
        error: {
          code: 'INVALID_CREDENTIALS',
          message: 'Invalid email or password'
        }
      });
    }

    const token = jwt.sign(
      { userId: user.id, email: user.email, roles: user.roles },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    logger.info({ requestId: req.id, userId: user.id }, 'User logged in');

    res.json({
      success: true,
      data: {
        token,
        user: {
          id: user.id,
          email: user.email,
          name: user.name,
          roles: user.roles
        }
      }
    });
  } catch (error) {
    logger.error({ requestId: req.id, error: error.message }, 'Login error');
    res.status(500).json({
      success: false,
      error: {
        code: 'INTERNAL_ERROR',
        message: 'Internal server error'
      }
    });
  }
});

// GET /api/v1/users/profile - Protected
app.get('/api/v1/users/profile', authenticate, (req, res) => {
  const user = usersDb[req.user.userId];
  
  if (!user) {
    return res.status(404).json({
      success: false,
      error: {
        code: 'USER_NOT_FOUND',
        message: 'User not found'
      }
    });
  }

  const { passwordHash, ...userWithoutPassword } = user;

  logger.info({ requestId: req.id, userId: user.id }, 'Profile retrieved');

  res.json({
    success: true,
    data: userWithoutPassword
  });
});

// PUT /api/v1/users/profile - Protected
app.put('/api/v1/users/profile', authenticate, async (req, res) => {
  try {
    const validation = updateProfileSchema.safeParse(req.body);
    
    if (!validation.success) {
      return res.status(400).json({
        success: false,
        error: {
          code: 'VALIDATION_ERROR',
          message: validation.error.errors[0].message
        }
      });
    }

    const user = usersDb[req.user.userId];
    
    if (!user) {
      return res.status(404).json({
        success: false,
        error: {
          code: 'USER_NOT_FOUND',
          message: 'User not found'
        }
      });
    }

    // Check if email is being changed and if it's already taken
    if (validation.data.email && validation.data.email !== user.email) {
      const existingUser = Object.values(usersDb).find(u => u.email === validation.data.email);
      if (existingUser) {
        return res.status(400).json({
          success: false,
          error: {
            code: 'EMAIL_TAKEN',
            message: 'Email already in use'
          }
        });
      }
    }

    const updatedUser = {
      ...user,
      ...validation.data,
      updatedAt: new Date().toISOString()
    };

    usersDb[req.user.userId] = updatedUser;

    logger.info({ requestId: req.id, userId: user.id }, 'Profile updated');

    const { passwordHash, ...userWithoutPassword } = updatedUser;

    res.json({
      success: true,
      data: userWithoutPassword
    });
  } catch (error) {
    logger.error({ requestId: req.id, error: error.message }, 'Profile update error');
    res.status(500).json({
      success: false,
      error: {
        code: 'INTERNAL_ERROR',
        message: 'Internal server error'
      }
    });
  }
});

// GET /api/v1/users - Protected (Admin only)
app.get('/api/v1/users', authenticate, requireRole('admin'), (req, res) => {
  const page = parseInt(req.query.page) || 1;
  const limit = parseInt(req.query.limit) || 10;
  const role = req.query.role;

  let users = Object.values(usersDb).map(({ passwordHash, ...user }) => user);

  // Filter by role
  if (role) {
    users = users.filter(u => u.roles.includes(role));
  }

  // Pagination
  const startIndex = (page - 1) * limit;
  const endIndex = page * limit;
  const paginatedUsers = users.slice(startIndex, endIndex);

  logger.info({ requestId: req.id, page, limit, total: users.length }, 'Users list retrieved');

  res.json({
    success: true,
    data: {
      users: paginatedUsers,
      pagination: {
        page,
        limit,
        total: users.length,
        totalPages: Math.ceil(users.length / limit)
      }
    }
  });
});

// GET /api/v1/users/:userId - Internal use (no auth for service-to-service)
app.get('/api/v1/users/:userId', (req, res) => {
  const user = usersDb[req.params.userId];
  
  if (!user) {
    return res.status(404).json({
      success: false,
      error: {
        code: 'USER_NOT_FOUND',
        message: 'User not found'
      }
    });
  }

  const { passwordHash, ...userWithoutPassword } = user;

  res.json({
    success: true,
    data: userWithoutPassword
  });
});

// Health check
app.get('/health', (req, res) => {
  res.json({
    success: true,
    data: {
      status: 'healthy',
      service: 'users-service',
      timestamp: new Date().toISOString()
    }
  });
});

// Start server
app.listen(PORT, '0.0.0.0', () => {
  logger.info({ port: PORT }, 'Users service started');
  
  // Create admin user for testing
  const adminId = uuidv4();
  const now = new Date().toISOString();
  bcrypt.hash('admin123', 10).then(hash => {
    usersDb[adminId] = {
      id: adminId,
      email: 'admin@example.com',
      passwordHash: hash,
      name: 'Admin User',
      roles: ['admin', 'user'],
      createdAt: now,
      updatedAt: now
    };
    logger.info('Admin user created: admin@example.com / admin123');
  });
});