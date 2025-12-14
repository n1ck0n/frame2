const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const z = require('zod');
const pino = require('pino');
const axios = require('axios');
const EventEmitter = require('events');

const app = express();
const PORT = process.env.PORT || 8002;
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-change-in-production';
const USERS_SERVICE_URL = process.env.USERS_SERVICE_URL || 'http://service_users:8001';

// Event emitter for domain events
const eventBus = new EventEmitter();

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

// Domain events handlers
eventBus.on('order.created', (order) => {
  logger.info({ orderId: order.id, userId: order.userId }, 'Domain Event: Order created');
  // Future: publish to message broker
});

eventBus.on('order.status.updated', (order) => {
  logger.info({ orderId: order.id, status: order.status }, 'Domain Event: Order status updated');
  // Future: publish to message broker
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
let ordersDb = {};

// Validation schemas
const orderItemSchema = z.object({
  product: z.string().min(1, 'Product name is required'),
  quantity: z.number().int().positive('Quantity must be positive')
});

const createOrderSchema = z.object({
  userId: z.string().uuid('Invalid user ID format'),
  items: z.array(orderItemSchema).min(1, 'At least one item is required'),
  totalAmount: z.number().positive('Total amount must be positive')
});

const updateStatusSchema = z.object({
  status: z.enum(['created', 'in_progress', 'completed', 'cancelled'], {
    errorMap: () => ({ message: 'Invalid status' })
  })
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

// Helper: Check if user exists
const checkUserExists = async (userId) => {
  try {
    const response = await axios.get(`${USERS_SERVICE_URL}/api/v1/users/${userId}`);
    return response.data.success;
  } catch (error) {
    logger.error({ userId, error: error.message }, 'User existence check failed');
    return false;
  }
};

// Routes

// POST /api/v1/orders - Create order (Protected)
app.post('/api/v1/orders', authenticate, async (req, res) => {
  try {
    const validation = createOrderSchema.safeParse(req.body);
    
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

    const { userId, items, totalAmount } = validation.data;

    // Check if user can create order for this userId
    if (req.user.userId !== userId && !req.user.roles.includes('admin')) {
      logger.warn({ requestId: req.id, userId, requesterId: req.user.userId }, 'Unauthorized order creation');
      return res.status(403).json({
        success: false,
        error: {
          code: 'FORBIDDEN',
          message: 'Cannot create order for another user'
        }
      });
    }

    // Verify user exists
    const userExists = await checkUserExists(userId);
    if (!userExists) {
      return res.status(400).json({
        success: false,
        error: {
          code: 'USER_NOT_FOUND',
          message: 'User does not exist'
        }
      });
    }

    const orderId = uuidv4();
    const now = new Date().toISOString();
    
    const newOrder = {
      id: orderId,
      userId,
      items,
      status: 'created',
      totalAmount,
      createdAt: now,
      updatedAt: now
    };

    ordersDb[orderId] = newOrder;

    logger.info({ requestId: req.id, orderId, userId }, 'Order created');

    // Emit domain event
    eventBus.emit('order.created', newOrder);

    res.status(201).json({
      success: true,
      data: newOrder
    });
  } catch (error) {
    logger.error({ requestId: req.id, error: error.message }, 'Order creation error');
    res.status(500).json({
      success: false,
      error: {
        code: 'INTERNAL_ERROR',
        message: 'Internal server error'
      }
    });
  }
});

// GET /api/v1/orders/:orderId - Get order by ID (Protected)
app.get('/api/v1/orders/:orderId', authenticate, (req, res) => {
  const order = ordersDb[req.params.orderId];
  
  if (!order) {
    return res.status(404).json({
      success: false,
      error: {
        code: 'ORDER_NOT_FOUND',
        message: 'Order not found'
      }
    });
  }

  // Check permissions
  if (order.userId !== req.user.userId && !req.user.roles.includes('admin')) {
    logger.warn({ requestId: req.id, orderId: order.id, userId: req.user.userId }, 'Unauthorized order access');
    return res.status(403).json({
      success: false,
      error: {
        code: 'FORBIDDEN',
        message: 'Access denied'
      }
    });
  }

  logger.info({ requestId: req.id, orderId: order.id }, 'Order retrieved');

  res.json({
    success: true,
    data: order
  });
});

// GET /api/v1/orders - Get user's orders (Protected)
app.get('/api/v1/orders', authenticate, (req, res) => {
  const page = parseInt(req.query.page) || 1;
  const limit = parseInt(req.query.limit) || 10;
  const sortBy = req.query.sortBy || 'createdAt';
  const sortOrder = req.query.sortOrder === 'asc' ? 1 : -1;
  const status = req.query.status;

  let orders = Object.values(ordersDb);

  // Filter by user (unless admin)
  if (!req.user.roles.includes('admin')) {
    orders = orders.filter(o => o.userId === req.user.userId);
  }

  // Filter by status
  if (status) {
    orders = orders.filter(o => o.status === status);
  }

  // Sort
  orders.sort((a, b) => {
    if (a[sortBy] < b[sortBy]) return -sortOrder;
    if (a[sortBy] > b[sortBy]) return sortOrder;
    return 0;
  });

  // Pagination
  const startIndex = (page - 1) * limit;
  const endIndex = page * limit;
  const paginatedOrders = orders.slice(startIndex, endIndex);

  logger.info({ requestId: req.id, page, limit, total: orders.length }, 'Orders list retrieved');

  res.json({
    success: true,
    data: {
      orders: paginatedOrders,
      pagination: {
        page,
        limit,
        total: orders.length,
        totalPages: Math.ceil(orders.length / limit)
      }
    }
  });
});

// PUT /api/v1/orders/:orderId/status - Update order status (Protected)
app.put('/api/v1/orders/:orderId/status', authenticate, (req, res) => {
  try {
    const validation = updateStatusSchema.safeParse(req.body);
    
    if (!validation.success) {
      return res.status(400).json({
        success: false,
        error: {
          code: 'VALIDATION_ERROR',
          message: validation.error.errors[0].message
        }
      });
    }

    const order = ordersDb[req.params.orderId];
    
    if (!order) {
      return res.status(404).json({
        success: false,
        error: {
          code: 'ORDER_NOT_FOUND',
          message: 'Order not found'
        }
      });
    }

    // Check permissions (only admin or order owner can update)
    if (order.userId !== req.user.userId && !req.user.roles.includes('admin')) {
      logger.warn({ requestId: req.id, orderId: order.id, userId: req.user.userId }, 'Unauthorized status update');
      return res.status(403).json({
        success: false,
        error: {
          code: 'FORBIDDEN',
          message: 'Access denied'
        }
      });
    }

    const updatedOrder = {
      ...order,
      status: validation.data.status,
      updatedAt: new Date().toISOString()
    };

    ordersDb[req.params.orderId] = updatedOrder;

    logger.info({ requestId: req.id, orderId: order.id, newStatus: validation.data.status }, 'Order status updated');

    // Emit domain event
    eventBus.emit('order.status.updated', updatedOrder);

    res.json({
      success: true,
      data: updatedOrder
    });
  } catch (error) {
    logger.error({ requestId: req.id, error: error.message }, 'Status update error');
    res.status(500).json({
      success: false,
      error: {
        code: 'INTERNAL_ERROR',
        message: 'Internal server error'
      }
    });
  }
});

// DELETE /api/v1/orders/:orderId - Cancel order (Protected)
app.delete('/api/v1/orders/:orderId', authenticate, (req, res) => {
  const order = ordersDb[req.params.orderId];
  
  if (!order) {
    return res.status(404).json({
      success: false,
      error: {
        code: 'ORDER_NOT_FOUND',
        message: 'Order not found'
      }
    });
  }

  // Check permissions
  if (order.userId !== req.user.userId && !req.user.roles.includes('admin')) {
    logger.warn({ requestId: req.id, orderId: order.id, userId: req.user.userId }, 'Unauthorized order cancellation');
    return res.status(403).json({
      success: false,
      error: {
        code: 'FORBIDDEN',
        message: 'Access denied'
      }
    });
  }

  // Cannot cancel completed orders
  if (order.status === 'completed') {
    return res.status(400).json({
      success: false,
      error: {
        code: 'CANNOT_CANCEL',
        message: 'Cannot cancel completed order'
      }
    });
  }

  const cancelledOrder = {
    ...order,
    status: 'cancelled',
    updatedAt: new Date().toISOString()
  };

  ordersDb[req.params.orderId] = cancelledOrder;

  logger.info({ requestId: req.id, orderId: order.id }, 'Order cancelled');

  // Emit domain event
  eventBus.emit('order.status.updated', cancelledOrder);

  res.json({
    success: true,
    data: {
      message: 'Order cancelled',
      order: cancelledOrder
    }
  });
});

// Health check
app.get('/health', (req, res) => {
  res.json({
    success: true,
    data: {
      status: 'healthy',
      service: 'orders-service',
      timestamp: new Date().toISOString()
    }
  });
});

// Start server
app.listen(PORT, '0.0.0.0', () => {
  logger.info({ port: PORT }, 'Orders service started');
});