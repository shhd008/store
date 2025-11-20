import express from 'express';
import session from 'express-session';
import cors from 'cors';
import bcrypt from 'bcryptjs';
import path from 'path';
import { fileURLToPath } from 'url';
import { initDatabase, query } from './database.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = process.env.PORT || 5000;

app.use(cors({ origin: true, credentials: true }));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use(session({
  secret: process.env.SESSION_SECRET || 'box-gift-secret-key',
  resave: false,
  saveUninitialized: false,
  cookie: {
    secure: process.env.NODE_ENV === 'production',
    httpOnly: true,
    maxAge: 24 * 60 * 60 * 1000
  }
}));

function requireAdmin(req, res, next) {
  const token = req.headers['x-admin-token'] || req.headers['authorization']?.replace('Bearer ', '');
  if (!token || !req.session.adminToken || token !== req.session.adminToken) {
    return res.status(401).json({ status: 'error', message: 'Unauthorized' });
  }
  next();
}

async function logActivity(action, productId = null, sessionId = null, details = null) {
  try {
    await query(
      'INSERT INTO logs (action, product_id, session_id, details) VALUES ($1, $2, $3, $4)',
      [action, productId, sessionId, details]
    );
  } catch (error) {
    console.error('Log error:', error);
  }
}

app.post('/api/admin/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    const result = await query('SELECT * FROM admin WHERE username = $1', [username]);
    
    if (result.rows.length === 0) {
      return res.status(401).json({ status: 'error', message: 'Invalid credentials' });
    }
    
    const admin = result.rows[0];
    const validPassword = await bcrypt.compare(password, admin.password);
    
    if (!validPassword) {
      return res.status(401).json({ status: 'error', message: 'Invalid credentials' });
    }
    
    const token = Math.random().toString(36).substring(2) + Date.now().toString(36);
    req.session.adminToken = token;
    req.session.adminId = admin.id;
    
    res.json({ status: 'success', token, username: admin.username });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.post('/api/admin/logout', (req, res) => {
  req.session.destroy();
  res.json({ status: 'success' });
});

app.post('/api/admin/update-credentials', requireAdmin, async (req, res) => {
  try {
    const { username, password } = req.body;
    const hashedPassword = await bcrypt.hash(password, 10);
    
    await query(
      'UPDATE admin SET username = $1, password = $2 WHERE id = $3',
      [username, hashedPassword, req.session.adminId]
    );
    
    res.json({ status: 'success', message: 'Credentials updated successfully' });
  } catch (error) {
    console.error('Update credentials error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.get('/api/admin/stats', requireAdmin, async (req, res) => {
  try {
    const productsCount = await query('SELECT COUNT(*) as total FROM products');
    const ordersCount = await query('SELECT COUNT(*) as total FROM orders');
    const favoritesCount = await query('SELECT COUNT(*) as total FROM favorites');
    const cartCount = await query('SELECT COUNT(*) as total FROM cart');
    const totalViews = await query('SELECT COALESCE(SUM(views), 0) as total FROM products');
    
    const topProducts = await query(`
      SELECT p.id, p.name, COUNT(c.id) as cart_count
      FROM products p
      LEFT JOIN cart c ON p.id = c.product_id
      GROUP BY p.id, p.name
      ORDER BY cart_count DESC
      LIMIT 10
    `);
    
    const recentOrders = await query(`
      SELECT * FROM orders
      ORDER BY created_at DESC
      LIMIT 20
    `);
    
    const recentLogs = await query(`
      SELECT l.*, p.name as product_name
      FROM logs l
      LEFT JOIN products p ON l.product_id = p.id
      ORDER BY l.created_at DESC
      LIMIT 50
    `);
    
    res.json({
      status: 'success',
      stats: {
        total_products: parseInt(productsCount.rows[0].total),
        total_orders: parseInt(ordersCount.rows[0].total),
        total_favorites: parseInt(favoritesCount.rows[0].total),
        total_cart_items: parseInt(cartCount.rows[0].total),
        total_views: parseInt(totalViews.rows[0].total)
      },
      top_products: topProducts.rows,
      recent_orders: recentOrders.rows,
      recent_logs: recentLogs.rows
    });
  } catch (error) {
    console.error('Stats error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.get('/api/products', async (req, res) => {
  try {
    const result = await query(`
      SELECT 
        p.*,
        COUNT(DISTINCT f.id) as favorites_count,
        COUNT(DISTINCT c.id) as cart_count
      FROM products p
      LEFT JOIN favorites f ON p.id = f.product_id
      LEFT JOIN cart c ON p.id = c.product_id
      GROUP BY p.id
      ORDER BY p.created_at DESC
    `);
    
    res.json({ status: 'success', products: result.rows });
  } catch (error) {
    console.error('Get products error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.get('/api/products/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const result = await query('SELECT * FROM products WHERE id = $1', [id]);
    
    if (result.rows.length === 0) {
      return res.status(404).json({ status: 'error', message: 'Product not found' });
    }
    
    await query('UPDATE products SET views = views + 1 WHERE id = $1', [id]);
    
    res.json({ status: 'success', product: result.rows[0] });
  } catch (error) {
    console.error('Get product error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.post('/api/products', requireAdmin, async (req, res) => {
  try {
    const { name, description, price_before, price_after, images, category } = req.body;
    
    const result = await query(
      `INSERT INTO products (name, description, price_before, price_after, images, category) 
       VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
      [name, description, price_before, price_after, images || [], category]
    );
    
    await logActivity('product_added', result.rows[0].id);
    res.json({ status: 'success', product: result.rows[0] });
  } catch (error) {
    console.error('Add product error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.put('/api/products/:id', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { name, description, price_before, price_after, images, category } = req.body;
    
    const result = await query(
      `UPDATE products 
       SET name = $1, description = $2, price_before = $3, price_after = $4, 
           images = $5, category = $6
       WHERE id = $7 RETURNING *`,
      [name, description, price_before, price_after, images || [], category, id]
    );
    
    if (result.rows.length === 0) {
      return res.status(404).json({ status: 'error', message: 'Product not found' });
    }
    
    await logActivity('product_updated', id);
    res.json({ status: 'success', product: result.rows[0] });
  } catch (error) {
    console.error('Update product error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.delete('/api/products/:id', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const result = await query('DELETE FROM products WHERE id = $1 RETURNING *', [id]);
    
    if (result.rows.length === 0) {
      return res.status(404).json({ status: 'error', message: 'Product not found' });
    }
    
    await logActivity('product_deleted', id);
    res.json({ status: 'success', message: 'Product deleted' });
  } catch (error) {
    console.error('Delete product error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.post('/api/favorites/toggle', async (req, res) => {
  try {
    const { product_id, session_id } = req.body;
    
    const existing = await query(
      'SELECT * FROM favorites WHERE product_id = $1 AND session_id = $2',
      [product_id, session_id]
    );
    
    if (existing.rows.length > 0) {
      await query(
        'DELETE FROM favorites WHERE product_id = $1 AND session_id = $2',
        [product_id, session_id]
      );
      await logActivity('favorite_removed', product_id, session_id);
      res.json({ status: 'success', action: 'removed' });
    } else {
      await query(
        'INSERT INTO favorites (product_id, session_id) VALUES ($1, $2)',
        [product_id, session_id]
      );
      await logActivity('favorite_added', product_id, session_id);
      res.json({ status: 'success', action: 'added' });
    }
  } catch (error) {
    console.error('Toggle favorite error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.get('/api/favorites', async (req, res) => {
  try {
    const { session_id } = req.query;
    
    const result = await query(`
      SELECT p.*, f.created_at as favorited_at
      FROM favorites f
      JOIN products p ON f.product_id = p.id
      WHERE f.session_id = $1
      ORDER BY f.created_at DESC
    `, [session_id]);
    
    res.json({ status: 'success', favorites: result.rows });
  } catch (error) {
    console.error('Get favorites error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.delete('/api/favorites/clear', async (req, res) => {
  try {
    const { session_id } = req.query;
    await query('DELETE FROM favorites WHERE session_id = $1', [session_id]);
    res.json({ status: 'success', message: 'Favorites cleared' });
  } catch (error) {
    console.error('Clear favorites error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.post('/api/cart/add', async (req, res) => {
  try {
    const { product_id, session_id, quantity } = req.body;
    
    const existing = await query(
      'SELECT * FROM cart WHERE product_id = $1 AND session_id = $2',
      [product_id, session_id]
    );
    
    if (existing.rows.length > 0) {
      await query(
        'UPDATE cart SET quantity = quantity + $1 WHERE product_id = $2 AND session_id = $3',
        [quantity || 1, product_id, session_id]
      );
    } else {
      await query(
        'INSERT INTO cart (product_id, session_id, quantity) VALUES ($1, $2, $3)',
        [product_id, session_id, quantity || 1]
      );
    }
    
    await logActivity('cart_added', product_id, session_id);
    res.json({ status: 'success', message: 'Added to cart' });
  } catch (error) {
    console.error('Add to cart error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.get('/api/cart', async (req, res) => {
  try {
    const { session_id } = req.query;
    
    const result = await query(`
      SELECT p.*, c.quantity, c.created_at as added_at
      FROM cart c
      JOIN products p ON c.product_id = p.id
      WHERE c.session_id = $1
      ORDER BY c.created_at DESC
    `, [session_id]);
    
    res.json({ status: 'success', cart: result.rows });
  } catch (error) {
    console.error('Get cart error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.delete('/api/cart/remove', async (req, res) => {
  try {
    const { product_id, session_id } = req.body;
    await query(
      'DELETE FROM cart WHERE product_id = $1 AND session_id = $2',
      [product_id, session_id]
    );
    await logActivity('cart_removed', product_id, session_id);
    res.json({ status: 'success', message: 'Removed from cart' });
  } catch (error) {
    console.error('Remove from cart error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.delete('/api/cart/clear', async (req, res) => {
  try {
    const { session_id } = req.query;
    await query('DELETE FROM cart WHERE session_id = $1', [session_id]);
    res.json({ status: 'success', message: 'Cart cleared' });
  } catch (error) {
    console.error('Clear cart error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.post('/api/orders/create', async (req, res) => {
  try {
    const { session_id, customer_name, customer_phone, customer_whatsapp, customer_address, products, total_price } = req.body;
    
    const result = await query(
      `INSERT INTO orders (session_id, customer_name, customer_phone, customer_whatsapp, customer_address, products_json, total_price)
       VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *`,
      [session_id, customer_name, customer_phone, customer_whatsapp, customer_address, JSON.stringify(products), total_price]
    );
    
    await logActivity('order_created', null, session_id, `Order #${result.rows[0].id}`);
    res.json({ status: 'success', order: result.rows[0] });
  } catch (error) {
    console.error('Create order error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.use(express.static(__dirname));

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

async function startServer() {
  try {
    console.log('🔄 Initializing database...');
    await initDatabase();
    
    app.listen(PORT, '0.0.0.0', () => {
      console.log(`✅ Box Gift server running on http://0.0.0.0:${PORT}`);
      console.log(`📦 Database: Connected`);
      console.log(`🎁 Ready to serve!`);
    });
  } catch (error) {
    console.error('❌ Failed to start server:', error);
    process.exit(1);
  }
}

startServer();
