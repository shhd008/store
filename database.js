import pg from 'pg';
import bcrypt from 'bcryptjs';
import dotenv from 'dotenv';

dotenv.config();

const { Pool } = pg;

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
});

export async function initDatabase() {
  const client = await pool.connect();
  
  try {
    await client.query('BEGIN');

    await client.query(`
      CREATE TABLE IF NOT EXISTS admin (
        id SERIAL PRIMARY KEY,
        username VARCHAR(300) UNIQUE NOT NULL,
        password VARCHAR(300) NOT NULL,
        created_at TIMESTAMP DEFAULT NOW()
      )
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS products (
        id SERIAL PRIMARY KEY,
        name VARCHAR(500) NOT NULL,
        description TEXT,
        price_before DECIMAL(10,2),
        price_after DECIMAL(10,2) NOT NULL,
        images TEXT[] DEFAULT '{}',
        category VARCHAR(200),
        views INTEGER DEFAULT 0,
        created_at TIMESTAMP DEFAULT NOW()
      )
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS favorites (
        id SERIAL PRIMARY KEY,
        product_id INTEGER REFERENCES products(id) ON DELETE CASCADE,
        session_id VARCHAR(300) NOT NULL,
        created_at TIMESTAMP DEFAULT NOW(),
        UNIQUE(product_id, session_id)
      )
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS cart (
        id SERIAL PRIMARY KEY,
        product_id INTEGER REFERENCES products(id) ON DELETE CASCADE,
        quantity INTEGER DEFAULT 1,
        session_id VARCHAR(300) NOT NULL,
        created_at TIMESTAMP DEFAULT NOW(),
        UNIQUE(product_id, session_id)
      )
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS orders (
        id SERIAL PRIMARY KEY,
        session_id VARCHAR(300) NOT NULL,
        customer_name VARCHAR(300) NOT NULL,
        customer_phone VARCHAR(100) NOT NULL,
        customer_whatsapp VARCHAR(100) NOT NULL,
        customer_address TEXT NOT NULL,
        products_json TEXT NOT NULL,
        total_price DECIMAL(10,2) NOT NULL,
        status VARCHAR(50) DEFAULT 'pending',
        created_at TIMESTAMP DEFAULT NOW()
      )
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS logs (
        id SERIAL PRIMARY KEY,
        action VARCHAR(300) NOT NULL,
        product_id INTEGER,
        session_id VARCHAR(300),
        details TEXT,
        created_at TIMESTAMP DEFAULT NOW()
      )
    `);

    const adminCheck = await client.query('SELECT COUNT(*) FROM admin');
    if (parseInt(adminCheck.rows[0].count) === 0) {
      const hashedPassword = await bcrypt.hash('R9!kA7#pZ3qT@82mF', 10);
      await client.query(
        'INSERT INTO admin (username, password) VALUES ($1, $2)',
        ['admin.panel.secure@system.app', hashedPassword]
      );
      console.log('✅ Default admin created');
    }

    await client.query('COMMIT');
    console.log('✅ Database initialized successfully');
  } catch (error) {
    await client.query('ROLLBACK');
    console.error('❌ Database initialization error:', error);
    throw error;
  } finally {
    client.release();
  }
}

export async function query(text, params) {
  const start = Date.now();
  try {
    const res = await pool.query(text, params);
    const duration = Date.now() - start;
    return res;
  } catch (error) {
    console.error('Database query error:', error);
    throw error;
  }
}

export { pool };
