const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');

const dataDir = path.join(process.cwd(), 'data');
const databasePath = path.join(dataDir, 'store.sqlite');

fs.mkdirSync(dataDir, { recursive: true });

const db = new Database(databasePath);
db.pragma('journal_mode = WAL');

function now() {
  return new Date().toISOString();
}

function runMigrations() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      name TEXT NOT NULL,
      is_admin INTEGER NOT NULL DEFAULT 0,
      is_active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS products (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      description TEXT NOT NULL,
      price_cents INTEGER NOT NULL,
      download_url TEXT NOT NULL,
      image_url TEXT,
      is_active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS orders (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      total_cents INTEGER NOT NULL,
      stripe_checkout_session_id TEXT,
      stripe_payment_intent_id TEXT,
      paid_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS order_items (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      order_id INTEGER NOT NULL,
      product_id INTEGER NOT NULL,
      product_name TEXT NOT NULL,
      price_cents INTEGER NOT NULL,
      FOREIGN KEY (order_id) REFERENCES orders(id),
      FOREIGN KEY (product_id) REFERENCES products(id)
    );
  `);
}

function normalizeUser(row) {
  if (!row) {
    return null;
  }

  return {
    ...row,
    is_admin: Boolean(row.is_admin),
    is_active: Boolean(row.is_active)
  };
}

function normalizeProduct(row) {
  if (!row) {
    return null;
  }

  return {
    ...row,
    is_active: Boolean(row.is_active)
  };
}

function seedAdmin(adminEmail, adminPassword) {
  if (!adminEmail || !adminPassword) {
    return;
  }

  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(adminEmail.trim().toLowerCase());
  if (existing) {
    return;
  }

  const timestamp = now();
  const passwordHash = bcrypt.hashSync(adminPassword, 12);
  db.prepare(`
    INSERT INTO users (email, password_hash, name, is_admin, is_active, created_at, updated_at)
    VALUES (?, ?, ?, 1, 1, ?, ?)
  `).run(adminEmail.trim().toLowerCase(), passwordHash, 'Store Admin', timestamp, timestamp);
}

function seedProducts() {
  const count = db.prepare('SELECT COUNT(*) AS count FROM products').get().count;
  if (count > 0) {
    return;
  }

  const timestamp = now();
  const insertProduct = db.prepare(`
    INSERT INTO products (name, description, price_cents, download_url, image_url, is_active, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const products = [
    {
      name: 'Berlin Express Routes Pack',
      description: 'High-detail OMSI route pack with 4 city lines, custom AI schedules and updated announcements.',
      price_cents: 1499,
      download_url: 'https://example.com/downloads/berlin-express-routes-pack.zip',
      image_url: 'https://images.unsplash.com/photo-1519583272095-6433daf26b6e?auto=format&fit=crop&w=1200&q=80'
    },
    {
      name: 'Vintage Bus Sound Overhaul',
      description: 'Studio-recorded engine, door and ambient audio pack for classic OMSI buses.',
      price_cents: 899,
      download_url: 'https://example.com/downloads/vintage-bus-sound-overhaul.zip',
      image_url: 'https://images.unsplash.com/photo-1486006920555-c77dcf18193c?auto=format&fit=crop&w=1200&q=80'
    },
    {
      name: 'Night Operations Lighting Bundle',
      description: 'Improved interior lighting, realistic depot presets and optimized weather profiles.',
      price_cents: 1299,
      download_url: 'https://example.com/downloads/night-operations-lighting-bundle.zip',
      image_url: 'https://images.unsplash.com/photo-1503376780353-7e6692767b70?auto=format&fit=crop&w=1200&q=80'
    }
  ];

  for (const product of products) {
    insertProduct.run(
      product.name,
      product.description,
      product.price_cents,
      product.download_url,
      product.image_url,
      1,
      timestamp,
      timestamp
    );
  }
}

function initializeDatabase(config = {}) {
  runMigrations();
  seedAdmin(config.adminEmail, config.adminPassword);
  seedProducts();
}

function createUser({ email, passwordHash, name, isAdmin = false }) {
  const timestamp = now();
  const result = db.prepare(`
    INSERT INTO users (email, password_hash, name, is_admin, is_active, created_at, updated_at)
    VALUES (?, ?, ?, ?, 1, ?, ?)
  `).run(email.trim().toLowerCase(), passwordHash, name.trim(), isAdmin ? 1 : 0, timestamp, timestamp);

  return findUserById(result.lastInsertRowid);
}

function findUserByEmail(email) {
  return normalizeUser(db.prepare('SELECT * FROM users WHERE email = ?').get(email.trim().toLowerCase()));
}

function findUserById(id) {
  return normalizeUser(db.prepare('SELECT * FROM users WHERE id = ?').get(id));
}

function listUsers() {
  return db.prepare('SELECT * FROM users ORDER BY created_at DESC').all().map(normalizeUser);
}

function updateUserRole(userId, isAdmin) {
  db.prepare('UPDATE users SET is_admin = ?, updated_at = ? WHERE id = ?').run(isAdmin ? 1 : 0, now(), userId);
}

function updateUserStatus(userId, isActive) {
  db.prepare('UPDATE users SET is_active = ?, updated_at = ? WHERE id = ?').run(isActive ? 1 : 0, now(), userId);
}

function listActiveProducts() {
  return db.prepare('SELECT * FROM products WHERE is_active = 1 ORDER BY created_at DESC').all().map(normalizeProduct);
}

function listAllProducts() {
  return db.prepare('SELECT * FROM products ORDER BY created_at DESC').all().map(normalizeProduct);
}

function getProductById(id) {
  return normalizeProduct(db.prepare('SELECT * FROM products WHERE id = ?').get(id));
}

function createProduct({ name, description, priceCents, downloadUrl, imageUrl, isActive }) {
  const timestamp = now();
  const result = db.prepare(`
    INSERT INTO products (name, description, price_cents, download_url, image_url, is_active, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(name.trim(), description.trim(), priceCents, downloadUrl.trim(), imageUrl ? imageUrl.trim() : null, isActive ? 1 : 0, timestamp, timestamp);

  return getProductById(result.lastInsertRowid);
}

function updateProduct(productId, { name, description, priceCents, downloadUrl, imageUrl, isActive }) {
  db.prepare(`
    UPDATE products
    SET name = ?, description = ?, price_cents = ?, download_url = ?, image_url = ?, is_active = ?, updated_at = ?
    WHERE id = ?
  `).run(name.trim(), description.trim(), priceCents, downloadUrl.trim(), imageUrl ? imageUrl.trim() : null, isActive ? 1 : 0, now(), productId);
}

function deleteProduct(productId) {
  db.prepare('UPDATE products SET is_active = 0, updated_at = ? WHERE id = ?').run(now(), productId);
}

function createOrderForProduct(userId, product) {
  const timestamp = now();
  const transaction = db.transaction(() => {
    const orderResult = db.prepare(`
      INSERT INTO orders (user_id, status, total_cents, created_at, updated_at)
      VALUES (?, 'pending', ?, ?, ?)
    `).run(userId, product.price_cents, timestamp, timestamp);

    db.prepare(`
      INSERT INTO order_items (order_id, product_id, product_name, price_cents)
      VALUES (?, ?, ?, ?)
    `).run(orderResult.lastInsertRowid, product.id, product.name, product.price_cents);

    return orderResult.lastInsertRowid;
  });

  const orderId = transaction();
  return getOrderById(orderId);
}

function attachCheckoutSession(orderId, sessionId) {
  db.prepare('UPDATE orders SET stripe_checkout_session_id = ?, updated_at = ? WHERE id = ?').run(sessionId, now(), orderId);
}

function getOrderById(orderId) {
  const order = db.prepare(`
    SELECT o.*, u.email AS user_email, u.name AS user_name
    FROM orders o
    JOIN users u ON u.id = o.user_id
    WHERE o.id = ?
  `).get(orderId);

  if (!order) {
    return null;
  }

  const items = db.prepare(`
    SELECT oi.*, p.download_url
    FROM order_items oi
    JOIN products p ON p.id = oi.product_id
    WHERE oi.order_id = ?
  `).all(orderId);

  return {
    ...order,
    items
  };
}

function getOrderBySessionId(sessionId) {
  const row = db.prepare('SELECT id FROM orders WHERE stripe_checkout_session_id = ?').get(sessionId);
  return row ? getOrderById(row.id) : null;
}

function listOrdersForUser(userId) {
  const orders = db.prepare(`
    SELECT *
    FROM orders
    WHERE user_id = ?
    ORDER BY created_at DESC
  `).all(userId);

  return orders.map((order) => getOrderById(order.id));
}

function listAllOrders() {
  const orders = db.prepare(`
    SELECT o.id
    FROM orders o
    ORDER BY o.created_at DESC
  `).all();

  return orders.map((order) => getOrderById(order.id));
}

function markOrderPaid(orderId, stripeSession = {}) {
  const paymentIntentId = typeof stripeSession.payment_intent === 'string'
    ? stripeSession.payment_intent
    : stripeSession.payment_intent && stripeSession.payment_intent.id
      ? stripeSession.payment_intent.id
      : null;

  db.prepare(`
    UPDATE orders
    SET status = 'paid',
        stripe_payment_intent_id = COALESCE(?, stripe_payment_intent_id),
        paid_at = COALESCE(paid_at, ?),
        updated_at = ?
    WHERE id = ?
  `).run(paymentIntentId, now(), now(), orderId);
}

function updateOrderStatus(orderId, status) {
  const paidAt = status === 'paid' ? now() : null;
  db.prepare(`
    UPDATE orders
    SET status = ?,
        paid_at = CASE WHEN ? IS NOT NULL THEN COALESCE(paid_at, ?) ELSE paid_at END,
        updated_at = ?
    WHERE id = ?
  `).run(status, paidAt, paidAt, now(), orderId);
}

function getPurchasedDownloadsForUser(userId) {
  return db.prepare(`
    SELECT DISTINCT
      o.id AS order_id,
      o.paid_at,
      p.id AS product_id,
      p.name AS product_name,
      p.download_url
    FROM orders o
    JOIN order_items oi ON oi.order_id = o.id
    JOIN products p ON p.id = oi.product_id
    WHERE o.user_id = ? AND o.status = 'paid'
    ORDER BY o.paid_at DESC
  `).all(userId);
}

module.exports = {
  db,
  initializeDatabase,
  createUser,
  findUserByEmail,
  findUserById,
  listUsers,
  updateUserRole,
  updateUserStatus,
  listActiveProducts,
  listAllProducts,
  getProductById,
  createProduct,
  updateProduct,
  deleteProduct,
  createOrderForProduct,
  attachCheckoutSession,
  getOrderById,
  getOrderBySessionId,
  listOrdersForUser,
  listAllOrders,
  markOrderPaid,
  updateOrderStatus,
  getPurchasedDownloadsForUser
};