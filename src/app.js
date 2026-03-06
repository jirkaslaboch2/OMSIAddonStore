require('dotenv').config();

const crypto = require('crypto');
const path = require('path');
const bcrypt = require('bcryptjs');
const express = require('express');
const session = require('express-session');
const SQLiteStoreFactory = require('connect-sqlite3');

const {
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
} = require('./services/db');
const { requireAuth, requireAdmin } = require('./middleware/auth');

const app = express();
const SQLiteStore = SQLiteStoreFactory(session);
const stripe = process.env.STRIPE_SECRET_KEY ? require('stripe')(process.env.STRIPE_SECRET_KEY) : null;

const config = {
  port: Number(process.env.PORT || 3000),
  baseUrl: process.env.BASE_URL || 'http://localhost:3000',
  sessionSecret: process.env.SESSION_SECRET || 'unsafe-development-session-secret',
  downloadTokenSecret: process.env.DOWNLOAD_TOKEN_SECRET || 'unsafe-development-download-secret',
  stripeWebhookSecret: process.env.STRIPE_WEBHOOK_SECRET || '',
  adminEmail: process.env.ADMIN_EMAIL || 'admin@example.com',
  adminPassword: process.env.ADMIN_PASSWORD || 'ChangeThisAdminPassword123!'
};

initializeDatabase({
  adminEmail: config.adminEmail,
  adminPassword: config.adminPassword
});

function centsToCurrency(cents) {
  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency: 'USD'
  }).format(cents / 100);
}

function setFlash(req, type, message) {
  req.session.flash = { type, message };
  req.flash = req.session.flash;
}

function normalizeEmail(value) {
  return String(value || '').trim().toLowerCase();
}

function createDownloadToken(orderId, productId, userId) {
  const payload = `${orderId}:${productId}:${userId}`;
  const signature = crypto
    .createHmac('sha256', config.downloadTokenSecret)
    .update(payload)
    .digest('hex');

  return Buffer.from(`${payload}:${signature}`).toString('base64url');
}

function parseDownloadToken(token) {
  try {
    const raw = Buffer.from(token, 'base64url').toString('utf8');
    const [orderId, productId, userId, signature] = raw.split(':');
    const payload = `${orderId}:${productId}:${userId}`;
    const expectedSignature = crypto
      .createHmac('sha256', config.downloadTokenSecret)
      .update(payload)
      .digest('hex');

    if (signature !== expectedSignature) {
      return null;
    }

    return {
      orderId: Number(orderId),
      productId: Number(productId),
      userId: Number(userId)
    };
  } catch (error) {
    return null;
  }
}

function buildDownloadLinks(userId, items) {
  return items.map((item) => ({
    ...item,
    secure_link: `/downloads/${createDownloadToken(item.order_id || item.orderId, item.product_id || item.productId, userId)}`
  }));
}

function checkoutEnabled() {
  return Boolean(stripe && config.baseUrl);
}

app.post('/stripe/webhook', express.raw({ type: 'application/json' }), (req, res) => {
  if (!stripe || !config.stripeWebhookSecret) {
    return res.status(200).send('Stripe webhook disabled.');
  }

  const signature = req.headers['stripe-signature'];
  let event;

  try {
    event = stripe.webhooks.constructEvent(req.body, signature, config.stripeWebhookSecret);
  } catch (error) {
    return res.status(400).send(`Webhook Error: ${error.message}`);
  }

  if (event.type === 'checkout.session.completed') {
    const checkoutSession = event.data.object;
    const orderId = Number(checkoutSession.metadata && checkoutSession.metadata.orderId);
    if (orderId) {
      markOrderPaid(orderId, checkoutSession);
    }
  }

  return res.json({ received: true });
});

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use('/public', express.static(path.join(process.cwd(), 'public')));
app.use(express.urlencoded({ extended: false }));
app.use(express.json());
app.use(session({
  store: new SQLiteStore({
    db: 'sessions.sqlite',
    dir: path.join(process.cwd(), 'data')
  }),
  secret: config.sessionSecret,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    maxAge: 1000 * 60 * 60 * 24 * 7
  }
}));

app.use((req, res, next) => {
  const user = req.session.userId ? findUserById(req.session.userId) : null;
  if (!user && req.session.userId) {
    req.session.userId = null;
  }

  req.user = user && user.is_active ? user : null;
  res.locals.currentUser = req.user;
  req.flash = req.session.flash || null;
  res.locals.flash = req.flash;
  res.locals.currentPath = req.path;
  res.locals.checkoutEnabled = checkoutEnabled();
  res.locals.currency = centsToCurrency;
  req.session.flash = null;
  next();
});

app.get('/', (req, res) => {
  const products = listActiveProducts();
  res.render('index', {
    pageTitle: 'OMSI Addon Store',
    products
  });
});

app.get('/register', (req, res) => {
  res.render('auth/register', {
    pageTitle: 'Create Account',
    form: { name: '', email: '' }
  });
});

app.post('/register', async (req, res) => {
  const name = String(req.body.name || '').trim();
  const email = normalizeEmail(req.body.email);
  const password = String(req.body.password || '');

  if (!name || !email || password.length < 8) {
    setFlash(req, 'danger', 'Name, email and a password with at least 8 characters are required.');
    return res.status(400).render('auth/register', {
      pageTitle: 'Create Account',
      form: { name, email }
    });
  }

  if (findUserByEmail(email)) {
    setFlash(req, 'danger', 'An account with that email already exists.');
    return res.status(409).render('auth/register', {
      pageTitle: 'Create Account',
      form: { name, email }
    });
  }

  const passwordHash = await bcrypt.hash(password, 12);
  const user = createUser({ email, passwordHash, name });
  req.session.userId = user.id;
  setFlash(req, 'success', 'Your account has been created.');
  return res.redirect('/dashboard');
});

app.get('/login', (req, res) => {
  res.render('auth/login', {
    pageTitle: 'Log In',
    form: { email: '' }
  });
});

app.post('/login', async (req, res) => {
  const email = normalizeEmail(req.body.email);
  const password = String(req.body.password || '');
  const user = findUserByEmail(email);

  if (!user || !user.is_active) {
    setFlash(req, 'danger', 'Invalid credentials.');
    return res.status(401).render('auth/login', {
      pageTitle: 'Log In',
      form: { email }
    });
  }

  const validPassword = await bcrypt.compare(password, user.password_hash);
  if (!validPassword) {
    setFlash(req, 'danger', 'Invalid credentials.');
    return res.status(401).render('auth/login', {
      pageTitle: 'Log In',
      form: { email }
    });
  }

  req.session.userId = user.id;
  const redirectTarget = req.session.returnTo || '/dashboard';
  req.session.returnTo = null;
  setFlash(req, 'success', 'You are now logged in.');
  return res.redirect(redirectTarget);
});

app.post('/logout', (req, res) => {
  req.session.destroy(() => {
    res.redirect('/');
  });
});

app.post('/checkout/:productId', requireAuth, async (req, res) => {
  if (!stripe) {
    setFlash(req, 'warning', 'Stripe is not configured yet. Add your Stripe keys in .env first.');
    return res.redirect('/');
  }

  const productId = Number(req.params.productId);
  const product = getProductById(productId);
  if (!product || !product.is_active) {
    setFlash(req, 'danger', 'Product not found.');
    return res.redirect('/');
  }

  try {
    const order = createOrderForProduct(req.user.id, product);
    const checkoutSession = await stripe.checkout.sessions.create({
      mode: 'payment',
      payment_method_types: ['card'],
      customer_email: req.user.email,
      metadata: {
        orderId: String(order.id),
        userId: String(req.user.id),
        productId: String(product.id)
      },
      line_items: [
        {
          quantity: 1,
          price_data: {
            currency: 'usd',
            unit_amount: product.price_cents,
            product_data: {
              name: product.name,
              description: product.description
            }
          }
        }
      ],
      success_url: `${config.baseUrl}/checkout/success?session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${config.baseUrl}/dashboard`
    });

    attachCheckoutSession(order.id, checkoutSession.id);
    return res.redirect(303, checkoutSession.url);
  } catch (error) {
    setFlash(req, 'danger', `Unable to create checkout session: ${error.message}`);
    return res.redirect('/');
  }
});

app.get('/checkout/success', requireAuth, async (req, res) => {
  if (!stripe) {
    setFlash(req, 'warning', 'Stripe is not configured yet.');
    return res.redirect('/dashboard');
  }

  const sessionId = String(req.query.session_id || '');
  if (!sessionId) {
    setFlash(req, 'warning', 'Missing checkout session.');
    return res.redirect('/dashboard');
  }

  try {
    const checkoutSession = await stripe.checkout.sessions.retrieve(sessionId);
    const orderId = Number(checkoutSession.metadata && checkoutSession.metadata.orderId);
    const order = getOrderById(orderId) || getOrderBySessionId(sessionId);

    if (!order || order.user_id !== req.user.id) {
      setFlash(req, 'danger', 'Order not found.');
      return res.redirect('/dashboard');
    }

    if (checkoutSession.payment_status === 'paid' && order.status !== 'paid') {
      markOrderPaid(order.id, checkoutSession);
    }

    const refreshedOrder = getOrderById(order.id);
    const downloadLinks = refreshedOrder.status === 'paid'
      ? buildDownloadLinks(req.user.id, refreshedOrder.items.map((item) => ({
          order_id: refreshedOrder.id,
          product_id: item.product_id,
          product_name: item.product_name,
          download_url: item.download_url
        })))
      : [];

    return res.render('checkout-success', {
      pageTitle: 'Payment Complete',
      order: refreshedOrder,
      downloadLinks
    });
  } catch (error) {
    setFlash(req, 'danger', `Unable to verify checkout session: ${error.message}`);
    return res.redirect('/dashboard');
  }
});

app.get('/dashboard', requireAuth, (req, res) => {
  const orders = listOrdersForUser(req.user.id).map((order) => ({
    ...order,
    downloads: order.status === 'paid'
      ? buildDownloadLinks(req.user.id, order.items.map((item) => ({
          order_id: order.id,
          product_id: item.product_id,
          product_name: item.product_name,
          download_url: item.download_url
        })))
      : []
  }));
  const purchasedDownloads = buildDownloadLinks(req.user.id, getPurchasedDownloadsForUser(req.user.id));

  res.render('dashboard/index', {
    pageTitle: 'Your Dashboard',
    orders,
    purchasedDownloads
  });
});

app.get('/downloads/:token', requireAuth, (req, res) => {
  const tokenPayload = parseDownloadToken(req.params.token);
  if (!tokenPayload || tokenPayload.userId !== req.user.id) {
    setFlash(req, 'danger', 'Invalid download link.');
    return res.redirect('/dashboard');
  }

  const order = getOrderById(tokenPayload.orderId);
  if (!order || order.user_id !== req.user.id || order.status !== 'paid') {
    setFlash(req, 'danger', 'This download is not available.');
    return res.redirect('/dashboard');
  }

  const item = order.items.find((orderItem) => orderItem.product_id === tokenPayload.productId);
  if (!item) {
    setFlash(req, 'danger', 'This download is not available.');
    return res.redirect('/dashboard');
  }

  return res.redirect(item.download_url);
});

app.get('/admin', requireAdmin, (req, res) => {
  return res.redirect('/admin/products');
});

app.get('/admin/users', requireAdmin, (req, res) => {
  res.render('admin/users', {
    pageTitle: 'Manage Users',
    users: listUsers()
  });
});

app.post('/admin/users/:userId/role', requireAdmin, (req, res) => {
  const userId = Number(req.params.userId);
  const targetUser = findUserById(userId);
  if (!targetUser) {
    setFlash(req, 'danger', 'User not found.');
    return res.redirect('/admin/users');
  }

  updateUserRole(userId, req.body.is_admin === '1');
  setFlash(req, 'success', 'User role updated.');
  return res.redirect('/admin/users');
});

app.post('/admin/users/:userId/status', requireAdmin, (req, res) => {
  const userId = Number(req.params.userId);
  const targetUser = findUserById(userId);
  if (!targetUser) {
    setFlash(req, 'danger', 'User not found.');
    return res.redirect('/admin/users');
  }

  if (targetUser.id === req.user.id && req.body.is_active !== '1') {
    setFlash(req, 'danger', 'You cannot deactivate your own account.');
    return res.redirect('/admin/users');
  }

  updateUserStatus(userId, req.body.is_active === '1');
  setFlash(req, 'success', 'User status updated.');
  return res.redirect('/admin/users');
});

app.get('/admin/orders', requireAdmin, (req, res) => {
  res.render('admin/orders', {
    pageTitle: 'Manage Orders',
    orders: listAllOrders()
  });
});

app.post('/admin/orders/:orderId/status', requireAdmin, (req, res) => {
  const orderId = Number(req.params.orderId);
  const status = String(req.body.status || 'pending');
  const validStatuses = new Set(['pending', 'paid', 'cancelled', 'refunded']);

  if (!validStatuses.has(status)) {
    setFlash(req, 'danger', 'Invalid order status.');
    return res.redirect('/admin/orders');
  }

  updateOrderStatus(orderId, status);
  setFlash(req, 'success', 'Order status updated.');
  return res.redirect('/admin/orders');
});

app.get('/admin/products', requireAdmin, (req, res) => {
  res.render('admin/products', {
    pageTitle: 'Manage Products',
    products: listAllProducts()
  });
});

app.get('/admin/products/new', requireAdmin, (req, res) => {
  res.render('admin/product-form', {
    pageTitle: 'New Product',
    product: null,
    formAction: '/admin/products',
    submitLabel: 'Create Product'
  });
});

app.post('/admin/products', requireAdmin, (req, res) => {
  try {
    const priceCents = Number(req.body.price_cents);
    createProduct({
      name: String(req.body.name || ''),
      description: String(req.body.description || ''),
      priceCents,
      downloadUrl: String(req.body.download_url || ''),
      imageUrl: String(req.body.image_url || ''),
      isActive: req.body.is_active === '1'
    });
    setFlash(req, 'success', 'Product created.');
    return res.redirect('/admin/products');
  } catch (error) {
    setFlash(req, 'danger', `Unable to create product: ${error.message}`);
    return res.redirect('/admin/products/new');
  }
});

app.get('/admin/products/:productId/edit', requireAdmin, (req, res) => {
  const product = getProductById(Number(req.params.productId));
  if (!product) {
    setFlash(req, 'danger', 'Product not found.');
    return res.redirect('/admin/products');
  }

  return res.render('admin/product-form', {
    pageTitle: 'Edit Product',
    product,
    formAction: `/admin/products/${product.id}`,
    submitLabel: 'Save Changes'
  });
});

app.post('/admin/products/:productId', requireAdmin, (req, res) => {
  const productId = Number(req.params.productId);
  const product = getProductById(productId);
  if (!product) {
    setFlash(req, 'danger', 'Product not found.');
    return res.redirect('/admin/products');
  }

  try {
    updateProduct(productId, {
      name: String(req.body.name || ''),
      description: String(req.body.description || ''),
      priceCents: Number(req.body.price_cents),
      downloadUrl: String(req.body.download_url || ''),
      imageUrl: String(req.body.image_url || ''),
      isActive: req.body.is_active === '1'
    });
    setFlash(req, 'success', 'Product updated.');
    return res.redirect('/admin/products');
  } catch (error) {
    setFlash(req, 'danger', `Unable to update product: ${error.message}`);
    return res.redirect(`/admin/products/${productId}/edit`);
  }
});

app.post('/admin/products/:productId/delete', requireAdmin, (req, res) => {
  deleteProduct(Number(req.params.productId));
  setFlash(req, 'success', 'Product archived and hidden from the storefront.');
  return res.redirect('/admin/products');
});

app.use((req, res) => {
  res.status(404).render('404', {
    pageTitle: 'Page Not Found'
  });
});

app.listen(config.port, () => {
  console.log(`OMSI Addon Store listening on ${config.baseUrl}`);
});