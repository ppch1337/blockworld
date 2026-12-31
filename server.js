require('dotenv').config();
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const path = require('path');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const NODE_ENV = process.env.NODE_ENV || 'development';
const DATABASE_URL = process.env.DATABASE_URL;
const SESSION_SECRET = process.env.SESSION_SECRET;

if (NODE_ENV === 'production') {
  app.set('trust proxy', 1);
  if (!DATABASE_URL) {
    console.error('DATABASE_URL is required in production. Add a managed PostgreSQL connection string.');
    process.exit(1);
  }
  if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
    console.error('SESSION_SECRET must be set to a unique random string of at least 32 characters in production.');
    process.exit(1);
  }
}

app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '10kb' }));

let pool = null;
let PgSessionStore = null;
if (DATABASE_URL) {
  const { Pool } = require('pg');
  PgSessionStore = require('connect-pg-simple')(session);
  pool = new Pool({
    connectionString: DATABASE_URL,
    // Managed PostgreSQL providers such as Neon require TLS.
    ssl: NODE_ENV === 'production' ? { rejectUnauthorized: false } : undefined,
    max: 5,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 10000
  });
  pool.on('error', err => console.error('Unexpected PostgreSQL pool error:', err.message));
}

const sessionOptions = {
  name: 'blockworld.sid',
  secret: SESSION_SECRET || 'local-development-secret-change-before-deploying-123456',
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: NODE_ENV === 'production',
    maxAge: 1000 * 60 * 60 * 24 * 7
  }
};
if (pool) {
  sessionOptions.store = new PgSessionStore({ pool, createTableIfMissing: true, tableName: 'user_sessions' });
}
app.use(session(sessionOptions));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'Too many attempts. Please wait 15 minutes and try again.' }
});

function publicUser(user) {
  return {
    id: user.id,
    username: user.username,
    email: user.email,
    displayName: user.display_name || user.displayName || user.username,
    bio: user.bio || '',
    createdAt: user.created_at || user.createdAt || null
  };
}
function requireFields(body, fields) {
  return fields.every(field => typeof body[field] === 'string' && body[field].trim().length > 0);
}
function normalizeUser(row) {
  return row ? { id: Number(row.id), username: row.username, email: row.email, password_hash: row.password_hash } : null;
}

async function findUserByLogin(login) {
  if (pool) {
    const result = await pool.query(
      'SELECT id, username, email, password_hash FROM users WHERE lower(username) = lower($1) OR lower(email) = lower($1) LIMIT 1',
      [login]
    );
    return normalizeUser(result.rows[0]);
  }
  // Local fallback for testing only. On Render, DATABASE_URL is required.
  const fs = require('fs');
  const dataDir = path.join(__dirname, 'data');
  const usersFile = path.join(dataDir, 'users.json');
  try {
    return (JSON.parse(fs.readFileSync(usersFile, 'utf8')) || []).find(user =>
      user.username.toLowerCase() === login.toLowerCase() || user.email.toLowerCase() === login.toLowerCase()
    ) || null;
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

async function createUser(username, email, passwordHash) {
  if (pool) {
    const result = await pool.query(
      'INSERT INTO users (username, email, password_hash) VALUES ($1, $2, $3) RETURNING id, username, email, password_hash',
      [username, email, passwordHash]
    );
    return normalizeUser(result.rows[0]);
  }
  const fs = require('fs');
  const dataDir = path.join(__dirname, 'data');
  const usersFile = path.join(dataDir, 'users.json');
  fs.mkdirSync(dataDir, { recursive: true });
  let users = [];
  try { users = JSON.parse(fs.readFileSync(usersFile, 'utf8')); }
  catch (error) { if (error.code !== 'ENOENT') throw error; }
  if (users.some(user => user.username.toLowerCase() === username.toLowerCase() || user.email.toLowerCase() === email.toLowerCase())) {
    const duplicate = new Error('duplicate'); duplicate.code = '23505'; throw duplicate;
  }
  const user = { id: users.reduce((max, item) => Math.max(max, Number(item.id) || 0), 0) + 1, username, email, password_hash: passwordHash, created_at: new Date().toISOString() };
  users.push(user);
  fs.writeFileSync(usersFile, JSON.stringify(users, null, 2), { encoding: 'utf8', mode: 0o600 });
  return user;
}

async function initializeDatabase() {
  if (!pool) {
    console.warn('DATABASE_URL is not set: using local JSON account storage and in-memory sessions. Do not use this mode for public hosting.');
    return;
  }
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      username VARCHAR(20) NOT NULL,
      email VARCHAR(254) NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query('CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower_unique ON users (lower(username))');
  await pool.query('CREATE UNIQUE INDEX IF NOT EXISTS users_email_lower_unique ON users (lower(email))');
  // Add profile fields safely for existing accounts; existing users are preserved.
  await pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS display_name VARCHAR(30) NOT NULL DEFAULT ''");
  await pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS bio VARCHAR(160) NOT NULL DEFAULT ''");
  await pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_outfit JSONB NOT NULL DEFAULT '{}'::jsonb");
  await pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS currency BIGINT NOT NULL DEFAULT 0");
  await pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS currency_claimed_at TIMESTAMPTZ");
  await pool.query(`CREATE TABLE IF NOT EXISTS user_inventory (user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, item_id VARCHAR(80) NOT NULL, purchased_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), PRIMARY KEY (user_id, item_id))`);
  await pool.query("UPDATE users SET display_name = username WHERE display_name = ''");
  await pool.query('SELECT 1');
  console.log('Connected to PostgreSQL; account tables are ready.');
}

app.post('/api/signup', authLimiter, async (req, res) => {
  const body = req.body || {};
  const { username, email, password } = body;
  if (!requireFields(body, ['username', 'email', 'password'])) {
    return res.status(400).json({ error: 'Please fill in every field.' });
  }
  const cleanUsername = username.trim();
  const cleanEmail = email.trim().toLowerCase();
  if (!/^[A-Za-z0-9_]{3,20}$/.test(cleanUsername)) {
    return res.status(400).json({ error: 'Username must be 3–20 characters and use only letters, numbers, or underscores.' });
  }
  if (cleanEmail.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
    return res.status(400).json({ error: 'Please enter a valid email address.' });
  }
  if (password.length < 8 || password.length > 128) {
    return res.status(400).json({ error: 'Password must be between 8 and 128 characters.' });
  }

  try {
    const existingUsername = await findUserByLogin(cleanUsername);
    if (existingUsername && existingUsername.username.toLowerCase() === cleanUsername.toLowerCase()) {
      return res.status(409).json({ error: 'That username is already taken.' });
    }
    const existingEmail = await findUserByLogin(cleanEmail);
    if (existingEmail && existingEmail.email.toLowerCase() === cleanEmail) {
      return res.status(409).json({ error: 'An account with that email already exists.' });
    }
    const passwordHash = await bcrypt.hash(password, 12);
    const user = await createUser(cleanUsername, cleanEmail, passwordHash);
    req.session.regenerate(err => {
      if (err) return res.status(500).json({ error: 'Account created, but sign-in failed. Please log in.' });
      req.session.userId = user.id;
      req.session.save(saveErr => {
        if (saveErr) return res.status(500).json({ error: 'Account created, but sign-in failed. Please log in.' });
        return res.status(201).json({ user: publicUser(user) });
      });
    });
  } catch (error) {
    if (error.code === '23505') return res.status(409).json({ error: 'That username or email is already registered.' });
    console.error('Signup error:', error.message);
    return res.status(500).json({ error: 'Could not create account right now.' });
  }
});

app.post('/api/login', authLimiter, async (req, res) => {
  const body = req.body || {};
  const { username, password } = body;
  if (typeof username !== 'string' || typeof password !== 'string' || !username.trim() || !password) {
    return res.status(400).json({ error: 'Enter your username/email and password.' });
  }
  try {
    const user = await findUserByLogin(username.trim());
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: 'Incorrect username/email or password.' });
    }
    req.session.regenerate(err => {
      if (err) return res.status(500).json({ error: 'Could not start your session. Please try again.' });
      req.session.userId = user.id;
      req.session.save(saveErr => {
        if (saveErr) return res.status(500).json({ error: 'Could not save your session. Please try again.' });
        return res.json({ user: publicUser(user) });
      });
    });
  } catch (error) {
    console.error('Login error:', error.message);
    return res.status(500).json({ error: 'Could not log in right now.' });
  }
});

app.get('/api/me', async (req, res) => {
  if (!req.session.userId) return res.json({ user: null });
  try {
    let user;
    if (pool) {
      const result = await pool.query('SELECT id, username, email, display_name, bio, created_at FROM users WHERE id = $1', [req.session.userId]);
      user = result.rows[0];
    } else {
      const fs = require('fs');
      const usersFile = path.join(__dirname, 'data', 'users.json');
      try { user = JSON.parse(fs.readFileSync(usersFile, 'utf8')).find(item => item.id === req.session.userId); }
      catch (error) { if (error.code !== 'ENOENT') throw error; }
    }
    if (!user) return req.session.destroy(() => res.json({ user: null }));
    return res.json({ user: publicUser(user) });
  } catch (error) {
    console.error('Session lookup error:', error.message);
    return res.status(500).json({ error: 'Could not load account right now.' });
  }
});

// Public profile lookup: never return email addresses or password hashes.
app.get('/api/profile/:username', async (req, res) => {
  const username = String(req.params.username || '').trim();
  if (!/^[A-Za-z0-9_]{3,20}$/.test(username)) return res.status(400).json({ error: 'Enter a valid username.' });
  try {
    if (!pool) {
      const fs = require('fs');
      const usersFile = path.join(__dirname, 'data', 'users.json');
      let users = [];
      try { users = JSON.parse(fs.readFileSync(usersFile, 'utf8')); }
      catch (error) { if (error.code !== 'ENOENT') throw error; }
      const user = users.find(item => item.username.toLowerCase() === username.toLowerCase());
      if (!user) return res.status(404).json({ error: 'We couldn’t find that player.' });
      return res.json({ profile: { username: user.username, displayName: user.display_name || user.displayName || user.username, bio: user.bio || '', createdAt: user.created_at || null, outfit: user.avatar_outfit || user.avatarOutfit || {} } });
    }
    const result = await pool.query(
      'SELECT username, display_name, bio, created_at, avatar_outfit FROM users WHERE lower(username) = lower($1) LIMIT 1',
      [username]
    );
    const user = result.rows[0];
    if (!user) return res.status(404).json({ error: 'We couldn’t find that player.' });
    return res.json({ profile: { username: user.username, displayName: user.display_name || user.username, bio: user.bio || '', createdAt: user.created_at, outfit: user.avatar_outfit || {} } });
  } catch (error) {
    console.error('Public profile lookup error:', error.message);
    return res.status(500).json({ error: 'Could not load that profile right now.' });
  }
});

app.post('/api/profile', async (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Log in to edit your profile.' });
  const body = req.body || {};
  const username = typeof body.username === 'string' ? body.username.trim() : '';
  const displayName = typeof body.displayName === 'string' ? body.displayName.trim() : '';
  const bio = typeof body.bio === 'string' ? body.bio.trim() : '';
  if (!/^[A-Za-z0-9_]{3,20}$/.test(username)) {
    return res.status(400).json({ error: 'Username must be 3–20 characters and use only letters, numbers, or underscores.' });
  }
  if (displayName.length < 1 || displayName.length > 30) return res.status(400).json({ error: 'Display name must be 1–30 characters.' });
  if (bio.length > 160) return res.status(400).json({ error: 'Bio must be 160 characters or fewer.' });
  try {
    if (pool) {
      const result = await pool.query(
        'UPDATE users SET username = $1, display_name = $2, bio = $3 WHERE id = $4 RETURNING id, username, email, display_name, bio, created_at',
        [username, displayName, bio, req.session.userId]
      );
      if (!result.rows[0]) return res.status(404).json({ error: 'Account not found. Please log in again.' });
      return res.json({ user: publicUser(result.rows[0]) });
    }
    const fs = require('fs');
    const usersFile = path.join(__dirname, 'data', 'users.json');
    let users = [];
    try { users = JSON.parse(fs.readFileSync(usersFile, 'utf8')); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    if (users.some(item => item.id !== req.session.userId && item.username.toLowerCase() === username.toLowerCase())) {
      return res.status(409).json({ error: 'That username is already taken.' });
    }
    const user = users.find(item => item.id === req.session.userId);
    if (!user) return res.status(404).json({ error: 'Account not found. Please log in again.' });
    user.username = username; user.display_name = displayName; user.bio = bio;
    fs.writeFileSync(usersFile, JSON.stringify(users, null, 2), { encoding: 'utf8', mode: 0o600 });
    return res.json({ user: publicUser(user) });
  } catch (error) {
    if (error.code === '23505') return res.status(409).json({ error: 'That username is already taken.' });
    console.error('Profile update error:', error.message);
    return res.status(500).json({ error: 'Could not save your profile right now.' });
  }
});


// Username changes cost 10,000 coins. Lock the user row so concurrent requests cannot overspend.
app.post('/api/profile/change-username', async (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Log in to change your username.' });
  const username = typeof (req.body || {}).username === 'string' ? req.body.username.trim() : '';
  if (!/^[A-Za-z0-9_]{3,20}$/.test(username)) return res.status(400).json({ error: 'Username must be 3–20 characters and use only letters, numbers, or underscores.' });
  if (!pool) return res.status(503).json({ error: 'Username changes require the connected PostgreSQL database.' });
  const cost = 10000;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const found = await client.query('SELECT id, username, email, display_name, bio, created_at, currency FROM users WHERE id = $1 FOR UPDATE', [req.session.userId]);
    const user = found.rows[0];
    if (!user) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'Account not found. Please log in again.' }); }
    if (String(user.username).toLowerCase() === username.toLowerCase()) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'That is already your username.' }); }
    const balance = Number(user.currency || 0);
    if (balance < cost) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'Changing your username costs 10,000 coins. You need ' + (cost - balance).toLocaleString() + ' more coins.' }); }
    const taken = await client.query('SELECT id FROM users WHERE LOWER(username) = LOWER($1) AND id <> $2 LIMIT 1', [username, req.session.userId]);
    if (taken.rows.length) { await client.query('ROLLBACK'); return res.status(409).json({ error: 'That username is already taken.' }); }
    const updated = await client.query('UPDATE users SET username = $1, currency = currency - $2 WHERE id = $3 RETURNING id, username, email, display_name, bio, created_at, currency', [username, cost, req.session.userId]);
    await client.query('COMMIT');
    const row = updated.rows[0];
    return res.json({ user: publicUser(row), balance: Number(row.currency || 0), cost });
  } catch (error) {
    try { await client.query('ROLLBACK'); } catch (_) {}
    if (error.code === '23505') return res.status(409).json({ error: 'That username is already taken.' });
    console.error('Username change error:', error.message);
    return res.status(500).json({ error: 'Could not change your username right now.' });
  } finally { client.release(); }
});



const CATALOG_ITEMS = {
  'blockworld-tee': { name: 'BlockWorld Tee', price: 99 },
  'neon-crown': { name: 'Neon Dream Top Hat', price: 349 },
  'og': { name: 'og', price: 650 }
};
app.post('/api/avatar/outfit', async (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Log in to save your avatar.' });
  if (!pool) return res.status(503).json({ error: 'Avatar saving requires the connected database.' });
  const body = req.body || {};
  const outfit = {
    skinColor: /^#[0-9a-fA-F]{6}$/.test(body.skinColor || '') ? body.skinColor : '#ffd83d',
    shirt: body.shirt === 'pixel' ? 'pixel' : 'classic',
    hat: ['none','classic','neon','og','pumpkin'].includes(body.hat) ? body.hat : 'none',
    hats: Array.isArray(body.hats) ? [...new Set(body.hats.filter(id => ['classic','neon-crown','og','pumpkin'].includes(id)))].slice(0, 2) : (['none','classic','neon','og','pumpkin'].includes(body.hat) && body.hat !== 'none' ? [body.hat === 'neon' ? 'neon-crown' : body.hat] : []),
    hairColor: /^#[0-9a-fA-F]{6}$/.test(body.hairColor || '') ? body.hairColor : '#473026',
    hairStyle: body.hairStyle === 'long' ? 'long' : 'short'
  };
  if (Array.isArray(body.hats)) {
    const first = outfit.hats[0];
    outfit.hat = !first ? 'none' : first === 'neon-crown' ? 'neon' : first;
  }
  try {
    await pool.query('UPDATE users SET avatar_outfit = $1::jsonb WHERE id = $2', [JSON.stringify(outfit), req.session.userId]);
    return res.json({ success: true, outfit });
  } catch (error) {
    console.error('Avatar outfit save error:', error.message);
    return res.status(500).json({ error: 'Could not save your avatar right now.' });
  }
});

app.get('/api/catalog/owned', async (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Log in to view your inventory.' });
  if (!pool) return res.status(503).json({ error: 'Catalog purchases require the connected PostgreSQL database.' });
  try { const result = await pool.query('SELECT item_id FROM user_inventory WHERE user_id = $1', [req.session.userId]); return res.json({ items: result.rows.map(row => row.item_id) }); }
  catch (error) { console.error('Inventory lookup error:', error.message); return res.status(500).json({ error: 'Could not load your inventory.' }); }
});
app.post('/api/catalog/purchase', async (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Log in to buy items.' });
  if (!pool) return res.status(503).json({ error: 'Catalog purchases require the connected PostgreSQL database.' });
  const itemId = req.body && req.body.itemId;
  const item = CATALOG_ITEMS[itemId];
  if (!item) return res.status(400).json({ error: 'That item is not available.' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const already = await client.query('SELECT item_id FROM user_inventory WHERE user_id = $1 AND item_id = $2', [req.session.userId, itemId]);
    if (already.rows.length) { await client.query('ROLLBACK'); return res.status(409).json({ error: 'You already own this item.' }); }
    const user = await client.query('SELECT currency FROM users WHERE id = $1 FOR UPDATE', [req.session.userId]);
    if (!user.rows[0]) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'Account not found.' }); }
    const balance = Number(user.rows[0].currency || 0);
    if (balance < item.price) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'You need ' + (item.price - balance) + ' more coins to buy this item.' }); }
    const updated = await client.query('UPDATE users SET currency = currency - $1 WHERE id = $2 RETURNING currency', [item.price, req.session.userId]);
    await client.query('INSERT INTO user_inventory (user_id, item_id) VALUES ($1, $2)', [req.session.userId, itemId]);
    await client.query('COMMIT');
    return res.json({ success: true, itemId, balance: Number(updated.rows[0].currency) });
  } catch (error) {
    try { await client.query('ROLLBACK'); } catch (_) {}
    console.error('Catalog purchase error:', error.message);
    return res.status(500).json({ error: 'Could not complete the purchase right now.' });
  } finally { client.release(); }
});

// Currency wallet and hourly reward. The server chooses the amount and enforces the cooldown.
app.get('/api/currency', async (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Log in to view your wallet.' });
  if (!pool) return res.status(503).json({ error: 'Currency requires the connected PostgreSQL database.' });
  try {
    const result = await pool.query(
      'SELECT currency, currency_claimed_at FROM users WHERE id = $1',
      [req.session.userId]
    );
    if (!result.rows[0]) return res.status(404).json({ error: 'Account not found.' });
    const row = result.rows[0];
    const lastClaim = row.currency_claimed_at ? new Date(row.currency_claimed_at).getTime() : null;
    const nextClaimAt = lastClaim === null ? null : lastClaim + 60 * 60 * 1000;
    return res.json({
      balance: Number(row.currency || 0),
      canClaim: nextClaimAt === null || Date.now() >= nextClaimAt,
      nextClaimAt: nextClaimAt === null ? null : new Date(nextClaimAt).toISOString()
    });
  } catch (error) {
    console.error('Currency lookup error:', error.message);
    return res.status(500).json({ error: 'Could not load your wallet right now.' });
  }
});

app.post('/api/currency/claim', async (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Log in to claim currency.' });
  if (!pool) return res.status(503).json({ error: 'Currency requires the connected PostgreSQL database.' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await client.query(
      'SELECT currency, currency_claimed_at FROM users WHERE id = $1 FOR UPDATE',
      [req.session.userId]
    );
    if (!result.rows[0]) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Account not found.' });
    }
    const row = result.rows[0];
    const now = Date.now();
    const lastClaim = row.currency_claimed_at ? new Date(row.currency_claimed_at).getTime() : null;
    const nextClaimAt = lastClaim === null ? null : lastClaim + 60 * 60 * 1000;
    if (nextClaimAt !== null && now < nextClaimAt) {
      await client.query('ROLLBACK');
      return res.status(429).json({
        error: 'Your next reward is not ready yet.',
        balance: Number(row.currency || 0),
        nextClaimAt: new Date(nextClaimAt).toISOString()
      });
    }
    const reward = Math.floor(Math.random() * 401) + 100;
    const updated = await client.query(
      'UPDATE users SET currency = currency + $1, currency_claimed_at = NOW() WHERE id = $2 RETURNING currency, currency_claimed_at',
      [reward, req.session.userId]
    );
    await client.query('COMMIT');
    return res.json({
      reward,
      balance: Number(updated.rows[0].currency),
      nextClaimAt: new Date(new Date(updated.rows[0].currency_claimed_at).getTime() + 60 * 60 * 1000).toISOString()
    });
  } catch (error) {
    try { await client.query('ROLLBACK'); } catch (_) {}
    console.error('Currency claim error:', error.message);
    return res.status(500).json({ error: 'Could not claim your reward right now.' });
  } finally {
    client.release();
  }
});

// Email-confirmed deletion requests. Confirmation only notifies the owner; it never deletes an account.
app.post('/api/account/deletion-request', authLimiter, async (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Log in to request account deletion.' });
  const resendApiKey = process.env.RESEND_API_KEY;
  const resendFrom = process.env.RESEND_FROM || 'BlockWorld <onboarding@resend.dev>';
  if (!resendApiKey || !pool) return res.status(503).json({ error: 'Email confirmation is not configured. Please contact the site owner.' });
  try {
    const result = await pool.query('SELECT username, email FROM users WHERE id = $1', [req.session.userId]);
    const user = result.rows[0];
    if (!user) return res.status(404).json({ error: 'Account not found. Please log in again.' });
    await pool.query(`CREATE TABLE IF NOT EXISTS account_deletion_confirmations (
      token_hash TEXT PRIMARY KEY, user_id BIGINT NOT NULL, expires_at TIMESTAMPTZ NOT NULL, used_at TIMESTAMPTZ
    )`);
    const crypto = require('crypto');
    const token = crypto.randomBytes(32).toString('hex');
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    await pool.query('DELETE FROM account_deletion_confirmations WHERE expires_at < NOW() OR used_at IS NOT NULL');
    await pool.query('INSERT INTO account_deletion_confirmations (token_hash,user_id,expires_at) VALUES ($1,$2,NOW()+INTERVAL \'30 minutes\')', [tokenHash, req.session.userId]);
    const baseUrl = `${req.protocol}://${req.get('host')}`;
    const confirmUrl = `${baseUrl}/api/account/deletion-confirm/${token}`;
    const response = await fetch('https://api.resend.com/emails', {
      method: 'POST', headers: { Authorization: `Bearer ${resendApiKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from: resendFrom, to: [user.email], subject: 'Confirm your BlockWorld deletion request',
        text: `Hi ${user.username},\n\nClick this link within 30 minutes to confirm that you want to send an account deletion request to the BlockWorld owner:\n\n${confirmUrl}\n\nThis does NOT delete your account. It only sends a request to the owner for manual review. If you did not request this, ignore this email.` }),
      signal: AbortSignal.timeout(15000)
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) {
      await pool.query('DELETE FROM account_deletion_confirmations WHERE token_hash=$1', [tokenHash]);
      console.error('Deletion confirmation email failed:', response.status, body.message || body.name || 'unknown error');
      return res.status(502).json({ error: 'Could not send the confirmation email. Check your email settings and try again.' });
    }
    return res.json({ ok: true, message: 'Check your account email for a confirmation link. It expires in 30 minutes.' });
  } catch (error) {
    console.error('Deletion confirmation request failed:', error.message);
    return res.status(500).json({ error: 'Could not start the confirmation process. Please try again later.' });
  }
});

app.get('/api/account/deletion-confirm/:token', async (req, res) => {
  const ownerEmail = process.env.OWNER_EMAIL;
  const resendApiKey = process.env.RESEND_API_KEY;
  const resendFrom = process.env.RESEND_FROM || 'BlockWorld <onboarding@resend.dev>';
  const crypto = require('crypto');
  const token = req.params.token || '';
  if (!/^[a-f0-9]{64}$/.test(token)) return res.status(400).send('This confirmation link is invalid. Please request a new one from BlockWorld.');
  if (!pool || !ownerEmail || !resendApiKey) return res.status(503).send('Account deletion requests are not configured. Please contact the site owner.');
  try {
    await pool.query(`CREATE TABLE IF NOT EXISTS account_deletion_confirmations (
      token_hash TEXT PRIMARY KEY, user_id BIGINT NOT NULL, expires_at TIMESTAMPTZ NOT NULL, used_at TIMESTAMPTZ
    )`);
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    const client = await pool.connect();
    let row;
    try {
      await client.query('BEGIN');
      const found = await client.query('SELECT user_id FROM account_deletion_confirmations WHERE token_hash=$1 AND used_at IS NULL AND expires_at > NOW() FOR UPDATE', [tokenHash]);
      if (!found.rows.length) { await client.query('ROLLBACK'); return res.status(400).send('This link has expired or has already been used. Please request a new one from BlockWorld.'); }
      const userResult = await client.query('SELECT username,email,created_at FROM users WHERE id=$1', [found.rows[0].user_id]);
      row = userResult.rows[0];
      if (!row) { await client.query('ROLLBACK'); return res.status(404).send('The account could not be found.'); }
      await client.query('UPDATE account_deletion_confirmations SET used_at=NOW() WHERE token_hash=$1', [tokenHash]);
      await client.query('COMMIT');
    } finally { client.release(); }
    const response = await fetch('https://api.resend.com/emails', {
      method:'POST', headers:{Authorization:`Bearer ${resendApiKey}`,'Content-Type':'application/json'},
      body:JSON.stringify({from:resendFrom,to:[ownerEmail],reply_to:row.email,subject:`BlockWorld account deletion request: ${row.username}`,
        text:`A player confirmed their account deletion request.\n\nUsername: ${row.username}\nAccount email: ${row.email}\nAccount created: ${row.created_at || 'unknown'}\n\nThis is a request only. No account has been deleted. Please review and process it manually.`}),
      signal:AbortSignal.timeout(15000)
    });
    const body = await response.json().catch(()=>({}));
    if (!response.ok) { console.error('Confirmed deletion request email failed:',response.status,body.message||body.name||'unknown error'); return res.status(502).send('Your confirmation was recorded, but the owner notification could not be sent. Please contact the site owner directly.'); }
    return res.status(200).send('<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>BlockWorld request confirmed</title></head><body style="font-family:Arial,sans-serif;max-width:600px;margin:12vh auto;padding:24px;color:#252044"><h1>Request confirmed!</h1><p>Your account deletion request has been emailed to the BlockWorld owner for manual review.</p><p><strong>Your account has not been deleted.</strong> The owner will review your request.</p><p><a href="/">Return to BlockWorld</a></p></body></html>');
  } catch (error) {
    console.error('Deletion confirmation failed:', error.message);
    return res.status(500).send('We could not process this confirmation right now. Please try again later.');
  }
});

app.post('/api/logout', (req, res) => {
  req.session.destroy(err => {
    res.clearCookie('blockworld.sid', { httpOnly: true, sameSite: 'lax', secure: NODE_ENV === 'production' });
    if (err) return res.status(500).json({ error: 'Could not log out. Please try again.' });
    return res.json({ ok: true });
  });
});

app.get('/healthz', (_req, res) => res.json({ ok: true }));
app.use(express.static(path.join(__dirname, 'public')));
app.get('*', (_req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

async function start() {
  try {
    await initializeDatabase();
    app.listen(PORT, () => console.log(`BlockWorld is running on port ${PORT}`));
  } catch (error) {
    console.error('Could not initialize BlockWorld database:', error.message);
    process.exit(1);
  }
}
start();
