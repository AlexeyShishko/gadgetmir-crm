const express = require('express');
const { Low } = require('lowdb');
const { JSONFile } = require('lowdb/node');
const { v4: uuidv4 } = require('uuid');
const crypto = require('crypto');
const path = require('path');
const nodemailer = require('nodemailer');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.static('public'));

function hashPassword(pw) {
  return crypto.createHash('sha256').update(pw).digest('hex');
}

const file = path.join(__dirname, 'db.json');
const adapter = new JSONFile(file);
const db = new Low(adapter, { accounts: [], users: [], deals: [], comments: [] });

async function initDB() {
  await db.read();
  if (!db.data) {
    db.data = { accounts: [], users: [], deals: [], comments: [] };
    await db.write();
  }
  if (!db.data.accounts) db.data.accounts = [];
}

let activeSessions = {};

function requireAuth(req, res, next) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token || !activeSessions[token]) {
    return res.status(401).json({ error: 'Необходима авторизация' });
  }
  req.user = activeSessions[token];
  req.token = token;
  next();
}

// ==================== AUTH ====================

app.post('/api/auth/register', (req, res) => {
  const { email, password, fullName, role } = req.body;
  if (!email || !password || !fullName) {
    return res.status(400).json({ error: 'Email, пароль и ФИО обязательны' });
  }
  const exists = db.data.accounts.find(a => a.email === email);
  if (exists) {
    return res.status(400).json({ error: 'Пользователь с таким email уже существует' });
  }
  const account = {
    id: uuidv4(),
    email,
    password: hashPassword(password),
    fullName,
    role: role || 'manager',
    createdAt: new Date().toISOString(),
  };
  db.data.accounts.push(account);
  db.write();

  const token = uuidv4();
  activeSessions[token] = { id: account.id, email: account.email, fullName: account.fullName, role: account.role };
  res.status(201).json({ user: activeSessions[token], token });
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ error: 'Email и пароль обязательны' });
  }
  const account = db.data.accounts.find(a => a.email === email);
  if (!account || account.password !== hashPassword(password)) {
    return res.status(401).json({ error: 'Неверный email или пароль' });
  }
  const token = uuidv4();
  activeSessions[token] = { id: account.id, email: account.email, fullName: account.fullName, role: account.role };
  res.json({ user: activeSessions[token], token });
});

app.post('/api/auth/logout', requireAuth, (req, res) => {
  delete activeSessions[req.token];
  res.json({ ok: true });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json({ user: req.user });
});

// ==================== PASSWORD RESET ====================

let resetCodes = {}; // { email: { code, expiresAt } }

const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: process.env.GMAIL_USER,
    pass: process.env.GMAIL_PASS,
  },
});

app.post('/api/auth/forgot-password', async (req, res) => {
  const { email } = req.body;
  if (!email) return res.status(400).json({ error: 'Email обязателен' });
  const account = db.data.accounts.find(a => a.email === email);
  if (!account) return res.status(404).json({ error: 'Аккаунт не найден' });
  const code = String(Math.floor(100000 + Math.random() * 900000));
  resetCodes[email] = { code, expiresAt: Date.now() + 15 * 60 * 1000 };
  try {
    await transporter.sendMail({
      from: process.env.GMAIL_USER,
      to: email,
      subject: 'ООО «ГаджетМир» — Сброс пароля',
      html: `<div style="font-family:sans-serif;padding:20px">
        <h2>Сброс пароля</h2>
        <p>Ваш код для сброса пароля:</p>
        <div style="font-size:32px;font-weight:bold;letter-spacing:8px;color:#6366f1;margin:20px 0">${code}</div>
        <p style="color:#888">Код действителен 15 минут.</p>
      </div>`,
    });
    res.json({ ok: true, message: 'Код отправлен на email' });
  } catch (err) {
    console.error('Email send error:', err.message);
    res.status(500).json({ error: 'Не удалось отправить письмо. Попробуйте позже.' });
  }
});

app.post('/api/auth/reset-password', (req, res) => {
  const { email, code, newPassword } = req.body;
  if (!email || !code || !newPassword) return res.status(400).json({ error: 'Все поля обязательны' });
  if (newPassword.length < 6) return res.status(400).json({ error: 'Пароль минимум 6 символов' });
  const record = resetCodes[email];
  if (!record) return res.status(400).json({ error: 'Запрос на сброс не найден. Запросите код заново.' });
  if (Date.now() > record.expiresAt) { delete resetCodes[email]; return res.status(400).json({ error: 'Код истёк. Запросите заново.' }); }
  if (record.code !== code) return res.status(400).json({ error: 'Неверный код' });
  const account = db.data.accounts.find(a => a.email === email);
  if (!account) return res.status(404).json({ error: 'Аккаунт не найден' });
  account.password = hashPassword(newPassword);
  db.write();
  delete resetCodes[email];
  res.json({ ok: true, message: 'Пароль изменён' });
});

// ==================== USERS ====================

app.get('/api/users', requireAuth, (req, res) => {
  res.json(db.data.users);
});

app.get('/api/users/:id', requireAuth, (req, res) => {
  const user = db.data.users.find(u => u.id === req.params.id);
  if (!user) return res.status(404).json({ error: 'Сотрудник не найден' });
  res.json(user);
});

app.post('/api/users', requireAuth, (req, res) => {
  const { fullName, role, phone } = req.body;
  if (!fullName || !role) {
    return res.status(400).json({ error: 'ФИО и роль обязательны' });
  }
  const user = {
    id: uuidv4(),
    fullName,
    role,
    phone: phone || null,
    createdAt: new Date().toISOString(),
  };
  db.data.users.push(user);
  db.write();
  res.status(201).json(user);
});

app.patch('/api/users/:id', requireAuth, (req, res) => {
  const user = db.data.users.find(u => u.id === req.params.id);
  if (!user) return res.status(404).json({ error: 'Сотрудник не найден' });
  if (req.body.fullName) user.fullName = req.body.fullName;
  if (req.body.role) user.role = req.body.role;
  if (req.body.phone !== undefined) user.phone = req.body.phone;
  db.write();
  res.json(user);
});

app.delete('/api/users/:id', requireAuth, (req, res) => {
  const index = db.data.users.findIndex(u => u.id === req.params.id);
  if (index === -1) return res.status(404).json({ error: 'Сотрудник не найден' });
  db.data.users.splice(index, 1);
  db.write();
  res.status(204).send();
});

// ==================== DEALS ====================

app.get('/api/deals', requireAuth, (req, res) => {
  res.json(db.data.deals.map(d => enrichDeal(d)));
});

app.get('/api/deals/:id', requireAuth, (req, res) => {
  const deal = db.data.deals.find(d => d.id === req.params.id);
  if (!deal) return res.status(404).json({ error: 'Сделка не найдена' });
  const enriched = enrichDeal(deal);
  enriched.comments = db.data.comments
    .filter(c => c.dealId === deal.id)
    .map(c => ({ ...c, user: db.data.users.find(u => u.id === c.userId) }))
    .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
  res.json(enriched);
});

app.get('/api/deals/status/:status', requireAuth, (req, res) => {
  res.json(db.data.deals.filter(d => d.status === req.params.status).map(d => enrichDeal(d)));
});

app.post('/api/deals', requireAuth, (req, res) => {
  const { clientName, clientPhone, objectAddress, purchaseHistory, managerId } = req.body;
  if (!clientName || !clientPhone || !objectAddress) {
    return res.status(400).json({ error: 'ФИО клиента, телефон и адрес обязательны' });
  }
  const deal = {
    id: uuidv4(),
    clientName, clientPhone, objectAddress,
    purchaseHistory: purchaseHistory || null,
    status: 'new',
    managerId: managerId || null,
    creditDocsUrl: null,
    preferredMeasurementTime: null,
    surveyorId: null,
    objectPhotosUrls: null,
    measurementData: null,
    specificationDocUrl: null,
    foremanId: null,
    laborCosts: 0,
    materialCosts: 0,
    creditAmount: 0,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
  db.data.deals.push(deal);
  db.write();
  res.status(201).json(enrichDeal(deal));
});

app.patch('/api/deals/:id', requireAuth, (req, res) => {
  const deal = db.data.deals.find(d => d.id === req.params.id);
  if (!deal) return res.status(404).json({ error: 'Сделка не найдена' });
  ['clientName','clientPhone','objectAddress','purchaseHistory','managerId','creditDocsUrl',
   'preferredMeasurementTime','surveyorId','objectPhotosUrls','measurementData',
   'specificationDocUrl','foremanId','laborCosts','materialCosts','creditAmount'
  ].forEach(f => { if (req.body[f] !== undefined) deal[f] = req.body[f]; });
  deal.updatedAt = new Date().toISOString();
  db.write();
  res.json(enrichDeal(deal));
});

const VALID_TRANSITIONS = {
  new: ['in_progress', 'not_needed'],
  in_progress: ['submission', 'refusal_nd5'],
  submission: ['agreement', 'refusal_nd5'],
  agreement: ['measurements_completed', 'client_refused'],
  measurements_completed: ['production', 'deal_disruption'],
  production: ['in_transit', 'deal_disruption'],
  in_transit: ['on_site', 'deal_disruption'],
  on_site: ['work_in_progress', 'deal_disruption'],
  work_in_progress: ['work_completed', 'deal_disruption'],
  not_needed: [], refusal_nd5: [], client_refused: [], work_completed: [], deal_disruption: [],
};

app.patch('/api/deals/:id/status', requireAuth, (req, res) => {
  const deal = db.data.deals.find(d => d.id === req.params.id);
  if (!deal) return res.status(404).json({ error: 'Сделка не найдена' });
  const { status } = req.body;
  if (!status) return res.status(400).json({ error: 'status обязателен' });
  const allowed = VALID_TRANSITIONS[deal.status];
  if (!allowed || !allowed.includes(status)) {
    return res.status(400).json({ error: `Невозможно: "${deal.status}" → "${status}"`, allowed });
  }
  deal.status = status;
  deal.updatedAt = new Date().toISOString();
  db.write();
  res.json(enrichDeal(deal));
});

app.delete('/api/deals/:id', requireAuth, (req, res) => {
  const index = db.data.deals.findIndex(d => d.id === req.params.id);
  if (index === -1) return res.status(404).json({ error: 'Сделка не найдена' });
  db.data.deals.splice(index, 1);
  db.data.comments = db.data.comments.filter(c => c.dealId !== req.params.id);
  db.write();
  res.status(204).send();
});

// ==================== COMMENTS ====================

app.get('/api/deals/:dealId/comments', requireAuth, (req, res) => {
  res.json(
    db.data.comments
      .filter(c => c.dealId === req.params.dealId)
      .map(c => ({ ...c, user: db.data.users.find(u => u.id === c.userId) }))
      .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))
  );
});

app.post('/api/deals/:dealId/comments', requireAuth, (req, res) => {
  const deal = db.data.deals.find(d => d.id === req.params.dealId);
  if (!deal) return res.status(404).json({ error: 'Сделка не найдена' });
  const { userId, commentText } = req.body;
  if (!userId || !commentText) return res.status(400).json({ error: 'userId и commentText обязательны' });
  const comment = { id: uuidv4(), dealId: req.params.dealId, userId, commentText, createdAt: new Date().toISOString() };
  db.data.comments.push(comment);
  db.write();
  res.status(201).json({ ...comment, user: db.data.users.find(u => u.id === userId) });
});

app.delete('/api/comments/:id', requireAuth, (req, res) => {
  const index = db.data.comments.findIndex(c => c.id === req.params.id);
  if (index === -1) return res.status(404).json({ error: 'Комментарий не найден' });
  db.data.comments.splice(index, 1);
  db.write();
  res.status(204).send();
});

// ==================== HELPERS ====================

function enrichDeal(deal) {
  return {
    ...deal,
    manager: deal.managerId ? db.data.users.find(u => u.id === deal.managerId) : null,
    surveyor: deal.surveyorId ? db.data.users.find(u => u.id === deal.surveyorId) : null,
    foreman: deal.foremanId ? db.data.users.find(u => u.id === deal.foremanId) : null,
    netCommission: (deal.creditAmount || 0) - (deal.laborCosts || 0) - (deal.materialCosts || 0),
  };
}

// ==================== START ====================

initDB().then(() => {
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`✅ ООО «ГаджетМир» CRM запущен: http://localhost:${PORT}`);
    console.log(`📡 Сервер доступен в сети (для публичного доступа запустите lt)`);
  });
});
