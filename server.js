const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const DB_FILE = path.join(__dirname, 'portal_database.json');
const ADMIN_PIN = String(process.env.ADMIN_PIN || 'ADMIN2026').trim().toUpperCase();

app.use(cors());
app.use(express.json({ limit: '5mb' }));
app.use(express.static(__dirname));

const DEFAULT_DB = {
  allowedMembers: [
    { rollId: '23951A0206', name: 'K Karthik', passcode: '206', active: true },
    { rollId: '23951A0221', name: 'Sai teja', passcode: '221', active: true },
    { rollId: '23951A0225', name: 'Tapasi Maity', passcode: '225', active: true }
  ],
  attempts: [],
  customQuestions: {
    sec1_read: [],
    sec2_repeat: [],
    sec3_jam: [],
    sec4_grammar: []
  }
};

function readDB() {
  try {
    if (!fs.existsSync(DB_FILE)) {
      fs.writeFileSync(DB_FILE, JSON.stringify(DEFAULT_DB, null, 2), 'utf8');
      return JSON.parse(JSON.stringify(DEFAULT_DB));
    }
    const raw = fs.readFileSync(DB_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    const cq = parsed.customQuestions && typeof parsed.customQuestions === 'object' ? parsed.customQuestions : {};

    return {
      allowedMembers: Array.isArray(parsed.allowedMembers) ? parsed.allowedMembers : DEFAULT_DB.allowedMembers,
      attempts: Array.isArray(parsed.attempts) ? parsed.attempts : [],
      customQuestions: {
        sec1_read: Array.isArray(cq.sec1_read) ? cq.sec1_read : [],
        sec2_repeat: Array.isArray(cq.sec2_repeat) ? cq.sec2_repeat : [],
        sec3_jam: Array.isArray(cq.sec3_jam) ? cq.sec3_jam : [],
        sec4_grammar: Array.isArray(cq.sec4_grammar) ? cq.sec4_grammar : []
      }
    };
  } catch (err) {
    console.error('Database read error:', err);
    return JSON.parse(JSON.stringify(DEFAULT_DB));
  }
}

function writeDB(data) {
  try {
    fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2), 'utf8');
  } catch (err) {
    console.error('Database write error:', err);
  }
}

// Health Check
app.get('/api/health', (req, res) => {
  res.json({ ok: true, status: 'online', timestamp: new Date().toISOString() });
});

// Candidate Login Verification
app.post(['/api/login', '/api/auth/member'], (req, res) => {
  const { rollId, passcode } = req.body || {};
  if (!rollId || !passcode) {
    return res.status(400).json({ ok: false, success: false, error: 'Roll ID and Access Passcode are required.' });
  }

  const db = readDB();
  const member = db.allowedMembers.find(
    m =>
      String(m.rollId || '').trim().toUpperCase() === String(rollId).trim().toUpperCase() &&
      String(m.passcode || '').trim() === String(passcode).trim() &&
      m.active !== false
  );

  if (!member) {
    return res.status(401).json({ ok: false, success: false, error: 'Access Denied: Invalid Roll ID or Passcode.' });
  }

  const session = {
    role: 'candidate',
    rollId: member.rollId.toUpperCase(),
    name: member.name
  };
  res.json({ ok: true, success: true, user: session, session });
});

// Admin Master PIN Verification
app.post(['/api/admin/verify', '/api/auth/admin'], (req, res) => {
  const { pin } = req.body || {};
  if (String(pin || '').trim().toUpperCase() === ADMIN_PIN) {
    return res.json({ ok: true, success: true });
  }
  res.status(401).json({ ok: false, success: false, error: 'Access Denied: Invalid Admin Master PIN.' });
});

// Combined Portal Bootstrap Endpoint
app.get('/api/portal-data', (req, res) => {
  const db = readDB();
  res.json({
    ok: true,
    attempts: db.attempts,
    customQuestions: db.customQuestions,
    allowedMembers: db.allowedMembers.map(({ rollId, name, active }) => ({ rollId, name, active }))
  });
});

// Whitelist Member Endpoints
app.get('/api/members', (req, res) => {
  const db = readDB();
  res.json({ ok: true, members: db.allowedMembers, allowedMembers: db.allowedMembers });
});

app.post('/api/admin/members', (req, res) => {
  const { pin } = req.body || {};
  if (String(pin || '').trim().toUpperCase() !== ADMIN_PIN) {
    return res.status(401).json({ ok: false, error: 'Unauthorized' });
  }
  const db = readDB();
  res.json({ ok: true, members: db.allowedMembers, allowedMembers: db.allowedMembers });
});

app.post(['/api/members', '/api/admin/members/add'], (req, res) => {
  const { pin, name, rollId, passcode } = req.body || {};
  if (pin !== undefined && String(pin).trim().toUpperCase() !== ADMIN_PIN) {
    return res.status(401).json({ ok: false, error: 'Unauthorized' });
  }
  if (!name || !rollId || !passcode) {
    return res.status(400).json({ ok: false, error: 'Name, Roll ID, and Passcode are required.' });
  }

  const db = readDB();
  const normalizedId = String(rollId).trim().toUpperCase();
  const memberObj = {
    rollId: normalizedId,
    name: String(name).trim(),
    passcode: String(passcode).trim(),
    active: true
  };

  const idx = db.allowedMembers.findIndex(m => String(m.rollId || '').toUpperCase() === normalizedId);
  if (idx >= 0) {
    db.allowedMembers[idx] = memberObj;
  } else {
    db.allowedMembers.push(memberObj);
  }

  writeDB(db);
  res.json({ ok: true, members: db.allowedMembers, allowedMembers: db.allowedMembers });
});

app.delete('/api/members/:rollId', (req, res) => {
  const rollId = String(req.params.rollId || '').trim().toUpperCase();
  const db = readDB();
  db.allowedMembers = db.allowedMembers.filter(m => String(m.rollId || '').toUpperCase() !== rollId);
  writeDB(db);
  res.json({ ok: true, members: db.allowedMembers, allowedMembers: db.allowedMembers });
});

app.post('/api/admin/members/remove', (req, res) => {
  const { pin, rollId } = req.body || {};
  if (String(pin || '').trim().toUpperCase() !== ADMIN_PIN) {
    return res.status(401).json({ ok: false, error: 'Unauthorized' });
  }
  const db = readDB();
  db.allowedMembers = db.allowedMembers.filter(
    m => String(m.rollId || '').toUpperCase() !== String(rollId || '').trim().toUpperCase()
  );
  writeDB(db);
  res.json({ ok: true, members: db.allowedMembers, allowedMembers: db.allowedMembers });
});

// Assessment Attempts & Leaderboard Endpoints
app.get('/api/attempts', (req, res) => {
  const db = readDB();
  res.json({ ok: true, attempts: db.attempts });
});

app.post('/api/attempts', (req, res) => {
  const attempt = req.body || {};
  if (!attempt.candidate) {
    return res.status(400).json({ ok: false, error: 'Invalid attempt payload.' });
  }

  const db = readDB();
  db.attempts.unshift({
    ...attempt,
    serverTimestamp: new Date().toISOString()
  });
  db.attempts = db.attempts.slice(0, 200);
  writeDB(db);
  res.json({ ok: true, attempts: db.attempts });
});

// Custom Questions Endpoints (Aligned with sec1_read, sec2_repeat, sec3_jam, sec4_grammar)
app.get('/api/questions/custom', (req, res) => {
  const db = readDB();
  res.json({ ok: true, customQuestions: db.customQuestions });
});

app.post(['/api/questions/custom', '/api/admin/questions'], (req, res) => {
  const { pin, sec, subCat, prompt, options, answer } = req.body || {};
  if (pin !== undefined && String(pin).trim().toUpperCase() !== ADMIN_PIN) {
    return res.status(401).json({ ok: false, error: 'Unauthorized' });
  }
  if (!prompt || !String(prompt).trim()) {
    return res.status(400).json({ ok: false, error: 'Question prompt is required.' });
  }

  const db = readDB();
  const cleanPrompt = String(prompt).trim();

  if (sec === 'sec1_read') {
    db.customQuestions.sec1_read.unshift(cleanPrompt);
  } else if (sec === 'sec2_repeat') {
    db.customQuestions.sec2_repeat.unshift(cleanPrompt);
  } else if (sec === 'sec3_jam') {
    db.customQuestions.sec3_jam.unshift(cleanPrompt);
  } else if (sec === 'sec4_grammar') {
    db.customQuestions.sec4_grammar.unshift({
      id: `custom_gram_${Date.now()}`,
      category: subCat || 'English Grammar',
      question: cleanPrompt,
      options: Array.isArray(options) ? options : [],
      answer: String(answer || '').trim()
    });
  } else {
    return res.status(400).json({ ok: false, error: 'Invalid section identifier.' });
  }

  writeDB(db);
  res.json({ ok: true, customQuestions: db.customQuestions });
});

// SPA / Front-End Fallback
app.use((req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, () => {
  console.log('=========================================================');
  console.log(`Cognizant Communication Assessment Server Running on ${PORT}`);
  console.log('=========================================================');
});
