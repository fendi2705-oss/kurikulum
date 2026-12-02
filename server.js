const express = require('express');
const path = require('path');
const crypto = require('crypto');
const { db, initDb } = require('./database');

const app = express();
const PORT = process.env.PORT || 3000;
const PUBLIC_DIR = path.join(__dirname, 'public');
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || process.env.EJADUAL_ADMIN_PASSWORD || '';
const SESSION_SECRET = process.env.SESSION_SECRET || '';
const SESSION_HOURS = Math.min(24, Math.max(1, Number(process.env.SESSION_HOURS || 12)));

app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(express.json({ limit: '50mb' }));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  next();
});

// Signed, HttpOnly session cookie. No external authentication service is required.
const COOKIE_NAME = 'ejadual_session';
const loginAttempts = new Map();
function safeHash(value) {
  return crypto.createHash('sha256').update(String(value)).digest();
}
function secureCompare(a, b) {
  return crypto.timingSafeEqual(safeHash(a), safeHash(b));
}
function signSession(payload) {
  return crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
}
function cookieSecure(req) {
  return process.env.NODE_ENV === 'production' || req.secure ? '; Secure' : '';
}
function setSessionCookie(res, req, token, maxAge) {
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${cookieSecure(req)}`);
}
function isAuthenticated(req) {
  if (!SESSION_SECRET) return false;
  const cookieHeader = req.headers.cookie || '';
  const found = cookieHeader.split(';').map(s => s.trim()).find(s => s.startsWith(COOKIE_NAME + '='));
  if (!found) return false;
  const token = found.slice(COOKIE_NAME.length + 1);
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  const [payload, signature] = parts;
  const expected = signSession(payload);
  if (!secureCompare(signature, expected)) return false;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return Number(data.exp) > Date.now();
  } catch {
    return false;
  }
}

// Public login endpoints only. All other API routes are protected below.
app.get('/healthz', (req, res) => res.json({ status: 'ok' }));
app.get('/api/auth/session', (req, res) => res.json({ authenticated: isAuthenticated(req) }));
app.post('/api/auth/login', (req, res) => {
  const ip = req.ip || req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  const attempt = loginAttempts.get(ip) || { count: 0, resetAt: now + 15 * 60 * 1000 };
  if (now > attempt.resetAt) { attempt.count = 0; attempt.resetAt = now + 15 * 60 * 1000; }
  if (attempt.count >= 10) return res.status(429).json({ error: 'Terlalu banyak percubaan. Cuba semula selepas 15 minit.' });
  const password = String((req.body && req.body.password) || '');
  if (!ADMIN_PASSWORD || !secureCompare(password, ADMIN_PASSWORD)) {
    attempt.count += 1;
    loginAttempts.set(ip, attempt);
    return res.status(401).json({ error: 'Kata laluan tidak tepat.' });
  }
  loginAttempts.delete(ip);
  const expiresAt = Date.now() + SESSION_HOURS * 60 * 60 * 1000;
  const payload = Buffer.from(JSON.stringify({ exp: expiresAt })).toString('base64url');
  const token = `${payload}.${signSession(payload)}`;
  setSessionCookie(res, req, token, SESSION_HOURS * 60 * 60);
  res.json({ success: true });
});
app.post('/api/auth/logout', (req, res) => {
  setSessionCookie(res, req, '', 0);
  res.json({ success: true });
});

app.use('/api', (req, res, next) => {
  if (!isAuthenticated(req)) return res.status(401).json({ error: 'Sila log masuk untuk meneruskan.' });
  next();
});

// Helper async DB wrappers
const dbAll = (sql, params = []) => new Promise((res, rej) => db.all(sql, params, (err, rows) => err ? rej(err) : res(rows)));
const dbGet = (sql, params = []) => new Promise((res, rej) => db.get(sql, params, (err, row) => err ? rej(err) : res(row)));
const dbRun = (sql, params = []) => new Promise((res, rej) => db.run(sql, params, function(err) { err ? rej(err) : res(this); }));

function normalizeRoom(room) {
  const value = String(room || '').trim();
  const knownRooms = ['Makmal Sains', 'Bilik Muzik', 'Bengkel RBT', 'Bilik Seni', 'Makmal Bahasa', 'Surau Sekolah'];
  return knownRooms.find(knownRoom => value.includes(knownRoom)) || 'Bilik Darjah';
}

function normalizeDayName(day) {
  const aliases = {
    sunday: 'Sunday', ahad: 'Sunday',
    monday: 'Monday', isnin: 'Monday',
    tuesday: 'Tuesday', selasa: 'Tuesday',
    wednesday: 'Wednesday', rabu: 'Wednesday',
    thursday: 'Thursday', khamis: 'Thursday',
    friday: 'Friday', jumaat: 'Friday',
    saturday: 'Saturday', sabtu: 'Saturday'
  };
  return aliases[String(day || '').trim().toLowerCase()] || '';
}

const normalizedTimetableDaySql = `CASE LOWER(tt.day)
  WHEN 'sunday' THEN 'Sunday' WHEN 'ahad' THEN 'Sunday'
  WHEN 'monday' THEN 'Monday' WHEN 'isnin' THEN 'Monday'
  WHEN 'tuesday' THEN 'Tuesday' WHEN 'selasa' THEN 'Tuesday'
  WHEN 'wednesday' THEN 'Wednesday' WHEN 'rabu' THEN 'Wednesday'
  WHEN 'thursday' THEN 'Thursday' WHEN 'khamis' THEN 'Thursday'
  WHEN 'friday' THEN 'Friday' WHEN 'jumaat' THEN 'Friday'
  WHEN 'saturday' THEN 'Saturday' WHEN 'sabtu' THEN 'Saturday'
  ELSE tt.day END`;

// ── Real clock times ──────────────────────────────────────────────
// Classes can have different period times (e.g. Tahun 1 starts 7.30 and has a
// 15-minute slot), so clashes are checked by clock time, not period number.
const dayKey = day => normalizeDayName(day) || String(day || '').trim().toLowerCase();

/** "07:30 - 08:00", "11:35 - 12:05 PM", "1.00-1.30" → { start, end } in minutes, or null */
function parseTimeRange(text) {
  const m = String(text || '').match(/(\d{1,2})[:.](\d{2})\s*(am|pm|pg|ptg)?\s*[-–—]+\s*(\d{1,2})[:.](\d{2})\s*(am|pm|pg|ptg)?/i);
  if (!m) return null;
  const conv = (h, mi, ap) => {
    h = Number(h); mi = Number(mi); ap = String(ap || '').toLowerCase();
    if ((ap === 'pm' || ap === 'ptg') && h < 12) h += 12;
    else if ((ap === 'am' || ap === 'pg') && h === 12) h = 0;
    else if (!ap && h < 7) h += 12; // school day: 1.00 means 1 pm
    return h * 60 + mi;
  };
  const start = conv(m[1], m[2], m[3]);
  let end = conv(m[4], m[5], m[6]);
  if (end <= start && end + 720 > start) end += 720;
  // A stray "PM" on the end time (e.g. "11:15 - 11:45 PM") would make a 12-hour period: drop the extra 12 hours
  if (end - start > 240 && end - 720 > start) end -= 720;
  return end > start ? { start, end } : null;
}
const rangesOverlap = (a, b) => a.start < b.end && b.start < a.end;
/** Two slots clash when their clock times overlap; without times, when the period number is the same */
function slotsClash(rangeA, periodA, rangeB, periodB) {
  if (rangeA && rangeB) return rangesOverlap(rangeA, rangeB);
  return Number(periodA) === Number(periodB);
}

/** Day key used for per-day times in classConfig[cls].dayTimes, e.g. "sunday" */
const dayTimeKey = day => String(normalizeDayName(day) || day || '').trim().toLowerCase();

/** Time text of a period for a class on a day: per-day time (dayTimes) first, then the class's normal time */
function classPeriodTime(cfg, period, day) {
  if (!cfg) return '';
  const perDay = day ? cfg.dayTimes?.[dayTimeKey(day)]?.[String(Number(period))] : null;
  if (perDay) return perDay;
  const own = (cfg.periods || []).find(p => Number(p.id) === Number(period));
  return (own && own.time) || '';
}

/**
 * Builds rangeFor(className, period, day) from the class settings.
 * className null = master time (the time most classes use that day).
 */
function makeTimeContext(classConfig, masterPeriods) {
  const cache = new Map();
  const masterTime = new Map((masterPeriods || []).map(p => [Number(p.id), p.time]));
  const configs = Object.values(classConfig || {}).filter(Boolean);
  const anyDayTimes = configs.some(c => c.dayTimes && Object.keys(c.dayTimes).length);
  const masterFor = (period, day) => {
    if (day && anyDayTimes) {
      const counts = new Map();
      configs.forEach(cfg => { const t = classPeriodTime(cfg, period, day); if (t) counts.set(t, (counts.get(t) || 0) + 1); });
      const best = [...counts.entries()].sort((a, b) => b[1] - a[1])[0];
      if (best) return best[0];
    }
    return masterTime.get(Number(period));
  };
  const rangeFor = (className, period, day = null) => {
    const key = `${className || ''}|${period}|${day ? dayTimeKey(day) : ''}`;
    if (cache.has(key)) return cache.get(key);
    const own = className ? classPeriodTime(classConfig?.[className], period, day) : '';
    const range = parseTimeRange(own || masterFor(period, day));
    cache.set(key, range);
    return range;
  };
  return { rangeFor };
}

async function loadTimeContext() {
  const rows = await dbAll(`SELECT key, value FROM settings WHERE key IN ('classConfig', 'periods')`);
  const get = k => { const r = rows.find(x => x.key === k); try { return r ? JSON.parse(r.value) : null; } catch { return null; } };
  return makeTimeContext(get('classConfig') || {}, get('periods') || []);
}

/** Another lesson of this teacher whose clock time overlaps (className, day, period) */
async function findTeacherTimeConflict(teacherId, className, day, period, { excludeIds = [], excludeClass = null, ctx = null } = {}) {
  if (!teacherId) return null;
  ctx = ctx || await loadTimeContext();
  const rows = await dbAll(`SELECT id, className, day, period FROM timetable WHERE (teacherId = ? OR teacherId2 = ?) AND (isEvent IS NULL OR isEvent = 0)`, [teacherId, teacherId]);
  const mine = ctx.rangeFor(className, period, day);
  return rows.find(r => !excludeIds.includes(r.id)
    && r.className !== (excludeClass || className)
    && dayKey(r.day) === dayKey(day)
    && slotsClash(mine, period, ctx.rangeFor(r.className, r.period, r.day), r.period)) || null;
}

/**
 * Rehat period of a class on a day: same clock time as the reference class's rehat
 * (Tahun 1 for Tahap 1, Tahun 4 for Tahap 2). Returns { period, matched }.
 */
function makeRehatResolver(classes, classConfig, ctx, rehatT1, rehatT2, rehatByDay = {}) {
  const isT1 = g => /^(tahap|level)\s*1$/i.test(String(g || '').trim());
  const isT2 = g => /^(tahap|level)\s*2$/i.test(String(g || '').trim());
  const pickRef = (pred, year) => {
    const inTahap = classes.filter(c => pred(c.grade));
    return (inTahap.find(c => yearOfClass(c.name) === year) || inTahap[0])?.name || null;
  };
  const ref = { 1: pickRef(isT1, 1), 2: pickRef(isT2, 4) };
  const gradeOf = new Map(classes.map(c => [c.name, c.grade]));
  const resolve = (className, day) => {
    const g = gradeOf.get(className);
    const t = isT1(g) ? 1 : isT2(g) ? 2 : 0;
    const raw = rehatByDay?.[`tahap${t}`]?.[dayTimeKey(day)];
    const override = Number(typeof raw === 'object' && raw ? raw.period : raw) || 0;
    const refOnly = !!(raw && typeof raw === 'object' && raw.refOnly);
    const base = t === 1 ? rehatT1 : t === 2 ? rehatT2 : 0;
    const n = override || base;
    if (!n) return { period: 0, matched: true };
    const refClass = ref[t];
    if (!refClass || refClass === className) return { period: n, matched: true };
    // A per-day rehat for the reference class only: the others keep their usual rehat period
    if (override && refOnly) {
      const normalDay = (classConfig[className]?.days || []).find(d => {
        const r2 = rehatByDay?.[`tahap${t}`]?.[dayTimeKey(d)];
        return !r2;
      });
      if (normalDay) {
        const want0 = ctx.rangeFor(refClass, base, normalDay);
        const periods0 = (classConfig[className]?.periods || []).map(p => Number(p.id));
        let b0 = 0, o0 = 0;
        periods0.forEach(p => { const r = ctx.rangeFor(className, p, normalDay); if (!r || !want0) return;
          const ov = Math.min(r.end, want0.end) - Math.max(r.start, want0.start); if (ov > o0) { o0 = ov; b0 = p; } });
        return { period: b0 || base, matched: true };
      }
      return { period: base, matched: true };
    }
    const want = ctx.rangeFor(refClass, n, day);
    if (!want) return { period: n, matched: true };
    const periods = (classConfig[className]?.periods || []).map(p => Number(p.id));
    let best = 0, bestOv = 0;
    periods.forEach(p => {
      const r = ctx.rangeFor(className, p, day);
      if (!r) return;
      const ov = Math.min(r.end, want.end) - Math.max(r.start, want.start);
      if (ov > bestOv) { bestOv = ov; best = p; }
    });
    const len = want.end - want.start;
    if (best && bestOv >= len * 0.75) return { period: best, matched: true };
    // No period lines up: keep this class's usual rehat (as on a day without a special rehat)
    const normalDay = (classConfig[className]?.days || []).find(d => dayTimeKey(d) !== dayTimeKey(day) && !rehatByDay?.[`tahap${t}`]?.[dayTimeKey(d)]);
    if (normalDay && !resolve._depth) {
      resolve._depth = 1;
      try { const u = resolve(className, normalDay); if (u.matched && u.period) return { period: u.period, matched: false }; }
      finally { resolve._depth = 0; }
    }
    return { period: best || n, matched: false };
  };
  return resolve;
}

/** Tahun of a class from its name: "1 Alfa" / "Tahun 1 Alfa" / "1A" → 1 */
function yearOfClass(className) {
  const m = String(className || '').match(/^\s*(?:tahun|thn|t|year)?\s*([1-6])(?!\d)/i);
  return m ? Number(m[1]) : null;
}
function parseHoursByYear(value) {
  if (!value) return {};
  try {
    const obj = typeof value === 'string' ? JSON.parse(value) : value;
    const out = {};
    Object.entries(obj || {}).forEach(([k, v]) => {
      const year = Number(k), n = Number(v);
      if (year >= 1 && year <= 6 && v !== '' && v !== null && Number.isFinite(n) && n >= 0) out[year] = n;
    });
    return out;
  } catch { return {}; }
}
/** {days:["sunday",...], periods:[1,2]} or null (= any time) */
function parseAllowedSlots(value) {
  if (!value) return null;
  try {
    const v = typeof value === 'string' ? JSON.parse(value) : value;
    if (!v || !Array.isArray(v.days) || !Array.isArray(v.periods)) return null;
    const days = [...new Set(v.days.map(d => String(normalizeDayName(d) || d).toLowerCase()))];
    const periods = [...new Set(v.periods.map(Number).filter(n => Number.isInteger(n) && n > 0))];
    return days.length && periods.length ? { days, periods } : null;
  } catch { return null; }
}

/** Weekly periods of a subject for one class (per-Tahun value if set) */
function subjectHoursForClass(subject, className) {
  const byYear = parseHoursByYear(subject.hoursByYear);
  const year = yearOfClass(className);
  if (year && byYear[year] !== undefined) return byYear[year];
  return Math.max(0, Number(subject.hoursPerWeek) || 0);
}

// 1. Health check
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

app.get('/api/settings', async (req, res) => {
  try {
    const rows = await dbAll(`SELECT key, value FROM settings`);
    const settings = {};
    rows.forEach(row => {
      try { settings[row.key] = JSON.parse(row.value); } catch { settings[row.key] = row.value; }
    });
    res.json(settings);
  } catch (err) {
    const status = /conflict|already has|already assigned/i.test(err.message) ? 409 : 500;
    res.status(status).json({ error: err.message });
  }
});

app.put('/api/settings', async (req, res) => {
  const settings = req.body;
  if (!settings || typeof settings !== 'object' || Array.isArray(settings)) {
    return res.status(400).json({ error: 'Settings must be a JSON object' });
  }
  try {
    for (const [key, value] of Object.entries(settings)) {
      await dbRun(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, [key, JSON.stringify(value)]);
    }
    res.json({ success: true });
  } catch (err) {
    res.status(400).json({ error: `Settings save failed: ${err.message}` });
  }
});


app.post('/api/settings/pin', async (req, res) => {
  try {
    const { pin } = req.body;
    if (!pin) {
      await dbRun(`DELETE FROM settings WHERE key = 'app_pin'`);
      return res.json({ success: true, message: 'PIN removed' });
    }
    const hash = crypto.createHash('sha256').update(pin).digest('hex');
    await dbRun(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, ['app_pin', JSON.stringify(hash)]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/settings/verify-pin', async (req, res) => {
  try {
    const { pin } = req.body;
    const row = await dbGet(`SELECT value FROM settings WHERE key = 'app_pin'`);
    if (!row) return res.json({ success: true }); // No PIN set
    const savedHash = JSON.parse(row.value);
    const hash = crypto.createHash('sha256').update(pin).digest('hex');
    if (hash === savedHash) {
      res.json({ success: true });
    } else {
      res.status(401).json({ success: false, error: 'PIN tidak sah' });
    }
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

const BACKUP_TABLES = [
  'subjects', 'teachers', 'classes', 'settings', 'teacher_subjects', 'teacher_assignments', 'subject_classes',
  'timetable', 'absences', 'relief_assignments', 'teacher_availability', 'blocked_periods',
  'double_period_rules', 'room_bookings', 'exam_timetable', 'calendar_events', 'attendance_records'
];
const BACKUP_DELETE_ORDER = [
  'attendance_records', 'calendar_events', 'exam_timetable', 'room_bookings', 'relief_assignments',
  'absences', 'timetable', 'teacher_availability', 'blocked_periods', 'double_period_rules',
  'subject_classes', 'teacher_assignments', 'teacher_subjects', 'classes', 'teachers', 'subjects', 'settings'
];

app.get('/api/backup', async (req, res) => {
  try {
    const snapshot = { version: 3, createdAt: new Date().toISOString(), tables: {} };
    for (const table of BACKUP_TABLES) snapshot.tables[table] = await dbAll(`SELECT * FROM ${table}`);
    res.json(snapshot);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/backup/restore', async (req, res) => {
  const snapshot = req.body;
  const tables = snapshot && snapshot.tables;
  const requiredTables = ['subjects', 'teachers', 'classes', 'settings', 'timetable', 'absences', 'relief_assignments'];
  if (!snapshot || ![2, 3].includes(snapshot.version) || !tables || requiredTables.some(table => !Array.isArray(tables[table]))) {
    return res.status(400).json({ error: 'Fail sandaran e-Jadual tidak sah.' });
  }
  try {
    await dbRun('BEGIN TRANSACTION');
    for (const table of BACKUP_DELETE_ORDER) await dbRun(`DELETE FROM ${table}`);
    for (const table of BACKUP_TABLES) {
      const rows = Array.isArray(tables[table]) ? tables[table] : [];
      if (!rows.length) continue;
      const schema = await dbAll(`PRAGMA table_info(${table})`);
      const allowedColumns = new Set(schema.map(col => col.name));
      for (const row of rows) {
        const columns = Object.keys(row).filter(key => allowedColumns.has(key));
        if (!columns.length) continue;
        const placeholders = columns.map(() => '?').join(', ');
        const quotedColumns = columns.map(key => `"${key.replace(/"/g, '""')}"`).join(', ');
        await dbRun(`INSERT INTO ${table} (${quotedColumns}) VALUES (${placeholders})`, columns.map(key => row[key]));
      }
    }
    await dbRun('COMMIT');
    res.json({ success: true, message: 'Backup berjaya dipulihkan.' });
  } catch (err) {
    try { await dbRun('ROLLBACK'); } catch (_) {}
    res.status(400).json({ error: `Pemulihan backup gagal: ${err.message}` });
  }
});

app.get('/api/subjects', async (req, res) => {
  try {
    const rows = await dbAll(`SELECT * FROM subjects ORDER BY name ASC`);
    // Attach assignedClasses to each subject (empty array = all classes)
    const classRows = await dbAll(`SELECT subject_id, className FROM subject_classes`);
    const classMap = new Map();
    classRows.forEach(r => {
      if (!classMap.has(r.subject_id)) classMap.set(r.subject_id, []);
      classMap.get(r.subject_id).push(r.className);
    });
    rows.forEach(s => { s.assignedClasses = classMap.get(s.id) || []; });
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/subjects', async (req, res) => {
  try {
    const { id: existingId, code, abbreviation, name, color, hoursPerWeek, defaultRoom, assignedClasses } = req.body;
    const classes = Array.isArray(assignedClasses) ? assignedClasses : [];
    const byYear = parseHoursByYear(req.body.hoursByYear);
    const hoursByYear = Object.keys(byYear).length ? JSON.stringify(byYear) : null;
    const slotMinutesRaw = Number(req.body.slotMinutes);
    const slotMinutes = Number.isInteger(slotMinutesRaw) && slotMinutesRaw >= 5 && slotMinutesRaw <= 120 ? slotMinutesRaw : null;
    const allowed = parseAllowedSlots(req.body.allowedSlots);
    const allowedSlots = allowed ? JSON.stringify(allowed) : null;

    if (existingId) {
      await dbRun(
        `UPDATE subjects SET code = ?, name = ?, color = ?, hoursPerWeek = ?, abbreviation = ?, defaultRoom = ?, hoursByYear = ?, slotMinutes = ?, allowedSlots = ? WHERE id = ?`,
        [code, name, color, hoursPerWeek || 4, abbreviation || code, defaultRoom || 'Bilik Darjah', hoursByYear, slotMinutes, allowedSlots, existingId]
      );
      // Replace class assignments
      await dbRun(`DELETE FROM subject_classes WHERE subject_id = ?`, [existingId]);
      for (const cls of classes) {
        await dbRun(`INSERT OR IGNORE INTO subject_classes (subject_id, className) VALUES (?, ?)`, [existingId, cls]);
      }
      res.json({ id: existingId, code, abbreviation: abbreviation || code, name, color, hoursPerWeek, defaultRoom, hoursByYear, slotMinutes, allowedSlots, assignedClasses: classes });
    } else {
      const id = `SUB-${Date.now()}`;
      await dbRun(
        `INSERT INTO subjects (id, code, name, color, hoursPerWeek, abbreviation, defaultRoom, hoursByYear, slotMinutes, allowedSlots) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [id, code, name, color, hoursPerWeek || 4, abbreviation || code, defaultRoom || 'Bilik Darjah', hoursByYear, slotMinutes, allowedSlots]
      );
      for (const cls of classes) {
        await dbRun(`INSERT OR IGNORE INTO subject_classes (subject_id, className) VALUES (?, ?)`, [id, cls]);
      }
      res.json({ id, code, abbreviation: abbreviation || code, name, color, hoursPerWeek, defaultRoom, hoursByYear, slotMinutes, allowedSlots, assignedClasses: classes });
    }
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/subjects/:id', async (req, res) => {
  try {
    await dbRun(`DELETE FROM subjects WHERE id = ?`, [req.params.id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Save a teacher's subject+class assignments. Each subject in an assignment is
// also kept in teacher_subjects so existing features (relief, filters) still work.
function normalizeAssignments(assignments) {
  if (!Array.isArray(assignments)) return null;
  const seen = new Set();
  const out = [];
  for (const a of assignments) {
    const subjectId = String(a?.subjectId || '').trim();
    const className = String(a?.className || '').trim();
    if (!subjectId || !className) continue;
    const key = `${subjectId}|${className}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ subjectId, className, paired: !!a?.paired });
  }
  return out;
}

async function saveTeacherSubjectsAndAssignments(teacherId, subjects, assignments, { replace }) {
  const list = normalizeAssignments(assignments);
  const subjectIds = new Set(Array.isArray(subjects) ? subjects.map(String) : []);
  if (list) list.forEach(a => subjectIds.add(a.subjectId));

  if (replace) await dbRun(`DELETE FROM teacher_subjects WHERE teacher_id = ?`, [teacherId]);
  for (const subId of subjectIds) {
    await dbRun(`INSERT OR IGNORE INTO teacher_subjects VALUES (?, ?)`, [teacherId, subId]);
  }

  // Only touch assignments when the client sent them (keeps older callers safe)
  if (list) {
    await dbRun(`DELETE FROM teacher_assignments WHERE teacher_id = ?`, [teacherId]);
    for (const a of list) {
      await dbRun(
        `INSERT OR IGNORE INTO teacher_assignments (teacher_id, subject_id, className, paired) VALUES (?, ?, ?, ?)`,
        [teacherId, a.subjectId, a.className, a.paired ? 1 : 0]
      );
    }
  } else if (replace) {
    // Drop assignments for subjects the teacher no longer teaches
    const placeholders = [...subjectIds].map(() => '?').join(',');
    if (placeholders) {
      await dbRun(`DELETE FROM teacher_assignments WHERE teacher_id = ? AND subject_id NOT IN (${placeholders})`, [teacherId, ...subjectIds]);
    } else {
      await dbRun(`DELETE FROM teacher_assignments WHERE teacher_id = ?`, [teacherId]);
    }
  }
  return { subjects: [...subjectIds], assignments: list };
}

// Fill Teacher 2 in existing timetable slots for subject+class pairs marked "Pairing".
// removedPairs: [{teacherId, subjectId, className}] whose pairing was just switched off → clear them as Teacher 2.
async function syncPairingSlots(removedPairs = []) {
  let cleared = 0;
  for (const r of removedPairs) {
    const out = await dbRun(
      `UPDATE timetable SET teacherId2 = NULL WHERE className = ? AND subjectId = ? AND teacherId2 = ?`,
      [r.className, r.subjectId, r.teacherId]
    );
    cleared += out?.changes || 0;
    // If they were Teacher 1 of a pairing slot, they keep the slot alone (no longer paired)
    const out2 = await dbRun(
      `UPDATE timetable SET teacherId2 = NULL WHERE className = ? AND subjectId = ? AND teacherId = ? AND teacherId2 IS NOT NULL`,
      [r.className, r.subjectId, r.teacherId]
    );
    cleared += out2?.changes || 0;
  }

  const rows = await dbAll(`SELECT teacher_id, subject_id, className FROM teacher_assignments WHERE paired = 1`);
  const groups = new Map();
  rows.forEach(r => {
    const key = `${r.className}|${r.subject_id}`;
    if (!groups.has(key)) groups.set(key, { className: r.className, subjectId: r.subject_id, teachers: [] });
    groups.get(key).teachers.push(r.teacher_id);
  });

  let filled = 0;
  const skipped = [];
  for (const g of groups.values()) {
    if (g.teachers.length < 2) continue;
    const slots = await dbAll(
      `SELECT id, day, period, teacherId, teacherId2 FROM timetable WHERE className = ? AND subjectId = ? AND (isEvent IS NULL OR isEvent = 0)`,
      [g.className, g.subjectId]
    );
    for (const slot of slots) {
      if (slot.teacherId2 || !g.teachers.includes(slot.teacherId)) continue;
      let done = false;
      for (const partner of g.teachers) {
        if (partner === slot.teacherId) continue;
        const busy = await dbGet(
          `SELECT className FROM timetable WHERE (teacherId = ? OR teacherId2 = ?) AND day = ? AND period = ? AND id != ?`,
          [partner, partner, slot.day, slot.period, slot.id]
        );
        if (busy) continue;
        await dbRun(`UPDATE timetable SET teacherId2 = ? WHERE id = ?`, [partner, slot.id]);
        filled++;
        done = true;
        break;
      }
      if (!done) skipped.push({ className: g.className, day: slot.day, period: slot.period });
    }
  }
  return { filled, cleared, skipped };
}

// 3. TEACHERS ENDPOINTS
app.get('/api/teachers', async (req, res) => {
  try {
    const teachers = await dbAll(`SELECT * FROM teachers ORDER BY name ASC`);
    const allAssignments = await dbAll(`SELECT teacher_id, subject_id, className, paired FROM teacher_assignments ORDER BY className`);
    const assignmentsByTeacher = new Map();
    allAssignments.forEach(a => {
      if (!assignmentsByTeacher.has(a.teacher_id)) assignmentsByTeacher.set(a.teacher_id, []);
      assignmentsByTeacher.get(a.teacher_id).push({ subjectId: a.subject_id, className: a.className, paired: !!a.paired });
    });
    for (let t of teachers) {
      const subs = await dbAll(`
        SELECT s.* FROM subjects s 
        JOIN teacher_subjects ts ON s.id = ts.subject_id 
        WHERE ts.teacher_id = ?
      `, [t.id]);
      t.subjects = subs.map(s => s.id);
      t.subjectNames = subs.map(s => s.name);
      t.assignments = (assignmentsByTeacher.get(t.id) || []);
      t.telegramLinked = !!t.telegramChatId;
      delete t.telegramChatId;
      delete t.telegramLinkCode;
    }
    res.json(teachers);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/teachers', async (req, res) => {
  try {
    const { name, empId, maxLoad, status, subjects, grade, assignments } = req.body;
    const id = `T-${Date.now()}`;
    await dbRun(
      `INSERT INTO teachers (id, name, email, maxPeriodsDay, status, empId, maxLoad, grade) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [id, name, empId || '', 6, status || 'Active', empId || '', maxLoad || 20, grade || '']
    );

    const saved = await saveTeacherSubjectsAndAssignments(id, subjects, assignments, { replace: false });
    const pairing = await syncPairingSlots();
    res.json({ id, name, empId, maxLoad, status, grade, subjects: saved.subjects, assignments: saved.assignments || [], pairing });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/teachers/:id', async (req, res) => {
  try {
    const { name, empId, maxLoad, status, subjects, grade, assignments } = req.body;
    await dbRun(
      `UPDATE teachers SET name = ?, empId = ?, maxLoad = ?, status = ?, grade = ? WHERE id = ?`,
      [name, empId || '', maxLoad || 20, status || 'Active', grade || '', req.params.id]
    );

    // Pairings this teacher had before the save
    const beforePaired = await dbAll(`SELECT subject_id, className FROM teacher_assignments WHERE teacher_id = ? AND paired = 1`, [req.params.id]);

    // Re-sync subjects and subject+class assignments
    const saved = await saveTeacherSubjectsAndAssignments(req.params.id, subjects, assignments, { replace: true });

    let pairing = null;
    if (saved.assignments) {
      const nowPaired = new Set(saved.assignments.filter(a => a.paired).map(a => `${a.subjectId}|${a.className}`));
      const removed = beforePaired
        .filter(b => !nowPaired.has(`${b.subject_id}|${b.className}`))
        .map(b => ({ teacherId: req.params.id, subjectId: b.subject_id, className: b.className }));
      pairing = await syncPairingSlots(removed);
    }
    res.json({ id: req.params.id, name, empId, maxLoad, status, grade, subjects: saved.subjects, assignments: saved.assignments, pairing });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/teachers/:id', async (req, res) => {
  try {
    await dbRun(`DELETE FROM teacher_assignments WHERE teacher_id = ?`, [req.params.id]);
    await dbRun(`DELETE FROM teacher_subjects WHERE teacher_id = ?`, [req.params.id]);
    await dbRun(`DELETE FROM teachers WHERE id = ?`, [req.params.id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 3b. CLASSES ENDPOINTS
app.get('/api/classes', async (req, res) => {
  try {
    const rows = await dbAll(`SELECT * FROM classes ORDER BY name ASC`);
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/classes', async (req, res) => {
  try {
    const { name, classTeacherId = null, num_students = 0, grade = '' } = req.body;
    const id = `CLS-${Date.now()}`;
    const studentCount = Math.max(0, Number(num_students) || 0);
    await dbRun(`INSERT INTO classes (id, name, classTeacherId, num_students, grade) VALUES (?, ?, ?, ?, ?)`, [id, name, classTeacherId || null, studentCount, grade]);
    res.json({ id, name, classTeacherId: classTeacherId || null, num_students: studentCount, grade });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/classes/:id', async (req, res) => {
  try {
    const { name, oldName, classTeacherId = null, num_students = 0, grade = '' } = req.body;
    const studentCount = Math.max(0, Number(num_students) || 0);
    await dbRun(`UPDATE classes SET name = ?, classTeacherId = ?, num_students = ?, grade = ? WHERE id = ?`, [name, classTeacherId || null, studentCount, grade, req.params.id]);
    // Update timetable references
    if (oldName) {
      await dbRun(`UPDATE timetable SET className = ? WHERE className = ?`, [name, oldName]);
      if (oldName !== name) {
        await dbRun(`UPDATE OR IGNORE teacher_assignments SET className = ? WHERE className = ?`, [name, oldName]);
        await dbRun(`DELETE FROM teacher_assignments WHERE className = ?`, [oldName]);
      }
    }
    res.json({ id: req.params.id, name, classTeacherId: classTeacherId || null, num_students: studentCount, grade });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/classes/:id', async (req, res) => {
  try {
    const cls = await dbGet(`SELECT name FROM classes WHERE id = ?`, [req.params.id]);
    if (cls) {
      await dbRun(`DELETE FROM timetable WHERE className = ?`, [cls.name]);
      await dbRun(`DELETE FROM teacher_assignments WHERE className = ?`, [cls.name]);
    }
    await dbRun(`DELETE FROM classes WHERE id = ?`, [req.params.id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 3c. GENERATOR SETTINGS ENDPOINTS
app.get('/api/generator-config', async (req, res) => {
  try {
    const teacher_availability = await dbAll(`SELECT * FROM teacher_availability`);
    const blocked_periods = await dbAll(`SELECT * FROM blocked_periods`);
    const double_period_rules = await dbAll(`SELECT * FROM double_period_rules`);
    res.json({ teacher_availability, blocked_periods, double_period_rules });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/generator-config/double-rules', async (req, res) => {
  try {
    await dbRun('BEGIN TRANSACTION');
    await dbRun('DELETE FROM double_period_rules');
    for (const rule of req.body) {
      await dbRun(`INSERT INTO double_period_rules (subject_id, requireDouble, maxConsecutive) VALUES (?, ?, ?)`, [rule.subject_id, rule.requireDouble ? 1 : 0, rule.maxConsecutive || 2]);
    }
    await dbRun('COMMIT');
    res.json({ success: true });
  } catch (err) {
    await dbRun('ROLLBACK').catch(() => {});
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/generator-config/teacher-availability', async (req, res) => {
  try {
    await dbRun('BEGIN TRANSACTION');
    await dbRun(`DELETE FROM teacher_availability WHERE teacher_id = ?`, [req.body.teacher_id]);
    for (const slot of req.body.slots) {
      await dbRun(`INSERT INTO teacher_availability (teacher_id, day, period, available) VALUES (?, ?, ?, ?)`, [req.body.teacher_id, slot.day, slot.period, slot.available ? 1 : 0]);
    }
    await dbRun('COMMIT');
    res.json({ success: true });
  } catch (err) {
    await dbRun('ROLLBACK').catch(() => {});
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/generator-config/blocked-periods', async (req, res) => {
  try {
    await dbRun('BEGIN TRANSACTION');
    await dbRun(`DELETE FROM blocked_periods WHERE className = ?`, [req.body.className]);
    for (const slot of req.body.slots) {
      await dbRun(`INSERT INTO blocked_periods (className, day, period, reason) VALUES (?, ?, ?, ?)`, [req.body.className, slot.day, slot.period, slot.reason]);
    }
    await dbRun('COMMIT');
    res.json({ success: true });
  } catch (err) {
    await dbRun('ROLLBACK').catch(() => {});
    res.status(500).json({ error: err.message });
  }
});

// 4. TIMETABLE ENDPOINTS
app.get('/api/timetable', async (req, res) => {
  try {
    const { className, teacherId } = req.query;
    let sql = `
      SELECT tt.*, s.name as subjectName, s.code as subjectCode, s.abbreviation as subjectAbbreviation, s.defaultRoom as subjectDefaultRoom, s.color as subjectColor, t.name as teacherName 
      FROM timetable tt 
      LEFT JOIN subjects s ON tt.subjectId = s.id 
      LEFT JOIN teachers t ON tt.teacherId = t.id
    `;
    const params = [];

    if (className) {
      sql += ` WHERE tt.className = ?`;
      params.push(className);
    } else if (teacherId) {
      sql += ` WHERE tt.teacherId = ?`;
      params.push(teacherId);
    }

    const rows = await dbAll(sql, params);
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/timetable', async (req, res) => {
  try {
    const { className, day, period, subjectId, teacherId, teacherId2, room, originalClass, isEvent, eventName, eventAbbr } = req.body;

    if (!className || !day || !Number.isInteger(Number(period))) {
      return res.status(400).json({ error: 'className, day and period are required' });
    }
    if (!isEvent && (!subjectId || !teacherId)) {
      return res.status(400).json({ error: 'subjectId and teacherId are required for regular subjects' });
    }
    if (isEvent && (!eventName || !eventAbbr)) {
      return res.status(400).json({ error: 'eventName and eventAbbr are required for events' });
    }

    const periodNumber = Number(period);
    const classSlot = await dbGet(
      `SELECT id, isFixed FROM timetable WHERE className = ? AND day = ? AND period = ?`,
      [className, day, periodNumber]
    );
    if (classSlot && classSlot.isFixed) {
      return res.status(409).json({ error: 'Slot ini ialah slot tetap (cth. Perhimpunan). Ubah di Tetapan Penjana > Slot Tetap.' });
    }
    // Fetch original slot whenever originalClass is provided (even if same as className)
    // so that in-place edits correctly identify the slot being updated
    const originalSlot = originalClass
      ? await dbGet(
        `SELECT id FROM timetable WHERE className = ? AND day = ? AND period = ?`,
        [originalClass, day, periodNumber]
      )
      : null;

    // Only block if there's a conflicting slot that is NOT the slot we're editing
    if (classSlot && (!originalSlot || classSlot.id !== originalSlot.id)) {
      return res.status(409).json({ error: 'This class already has a timetable entry in that period' });
    }

    if (!isEvent) {
      if (teacherId2 && teacherId2 === teacherId) {
        return res.status(400).json({ error: 'Teacher 1 and Teacher 2 must be different teachers' });
      }
      const ctx = await loadTimeContext();
      const excludeClass = originalClass || className;
      const teacherConflict = await findTeacherTimeConflict(teacherId, className, day, periodNumber, { excludeClass, ctx });
      if (teacherConflict) {
        return res.status(409).json({
          error: `Guru sudah mengajar ${teacherConflict.className} pada masa yang bertindih (Waktu ${teacherConflict.period})`
        });
      }
      
      if (teacherId2) {
        const teacher2Conflict = await findTeacherTimeConflict(teacherId2, className, day, periodNumber, { excludeClass, ctx });
        if (teacher2Conflict) {
          return res.status(409).json({
            error: `Guru 2 sudah mengajar ${teacher2Conflict.className} pada masa yang bertindih (Waktu ${teacher2Conflict.period})`
          });
        }
      }
    }

    // Room clash by real clock time (classes can have different period times)
    let roomConflict = null;
    if (room && room !== 'Bilik Darjah' && !isEvent) {
      const rctx = await loadTimeContext();
      const mine = rctx.rangeFor(className, periodNumber, day);
      const sameRoom = await dbAll(`SELECT className, day, period FROM timetable WHERE room = ? AND className != ? AND (isEvent IS NULL OR isEvent = 0)`, [room, originalClass || className]);
      roomConflict = sameRoom.find(r => dayKey(r.day) === dayKey(day)
        && slotsClash(mine, periodNumber, rctx.rangeFor(r.className, r.period, r.day), r.period)) || null;
    }
    if (roomConflict) {
      return res.status(409).json({
        error: `Room ${room} is already assigned to ${roomConflict.className} in that period`
      });
    }

    // Determine final room/venue: if room not specified, get defaultRoom from subject
    let finalRoom = room;
    if (!finalRoom && subjectId) {
      const sub = await dbGet(`SELECT defaultRoom FROM subjects WHERE id = ?`, [subjectId]);
      if (sub && sub.defaultRoom) finalRoom = sub.defaultRoom;
    }

    // Upsert entry for class, day, period
    const existing = originalSlot || classSlot;

    if (existing) {
      await dbRun(`UPDATE timetable SET className = ?, day = ?, period = ?, subjectId = ?, teacherId = ?, room = ?, teacherId2 = ?, isEvent = ?, eventName = ?, eventAbbr = ? WHERE id = ?`, 
        [className, day, periodNumber, subjectId || null, teacherId || null, finalRoom || null, teacherId2 || null, isEvent ? 1 : 0, eventName || null, eventAbbr || null, existing.id]);
      res.json({ id: existing.id, className, day, period: periodNumber, subjectId, teacherId, room: finalRoom, teacherId2, isEvent, eventName, eventAbbr });
    } else {
      const id = `TT-${Date.now()}-${Math.random().toString(36).substr(2, 5)}`;
      // INSERT INTO syntax for timetable needs to be explicit since we have 11 columns now
      await dbRun(`INSERT INTO timetable (id, className, day, period, subjectId, teacherId, room, teacherId2, isEvent, eventName, eventAbbr) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, 
        [id, className, day, periodNumber, subjectId || null, teacherId || null, finalRoom || null, teacherId2 || null, isEvent ? 1 : 0, eventName || null, eventAbbr || null]);
      res.json({ id, className, day, period: periodNumber, subjectId, teacherId, room: finalRoom, teacherId2, isEvent, eventName, eventAbbr });
    }
  } catch (err) {
    const status = /conflict|already has|already assigned/i.test(err.message) ? 409 : 500;
    res.status(status).json({ error: err.message });
  }
});

app.delete('/api/timetable', async (req, res) => {
  try {
    const { className, day, period } = req.body;
    if (!className || !day || !Number.isInteger(Number(period))) {
      return res.status(400).json({ error: 'className, day and period are required' });
    }
    
    const fixed = await dbGet(`SELECT id FROM timetable WHERE className = ? AND day = ? AND period = ? AND isFixed = 1`, [className, day, Number(period)]);
    if (fixed) return res.status(409).json({ error: 'Slot tetap tidak boleh dipadam di sini. Buang di Tetapan Penjana > Slot Tetap.' });
    await dbRun(
      `DELETE FROM timetable WHERE className = ? AND day = ? AND period = ?`,
      [className, day, Number(period)]
    );
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ── Tahap / Level helpers ("Tahap 1" and "Level 1" mean the same) ──
function levelsFromText(text) {
  const out = new Set();
  String(text || '').replace(/(?:tahap|level)\s*([12])/gi, (_, n) => { out.add(n); return _; });
  return out;
}
function levelOfClass(grade, className) {
  const fromGrade = [...levelsFromText(grade)][0];
  if (fromGrade) return fromGrade;
  const year = parseInt(String(grade || '').trim(), 10) || parseInt(String(className || '').trim(), 10);
  if (year >= 1 && year <= 3) return '1';
  if (year >= 4 && year <= 6) return '2';
  return '';
}

// ── Simpanan Jadual (timetable snapshots) ──
const SNAPSHOT_SETTING_KEYS = ['classConfig', 'periods', 'days', 'fixedEvents', 'rehatTahap1', 'rehatTahap2', 'rehatByDay'];
const MAX_AUTO_SNAPSHOTS = 20;
const TIMETABLE_COLUMNS = ['id', 'className', 'day', 'period', 'subjectId', 'teacherId', 'room', 'teacherId2', 'isEvent', 'eventName', 'eventAbbr', 'isFixed'];

/** Saves the current timetable (and its time settings). Returns the snapshot id, or null when the timetable is empty. */
async function saveTimetableSnapshot(kind, name) {
  const rows = await dbAll(`SELECT * FROM timetable`);
  if (!rows.length) return null;
  const settings = await dbAll(`SELECT key, value FROM settings WHERE key IN (${SNAPSHOT_SETTING_KEYS.map(() => '?').join(',')})`, SNAPSHOT_SETTING_KEYS);
  const id = `SNAP-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
  const lessonCount = rows.filter(r => !r.isEvent).length;
  await dbRun(`INSERT INTO timetable_snapshots (id, name, kind, createdAt, lessonCount, data) VALUES (?, ?, ?, ?, ?, ?)`,
    [id, String(name || '').slice(0, 80), kind, new Date().toISOString(), lessonCount, JSON.stringify({ rows, settings })]);
  if (kind === 'auto') {
    const old = await dbAll(`SELECT id FROM timetable_snapshots WHERE kind = 'auto' ORDER BY createdAt DESC LIMIT -1 OFFSET ?`, [MAX_AUTO_SNAPSHOTS]);
    for (const o of old) await dbRun(`DELETE FROM timetable_snapshots WHERE id = ?`, [o.id]);
  }
  return id;
}

app.get('/api/timetable/snapshots', async (req, res) => {
  try {
    res.json(await dbAll(`SELECT id, name, kind, createdAt, lessonCount FROM timetable_snapshots ORDER BY createdAt DESC`));
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/timetable/snapshots', async (req, res) => {
  try {
    const id = await saveTimetableSnapshot('manual', req.body?.name || 'Simpanan manual');
    if (!id) return res.status(400).json({ error: 'Jadual induk kosong — tiada apa untuk disimpan.' });
    res.json({ success: true, id });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.patch('/api/timetable/snapshots/:id', async (req, res) => {
  try {
    await dbRun(`UPDATE timetable_snapshots SET name = ?, kind = 'manual' WHERE id = ?`, [String(req.body?.name || '').slice(0, 80), req.params.id]);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.delete('/api/timetable/snapshots/:id', async (req, res) => {
  try {
    await dbRun(`DELETE FROM timetable_snapshots WHERE id = ?`, [req.params.id]);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Restore: the current timetable is saved first, so a restore can itself be undone
app.post('/api/timetable/snapshots/:id/restore', async (req, res) => {
  const restoreTimes = req.body?.restoreTimes !== false;
  try {
    const snap = await dbGet(`SELECT * FROM timetable_snapshots WHERE id = ?`, [req.params.id]);
    if (!snap) return res.status(404).json({ error: 'Simpanan tidak dijumpai' });
    const data = JSON.parse(snap.data || '{}');
    const rows = Array.isArray(data.rows) ? data.rows : [];
    await saveTimetableSnapshot('auto', 'Sebelum pulihkan simpanan');
    await dbRun('BEGIN TRANSACTION');
    await dbRun('DELETE FROM timetable');
    for (const r of rows) {
      const cols = TIMETABLE_COLUMNS.filter(c => r[c] !== undefined);
      await dbRun(`INSERT INTO timetable (${cols.join(', ')}) VALUES (${cols.map(() => '?').join(', ')})`, cols.map(c => r[c]));
    }
    if (restoreTimes && Array.isArray(data.settings)) {
      for (const st of data.settings) {
        if (!SNAPSHOT_SETTING_KEYS.includes(st.key)) continue;
        await dbRun(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, [st.key, st.value]);
      }
    }
    await dbRun('COMMIT');
    res.json({ success: true, restored: rows.length });
  } catch (err) {
    await dbRun('ROLLBACK').catch(() => {});
    res.status(500).json({ error: err.message });
  }
});

// ── Reset Jadual Induk: empties the timetable only (teachers, subjects, classes, settings, absences stay) ──
app.post('/api/timetable/reset', async (req, res) => {
  const keepFixed = req.body?.keepFixed !== false;
  try {
    const before = await dbGet(`SELECT COUNT(*) AS n FROM timetable`);
    await saveTimetableSnapshot('auto', 'Sebelum Reset Jadual');
    await dbRun('BEGIN TRANSACTION');
    if (keepFixed) await dbRun(`DELETE FROM timetable WHERE isFixed IS NULL OR isFixed = 0`);
    else await dbRun(`DELETE FROM timetable`);
    await dbRun('COMMIT');
    const after = await dbGet(`SELECT COUNT(*) AS n FROM timetable`);
    res.json({ success: true, deleted: (before?.n || 0) - (after?.n || 0), kept: after?.n || 0 });
  } catch (err) {
    await dbRun('ROLLBACK').catch(() => {});
    res.status(500).json({ error: err.message });
  }
});

// ── Fixed slots (Slot Tetap), e.g. Perhimpunan every Sunday period 1 ──
async function loadFixedEvents() {
  const row = await dbGet(`SELECT value FROM settings WHERE key = 'fixedEvents'`);
  if (!row) return [];
  try { const v = JSON.parse(row.value); return Array.isArray(v) ? v : []; } catch { return []; }
}

/** One row per class that the fixed slot applies to, using each class's own day label */
async function buildFixedEventRows(classes, classConfig, events) {
  events = events || await loadFixedEvents();
  const rows = [];
  const taken = new Set();
  events.forEach(ev => {
    const key = normalizeDayName(ev.day) || String(ev.day || '').trim().toLowerCase();
    const period = Number(ev.period);
    if (!key || !Number.isInteger(period)) return;
    const targets = Array.isArray(ev.classes) && ev.classes.length ? ev.classes : classes.map(c => c.name);
    targets.forEach(className => {
      if (!classes.some(c => c.name === className)) return;
      const cfg = classConfig[className] || {};
      const classDays = Array.isArray(cfg.days) && cfg.days.length ? cfg.days : null;
      const dayLabel = classDays
        ? classDays.find(d => (normalizeDayName(d) || String(d).trim().toLowerCase()) === key)
        : ev.day;
      if (!dayLabel) return; // class does not have this day
      if (Array.isArray(cfg.periods) && cfg.periods.length && !cfg.periods.some(p => Number(p.id) === period)) return;
      const slotKey = `${className}|${dayLabel}|${period}`;
      if (taken.has(slotKey)) return;
      taken.add(slotKey);
      rows.push({ className, day: dayLabel, period, name: ev.name || 'Perhimpunan', abbr: ev.abbr || 'PHN', room: ev.room || null, subjectId: ev.subjectId || null, teacherId: null, teacherId2: null });
    });
  });
  return rows;
}

/** Fixed slots with a subject get the teacher set for that subject in that class (Pengurusan Guru) */
async function resolveFixedTeachers(rows) {
  const withSubject = rows.filter(r => r.subjectId);
  if (!withSubject.length) return rows;
  const assignments = await dbAll(`SELECT ta.teacher_id, ta.subject_id, ta.className, ta.paired FROM teacher_assignments ta
    JOIN teachers t ON t.id = ta.teacher_id WHERE LOWER(COALESCE(t.status, 'Active')) NOT IN ('inactive', 'tidak aktif')`);
  const subjects = await dbAll(`SELECT id, defaultRoom FROM subjects`);
  withSubject.forEach(r => {
    const list = assignments.filter(a => a.className === r.className && a.subject_id === r.subjectId);
    const paired = list.filter(a => a.paired);
    if (paired.length >= 2) { r.teacherId = paired[0].teacher_id; r.teacherId2 = paired[1].teacher_id; }
    else if (list.length) r.teacherId = list[0].teacher_id;
    if (!r.room) r.room = subjects.find(sub => sub.id === r.subjectId)?.defaultRoom || null;
  });
  return rows;
}

async function insertFixedEventRows(rows) {
  for (const r of rows) {
    await dbRun(`DELETE FROM timetable WHERE className = ? AND day = ? AND period = ?`, [r.className, r.day, r.period]);
    const isLesson = r.subjectId ? 0 : 1; // a fixed slot with a subject is a real lesson (teacher load + relief)
    await dbRun(`INSERT INTO timetable (id, className, day, period, subjectId, teacherId, room, teacherId2, isEvent, eventName, eventAbbr, isFixed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`,
      [`FX-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`, r.className, r.day, r.period, r.subjectId || null, r.teacherId || null, r.room, r.teacherId2 || null, isLesson, r.name, r.abbr]);
  }
}

/** Problems with fixed slots that have a subject: no teacher set, or the teacher is needed in two places at once */
function checkFixedRows(rows, ctx, existingLessons = []) {
  const warnings = [];
  const taken = [];
  rows.filter(r => r.subjectId).forEach(r => {
    if (!r.teacherId) { warnings.push(`${r.className} (${r.day} W${r.period}): tiada guru ditetapkan untuk subjek ini dalam Pengurusan Guru`); return; }
    const mine = ctx.rangeFor(r.className, r.period, r.day);
    [r.teacherId, r.teacherId2].filter(Boolean).forEach(t => {
      const clash = taken.find(x => x.t === t && dayKey(x.day) === dayKey(r.day) && slotsClash(mine, r.period, x.range, x.period))
        || existingLessons.find(x => (x.teacherId === t || x.teacherId2 === t) && x.className !== r.className && dayKey(x.day) === dayKey(r.day)
          && slotsClash(mine, r.period, ctx.rangeFor(x.className, x.period, x.day), x.period));
      if (clash) warnings.push(`${r.className} (${r.day} W${r.period}): guru yang sama juga di ${clash.className} pada masa bertindih`);
      taken.push({ t, day: r.day, period: r.period, range: mine, className: r.className });
    });
  });
  return warnings;
}

async function loadClassConfigSetting() {
  const row = await dbGet(`SELECT value FROM settings WHERE key = 'classConfig'`);
  if (!row) return {};
  try { return JSON.parse(row.value) || {}; } catch { return {}; }
}

app.get('/api/fixed-events', async (req, res) => {
  try { res.json(await loadFixedEvents()); } catch (err) { res.status(500).json({ error: err.message }); }
});

// Preview which lessons would be replaced by these fixed slots
app.post('/api/fixed-events/preview', async (req, res) => {
  try {
    const events = Array.isArray(req.body?.events) ? req.body.events : [];
    const classes = await dbAll(`SELECT name, grade FROM classes ORDER BY name`);
    const rows = await resolveFixedTeachers(await buildFixedEventRows(classes, await loadClassConfigSetting(), events));
    const displaced = [];
    for (const r of rows) {
      const hit = await dbGet(`SELECT tt.className, tt.day, tt.period, s.name AS subjectName FROM timetable tt LEFT JOIN subjects s ON s.id = tt.subjectId
        WHERE tt.className = ? AND tt.day = ? AND tt.period = ? AND (tt.isFixed IS NULL OR tt.isFixed = 0)`, [r.className, r.day, r.period]);
      if (hit) displaced.push(hit);
    }
    const lessons = await dbAll(`SELECT className, day, period, teacherId, teacherId2 FROM timetable WHERE (isEvent IS NULL OR isEvent = 0) AND (isFixed IS NULL OR isFixed = 0)`);
    const slotKeys = new Set(rows.map(r => `${r.className}|${r.day}|${r.period}`));
    const remaining = lessons.filter(l => !slotKeys.has(`${l.className}|${l.day}|${l.period}`));
    const warnings = checkFixedRows(rows, await loadTimeContext(), remaining);
    res.json({ slots: rows.length, displaced, warnings });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Save the whole list of fixed slots and apply it to the current timetable
app.put('/api/fixed-events', async (req, res) => {
  const events = (Array.isArray(req.body?.events) ? req.body.events : [])
    .map(ev => ({
      id: String(ev.id || `FE-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`),
      name: String(ev.name || 'Perhimpunan').trim().slice(0, 60) || 'Perhimpunan',
      abbr: String(ev.abbr || 'PHN').trim().slice(0, 10) || 'PHN',
      day: String(ev.day || '').trim(),
      period: Number(ev.period),
      classes: Array.isArray(ev.classes) ? ev.classes.map(String) : [],
      room: ev.room ? String(ev.room).slice(0, 60) : null,
      subjectId: ev.subjectId ? String(ev.subjectId) : null
    }))
    .filter(ev => ev.day && Number.isInteger(ev.period));
  try {
    const classes = await dbAll(`SELECT name, grade FROM classes ORDER BY name`);
    const rows = await resolveFixedTeachers(await buildFixedEventRows(classes, await loadClassConfigSetting(), events));
    await dbRun('BEGIN TRANSACTION');
    await dbRun(`INSERT INTO settings (key, value) VALUES ('fixedEvents', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, [JSON.stringify(events)]);
    await dbRun(`DELETE FROM timetable WHERE isFixed = 1`);
    await insertFixedEventRows(rows);
    await dbRun('COMMIT');
    res.json({ success: true, events, placed: rows.length });
  } catch (err) {
    await dbRun('ROLLBACK').catch(() => {});
    res.status(500).json({ error: err.message });
  }
});

// Block (or unblock) one day + period for every class at once
app.post('/api/generator-config/blocked-periods/bulk', async (req, res) => {
  const { day, period, action, classes: only } = req.body || {};
  const periodNumber = Number(period);
  if (!day || !Number.isInteger(periodNumber)) return res.status(400).json({ error: 'day and period are required' });
  try {
    const key = normalizeDayName(day) || String(day).trim().toLowerCase();
    const classConfig = await loadClassConfigSetting();
    let classes = (await dbAll(`SELECT name FROM classes ORDER BY name`)).map(c => c.name);
    if (Array.isArray(only) && only.length) classes = classes.filter(c => only.includes(c));
    let changed = 0;
    await dbRun('BEGIN TRANSACTION');
    for (const className of classes) {
      const cfgDays = Array.isArray(classConfig[className]?.days) && classConfig[className].days.length ? classConfig[className].days : [day];
      const dayLabel = cfgDays.find(d => (normalizeDayName(d) || String(d).trim().toLowerCase()) === key);
      if (!dayLabel) continue;
      const existing = await dbAll(`SELECT rowid, day FROM blocked_periods WHERE className = ? AND period = ?`, [className, periodNumber]);
      const matches = existing.filter(r => (normalizeDayName(r.day) || String(r.day).trim().toLowerCase()) === key);
      if (action === 'remove') {
        for (const m of matches) { await dbRun(`DELETE FROM blocked_periods WHERE rowid = ?`, [m.rowid]); changed++; }
      } else if (!matches.length) {
        await dbRun(`INSERT INTO blocked_periods (className, day, period, reason) VALUES (?, ?, ?, ?)`, [className, dayLabel, periodNumber, 'Blocked']);
        changed++;
      }
    }
    await dbRun('COMMIT');
    res.json({ success: true, changed, blocked_periods: await dbAll(`SELECT * FROM blocked_periods`) });
  } catch (err) {
    await dbRun('ROLLBACK').catch(() => {});
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/timetable/generate', async (req, res) => {
  try {
    const days = Array.isArray(req.body.days) && req.body.days.length ? req.body.days : ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday'];
    const periods = Array.isArray(req.body.periods) && req.body.periods.length ? req.body.periods.map(Number).filter(Number.isInteger) : [1, 2, 3, 4, 5, 6, 7, 8];
    const classes = await dbAll(`SELECT name, grade FROM classes ORDER BY name`);
    const classConfigRow = await dbGet(`SELECT value FROM settings WHERE key = 'classConfig'`);
    let classConfig = {};
    if (classConfigRow) {
      try { classConfig = JSON.parse(classConfigRow.value); } catch { classConfig = {}; }
    }
    const subjects = await dbAll(`SELECT * FROM subjects ORDER BY hoursPerWeek DESC, name`);
    subjects.forEach(sub => { sub._allowed = parseAllowedSlots(sub.allowedSlots); });
    const teachers = await dbAll(`SELECT * FROM teachers WHERE LOWER(COALESCE(status, 'Active')) NOT IN ('inactive', 'tidak aktif')`);
    const teacherSubjects = await dbAll(`SELECT teacher_id, subject_id FROM teacher_subjects`);
    const teacherAssignments = await dbAll(`SELECT teacher_id, subject_id, className, paired FROM teacher_assignments`);
    // "className|subjectId" → teacher IDs marked for pairing (2 teachers in the class at once)
    const pairedForClassSubject = new Map();
    teacherAssignments.filter(a => a.paired).forEach(a => {
      const key = `${a.className}|${a.subject_id}`;
      if (!pairedForClassSubject.has(key)) pairedForClassSubject.set(key, []);
      pairedForClassSubject.get(key).push(a.teacher_id);
    });
    // "className|subjectId" → teacher IDs set to teach that subject in that class
    const assignedForClassSubject = new Map();
    // "teacherId|subjectId" → Set of classes (teacher restricted to these classes for that subject)
    const teacherSubjectClasses = new Map();
    teacherAssignments.forEach(a => {
      const csKey = `${a.className}|${a.subject_id}`;
      if (!assignedForClassSubject.has(csKey)) assignedForClassSubject.set(csKey, []);
      assignedForClassSubject.get(csKey).push(a.teacher_id);
      const tsKey = `${a.teacher_id}|${a.subject_id}`;
      if (!teacherSubjectClasses.has(tsKey)) teacherSubjectClasses.set(tsKey, new Set());
      teacherSubjectClasses.get(tsKey).add(a.className);
    });
    
    const rawAvailability = await dbAll(`SELECT * FROM teacher_availability WHERE available = 0`);
    const rawBlocked = await dbAll(`SELECT * FROM blocked_periods`);
    const rawDoubleRules = await dbAll(`SELECT * FROM double_period_rules`);
    const rawSubjectClasses = await dbAll(`SELECT subject_id, className FROM subject_classes`);
    // Map: subject_id → Set of classNames (empty Set = all classes)
    const subjectClassMap = new Map();
    rawSubjectClasses.forEach(r => {
      if (!subjectClassMap.has(r.subject_id)) subjectClassMap.set(r.subject_id, new Set());
      subjectClassMap.get(r.subject_id).add(r.className);
    });

    // Load break period settings (Profil Rehat)
    const rehatT1Row = await dbGet(`SELECT value FROM settings WHERE key = 'rehatTahap1'`);
    const rehatT2Row = await dbGet(`SELECT value FROM settings WHERE key = 'rehatTahap2'`);
    const rehatTahap1 = rehatT1Row ? (Number(JSON.parse(rehatT1Row.value)) || 0) : 0;
    const rehatTahap2 = rehatT2Row ? (Number(JSON.parse(rehatT2Row.value)) || 0) : 0;
    const rehatByDayRow = await dbGet(`SELECT value FROM settings WHERE key = 'rehatByDay'`);
    let rehatByDay = {};
    try { rehatByDay = rehatByDayRow ? (JSON.parse(rehatByDayRow.value) || {}) : {}; } catch { rehatByDay = {}; }
    
    // Day keys are normalised so "Ahad" and "Sunday" match
    const dk = dayKey;
    const masterPeriodsRow = await dbGet(`SELECT value FROM settings WHERE key = 'periods'`);
    let masterPeriods = [];
    try { masterPeriods = masterPeriodsRow ? JSON.parse(masterPeriodsRow.value) : []; } catch { masterPeriods = []; }
    const timeCtx = makeTimeContext(classConfig, masterPeriods);
    // The class being placed right now: teacher/room busy checks use its own clock times
    let currentClass = null;
    const parseKey = key => { const i = key.lastIndexOf('|'); const j = key.lastIndexOf('|', i - 1); return [key.slice(0, j), key.slice(j + 1, i), Number(key.slice(i + 1))]; };
    /** Busy tracker by clock time: "who|day|period" (period of currentClass) */
    const makeTimeBusy = () => {
      const map = new Map();
      return {
        has(key) {
          const [who, day, p] = parseKey(key);
          const list = map.get(`${who}|${dk(day)}`);
          if (!list) return false;
          const mine = timeCtx.rangeFor(currentClass, p, day);
          return list.some(x => slotsClash(mine, p, x.range, x.period));
        },
        add(key) {
          const [who, day, p] = parseKey(key);
          const k = `${who}|${dk(day)}`;
          if (!map.has(k)) map.set(k, []);
          map.get(k).push({ range: timeCtx.rangeFor(currentClass, p, day), period: p });
        }
      };
    };
    // Teacher Availability uses the master periods; compared by clock time with each class
    const unavailableByTeacherDay = new Map();
    rawAvailability.forEach(r => {
      const k = `${r.teacher_id}|${dk(r.day)}`;
      if (!unavailableByTeacherDay.has(k)) unavailableByTeacherDay.set(k, []);
      unavailableByTeacherDay.get(k).push({ range: timeCtx.rangeFor(null, r.period, r.day), period: Number(r.period) });
    });
    const blockedKeys = new Set(rawBlocked.map(r => `${r.className}|${dk(r.day)}|${r.period}`));
    const unavailableSet = { has: key => {
      const [who, day, p] = parseKey(key);
      const list = unavailableByTeacherDay.get(`${who}|${dk(day)}`);
      if (!list) return false;
      const mine = timeCtx.rangeFor(currentClass, p, day);
      return list.some(x => slotsClash(mine, p, x.range, x.period));
    } };
    const blockedSet = {
      has: key => { const i = key.lastIndexOf('|'); const j = key.lastIndexOf('|', i - 1); return blockedKeys.has(`${key.slice(0, j)}|${dk(key.slice(j + 1, i))}|${key.slice(i + 1)}`); },
      add: key => { const i = key.lastIndexOf('|'); const j = key.lastIndexOf('|', i - 1); blockedKeys.add(`${key.slice(0, j)}|${dk(key.slice(j + 1, i))}|${key.slice(i + 1)}`); }
    };
    const daysForClass = className => {
      const cfg = classConfig[className];
      return Array.isArray(cfg?.days) && cfg.days.length ? cfg.days : days;
    };

    // Auto-block rehat per Tahap. The rehat number is for the reference class (Tahun 1 for Tahap 1,
    // Tahun 4 for Tahap 2); other classes in the Tahap rest at the SAME CLOCK TIME, whatever period that is.
    if (rehatTahap1 > 0 || rehatTahap2 > 0 || Object.keys(rehatByDay).length) {
      const rehatFor = makeRehatResolver(classes, classConfig, timeCtx, rehatTahap1, rehatTahap2, rehatByDay);
      classes.forEach(({ name: className }) => {
        daysForClass(className).forEach(day => {
          const p = rehatFor(className, day).period;
          if (p) blockedSet.add(`${className}|${day}|${p}`);
        });
      });
    }

    // Fixed slots (e.g. Perhimpunan): blocked for lessons, placed after generation
    const fixedRows = await resolveFixedTeachers(await buildFixedEventRows(classes, classConfig));
    fixedRows.forEach(r => blockedSet.add(`${r.className}|${r.day}|${r.period}`));
    // Fixed slots with a subject count towards that subject's weekly periods
    const fixedSubjectCount = new Map();
    fixedRows.filter(r => r.subjectId).forEach(r => {
      const k = `${r.className}|${r.subjectId}`;
      fixedSubjectCount.set(k, (fixedSubjectCount.get(k) || 0) + 1);
    });

    const doubleRules = new Map(rawDoubleRules.map(r => [r.subject_id, r]));

    const qualified = new Map();
    teacherSubjects.forEach(row => {
      if (!qualified.has(row.subject_id)) qualified.set(row.subject_id, []);
      qualified.get(row.subject_id).push(row.teacher_id);
    });
    const teacherById = new Map(teachers.map(teacher => [teacher.id, teacher]));
    const specialRooms = new Set(['Makmal Sains', 'Bilik Muzik', 'Bengkel RBT', 'Bilik Seni', 'Makmal Bahasa', 'Surau Sekolah']);
    
    const entries = [];
    const unscheduled = [];
    const classBusy = new Set();
    const teacherBusy = makeTimeBusy();
    const roomBusy = makeTimeBusy();
    const teacherDailyLoad = new Map();
    const teacherWeeklyLoad = new Map();
    // Lessons of a subject per class per day (normally 1; more when weekly periods exceed school days, e.g. BM Tahun 1)
    const subjectDayCount = new Map();
    const subjectDayUse = {
      count: key => subjectDayCount.get(key) || 0,
      add: key => subjectDayCount.set(key, (subjectDayCount.get(key) || 0) + 1)
    };
    const lessonTotal = new Map(); // "className|subjectId" → lessons + fixed slots in the week
    const classSubjectTeacher = new Map();
    const classSubjectPair = new Map();
    
    let totalScore = 10000;

    // Teachers of fixed slots (e.g. Subjek Khas) are busy at those times
    fixedRows.filter(r => r.subjectId).forEach(r => {
      currentClass = r.className;
      [r.teacherId, r.teacherId2].filter(Boolean).forEach(t => {
        teacherBusy.add(`${t}|${r.day}|${r.period}`);
        teacherDailyLoad.set(`${t}|${r.day}`, (teacherDailyLoad.get(`${t}|${r.day}`) || 0) + 1);
        teacherWeeklyLoad.set(t, (teacherWeeklyLoad.get(t) || 0) + 1);
      });
      subjectDayUse.add(`${r.className}|${r.subjectId}|${r.day}`);
      if (r.teacherId && !r.teacherId2) classSubjectTeacher.set(`${r.className}|${r.subjectId}`, r.teacherId);
    });
    currentClass = null;

    // Build lessons taking into account double periods
    const lessons = [];
    classes.forEach(({ name: className }) => subjects.forEach(subject => {
      // Skip if this subject is restricted to specific classes and this class isn't in the list
      const assignedSet = subjectClassMap.get(subject.id);
      if (assignedSet && assignedSet.size > 0 && !assignedSet.has(className)) return;

      // Weekly periods follow the class's Tahun when set; fixed slots already cover part of it
      let count = Math.max(0, subjectHoursForClass(subject, className) - (fixedSubjectCount.get(`${className}|${subject.id}`) || 0));
      const rule = doubleRules.get(subject.id);
      
    // Build lessons per class/subject
    // Rules:
    //  - If requireDouble && hoursPerWeek == 4: produce exactly 1 double + 2 singles
    //    (the 2 singles may end up back-to-back on a different day, satisfying "can be together or separate")
    //  - If requireDouble && hoursPerWeek != 4: pair as many doubles as possible, remainder singles
    while (count > 0) {
      if (rule && rule.requireDouble) {
        if (count === 4) {
          // Exactly 4: 1 double + 2 singles
          lessons.push({ className, subject, duration: 2 });
          lessons.push({ className, subject, duration: 1 });
          lessons.push({ className, subject, duration: 1 });
          count = 0;
        } else if (count >= 2) {
          lessons.push({ className, subject, duration: 2 });
          count -= 2;
        } else {
          lessons.push({ className, subject, duration: 1 });
          count -= 1;
        }
      } else {
        lessons.push({ className, subject, duration: 1 });
        count -= 1;
      }
    }
    }));
    
    lessons.forEach(l => { const k = `${l.className}|${l.subject.id}`; lessonTotal.set(k, (lessonTotal.get(k) || 0) + 1); });
    fixedSubjectCount.forEach((n, k) => lessonTotal.set(k, (lessonTotal.get(k) || 0) + n));
    lessons.sort((a, b) => {
      // Subjects limited to certain days/periods go first (fewest choices), then double periods, fewer teachers, heavier subjects
      const choices = l => l.subject._allowed ? l.subject._allowed.days.length * l.subject._allowed.periods.length : 9999;
      if (choices(a) !== choices(b)) return choices(a) - choices(b);
      if (a.duration !== b.duration) return b.duration - a.duration;
      const teacherCount = l => (assignedForClassSubject.get(`${l.className}|${l.subject.id}`) || qualified.get(l.subject.id) || []).length;
      const aTeachers = teacherCount(a);
      const bTeachers = teacherCount(b);
      return aTeachers - bTeachers || b.subject.hoursPerWeek - a.subject.hoursPerWeek;
    });

    for (const lesson of lessons) {
      currentClass = lesson.className;
      const room = normalizeRoom(lesson.subject.defaultRoom);
      const classSettings = classConfig[lesson.className] || {};
      const classDays = Array.isArray(classSettings.days) && classSettings.days.length ? classSettings.days : days;
      const classPeriods = Array.isArray(classSettings.periods) && classSettings.periods.length
        ? classSettings.periods.map(period => Number(period.id)).filter(Number.isInteger)
        : periods;
        
      // Get class grade (Tahap) for teacher filtering
      const classGrade = classes.find(c => c.name === lesson.className)?.grade || '';

      // Teachers explicitly set to teach this subject in this class take priority.
      const assignedIds = (assignedForClassSubject.get(`${lesson.className}|${lesson.subject.id}`) || [])
        .filter(teacherId => teacherById.has(teacherId));
      const candidateIds = assignedIds.length
        ? assignedIds
        : (qualified.get(lesson.subject.id) || teachers.map(teacher => teacher.id))
            // Skip teachers whose subject is restricted to other classes
            .filter(teacherId => {
              const restricted = teacherSubjectClasses.get(`${teacherId}|${lesson.subject.id}`);
              return !restricted || restricted.has(lesson.className);
            });

      const eligibleTeachers = candidateIds
        .filter(teacherId => {
          if (!teacherById.has(teacherId)) return false;
          // Explicit class assignment overrides the Tahap check
          if (assignedIds.length) return true;
          const teacher = teacherById.get(teacherId);
          const teacherLevels = levelsFromText(teacher.grade || '');
          const classLevel = levelOfClass(classGrade, lesson.className);
          // If class has no Tahap set, or teacher has no Tahap set — no restriction
          if (!classLevel || !teacherLevels.size) return true;
          // Otherwise check if teacher's levels include the class's level ("Tahap 1" = "Level 1")
          return teacherLevels.has(classLevel);
        })
        .sort((a, b) => (teacherWeeklyLoad.get(a) || 0) - (teacherWeeklyLoad.get(b) || 0));
        
      let placed = false;

      // ── Why could this lesson not be placed? (shown in the report after Generate) ──
      const whyCount = {};
      const whyDetail = [];
      const allowedForWhy = lesson.subject._allowed;
      let slotIsWanted = false; // the slot is one the admin chose for this subject (or any slot if no choice)
      const note = (kind, detail) => {
        whyCount[kind] = (whyCount[kind] || 0) + 1;
        if (detail && (allowedForWhy ? slotIsWanted : ['teacher', 'room', 'pair'].includes(kind)) && whyDetail.length < 8 && !whyDetail.includes(detail)) whyDetail.push(detail);
      };
      const slotName = (day, ps) => `${day} W${ps.join('–W')}`;
      const teacherName = id => teacherById.get(id)?.name || id;
      const subjectNameById = id => subjects.find(x => x.id === id)?.name || 'subjek lain';
      /** What this teacher is doing at that time (from lessons already placed) */
      const teacherBusyWith = (teacherId, day, p) => {
        const mine = timeCtx.rangeFor(lesson.className, p, day);
        const hit = entries.find(e => (e.teacherId === teacherId || e.teacherId2 === teacherId) && dk(e.day) === dk(day)
          && slotsClash(mine, p, timeCtx.rangeFor(e.className, e.period, e.day), e.period))
          || fixedRows.find(r => (r.teacherId === teacherId || r.teacherId2 === teacherId) && dk(r.day) === dk(day)
          && slotsClash(mine, p, timeCtx.rangeFor(r.className, r.period, r.day), r.period));
        return hit ? `${hit.className} (${hit.subjectId ? subjectNameById(hit.subjectId) : hit.name || 'slot tetap'})` : 'kelas lain';
      };
      const roomBusyWith = (roomName, day, p) => {
        const mine = timeCtx.rangeFor(lesson.className, p, day);
        const hit = entries.find(e => e.room === roomName && dk(e.day) === dk(day)
          && slotsClash(mine, p, timeCtx.rangeFor(e.className, e.period, e.day), e.period));
        return hit ? hit.className : 'kelas lain';
      };

      for (const day of classDays) {
        for (let pIdx = 0; pIdx <= classPeriods.length - lesson.duration; pIdx++) {
          const startPeriod = classPeriods[pIdx];
          
          // Check consecutive periods if duration > 1
          if (lesson.duration === 2 && classPeriods[pIdx+1] !== startPeriod + 1) continue;
          
          const periodsToCheck = lesson.duration === 2 ? [startPeriod, startPeriod + 1] : [startPeriod];
          slotIsWanted = !allowedForWhy || (allowedForWhy.days.includes(String(normalizeDayName(day) || day).toLowerCase())
            && periodsToCheck.every(p => allowedForWhy.periods.includes(Number(p))));
          const here = slotName(day, periodsToCheck);
          
          // Check class blocked status
          let isClassBlocked = false;
          for (const p of periodsToCheck) {
             if (blockedSet.has(`${lesson.className}|${day}|${p}`)) {
                 const fx = fixedRows.find(r => r.className === lesson.className && dk(r.day) === dk(day) && Number(r.period) === Number(p));
                 note('blocked', `${here}: ${fx ? `slot tetap "${fx.name}"` : 'disekat / waktu rehat'}`);
                 isClassBlocked = true;
                 break;
             }
             if (classBusy.has(`${lesson.className}|${day}|${p}`)) {
                 const e = entries.find(x => x.className === lesson.className && dk(x.day) === dk(day) && Number(x.period) === Number(p));
                 note('classFull', `${here}: sudah diisi ${e ? subjectNameById(e.subjectId) : 'subjek lain'}`);
                 isClassBlocked = true;
                 break;
             }
          }
          if (isClassBlocked) continue;

          // Period length must suit the subject: a 15-minute subject only goes into ~15-minute slots,
          // and a normal subject never goes into a short (under 20 minutes) slot
          const wanted = Number(lesson.subject.slotMinutes) || 0;
          const fits = periodsToCheck.every(p => {
            const r = timeCtx.rangeFor(lesson.className, p, day);
            if (!r) return !wanted;
            const len = r.end - r.start;
            return wanted ? Math.abs(len - wanted) <= 5 : len >= 20;
          });
          if (!fits) { note('length', `${here}: panjang waktu tidak sesuai dengan tempoh subjek`); continue; }

          // Subject limited to chosen days/periods (Pengurusan Subjek → "Bila Subjek Ini Diajar")
          const allowed = lesson.subject._allowed;
          if (allowed) {
            if (!allowed.days.includes(String(normalizeDayName(day) || day).toLowerCase())) { note('notAllowed'); break; } // whole day not allowed
            if (!periodsToCheck.every(p => allowed.periods.includes(Number(p)))) { note('notAllowed'); continue; }
          }

          // Hard rule: a subject cannot appear on the same day twice for the same class
          const subjectDayKey = `${lesson.className}|${lesson.subject.id}|${day}`;
          const totalForSubject = lessonTotal.get(`${lesson.className}|${lesson.subject.id}`) || 1;
          const maxPerDay = Math.max(1, Math.ceil(totalForSubject / Math.max(1, classDays.length)));
          if (subjectDayUse.count(subjectDayKey) >= maxPerDay) { note('sameDay', `${day}: subjek ini sudah ada pada hari ini`); break; } // skip all periods on this day

          const classSubjectKey = `${lesson.className}|${lesson.subject.id}`;
          const assignedTeacherId = classSubjectTeacher.get(classSubjectKey);
          const teachersForLesson = assignedTeacherId
            ? eligibleTeachers.filter(teacherId => teacherId === assignedTeacherId)
            : eligibleTeachers;

          // ── Pairing: two teachers in the class at the same time ──
          const pairedIds = (pairedForClassSubject.get(classSubjectKey) || []).filter(id => teacherById.has(id));
          if (pairedIds.length >= 2) {
            const canTeach = teacherId => {
              const t = teacherById.get(teacherId);
              if ((teacherWeeklyLoad.get(teacherId) || 0) + lesson.duration > (Number(t.maxLoad) || 40)) return false;
              const maxDaily = Number(t.maxPeriodsDay) || periods.length;
              if ((teacherDailyLoad.get(`${teacherId}|${day}`) || 0) + lesson.duration > maxDaily) return false;
              return periodsToCheck.every(p => !unavailableSet.has(`${teacherId}|${day}|${p}`) && !teacherBusy.has(`${teacherId}|${day}|${p}`));
            };
            let roomFree = !specialRooms.has(room) || periodsToCheck.every(p => !roomBusy.has(`${room}|${day}|${p}`));
            // Keep the same pair for the whole week once chosen
            const fixedPair = classSubjectPair.get(classSubjectKey);
            const pairOptions = [];
            if (fixedPair) pairOptions.push(fixedPair);
            else {
              const sorted = [...pairedIds].sort((a, b) => (teacherWeeklyLoad.get(a) || 0) - (teacherWeeklyLoad.get(b) || 0));
              for (let i = 0; i < sorted.length; i++) for (let j = i + 1; j < sorted.length; j++) pairOptions.push([sorted[i], sorted[j]]);
            }
            const pair = roomFree ? pairOptions.find(([a, b]) => canTeach(a) && canTeach(b)) : null;
            if (!pair) note('pair', `${here}: ${roomFree ? 'guru pairing tidak lapang serentak' : `${room} digunakan ${roomBusyWith(room, day, periodsToCheck[0])}`}`);
            if (pair) {
              const [t1, t2] = pair;
              for (const p of periodsToCheck) {
                entries.push({
                  id: `TT-G-${Date.now()}-${entries.length}`,
                  className: lesson.className, day, period: p,
                  subjectId: lesson.subject.id, teacherId: t1, teacherId2: t2, room
                });
                classBusy.add(`${lesson.className}|${day}|${p}`);
                teacherBusy.add(`${t1}|${day}|${p}`);
                teacherBusy.add(`${t2}|${day}|${p}`);
                if (specialRooms.has(room)) roomBusy.add(`${room}|${day}|${p}`);
              }
              for (const t of pair) {
                teacherDailyLoad.set(`${t}|${day}`, (teacherDailyLoad.get(`${t}|${day}`) || 0) + lesson.duration);
                teacherWeeklyLoad.set(t, (teacherWeeklyLoad.get(t) || 0) + lesson.duration);
              }
              subjectDayUse.add(subjectDayKey);
              classSubjectPair.set(classSubjectKey, pair);
              placed = true;
              break;
            }
            continue; // try next period
          }

          if (!teachersForLesson.length) note('teacher', `${here}: guru yang mengajar subjek ini di kelas ini tidak boleh digunakan`);
          for (const teacherId of teachersForLesson) {
            const maxWeekly = Number(teacherById.get(teacherId).maxLoad) || 40;
            if ((teacherWeeklyLoad.get(teacherId) || 0) + lesson.duration > maxWeekly) {
              totalScore -= 50; // Penalty for approaching/exceeding max load
              note('teacher', `${teacherName(teacherId)} sudah capai beban maksimum (${maxWeekly} waktu)`);
              continue; 
            }
            
            const maxDaily = Number(teacherById.get(teacherId).maxPeriodsDay) || periods.length;
            const dailyKey = `${teacherId}|${day}`;
            if ((teacherDailyLoad.get(dailyKey) || 0) + lesson.duration > maxDaily) { note('teacher', `${day}: ${teacherName(teacherId)} sudah capai had waktu sehari`); continue; }
            
            let teacherAvailable = true;
            for (const p of periodsToCheck) {
               if (unavailableSet.has(`${teacherId}|${day}|${p}`)) {
                  note('teacher', `${here}: ${teacherName(teacherId)} ditanda tidak boleh mengajar (Teacher Availability)`);
                  teacherAvailable = false;
                  break;
               }
               if (teacherBusy.has(`${teacherId}|${day}|${p}`)) {
                  note('teacher', `${here}: ${teacherName(teacherId)} sedang mengajar ${teacherBusyWith(teacherId, day, p)}`);
                  teacherAvailable = false;
                  break;
               }
            }
            if (!teacherAvailable) continue;

            let roomAvailable = true;
            if (specialRooms.has(room)) {
               for (const p of periodsToCheck) {
                  if (roomBusy.has(`${room}|${day}|${p}`)) {
                      note('room', `${here}: ${room} sedang digunakan ${roomBusyWith(room, day, p)}`);
                      roomAvailable = false;
                      break;
                  }
               }
            }
            if (!roomAvailable) continue;



            // Place it
            for (const p of periodsToCheck) {
               entries.push({
                 id: `TT-G-${Date.now()}-${entries.length}`,
                 className: lesson.className,
                 day,
                 period: p,
                 subjectId: lesson.subject.id,
                 teacherId,
                 room
               });
               classBusy.add(`${lesson.className}|${day}|${p}`);
               teacherBusy.add(`${teacherId}|${day}|${p}`);
               if (specialRooms.has(room)) roomBusy.add(`${room}|${day}|${p}`);
            }
            
            teacherDailyLoad.set(dailyKey, (teacherDailyLoad.get(dailyKey) || 0) + lesson.duration);
            teacherWeeklyLoad.set(teacherId, (teacherWeeklyLoad.get(teacherId) || 0) + lesson.duration);
            subjectDayUse.add(subjectDayKey);
            classSubjectTeacher.set(classSubjectKey, teacherId);
            
            placed = true;
            break;
          }
          if (placed) break;
        }
        if (placed) break;
      }
      
      if (!placed) {
          // Plain-language reasons
          const reasons = [];
          if (!eligibleTeachers.length) {
            reasons.push(assignedIds.length
              ? 'Guru yang ditetapkan tidak aktif atau tiada.'
              : 'Tiada guru ditetapkan untuk subjek ini di kelas ini (semak Pengurusan Guru: subjek, kelas & Tahap).');
          } else {
            if (allowedForWhy) {
              const nDays = classDays.filter(d => allowedForWhy.days.includes(String(normalizeDayName(d) || d).toLowerCase())).length;
              const nPeriods = classPeriods.filter(p => allowedForWhy.periods.includes(Number(p))).length;
              const slots = nDays * nPeriods;
              const need = lessonTotal.get(`${lesson.className}|${lesson.subject.id}`) || 0;
              const perDay = Math.max(1, Math.ceil(need / Math.max(1, classDays.length)));
              const usable = Math.min(slots, nDays * perDay);
              if (usable < need) reasons.push(`Hanya ${usable} slot boleh digunakan (hari & waktu dipilih dalam Pengurusan Subjek) untuk ${need} waktu seminggu — tandakan lebih banyak hari/waktu.`);
            }
            reasons.push(...whyDetail);
            if (allowedForWhy && !whyDetail.length) reasons.push('Tiada slot yang dibenarkan (hari & waktu dipilih dalam Pengurusan Subjek) yang boleh digunakan.');
            if (!reasons.length) {
              const parts = [];
              if (whyCount.classFull) parts.push(`${whyCount.classFull} slot sudah diisi`);
              if (whyCount.blocked) parts.push(`${whyCount.blocked} slot disekat/rehat`);
              if (whyCount.length) parts.push(`${whyCount.length} slot panjangnya tidak sesuai`);
              if (whyCount.sameDay) parts.push(`${whyCount.sameDay} hari sudah ada subjek ini`);
              if (whyCount.notAllowed) parts.push(`${whyCount.notAllowed} slot di luar hari/waktu dibenarkan`);
              reasons.push(parts.length ? `Tiada slot kosong yang sesuai: ${parts.join(', ')}.` : 'Tiada slot kosong yang sesuai.');
            }
          }
          unscheduled.push({ className: lesson.className, subject: lesson.subject.name, duration: lesson.duration, reasons });
          totalScore -= 500; // Large penalty for unscheduled
      }
    }

    await saveTimetableSnapshot('auto', 'Sebelum Generate');
    await dbRun('BEGIN TRANSACTION');
    await dbRun('DELETE FROM timetable');
    for (const entry of entries) {
      await dbRun(`INSERT INTO timetable (id, className, day, period, subjectId, teacherId, room, teacherId2) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, [entry.id, entry.className, entry.day, entry.period, entry.subjectId, entry.teacherId, entry.room, entry.teacherId2 || null]);
    }
    await insertFixedEventRows(fixedRows);
    await dbRun('COMMIT');
    res.json({ success: true, scheduled: entries.length, fixed: fixedRows.length, unscheduled: unscheduled.length, unscheduledLessons: unscheduled.slice(0, 100), score: Math.max(0, totalScore) });
  } catch (err) {
    await dbRun('ROLLBACK').catch(() => {});
    res.status(400).json({ error: `Timetable generation failed: ${err.message}` });
  }
});

app.post('/api/timetable/swap', async (req, res) => {
  const { source, target } = req.body;
  if (!source || !target || !source.className || !source.day || !source.period || !target.className || !target.day || !target.period) {
    return res.status(400).json({ error: 'Source and target with className, day, and period are required' });
  }

  try {
    await dbRun('BEGIN TRANSACTION');
    const slot1 = await dbGet(`SELECT * FROM timetable WHERE className = ? AND day = ? AND period = ?`, [source.className, source.day, source.period]);
    const slot2 = await dbGet(`SELECT * FROM timetable WHERE className = ? AND day = ? AND period = ?`, [target.className, target.day, target.period]);

    if (!slot1) throw new Error('Source slot not found');

    if (slot1.isFixed || (slot2 && slot2.isFixed)) {
      throw new Error('Slot tetap (cth. Perhimpunan) tidak boleh dialih — conflict');
    }
    if (slot2) {
      // Swap subjectId, teacherId, room between the two slots.
      // We temporarily move slot1 out of the way to avoid unique constraints if any.
      await dbRun(`UPDATE timetable SET day = 'TEMP_DAY', period = -1 WHERE id = ?`, [slot1.id]);
      await dbRun(`UPDATE timetable SET className = ?, day = ?, period = ? WHERE id = ?`, [source.className, source.day, source.period, slot2.id]);
      await dbRun(`UPDATE timetable SET className = ?, day = ?, period = ? WHERE id = ?`, [target.className, target.day, target.period, slot1.id]);
    } else {
      // Just move slot1 to target
      await dbRun(`UPDATE timetable SET className = ?, day = ?, period = ? WHERE id = ?`, [target.className, target.day, target.period, slot1.id]);
    }

    // Teacher clash check by clock time at the new positions
    const ctx = await loadTimeContext();
    const moved = [{ slot: slot1, at: target }];
    if (slot2) moved.push({ slot: slot2, at: source });
    for (const { slot, at } of moved) {
      if (slot.isEvent) continue;
      for (const tId of [slot.teacherId, slot.teacherId2].filter(Boolean)) {
        const hit = await findTeacherTimeConflict(tId, at.className, at.day, Number(at.period), { excludeIds: [slot1.id, slot2?.id].filter(Boolean), ctx });
        if (hit) throw new Error(`Teacher already has a lesson at that time in ${hit.className} — conflict`);
      }
      if (slot.room && slot.room !== 'Bilik Darjah') {
        const mine = ctx.rangeFor(at.className, Number(at.period), at.day);
        const others = await dbAll(`SELECT id, className, day, period FROM timetable WHERE room = ? AND (isEvent IS NULL OR isEvent = 0)`, [slot.room]);
        const roomHit = others.find(r => r.id !== slot1.id && r.id !== slot2?.id && dayKey(r.day) === dayKey(at.day)
          && slotsClash(mine, at.period, ctx.rangeFor(r.className, r.period, r.day), r.period));
        if (roomHit) throw new Error(`Room ${slot.room} is used by ${roomHit.className} at that time — conflict`);
      }
    }
    
    await dbRun('COMMIT');
    res.json({ success: true });
  } catch (err) {
    await dbRun('ROLLBACK').catch(() => {});
    const status = /conflict|already has/i.test(err.message) ? 409 : 400;
    res.status(status).json({ error: err.message });
  }
});

app.post('/api/timetable/duplicate', async (req, res) => {
  const { newTerm } = req.body;
  // Currently the system only supports one active timetable in the UI unless versioning is fully implemented.
  // For now, we will create a backup of the current timetable into a JSON file or just return success as a placeholder
  // if we haven't implemented full multi-version tables yet. To do it properly:
  try {
    const currentTimetable = await dbAll(`SELECT * FROM timetable`);
    // Here we could insert into a 'timetable_versions' table, but for now we'll just return the backup data 
    // so the frontend can save it as a file, or if the user wants an actual DB version, we need a new table.
    // The implementation plan says: "Add timetable_versions table to support multiple timetable versions."
    // Let's implement that quickly if possible, or just export it.
    res.json({ success: true, count: currentTimetable.length, data: currentTimetable });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/timetable/restore', async (req, res) => {
  const entries = req.body && req.body.entries;
  if (!Array.isArray(entries) || entries.length === 0) return res.status(400).json({ error: 'A timetable history state must contain at least one entry' });
  try {
    await dbRun('BEGIN TRANSACTION');
    await dbRun('DELETE FROM timetable');
    for (const entry of entries) {
      if (!entry.className || !entry.day || !Number.isInteger(Number(entry.period)) || !entry.subjectId || !entry.teacherId) {
        throw new Error('Timetable history contains an invalid entry');
      }
      await dbRun(`INSERT INTO timetable (id, className, day, period, subjectId, teacherId, room, teacherId2) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, [entry.id || `TT-${Date.now()}-${Math.random()}`, entry.className, entry.day, Number(entry.period), entry.subjectId, entry.teacherId, entry.room || null, entry.teacherId2 || null]);
    }
    await dbRun('COMMIT');
    res.json({ success: true });
  } catch (err) {
    await dbRun('ROLLBACK').catch(() => {});
    res.status(400).json({ error: `Timetable restore failed: ${err.message}` });
  }
});

// 5. ABSENCE & RELIEF ENDPOINTS
app.get('/api/absences', async (req, res) => {
  try {
    const rows = await dbAll(`
      SELECT a.*, t.name as teacherName, t.email as teacherEmail 
      FROM absences a 
      JOIN teachers t ON a.teacherId = t.id 
      ORDER BY a.date DESC
    `);
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/absences', async (req, res) => {
  try {
    const { teacherId, date, day, reason } = req.body;
    const absenceType = req.body.absenceType === 'half' ? 'half' : 'full';
    const periodList = absenceType === 'half' && Array.isArray(req.body.periods)
      ? [...new Set(req.body.periods.map(Number).filter(Number.isInteger))].sort((a, b) => a - b)
      : [];
    if (absenceType === 'half' && periodList.length === 0) {
      return res.status(400).json({ error: 'Choose at least one period for a half-day absence' });
    }
    if (!teacherId || (!date && !day)) {
      return res.status(400).json({ error: 'teacherId and date or day are required' });
    }
    const absenceDate = date || new Date().toISOString().split('T')[0];
    const dateParts = absenceDate.split('-').map(Number);
    const parsedDate = new Date(dateParts[0], dateParts[1] - 1, dateParts[2]);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(absenceDate) || Number.isNaN(parsedDate.getTime())) {
      return res.status(400).json({ error: 'Invalid absence date' });
    }
    const actualDay = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'][parsedDate.getDay()];
    if (day && normalizeDayName(day) !== actualDay) {
      return res.status(400).json({ error: `Absence date falls on ${actualDay}, not ${day}` });
    }
    const existing = await dbGet(`SELECT id FROM absences WHERE teacherId = ? AND date = ?`, [teacherId, absenceDate]);
    if (existing) return res.status(409).json({ error: 'This teacher already has an absence recorded for that date' });
    const id = `ABS-${Date.now()}`;
    const periodsText = periodList.length ? periodList.join(',') : null;
    await dbRun(`INSERT INTO absences (id, teacherId, date, day, reason, absenceType, periods) VALUES (?, ?, ?, ?, ?, ?, ?)`, [id, teacherId, absenceDate, actualDay, reason || 'Leave', absenceType, periodsText]);
    res.json({ id, teacherId, date: absenceDate, day: actualDay, reason: reason || 'Leave', absenceType, periods: periodsText });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ══════════════════════════════════════════════════════════════════
// TELEGRAM — private relief messages to each teacher
// Set TELEGRAM_BOT_TOKEN in Railway → Variables. Teachers link once with /start <code>.
// ══════════════════════════════════════════════════════════════════
const TG_TOKEN = String(process.env.TELEGRAM_BOT_TOKEN || '').trim();
const TG_API = String(process.env.TELEGRAM_API_BASE || 'https://api.telegram.org').replace(/\/$/, '');
const TG_NOTIFY_DELAY_MS = Number(process.env.TELEGRAM_NOTIFY_DELAY_MS) || 60000; // wait, so many changes become one message
let tgBot = null;
let tgOffset = 0;
let tgLastError = '';
const tgPending = new Map();
const tgSleep = ms => new Promise(r => setTimeout(r, ms));
const tgEsc = t => String(t ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

async function tgCall(method, body = {}, timeoutMs = 20000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const r = await fetch(`${TG_API}/bot${TG_TOKEN}/${method}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), signal: ctrl.signal
    });
    const j = await r.json().catch(() => ({}));
    if (!j.ok) throw new Error(j.description || `Telegram ${method} gagal (${r.status})`);
    return j.result;
  } finally {
    clearTimeout(timer);
  }
}

async function tgSend(chatId, html) {
  return tgCall('sendMessage', { chat_id: chatId, text: html, parse_mode: 'HTML', disable_web_page_preview: true });
}

async function tgInit() {
  if (!TG_TOKEN) return;
  try {
    tgBot = await tgCall('getMe');
    await tgCall('deleteWebhook', {}).catch(() => {});
    tgLastError = '';
    console.log(`Telegram bot ready: @${tgBot.username}`);
    tgPollLoop();
  } catch (err) {
    tgLastError = err.message;
    console.error('Telegram init failed:', err.message);
    setTimeout(tgInit, 60000);
  }
}

async function tgPollLoop() {
  for (;;) {
    try {
      const updates = await tgCall('getUpdates', { offset: tgOffset, timeout: 50, allowed_updates: ['message'] }, 65000);
      for (const u of updates) {
        tgOffset = u.update_id + 1;
        await tgHandleUpdate(u).catch(e => console.error('Telegram update error:', e.message));
      }
    } catch (err) {
      tgLastError = err.message;
      await tgSleep(5000);
    }
  }
}

async function tgHandleUpdate(update) {
  const msg = update.message;
  if (!msg || !msg.text || msg.chat?.type !== 'private') return;
  const chatId = String(msg.chat.id);
  const [cmd, arg] = msg.text.trim().split(/\s+/, 2);
  const linked = await dbGet(`SELECT id, name FROM teachers WHERE telegramChatId = ?`, [chatId]);

  if (cmd === '/start' && arg) {
    const teacher = await dbGet(`SELECT id, name FROM teachers WHERE telegramLinkCode = ?`, [arg]);
    if (!teacher) {
      return tgSend(chatId, '⚠️ Pautan ini tidak sah atau sudah digunakan.\nSila minta pautan baharu daripada admin eJadual.');
    }
    await dbRun(`UPDATE teachers SET telegramChatId = NULL WHERE telegramChatId = ? AND id != ?`, [chatId, teacher.id]);
    await dbRun(`UPDATE teachers SET telegramChatId = ?, telegramLinkCode = NULL WHERE id = ?`, [chatId, teacher.id]);
    return tgSend(chatId, `✅ Berjaya! Akaun Telegram ini dipautkan kepada eJadual sebagai <b>${tgEsc(teacher.name)}</b>.\n\nAnda akan menerima makluman relief secara peribadi di sini.\n\n• /relief — lihat relief anda yang akan datang\n• /berhenti — hentikan makluman`);
  }
  if (cmd === '/berhenti' || cmd === '/stop') {
    if (!linked) return tgSend(chatId, 'Akaun ini tidak dipautkan kepada mana-mana guru.');
    await dbRun(`UPDATE teachers SET telegramChatId = NULL WHERE id = ?`, [linked.id]);
    return tgSend(chatId, `🔕 Makluman relief untuk <b>${tgEsc(linked.name)}</b> telah dihentikan. Minta pautan baharu daripada admin untuk mula semula.`);
  }
  if (cmd === '/relief') {
    if (!linked) return tgSend(chatId, 'Akaun ini belum dipautkan. Gunakan pautan daripada admin eJadual.');
    const today = tgTodayKL();
    const tasks = (await getReliefTasksData()).filter(t => t.assignedTeacherId === linked.id && t.date >= today);
    if (!tasks.length) return tgSend(chatId, `👍 Tiada relief yang akan datang untuk <b>${tgEsc(linked.name)}</b>.`);
    const dates = [...new Set(tasks.map(t => t.date))].sort();
    const parts = [];
    for (const d of dates) parts.push(await buildReliefMessageBody(linked.id, d));
    return tgSend(chatId, `📋 <b>Relief anda yang akan datang</b>\n\n${parts.join('\n\n')}`);
  }
  if (linked) return tgSend(chatId, `Anda dipautkan sebagai <b>${tgEsc(linked.name)}</b>.\n• /relief — lihat relief anda\n• /berhenti — hentikan makluman`);
  return tgSend(chatId, '👋 Ini bot makluman relief eJadual.\nUntuk mula menerima makluman, buka pautan khas yang diberi oleh admin sekolah.');
}

function tgTodayKL() {
  return new Date().toLocaleDateString('en-CA', { timeZone: 'Asia/Kuala_Lumpur' });
}
const BM_DAYS = ['Ahad', 'Isnin', 'Selasa', 'Rabu', 'Khamis', 'Jumaat', 'Sabtu'];
function tgDateLabel(date) {
  const [y, m, d] = String(date).split('-').map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  return `${BM_DAYS[dt.getUTCDay()]}, ${d}/${m}/${y}`;
}
const tgClock = min => { const h = Math.floor(min / 60) % 24; return `${h % 12 === 0 ? 12 : h % 12}:${String(min % 60).padStart(2, '0')}`; };

/** The list of one teacher's relief on one date ('' when none) */
async function buildReliefMessageBody(teacherId, date) {
  const tasks = (await getReliefTasksData())
    .filter(t => t.assignedTeacherId === teacherId && t.date === date)
    .sort((a, b) => (a.startMin ?? a.period * 100) - (b.startMin ?? b.period * 100));
  if (!tasks.length) return '';
  const subjects = new Map((await dbAll(`SELECT id, name FROM subjects`)).map(r => [r.id, r.name]));
  const teachers = new Map((await dbAll(`SELECT id, name FROM teachers`)).map(r => [r.id, r.name]));
  const lines = tasks.map(t => {
    const time = t.startMin != null ? ` (${tgClock(t.startMin)} - ${tgClock(t.endMin)})` : '';
    return `• <b>${tgEsc(t.className)}</b> — W${t.period}${time}\n   ${tgEsc(subjects.get(t.subjectId) || 'Subjek')} · ${tgEsc(t.room || 'Bilik Darjah')}\n   Guru tidak hadir: ${tgEsc(teachers.get(t.absentTeacherId) || '-')}`;
  });
  return `<b>${tgDateLabel(date)}</b>\n${lines.join('\n')}`;
}

/**
 * Sends one teacher their relief for a date. Only sends when it changed since the last message
 * (unless force). Returns 'sent' | 'cancelled' | 'unchanged' | 'not-linked' | 'none' | 'off'.
 */
async function sendReliefNotification(teacherId, date, { force = false } = {}) {
  if (!TG_TOKEN || !tgBot) return 'off';
  const teacher = await dbGet(`SELECT id, name, telegramChatId FROM teachers WHERE id = ?`, [teacherId]);
  if (!teacher) return 'none';
  const body = await buildReliefMessageBody(teacherId, date);
  const last = await dbGet(`SELECT message FROM relief_notifications WHERE teacher_id = ? AND date = ?`, [teacherId, date]);
  if (!teacher.telegramChatId) return body ? 'not-linked' : 'none';
  let text;
  let result;
  if (!body) {
    if (!last || !last.message) return 'none';
    text = `❎ <b>Relief dibatalkan</b>\n${tgEsc(teacher.name)}, relief anda pada <b>${tgDateLabel(date)}</b> telah dibatalkan. Tiada relief untuk anda pada hari itu.`;
    result = 'cancelled';
  } else {
    if (!force && last && last.message === body) return 'unchanged';
    const header = last && last.message && !force ? '🔄 <b>Kemas kini relief</b>' : '🔔 <b>Makluman Relief</b>';
    text = `${header}\n${tgEsc(teacher.name)}, anda diminta mengganti:\n\n${body}\n\nTerima kasih. 🙏`;
    result = 'sent';
  }
  await tgSend(teacher.telegramChatId, text);
  await dbRun(`INSERT INTO relief_notifications (teacher_id, date, message, sentAt) VALUES (?, ?, ?, ?)
    ON CONFLICT(teacher_id, date) DO UPDATE SET message = excluded.message, sentAt = excluded.sentAt`, [teacherId, date, body, new Date().toISOString()]);
  return result;
}

/** Waits a little after a change, so assigning many periods ends up as one message */
function scheduleReliefNotification(teacherId, date) {
  if (!TG_TOKEN || !teacherId || !date || date < tgTodayKL()) return;
  const key = `${teacherId}|${date}`;
  clearTimeout(tgPending.get(key));
  tgPending.set(key, setTimeout(() => {
    tgPending.delete(key);
    sendReliefNotification(teacherId, date).catch(e => console.error('Telegram notify failed:', e.message));
  }, TG_NOTIFY_DELAY_MS));
}

// ── Reminder a few minutes before each relief period ──
async function getReminderMinutes() {
  const row = await dbGet(`SELECT value FROM settings WHERE key = 'telegramReminderMinutes'`);
  if (!row) return 3; // default: 3 minutes before
  const n = Number(JSON.parse(row.value));
  return Number.isFinite(n) && n >= 0 ? n : 3;
}
/** Minutes since midnight in Malaysia */
function nowMinutesKL() {
  const parts = new Intl.DateTimeFormat('en-GB', { timeZone: 'Asia/Kuala_Lumpur', hour: '2-digit', minute: '2-digit', hour12: false }).formatToParts(new Date());
  const h = Number(parts.find(p => p.type === 'hour')?.value) % 24;
  const m = Number(parts.find(p => p.type === 'minute')?.value);
  return h * 60 + m;
}
let reminderBusy = false;
async function checkReliefReminders() {
  if (!tgBot || reminderBusy) return;
  reminderBusy = true;
  try {
    const before = await getReminderMinutes();
    if (!before) return;
    const today = tgTodayKL();
    const now = nowMinutesKL();
    const tasks = (await getReliefTasksData()).filter(t => t.date === today && t.assignedTeacherId && t.startMin != null
      && now >= t.startMin - before && now < t.startMin);
    if (!tasks.length) return;
    const subjects = new Map((await dbAll(`SELECT id, name FROM subjects`)).map(r => [r.id, r.name]));
    for (const t of tasks) {
      const key = `${t.assignedTeacherId}|${t.date}|${t.className}|${t.period}`;
      if (await dbGet(`SELECT 1 FROM relief_reminders WHERE reminder_key = ?`, [key])) continue;
      const teacher = await dbGet(`SELECT name, telegramChatId FROM teachers WHERE id = ?`, [t.assignedTeacherId]);
      if (!teacher?.telegramChatId) continue;
      const mins = t.startMin - now;
      await tgSend(teacher.telegramChatId,
        `⏰ <b>Peringatan relief${mins > 0 ? ` — ${mins} minit lagi` : ''}</b>\n${tgEsc(teacher.name)}, sila ke <b>${tgEsc(t.className)}</b>\n` +
        `W${t.period} (${tgClock(t.startMin)} - ${tgClock(t.endMin)}) · ${tgEsc(subjects.get(t.subjectId) || 'Subjek')} · ${tgEsc(t.room || 'Bilik Darjah')}`)
        .then(() => dbRun(`INSERT OR IGNORE INTO relief_reminders (reminder_key, sentAt) VALUES (?, ?)`, [key, new Date().toISOString()]))
        .catch(e => console.error('Reminder failed:', e.message));
    }
    // keep the table small
    await dbRun(`DELETE FROM relief_reminders WHERE sentAt < ?`, [new Date(Date.now() - 14 * 864e5).toISOString()]);
  } catch (err) {
    console.error('Reminder check failed:', err.message);
  } finally {
    reminderBusy = false;
  }
}
setInterval(checkReliefReminders, 30000);

app.get('/api/telegram/status', async (req, res) => {
  try {
    const n = await dbGet(`SELECT COUNT(*) AS c FROM teachers WHERE telegramChatId IS NOT NULL`);
    const total = await dbGet(`SELECT COUNT(*) AS c FROM teachers`);
    res.json({ configured: !!TG_TOKEN, ready: !!tgBot, botUsername: tgBot?.username || null, linked: n?.c || 0, total: total?.c || 0,
      error: tgBot ? null : (tgLastError || null), delaySeconds: Math.round(TG_NOTIFY_DELAY_MS / 1000), reminderMinutes: await getReminderMinutes() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/telegram/link/:teacherId', async (req, res) => {
  try {
    if (!tgBot) return res.status(400).json({ error: TG_TOKEN ? 'Bot Telegram belum bersedia. Semak token di Railway.' : 'Telegram belum disediakan. Tambah TELEGRAM_BOT_TOKEN di Railway → Variables.' });
    const teacher = await dbGet(`SELECT id, name FROM teachers WHERE id = ?`, [req.params.teacherId]);
    if (!teacher) return res.status(404).json({ error: 'Guru tidak dijumpai' });
    const code = require('crypto').randomBytes(12).toString('base64url');
    await dbRun(`UPDATE teachers SET telegramLinkCode = ? WHERE id = ?`, [code, teacher.id]);
    res.json({ link: `https://t.me/${tgBot.username}?start=${code}`, botUsername: tgBot.username });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.delete('/api/telegram/link/:teacherId', async (req, res) => {
  try {
    const t = await dbGet(`SELECT name, telegramChatId FROM teachers WHERE id = ?`, [req.params.teacherId]);
    await dbRun(`UPDATE teachers SET telegramChatId = NULL, telegramLinkCode = NULL WHERE id = ?`, [req.params.teacherId]);
    if (t?.telegramChatId && tgBot) tgSend(t.telegramChatId, `🔕 Akaun Telegram ini tidak lagi dipautkan kepada <b>${tgEsc(t.name)}</b> di eJadual.`).catch(() => {});
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Send now to every teacher with relief on a date (or one teacher)
app.post('/api/telegram/notify', async (req, res) => {
  try {
    if (!tgBot) return res.status(400).json({ error: 'Bot Telegram belum bersedia.' });
    const date = String(req.body?.date || '');
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return res.status(400).json({ error: 'Tarikh tidak sah' });
    const tasks = (await getReliefTasksData()).filter(t => t.date === date && t.assignedTeacherId);
    let ids = [...new Set(tasks.map(t => t.assignedTeacherId))];
    if (req.body?.teacherId) ids = ids.filter(id => id === req.body.teacherId);
    const out = { sent: [], notLinked: [], failed: [] };
    for (const id of ids) {
      clearTimeout(tgPending.get(`${id}|${date}`)); tgPending.delete(`${id}|${date}`);
      const name = (await dbGet(`SELECT name FROM teachers WHERE id = ?`, [id]))?.name || id;
      try {
        const r = await sendReliefNotification(id, date, { force: true });
        if (r === 'sent') out.sent.push(name);
        else if (r === 'not-linked') out.notLinked.push(name);
      } catch (e) { out.failed.push(`${name} (${e.message})`); }
    }
    res.json(out);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

async function getReliefTasksData() {
    const rows = await dbAll(`
      SELECT COALESCE(ra.id, 'task-' || a.id || '-' || tt.period || '-' || tt.className) AS id,
             a.date, tt.day, tt.period, tt.className, tt.subjectId,
             a.teacherId AS absentTeacherId, ra.reliefTeacherId AS assignedTeacherId,
             COALESCE(ra.status, 'Unassigned') AS status, tt.room, a.id AS absenceId, a.periods AS absencePeriods
      FROM absences a
      JOIN timetable tt ON tt.teacherId = a.teacherId
        AND (${normalizedTimetableDaySql} = a.day OR (a.day IS NULL AND ${normalizedTimetableDaySql} =
          CASE strftime('%w', a.date)
            WHEN '0' THEN 'Sunday' WHEN '1' THEN 'Monday' WHEN '2' THEN 'Tuesday'
            WHEN '3' THEN 'Wednesday' WHEN '4' THEN 'Thursday' WHEN '5' THEN 'Friday'
            WHEN '6' THEN 'Saturday' END))
      LEFT JOIN relief_assignments ra ON ra.absenceId = a.id
        AND ra.period = tt.period AND ra.className = tt.className
      WHERE (tt.isEvent IS NULL OR tt.isEvent = 0)
      ORDER BY a.date, tt.period, tt.className
    `);
    // Half-day absence: the chosen (master) periods are compared with each class's own clock time
    const ctx = await loadTimeContext();
    const filtered = rows.filter(r => {
      const chosen = String(r.absencePeriods || '').split(',').map(Number).filter(p => Number.isInteger(p) && p > 0);
      if (!chosen.length) return true;
      const mine = ctx.rangeFor(r.className, r.period, r.day);
      return chosen.some(p => slotsClash(mine, r.period, ctx.rangeFor(null, p, r.day), p));
    }).map(({ absencePeriods, ...r }) => {
      const range = ctx.rangeFor(r.className, r.period, r.day);
      return { ...r, startMin: range ? range.start : null, endMin: range ? range.end : null, minutes: range ? range.end - range.start : null };
    });
    return filtered;
}

app.get('/api/relief/tasks', async (req, res) => {
  try {
    res.json(await getReliefTasksData());
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/absences/:id', async (req, res) => {
  try {
    const affected = await dbAll(`SELECT DISTINCT ra.reliefTeacherId, a.date FROM relief_assignments ra JOIN absences a ON a.id = ra.absenceId WHERE ra.absenceId = ?`, [req.params.id]);
    affected.forEach(r => { if (r.reliefTeacherId && r.date) scheduleReliefNotification(r.reliefTeacherId, r.date); });
    await dbRun(`DELETE FROM absences WHERE id = ?`, [req.params.id]);
    await dbRun(`DELETE FROM relief_assignments WHERE absenceId = ?`, [req.params.id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// SMART RELIEF ENGINE ENDPOINT: Finds candidate relief teachers for an absent teacher
app.get('/api/relief/suggestions/:absenceId', async (req, res) => {
  try {
    const absence = await dbGet(`SELECT * FROM absences WHERE id = ?`, [req.params.absenceId]);
    if (!absence) return res.status(404).json({ error: 'Absence record not found' });

    const dateObj = new Date(absence.date);
    const dayNames = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
    let day = dayNames[dateObj.getDay()];
    if (day === 'Saturday' || day === 'Sunday') day = 'Monday';

    // Get the start of the week for the absence date (Monday)
    const weekStart = new Date(dateObj);
    const dayOfWeek = weekStart.getDay();
    const diff = dayOfWeek === 0 ? -6 : 1 - dayOfWeek;
    weekStart.setDate(weekStart.getDate() + diff);
    const weekEnd = new Date(weekStart);
    weekEnd.setDate(weekStart.getDate() + 4); // Friday

    const weekStartStr = weekStart.toISOString().split('T')[0];
    const weekEndStr = weekEnd.toISOString().split('T')[0];

    const affectedPeriods = await dbAll(`
      SELECT tt.*, s.name as subjectName 
      FROM timetable tt 
      LEFT JOIN subjects s ON tt.subjectId = s.id 
      WHERE tt.teacherId = ? AND tt.day = ?
    `, [absence.teacherId, day]);

    const existingAssigned = await dbAll(`SELECT * FROM relief_assignments WHERE absenceId = ?`, [req.params.absenceId]);
    const assignedMap = {};
    existingAssigned.forEach(ra => { assignedMap[ra.period] = ra; });

    const allTeachers = await dbAll(`SELECT * FROM teachers WHERE id != ? AND (status IS NULL OR status != 'Inactive')`, [absence.teacherId]);

    const periodSuggestions = [];

    for (let slot of affectedPeriods) {
      const candidates = [];

      for (let t of allTeachers) {
        // Check if teacher is already teaching at this period
        const isBusy = await dbGet(
          `SELECT id FROM timetable WHERE teacherId = ? AND day = ? AND period = ?`,
          [t.id, day, slot.period]
        );
        if (isBusy) continue;

        // Check if teacher already has a relief duty in this period
        const hasRelief = await dbGet(`
          SELECT ra.id FROM relief_assignments ra
          JOIN absences a ON ra.absenceId = a.id
          WHERE ra.reliefTeacherId = ? AND ra.period = ? AND a.date = ?
        `, [t.id, slot.period, absence.date]);
        if (hasRelief) continue;

        // Check if teacher is on leave today
        const isOnLeave = await dbGet(`SELECT id FROM absences WHERE teacherId = ? AND date = ?`, [t.id, absence.date]);
        if (isOnLeave) continue;

        // Subject specialization
        const teachesSubject = await dbGet(
          `SELECT 1 FROM teacher_subjects WHERE teacher_id = ? AND subject_id = ?`,
          [t.id, slot.subjectId]
        );

        // Daily relief load (number of relief duties already assigned today)
        const dailyReliefRow = await dbGet(`
          SELECT COUNT(*) as cnt FROM relief_assignments ra
          JOIN absences a ON ra.absenceId = a.id
          WHERE ra.reliefTeacherId = ? AND a.date = ?
        `, [t.id, absence.date]);
        const dailyReliefLoad = dailyReliefRow ? dailyReliefRow.cnt : 0;

        // Weekly relief load
        const weeklyReliefRow = await dbGet(`
          SELECT COUNT(*) as cnt FROM relief_assignments ra
          JOIN absences a ON ra.absenceId = a.id
          WHERE ra.reliefTeacherId = ? AND a.date BETWEEN ? AND ?
        `, [t.id, weekStartStr, weekEndStr]);
        const weeklyReliefLoad = weeklyReliefRow ? weeklyReliefRow.cnt : 0;

        // Normal timetable load today
        const timetableLoadRow = await dbGet(
          `SELECT COUNT(*) as count FROM timetable WHERE teacherId = ? AND day = ?`,
          [t.id, day]
        );
        const timetableLoad = timetableLoadRow ? timetableLoadRow.count : 0;

        const maxDaily = t.maxPeriodsDay || 6;
        const totalDailyLoad = timetableLoad + dailyReliefLoad;

        // Skip if already at daily max (timetable + relief)
        if (totalDailyLoad >= maxDaily) continue;

        // Score: subject match is top priority, then minimize daily relief burden
        const subjectScore = teachesSubject ? 200 : 0;
        const dailyPenalty = dailyReliefLoad * 30;
        const weeklyPenalty = weeklyReliefLoad * 10;
        const loadPenalty = timetableLoad * 5;
        const score = 100 + subjectScore - dailyPenalty - weeklyPenalty - loadPenalty;

        candidates.push({
          teacherId: t.id,
          teacherName: t.name,
          matchesSubject: !!teachesSubject,
          currentDailyLoad: timetableLoad,
          dailyReliefLoad,
          weeklyReliefLoad,
          maxLoad: maxDaily,
          score
        });
      }

      candidates.sort((a, b) => b.score - a.score);

      periodSuggestions.push({
        period: slot.period,
        className: slot.className,
        subjectId: slot.subjectId,
        subjectName: slot.subjectName,
        assignedRelief: assignedMap[slot.period] || null,
        candidates
      });
    }

    res.json({
      absence,
      day,
      affectedPeriodsCount: affectedPeriods.length,
      suggestions: periodSuggestions
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// RELIEF HISTORY: List all past relief assignments grouped by date
app.get('/api/relief/history', async (req, res) => {
  try {
    const { from, to, teacherId } = req.query;
    let query = `
      SELECT 
        ra.id, ra.absenceId, ra.day, ra.period, ra.className, ra.status,
        a.date, a.reason as absenceReason,
        s.name as subjectName, s.abbreviation as subjectAbbr,
        t_absent.name as absentTeacherName,
        t_relief.name as reliefTeacherName,
        t_relief.id as reliefTeacherId
      FROM relief_assignments ra
      JOIN absences a ON ra.absenceId = a.id
      LEFT JOIN subjects s ON ra.subjectId = s.id
      LEFT JOIN teachers t_absent ON ra.originalTeacherId = t_absent.id
      LEFT JOIN teachers t_relief ON ra.reliefTeacherId = t_relief.id
      WHERE ra.reliefTeacherId IS NOT NULL
    `;
    const params = [];
    if (from) { query += ` AND a.date >= ?`; params.push(from); }
    if (to)   { query += ` AND a.date <= ?`; params.push(to); }
    if (teacherId) { query += ` AND ra.reliefTeacherId = ?`; params.push(teacherId); }
    query += ` ORDER BY a.date DESC, ra.period ASC`;

    const rows = await dbAll(query, params);
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ASSIGN RELIEF COVER
app.post('/api/relief/assign', async (req, res) => {
  try {
    const { absenceId, day, period, className, subjectId, originalTeacherId, reliefTeacherId } = req.body;
    const id = `RA-${Date.now()}`;

    // Teachers whose relief list changes (old and new) get a Telegram message shortly after
    const previous = await dbAll(`SELECT reliefTeacherId FROM relief_assignments WHERE absenceId = ? AND period = ?`, [absenceId, period]);
    const absenceRow = await dbGet(`SELECT date FROM absences WHERE id = ?`, [absenceId]);

    // Remove existing assignment for this period if any
    await dbRun(`DELETE FROM relief_assignments WHERE absenceId = ? AND period = ?`, [absenceId, period]);

    await dbRun(`
      INSERT INTO relief_assignments VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Assigned')
    `, [id, absenceId, day, period, className, subjectId, originalTeacherId, reliefTeacherId]);

    if (absenceRow?.date) {
      [reliefTeacherId, ...previous.map(p => p.reliefTeacherId)].filter(Boolean)
        .forEach(t => scheduleReliefNotification(t, absenceRow.date));
    }
    res.json({ id, absenceId, day, period, className, reliefTeacherId });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/relief/assign/:id', async (req, res) => {
  try {
    const row = await dbGet(`SELECT ra.reliefTeacherId, a.date FROM relief_assignments ra LEFT JOIN absences a ON a.id = ra.absenceId WHERE ra.id = ?`, [req.params.id]);
    await dbRun(`DELETE FROM relief_assignments WHERE id = ?`, [req.params.id]);
    if (row?.reliefTeacherId && row.date) scheduleReliefNotification(row.reliefTeacherId, row.date);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET RELIEF DUTIES FOR A TEACHER
app.get('/api/relief/teacher/:teacherId', async (req, res) => {
  try {
    const rows = await dbAll(`
      SELECT ra.*, s.name as subjectName, t.name as originalTeacherName 
      FROM relief_assignments ra 
      LEFT JOIN subjects s ON ra.subjectId = s.id 
      LEFT JOIN teachers t ON ra.originalTeacherId = t.id 
      WHERE ra.reliefTeacherId = ?
    `, [req.params.teacherId]);
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});


// ─── UTILITY FOR NETWORK INFO ──────────────────────────────────────────────────
const os = require('os');
app.get('/api/network', (req, res) => {
  let localIP = 'localhost';
  const interfaces = os.networkInterfaces();
  for (const name of Object.keys(interfaces)) {
    for (const iface of interfaces[name]) {
      if (iface.family === 'IPv4' && !iface.internal) {
        localIP = iface.address;
        break;
      }
    }
  }
  const port = process.env.PORT || 3000;
  const publicUrl = process.env.PUBLIC_URL || `${req.protocol}://${req.get('host')}`;
  res.json({
    localIP,
    port,
    url: publicUrl
  });
});

// =============================================================================
// PHASE 10: ADMIN FEATURES
// =============================================================================

// ── Room / Event Bookings ─────────────────────────────────────────────────────
app.get('/api/room-bookings', async (req, res) => {
  try {
    const rows = await dbAll(`SELECT * FROM room_bookings ORDER BY booking_date DESC, start_period ASC`);
    res.json(rows);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/room-bookings', async (req, res) => {
  const { room, event_name, booking_date, day, start_period, end_period, booked_by, notes } = req.body;
  if (!room || !event_name || !booking_date || !start_period) {
    return res.status(400).json({ error: 'room, event_name, booking_date, start_period required' });
  }
  try {
    // Conflict check
    const conflict = await dbGet(
      `SELECT id FROM room_bookings WHERE room=? AND booking_date=? AND NOT (end_period < ? OR start_period > ?)`,
      [room, booking_date, start_period, end_period || start_period]
    );
    if (conflict) return res.status(409).json({ error: `Room "${room}" is already booked for that time slot.` });
    const result = await dbRun(
      `INSERT INTO room_bookings (room, event_name, booking_date, day, start_period, end_period, booked_by, notes) VALUES (?,?,?,?,?,?,?,?)`,
      [room, event_name, booking_date, day || '', start_period, end_period || start_period, booked_by || '', notes || '']
    );
    res.json({ success: true, id: result.lastID });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.delete('/api/room-bookings/:id', async (req, res) => {
  try {
    await dbRun(`DELETE FROM room_bookings WHERE id=?`, [req.params.id]);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ── Exam Timetable ────────────────────────────────────────────────────────────
app.get('/api/exam-timetable', async (req, res) => {
  try {
    const rows = await dbAll(`SELECT * FROM exam_timetable ORDER BY exam_date ASC, start_time ASC`);
    res.json(rows);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/exam-timetable', async (req, res) => {
  const { subject, class_name, exam_date, start_time, end_time, room, invigilator, notes } = req.body;
  if (!subject || !class_name || !exam_date) {
    return res.status(400).json({ error: 'subject, class_name, exam_date required' });
  }
  try {
    const result = await dbRun(
      `INSERT INTO exam_timetable (subject, class_name, exam_date, start_time, end_time, room, invigilator, notes) VALUES (?,?,?,?,?,?,?,?)`,
      [subject, class_name, exam_date, start_time || '', end_time || '', room || '', invigilator || '', notes || '']
    );
    res.json({ success: true, id: result.lastID });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.put('/api/exam-timetable/:id', async (req, res) => {
  const { subject, class_name, exam_date, start_time, end_time, room, invigilator, notes } = req.body;
  try {
    await dbRun(
      `UPDATE exam_timetable SET subject=?, class_name=?, exam_date=?, start_time=?, end_time=?, room=?, invigilator=?, notes=? WHERE id=?`,
      [subject, class_name, exam_date, start_time || '', end_time || '', room || '', invigilator || '', notes || '', req.params.id]
    );
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.delete('/api/exam-timetable/:id', async (req, res) => {
  try {
    await dbRun(`DELETE FROM exam_timetable WHERE id=?`, [req.params.id]);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ── Teacher Workload Report ────────────────────────────────────────────────────
app.get('/api/teacher-workload', async (req, res) => {
  try {
    const teachers = await dbAll(`SELECT id, name, employee_id, max_load FROM teachers ORDER BY name ASC`);
    const slots = await dbAll(`SELECT teacher_name, subject_name, day FROM timetable_slots`);
    const report = teachers.map(t => {
      const teacherSlots = slots.filter(s => s.teacher_name === t.name);
      const subjectCounts = {};
      teacherSlots.forEach(s => {
        subjectCounts[s.subject_name] = (subjectCounts[s.subject_name] || 0) + 1;
      });
      return {
        id: t.id,
        name: t.name,
        employee_id: t.employee_id,
        max_load: t.max_load,
        current_load: teacherSlots.length,
        utilization: t.max_load > 0 ? Math.round((teacherSlots.length / t.max_load) * 100) : 0,
        subjects: subjectCounts
      };
    });
    res.json(report);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ── School Calendar Events ────────────────────────────────────────────────────
app.get('/api/calendar-events', async (req, res) => {
  try {
    const rows = await dbAll(`SELECT * FROM calendar_events ORDER BY event_date ASC`);
    res.json(rows);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/calendar-events', async (req, res) => {
  const { title, event_date, end_date, event_type, description, color } = req.body;
  if (!title || !event_date) return res.status(400).json({ error: 'title and event_date required' });
  try {
    const result = await dbRun(
      `INSERT INTO calendar_events (title, event_date, end_date, event_type, description, color) VALUES (?,?,?,?,?,?)`,
      [title, event_date, end_date || event_date, event_type || 'event', description || '', color || '#3b82f6']
    );
    res.json({ success: true, id: result.lastID });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.put('/api/calendar-events/:id', async (req, res) => {
  const { title, event_date, end_date, event_type, description, color } = req.body;
  try {
    await dbRun(
      `UPDATE calendar_events SET title=?, event_date=?, end_date=?, event_type=?, description=?, color=? WHERE id=?`,
      [title, event_date, end_date || event_date, event_type || 'event', description || '', color || '#3b82f6', req.params.id]
    );
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.delete('/api/calendar-events/:id', async (req, res) => {
  try {
    await dbRun(`DELETE FROM calendar_events WHERE id=?`, [req.params.id]);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ── Attendance / Lesson Records ───────────────────────────────────────────────
app.get('/api/attendance', async (req, res) => {
  try {
    const { class_name, teacher_name, date } = req.query;
    let sql = `SELECT * FROM attendance_records WHERE 1=1`;
    const params = [];
    if (class_name) { sql += ` AND class_name=?`; params.push(class_name); }
    if (teacher_name) { sql += ` AND teacher_name=?`; params.push(teacher_name); }
    if (date) { sql += ` AND record_date=?`; params.push(date); }
    sql += ` ORDER BY record_date DESC, period ASC`;
    const rows = await dbAll(sql, params);
    res.json(rows);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/attendance', async (req, res) => {
  const { class_name, teacher_name, subject_name, record_date, period, status, notes } = req.body;
  if (!class_name || !record_date || !period) {
    return res.status(400).json({ error: 'class_name, record_date, period required' });
  }
  try {
    const result = await dbRun(
      `INSERT INTO attendance_records (class_name, teacher_name, subject_name, record_date, period, status, notes)
       VALUES (?,?,?,?,?,?,?)
       ON CONFLICT(class_name, record_date, period) DO UPDATE SET
       teacher_name=excluded.teacher_name, subject_name=excluded.subject_name,
       status=excluded.status, notes=excluded.notes`,
      [class_name, teacher_name || '', subject_name || '', record_date, period, status || 'present', notes || '']
    );
    res.json({ success: true, id: result.lastID });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.delete('/api/attendance/:id', async (req, res) => {
  try {
    await dbRun(`DELETE FROM attendance_records WHERE id=?`, [req.params.id]);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ── CSV/Excel Import ──────────────────────────────────────────────────────────
app.post('/api/import/teachers', async (req, res) => {
  const { rows } = req.body; // [{ name, employee_id, max_load, status }]
  if (!Array.isArray(rows) || rows.length === 0) return res.status(400).json({ error: 'rows array required' });
  try {
    let imported = 0, updated = 0, skipped = 0;
    for (const row of rows) {
      const name = String(row.name || '').trim();
      if (!name) { skipped++; continue; }

      const employeeId = String(row.employee_id || '').trim();
      const maxLoad = Number(row.max_load) || 25;
      const status = String(row.status || 'Active').trim() || 'Active';

      // Do not use ON CONFLICT(employee_id): employee_id is a legacy,
      // nullable column and is not declared UNIQUE in existing school databases.
      // Match by employee ID when supplied; otherwise match the exact name.
      const existing = employeeId
        ? await dbGet('SELECT id FROM teachers WHERE employee_id = ? LIMIT 1', [employeeId])
        : await dbGet('SELECT id FROM teachers WHERE name = ? LIMIT 1', [name]);

      if (existing) {
        await dbRun(
          `UPDATE teachers
             SET name = ?, employee_id = ?, empId = ?, max_load = ?, maxLoad = ?, status = ?
           WHERE id = ?`,
          [name, employeeId || null, employeeId || null, maxLoad, maxLoad, status, existing.id]
        );
        updated++;
      } else {
        const id = crypto.randomUUID();
        await dbRun(
          `INSERT INTO teachers
             (id, name, email, maxPeriodsDay, status, empId, maxLoad, employee_id, max_load)
           VALUES (?, ?, '', 6, ?, ?, ?, ?, ?)`,
          [id, name, status, employeeId || null, maxLoad, employeeId || null, maxLoad]
        );
      }
      imported++;
    }
    res.json({ success: true, imported, updated, skipped });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/import/subjects', async (req, res) => {
  const { rows } = req.body; // [{ name, abbreviation, code, default_room, color, hours_per_week }]
  if (!Array.isArray(rows) || rows.length === 0) return res.status(400).json({ error: 'rows array required' });
  try {
    let imported = 0, skipped = 0;
    for (const row of rows) {
      if (!row.name) { skipped++; continue; }
      await dbRun(
        `INSERT INTO subjects (name, abbreviation, code, default_room, color, hours_per_week) VALUES (?,?,?,?,?,?)
         ON CONFLICT(name) DO UPDATE SET abbreviation=excluded.abbreviation, code=excluded.code,
         default_room=excluded.default_room, color=excluded.color, hours_per_week=excluded.hours_per_week`,
        [String(row.name).trim(), String(row.abbreviation || row.name.substring(0,4)).trim().toUpperCase(),
         String(row.code || '').trim(), String(row.default_room || '').trim(),
         String(row.color || '#6366f1'), Number(row.hours_per_week) || 4]
      );
      imported++;
    }
    res.json({ success: true, imported, skipped });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/import/classes', async (req, res) => {
  const { rows } = req.body; // [{ name, grade, num_students }]
  if (!Array.isArray(rows) || rows.length === 0) return res.status(400).json({ error: 'rows array required' });
  try {
    let imported = 0, skipped = 0;
    for (const row of rows) {
      if (!row.name) { skipped++; continue; }
      await dbRun(
        `INSERT INTO classes (name, grade, num_students) VALUES (?,?,?)
         ON CONFLICT(name) DO UPDATE SET grade=excluded.grade, num_students=excluded.num_students`,
        [String(row.name).trim(), String(row.grade || '').trim(), Number(row.num_students) || 0]
      );
      imported++;
    }
    res.json({ success: true, imported, skipped });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Root route chooses the login screen or the actual app.
app.get('/', (req, res) => {
  const page = isAuthenticated(req) ? 'index.html' : 'login.html';
  res.sendFile(path.join(PUBLIC_DIR, page));
});

// Front-end assets are private too: users must have a valid server session.
app.use((req, res, next) => {
  if (!isAuthenticated(req)) return res.status(401).send('Akses tidak dibenarkan. Sila log masuk melalui halaman utama.');
  next();
});
app.use(express.static(PUBLIC_DIR, { index: false }));

// Start Server & Init DB
// Only start the server if not running in test mode
if (process.env.NODE_ENV !== 'test') {
  if (!ADMIN_PASSWORD || ADMIN_PASSWORD.length < 12) {
    throw new Error('Tetapkan ADMIN_PASSWORD (sekurang-kurangnya 12 aksara) sebelum menjalankan eJadual Web.');
  }
  if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
    throw new Error('Tetapkan SESSION_SECRET (sekurang-kurangnya 32 aksara rawak) sebelum menjalankan eJadual Web.');
  }
  initDb().then(() => {
    const host = '0.0.0.0';
    tgInit();
    app.listen(PORT, host, () => {
      console.log(`====================================================`);
      console.log(`School Schedule Full-Stack Backend Server Ready!`);
      console.log(`API Base URL: http://${host}:${PORT}/api`);
      console.log(`====================================================`);
    });
  }).catch(err => {
    console.error('Failed to initialize database:', err);
  });
}

module.exports = { app, db, initDb, dbRun, dbGet, dbAll };

