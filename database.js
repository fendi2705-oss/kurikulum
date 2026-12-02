const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const fs = require('fs');

let dbPath;
if (process.env.NODE_ENV === 'test') {
  dbPath = ':memory:';
} else if (process.env.USER_DATA_PATH) {
  const userDataDir = process.env.USER_DATA_PATH;
  if (!fs.existsSync(userDataDir)) {
    try { fs.mkdirSync(userDataDir, { recursive: true }); } catch (e) {}
  }
  dbPath = path.join(userDataDir, 'school_system.db');

  // Seed with bundled db template on first run if it exists and target doesn't
  const bundledDb = path.resolve(__dirname, 'school_system.db');
  if (!fs.existsSync(dbPath) && fs.existsSync(bundledDb)) {
    try {
      fs.copyFileSync(bundledDb, dbPath);
      console.log('Copied bundled school_system.db to userData:', dbPath);
    } catch (e) {
      console.warn('Could not copy bundled DB:', e.message);
    }
  }
} else {
  // Hosted web version: place the SQLite database on the provider's persistent volume.
  // Example: DB_PATH=/var/data/school_system.db
  dbPath = process.env.DB_PATH || path.join(process.env.DATA_DIR || path.join(__dirname, 'data'), 'school_system.db');
  if (dbPath !== ':memory:') {
    const parentDir = path.dirname(path.resolve(dbPath));
    fs.mkdirSync(parentDir, { recursive: true });
  }
}

const db = new sqlite3.Database(dbPath);
db.configure('busyTimeout', 10000);

function initDb() {
  return new Promise((resolve, reject) => {
    db.serialize(() => {
      // 1. Subjects table
      db.run(`
        CREATE TABLE IF NOT EXISTS subjects (
          id TEXT PRIMARY KEY,
          code TEXT NOT NULL,
          name TEXT NOT NULL,
          color TEXT NOT NULL,
          hoursPerWeek INTEGER DEFAULT 4,
          abbreviation TEXT,
          defaultRoom TEXT
        )
      `);

      // Migration: check if columns exist in case existing db didn't have them
      db.run(`ALTER TABLE subjects ADD COLUMN abbreviation TEXT`, () => {});
      // Weekly periods per Tahun, e.g. {"1":10,"2":10}; empty = use hoursPerWeek
      db.run(`ALTER TABLE subjects ADD COLUMN hoursByYear TEXT`, () => {});
      // Length of one period of this subject in minutes (e.g. 15 for Subjek Khas); NULL = normal period
      db.run(`ALTER TABLE subjects ADD COLUMN slotMinutes INTEGER`, () => {});
      // Days/periods this subject may be taught: {"days":["sunday",...],"periods":[1,2,3]}; NULL = any time
      db.run(`ALTER TABLE subjects ADD COLUMN allowedSlots TEXT`, () => {});
      db.run(`ALTER TABLE subjects ADD COLUMN defaultRoom TEXT`, () => {});

      // 2. Teachers table
      db.run(`
        CREATE TABLE IF NOT EXISTS teachers (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          email TEXT NOT NULL,
          maxPeriodsDay INTEGER DEFAULT 6
        )
      `);

      // Migration: add status column to teachers
      db.run(`ALTER TABLE teachers ADD COLUMN status TEXT DEFAULT 'Active'`, () => {});
      db.run(`ALTER TABLE teachers ADD COLUMN empId TEXT`, () => {});
      db.run(`ALTER TABLE teachers ADD COLUMN maxLoad INTEGER DEFAULT 20`, () => {});
      db.run(`ALTER TABLE teachers ADD COLUMN grade TEXT`, () => {});

      // 2b. Classes table
      db.run(`
        CREATE TABLE IF NOT EXISTS classes (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL UNIQUE,
          classTeacherId TEXT
        )
      `);

      db.run(`ALTER TABLE classes ADD COLUMN classTeacherId TEXT`, () => {});

      // 2c. School and schedule settings
      db.run(`
        CREATE TABLE IF NOT EXISTS settings (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL
        )
      `);

      // 3. Teacher Subjects junction table
      db.run(`
        CREATE TABLE IF NOT EXISTS teacher_subjects (
          teacher_id TEXT,
          subject_id TEXT,
          PRIMARY KEY (teacher_id, subject_id),
          FOREIGN KEY (teacher_id) REFERENCES teachers(id) ON DELETE CASCADE,
          FOREIGN KEY (subject_id) REFERENCES subjects(id) ON DELETE CASCADE
        )
      `);

      // 3a. Teacher teaching assignments (subject + class)
      // A teacher can teach a subject in specific classes. If a teacher has a subject in
      // teacher_subjects but no rows here for that subject → may teach it in any class.
      db.run(`
        CREATE TABLE IF NOT EXISTS teacher_assignments (
          teacher_id TEXT NOT NULL,
          subject_id TEXT NOT NULL,
          className TEXT NOT NULL,
          PRIMARY KEY (teacher_id, subject_id, className),
          FOREIGN KEY (teacher_id) REFERENCES teachers(id) ON DELETE CASCADE,
          FOREIGN KEY (subject_id) REFERENCES subjects(id) ON DELETE CASCADE
        )
      `);
      // paired = 1 → this teacher co-teaches (pairing) this subject in this class with another paired teacher
      db.run(`ALTER TABLE teacher_assignments ADD COLUMN paired INTEGER DEFAULT 0`, () => {});

      // 3b. Subject-Class assignment table
      // If a subject has NO rows here → assigned to ALL classes (default)
      // If it has rows → only assigned to those specific classes
      db.run(`
        CREATE TABLE IF NOT EXISTS subject_classes (
          subject_id TEXT,
          className TEXT,
          PRIMARY KEY (subject_id, className),
          FOREIGN KEY (subject_id) REFERENCES subjects(id) ON DELETE CASCADE
        )
      `);

      // Telegram: private relief messages to teachers
      db.run(`ALTER TABLE teachers ADD COLUMN telegramChatId TEXT`, () => {});
      db.run(`ALTER TABLE teachers ADD COLUMN telegramLinkCode TEXT`, () => {});
      db.run(`
        CREATE TABLE IF NOT EXISTS relief_notifications (
          teacher_id TEXT NOT NULL,
          date TEXT NOT NULL,
          message TEXT,
          sentAt TEXT,
          PRIMARY KEY (teacher_id, date)
        )
      `);

      // Reminders already sent (one per relief period)
      db.run(`
        CREATE TABLE IF NOT EXISTS relief_reminders (
          reminder_key TEXT PRIMARY KEY,
          sentAt TEXT
        )
      `);

      // Saved copies of earlier timetables (made before each Generate / Reset, or by hand)
      db.run(`
        CREATE TABLE IF NOT EXISTS timetable_snapshots (
          id TEXT PRIMARY KEY,
          name TEXT,
          kind TEXT DEFAULT 'auto',
          createdAt TEXT,
          lessonCount INTEGER DEFAULT 0,
          data TEXT
        )
      `);

      // 4. Timetable table
      db.run(`
        CREATE TABLE IF NOT EXISTS timetable (
          id TEXT PRIMARY KEY,
          className TEXT NOT NULL,
          day TEXT NOT NULL,
          period INTEGER NOT NULL,
          subjectId TEXT,
          teacherId TEXT,
          room TEXT,
          FOREIGN KEY (subjectId) REFERENCES subjects(id) ON DELETE SET NULL,
          FOREIGN KEY (teacherId) REFERENCES teachers(id) ON DELETE SET NULL
        )
      `);

      // Migration: add new columns for events and secondary teacher to timetable
      db.run(`ALTER TABLE timetable ADD COLUMN teacherId2 TEXT`, () => {});
      db.run(`ALTER TABLE timetable ADD COLUMN isEvent INTEGER DEFAULT 0`, () => {});
      db.run(`ALTER TABLE timetable ADD COLUMN eventName TEXT`, () => {});
      db.run(`ALTER TABLE timetable ADD COLUMN eventAbbr TEXT`, () => {});
      db.run(`ALTER TABLE timetable ADD COLUMN isFixed INTEGER DEFAULT 0`, () => {});

      db.run(`DROP TRIGGER IF EXISTS prevent_class_timetable_conflict`);
      db.run(`
        CREATE TRIGGER prevent_class_timetable_conflict
        BEFORE INSERT ON timetable
        WHEN EXISTS (
          SELECT 1 FROM timetable
          WHERE className = NEW.className AND day = NEW.day AND period = NEW.period
        )
        BEGIN SELECT RAISE(ABORT, 'Class already has a timetable entry in that period'); END
      `);
      // Teacher clashes are checked in server.js using real clock times (classes can have different period times)
      db.run(`DROP TRIGGER IF EXISTS prevent_teacher_timetable_conflict`);
      // Room clashes are checked in server.js by real clock time
      db.run(`DROP TRIGGER IF EXISTS prevent_room_timetable_conflict`);
      db.run(`DROP TRIGGER IF EXISTS prevent_timetable_conflict_update`);
      db.run(`
        CREATE TRIGGER prevent_timetable_conflict_update
        BEFORE UPDATE ON timetable
        WHEN EXISTS (
          SELECT 1 FROM timetable
          WHERE id != NEW.id AND day = NEW.day AND period = NEW.period
            AND className = NEW.className
        )
        BEGIN SELECT RAISE(ABORT, 'Timetable update conflicts with an existing class, teacher, or room entry'); END
      `);

      // 5. Absences table
      db.run(`
        CREATE TABLE IF NOT EXISTS absences (
          id TEXT PRIMARY KEY,
          teacherId TEXT NOT NULL,
          date TEXT NOT NULL,
          day TEXT,
          reason TEXT,
          FOREIGN KEY (teacherId) REFERENCES teachers(id) ON DELETE CASCADE
        )
      `);

      db.run(`ALTER TABLE absences ADD COLUMN day TEXT`, () => {});
      // Absence type: 'full' (whole day) or 'half' (only the listed periods)
      db.run(`ALTER TABLE absences ADD COLUMN absenceType TEXT DEFAULT 'full'`, () => {});
      // Comma-separated period ids for half-day absences (empty = whole day)
      db.run(`ALTER TABLE absences ADD COLUMN periods TEXT`, () => {});
      
      // Additional Unique Constraints
      db.run(`CREATE UNIQUE INDEX IF NOT EXISTS idx_timetable_class_day_period ON timetable(className, day, period)`);
      db.run(`CREATE UNIQUE INDEX IF NOT EXISTS idx_absence_teacher_date ON absences(teacherId, date)`);

      // 6. Relief Assignments table
      db.run(`
        CREATE TABLE IF NOT EXISTS relief_assignments (
          id TEXT PRIMARY KEY,
          absenceId TEXT NOT NULL,
          day TEXT NOT NULL,
          period INTEGER NOT NULL,
          className TEXT NOT NULL,
          subjectId TEXT,
          originalTeacherId TEXT NOT NULL,
          reliefTeacherId TEXT,
          status TEXT DEFAULT 'Assigned',
          FOREIGN KEY (absenceId) REFERENCES absences(id) ON DELETE CASCADE,
          FOREIGN KEY (reliefTeacherId) REFERENCES teachers(id) ON DELETE CASCADE
        )
      `);
      
      db.run(`CREATE UNIQUE INDEX IF NOT EXISTS idx_relief_absence_period_class ON relief_assignments(absenceId, period, className)`);

      // 7. Teacher Availability table
      db.run(`
        CREATE TABLE IF NOT EXISTS teacher_availability (
          teacher_id TEXT,
          day TEXT,
          period INTEGER,
          available BOOLEAN DEFAULT 1,
          PRIMARY KEY (teacher_id, day, period),
          FOREIGN KEY (teacher_id) REFERENCES teachers(id) ON DELETE CASCADE
        )
      `);

      // 8. Blocked Periods table
      db.run(`
        CREATE TABLE IF NOT EXISTS blocked_periods (
          className TEXT,
          day TEXT,
          period INTEGER,
          reason TEXT,
          PRIMARY KEY (className, day, period)
        )
      `);

      // 9. Double Period Rules table
      db.run(`
        CREATE TABLE IF NOT EXISTS double_period_rules (
          subject_id TEXT PRIMARY KEY,
          requireDouble BOOLEAN DEFAULT 0,
          maxConsecutive INTEGER DEFAULT 2,
          FOREIGN KEY (subject_id) REFERENCES subjects(id) ON DELETE CASCADE
        )
      `);

      // ── Phase 10 tables ───────────────────────────────────────────────────
      // 10. Room Bookings
      db.run(`
        CREATE TABLE IF NOT EXISTS room_bookings (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          room TEXT NOT NULL,
          event_name TEXT NOT NULL,
          booking_date TEXT NOT NULL,
          day TEXT,
          start_period INTEGER NOT NULL,
          end_period INTEGER,
          booked_by TEXT,
          notes TEXT,
          created_at TEXT DEFAULT (datetime('now'))
        )
      `);

      // 11. Exam Timetable
      db.run(`
        CREATE TABLE IF NOT EXISTS exam_timetable (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          subject TEXT NOT NULL,
          class_name TEXT NOT NULL,
          exam_date TEXT NOT NULL,
          start_time TEXT,
          end_time TEXT,
          room TEXT,
          invigilator TEXT,
          notes TEXT,
          created_at TEXT DEFAULT (datetime('now'))
        )
      `);

      // 12. Calendar Events
      db.run(`
        CREATE TABLE IF NOT EXISTS calendar_events (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          title TEXT NOT NULL,
          event_date TEXT NOT NULL,
          end_date TEXT,
          event_type TEXT DEFAULT 'event',
          description TEXT,
          color TEXT DEFAULT '#3b82f6',
          created_at TEXT DEFAULT (datetime('now'))
        )
      `);

      // 13. Attendance / Lesson Records
      db.run(`
        CREATE TABLE IF NOT EXISTS attendance_records (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          class_name TEXT NOT NULL,
          teacher_name TEXT,
          subject_name TEXT,
          record_date TEXT NOT NULL,
          period INTEGER NOT NULL,
          status TEXT DEFAULT 'present',
          notes TEXT,
          created_at TEXT DEFAULT (datetime('now')),
          UNIQUE(class_name, record_date, period)
        )
      `);

      // Migration: add employee_id and max_load columns to teachers if not present
      db.run(`ALTER TABLE teachers ADD COLUMN employee_id TEXT`, () => {});
      db.run(`ALTER TABLE teachers ADD COLUMN max_load INTEGER DEFAULT 25`, () => {});

      // Migration: add grade and num_students columns to classes if not present
      db.run(`ALTER TABLE classes ADD COLUMN grade TEXT`, () => {});
      db.run(`ALTER TABLE classes ADD COLUMN num_students INTEGER DEFAULT 0`, () => {});

      // Migration: add hours_per_week column to subjects if not present
      db.run(`ALTER TABLE subjects ADD COLUMN hours_per_week INTEGER DEFAULT 4`, () => {});

      db.run(`SELECT 1`, [], (err) => {
        if (err) return reject(err);
        seedIfEmpty().then(resolve).catch(reject);
      });
    });
  });
}

function seedIfEmpty() {
  return new Promise((resolve, reject) => {
    db.get(`SELECT COUNT(*) as count FROM subjects`, [], (err, row) => {
      if (err) return reject(err);
      if (row.count > 0) return resolve(); // Already populated

      console.log('Seeding initial school database with Malayan subjects & specialized locations...');
      db.serialize(() => {
        // Sample Subjects with Abbreviation & Special Room Venues
        const subjects = [
          ['SUB-1', 'SN101', 'SAINS', '#8B5CF6', 4, 'SN', 'Makmal Sains', 4],
          ['SUB-2', 'MZ101', 'MUZIK', '#EC4899', 2, 'MZ', 'Bilik Muzik', 2],
          ['SUB-3', 'RBT101', 'REKA BENTUK DAN TEKNOLOGI', '#F59E0B', 3, 'RBT', 'Bengkel RBT', 3],
          ['SUB-4', 'PSV101', 'PENDIDIKAN SENI VISUAL', '#06B6D4', 2, 'PSV', 'Bilik Seni', 2],
          ['SUB-5', 'BM101', 'BAHASA MELAYU', '#3B82F6', 5, 'BM', 'Bilik Darjah', 5],
          ['SUB-6', 'BI101', 'BAHASA INGGERIS', '#10B981', 5, 'BI', 'Makmal Bahasa', 5],
          ['SUB-7', 'MT101', 'MATEMATIK', '#6366F1', 5, 'MT', 'Bilik Darjah', 5],
          ['SUB-8', 'SJ101', 'SEJARAH', '#D97706', 3, 'SJ', 'Bilik Darjah', 3],
          ['SUB-9', 'PI101', 'PENDIDIKAN ISLAM', '#059669', 3, 'PI', 'Surau Sekolah', 3]
        ];

        const subStmt = db.prepare(`INSERT INTO subjects (id, code, name, color, hoursPerWeek, abbreviation, defaultRoom, hours_per_week) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`);
        subjects.forEach(s => subStmt.run(s));
        subStmt.finalize();

        // Sample Teachers
        const teachers = [
          ['T-1', 'Cikgu Ahmad Razak', 'ahmad@sekolah.edu.my', 6],
          ['T-2', 'Cikgu Noraini Ismail', 'noraini@sekolah.edu.my', 5],
          ['T-3', 'Cikgu Tan Wei Ming', 'tanwm@sekolah.edu.my', 6],
          ['T-4', 'Cikgu Saravanan Kumar', 'saravanan@sekolah.edu.my', 5],
          ['T-5', 'Cikgu Siti Zubaidah', 'zubaidah@sekolah.edu.my', 6],
          ['T-6', 'Cikgu Lim Jia Hui', 'limjh@sekolah.edu.my', 5]
        ];

        const teachStmt = db.prepare(`INSERT OR IGNORE INTO teachers (id, name, email, maxPeriodsDay, status, empId, maxLoad) VALUES (?, ?, ?, ?, 'Active', ?, 20)`);
        teachers.forEach(t => teachStmt.run([...t, t[0].replace('T-', 'T-00')]));
        teachStmt.finalize();

        // Seed Classes
        const classNames = ['4 Gemilang', '5 Cemerlang', '6 Bijak', '1 Alfa', '2 Beta'];
        const clsStmt = db.prepare(`INSERT OR IGNORE INTO classes (id, name) VALUES (?, ?)`);
        classNames.forEach((c, i) => clsStmt.run([`CLS-${i+1}`, c]));
        clsStmt.finalize();

        // Teacher Subjects Mapping
        const tSubs = [
          ['T-1', 'SUB-1'], ['T-1', 'SUB-7'], // Sains, Matematik
          ['T-2', 'SUB-5'], ['T-2', 'SUB-8'], // BM, Sejarah
          ['T-3', 'SUB-2'], ['T-3', 'SUB-4'], // Muzik, PSV
          ['T-4', 'SUB-3'], ['T-4', 'SUB-6'], // RBT, BI
          ['T-5', 'SUB-9'], ['T-5', 'SUB-5'], // PI, BM
          ['T-6', 'SUB-7'], ['T-6', 'SUB-1']  // Matematik, Sains
        ];

        const tSubStmt = db.prepare(`INSERT OR IGNORE INTO teacher_subjects (teacher_id, subject_id) VALUES (?, ?)`);
        tSubs.forEach(ts => tSubStmt.run(ts));
        tSubStmt.finalize();

        // Sample Timetable Entries (Class 4 Gemilang, 5 Cemerlang, 6 Bijak)
        const days = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday'];
        const classes = ['4 Gemilang', '5 Cemerlang', '6 Bijak'];
        
        const ttStmt = db.prepare(`INSERT INTO timetable (id, className, day, period, subjectId, teacherId, room) VALUES (?, ?, ?, ?, ?, ?, ?)`);
        let idCounter = 1;

        classes.forEach(cls => {
          days.forEach(day => {
            for (let p = 1; p <= 6; p++) {
              const subIndex = (p + cls.charCodeAt(0)) % subjects.length;
              const teachIndex = (p + cls.charCodeAt(0)) % teachers.length;
              const selectedSubject = subjects[subIndex];
              const room = selectedSubject[6] || `Kelas ${cls}`;

              ttStmt.run([
                `TT-${idCounter++}`,
                cls,
                day,
                p,
                selectedSubject[0],
                teachers[teachIndex][0],
                room
              ]);
            }
          });
        });
        ttStmt.finalize();

        // Initial Sample Absence
        const todayStr = new Date().toISOString().split('T')[0];
        db.run(`INSERT INTO absences (id, teacherId, date, day, reason) VALUES (?, ?, ?, ?, ?)`, [
          'ABS-1',
          'T-1',
          todayStr,
          null,
          'Cuti Sakit / Sick Leave'
        ], (err) => {
          if (err) return reject(err);
          resolve();
        });
        
        // Seed default settings
        const defaultDays = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday'];
        const defaultPeriods = [
          { id: 1, time: '07:45 - 08:15 AM' },
          { id: 2, time: '08:15 - 08:45 AM' },
          { id: 3, time: '08:45 - 09:15 AM' },
          { id: 4, time: '09:15 - 09:45 AM' },
          { id: 5, time: '10:05 - 10:35 AM' },
          { id: 6, time: '10:35 - 11:05 AM' },
          { id: 7, time: '11:05 - 11:35 AM' },
          { id: 8, time: '11:35 - 12:05 PM' }
        ];
        
        db.run(`INSERT OR IGNORE INTO settings (key, value) VALUES ('days', ?)`, [JSON.stringify(defaultDays)]);
        db.run(`INSERT OR IGNORE INTO settings (key, value) VALUES ('periods', ?)`, [JSON.stringify(defaultPeriods)]);
        db.run(`INSERT OR IGNORE INTO settings (key, value) VALUES ('language', '"ms"')`);
        db.run(`INSERT OR IGNORE INTO settings (key, value) VALUES ('classConfig', '{}')`);
        
      });
    });
  });
}

module.exports = { db, initDb };
