require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const path = require('path');
const { pool, initDB, initFailures } = require('./db');
const { generateToken, authMiddleware, mentorOnly } = require('./auth');
const Anthropic = require('@anthropic-ai/sdk').default;

const app = express();
const PORT = process.env.PORT || 8080;

app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.static(path.join(__dirname, '..', 'site')));

// ═══════════════════════════════════
// AUTH ROUTES
// ═══════════════════════════════════

// ═══════════════════════════════════
// WHAT COUNTS AS JOURNALING
// ═══════════════════════════════════
// A trader debriefs in more than one place: the Daily Journal page, a chat with
// Delta (which writes the same row), or by tagging the trades themselves after an
// import. All of it counts. What does NOT count is importing a CSV and walking
// away, so tagged/rated trades are required to carry actual reflection.
const JOURNALED_DJ = `(satisfaction > 0 OR lessons <> '' OR observations <> '' OR gameplan <> ''
   OR pm_bias <> '' OR pm_mental_state > 0 OR pm_levels <> '' OR pm_goals <> '')`;
const JOURNALED_TRADE = `(manual_day = TRUE
   OR COALESCE(imported_from, '') = ''
   OR (strategy IS NOT NULL AND strategy <> '' AND strategy <> 'No Strategy Used')
   OR COALESCE(array_length(rules_followed, 1), 0) > 0
   OR COALESCE(array_length(screenshots, 1), 0) > 0
   OR (COALESCE(notes, '') <> '' AND notes NOT LIKE 'Imported \u2014 %'))`;
// Latest date each of the given users journaled on, by either route.
const LAST_JOURNAL_SQL = `SELECT user_id, MAX(date) AS last FROM (
    SELECT user_id, date FROM daily_journals WHERE user_id = ANY($1) AND ${JOURNALED_DJ}
    UNION ALL
    SELECT user_id, date FROM trades WHERE user_id = ANY($1) AND ${JOURNALED_TRADE}
  ) j GROUP BY user_id`;

app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, password, firstName, lastName, securityQuestion, securityAnswer } = req.body;
    if (!username || !password) return res.status(400).json({ error: 'Username and password required' });
    if (!firstName || !lastName) return res.status(400).json({ error: 'First and last name required' });
    if (!securityQuestion || !securityAnswer) return res.status(400).json({ error: 'Security question and answer required' });
    if (username.length < 3) return res.status(400).json({ error: 'Username must be at least 3 characters' });
    if (password.length < 4) return res.status(400).json({ error: 'Password must be at least 4 characters' });

    const existing = await pool.query('SELECT id FROM users WHERE LOWER(username) = LOWER($1)', [username]);
    if (existing.rows.length) return res.status(400).json({ error: 'Username already taken' });

    const hash = await bcrypt.hash(password, 10);
    const isMentor = username.toLowerCase() === 'seansolano';
    const answerHash = await bcrypt.hash(securityAnswer.trim().toLowerCase(), 10);
    const result = await pool.query(
      'INSERT INTO users (username, password_hash, is_mentor, first_name, last_name, security_question, security_answer) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id, username, is_mentor, first_name, last_name',
      [username, hash, isMentor, firstName.trim(), lastName.trim(), securityQuestion.trim(), answerHash]
    );
    const user = result.rows[0];
    const token = generateToken(user);
    res.json({ token, user: { id: user.id, username: user.username, is_mentor: user.is_mentor, firstName: user.first_name, lastName: user.last_name } });
  } catch (err) {
    console.error('Register error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    const result = await pool.query('SELECT * FROM users WHERE LOWER(username) = LOWER($1)', [username]);
    if (!result.rows.length) return res.status(401).json({ error: 'Invalid credentials' });

    const user = result.rows[0];
    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) return res.status(401).json({ error: 'Invalid credentials' });

    const token = generateToken(user);
    res.json({ token, user: { id: user.id, username: user.username, is_mentor: user.is_mentor } });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/auth/security-question', async (req, res) => {
  try {
    const { username } = req.body;
    const result = await pool.query('SELECT security_question FROM users WHERE LOWER(username) = LOWER($1)', [username]);
    if (!result.rows.length) return res.status(404).json({ error: 'Account not found' });
    const q = result.rows[0].security_question;
    if (!q) return res.status(400).json({ error: 'No security question set for this account' });
    res.json({ question: q });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/auth/reset-password', async (req, res) => {
  try {
    const { username, securityAnswer, newPassword } = req.body;
    if (!newPassword || newPassword.length < 4) return res.status(400).json({ error: 'Password must be at least 4 characters' });
    const result = await pool.query('SELECT id, security_answer FROM users WHERE LOWER(username) = LOWER($1)', [username]);
    if (!result.rows.length) return res.status(404).json({ error: 'Account not found' });
    const user = result.rows[0];
    if (!user.security_answer) return res.status(400).json({ error: 'No security question set for this account' });
    const valid = await bcrypt.compare(securityAnswer.trim().toLowerCase(), user.security_answer);
    if (!valid) return res.status(401).json({ error: 'Incorrect answer' });
    const newHash = await bcrypt.hash(newPassword, 10);
    await pool.query('UPDATE users SET password_hash = $1 WHERE id = $2', [newHash, user.id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/auth/me', authMiddleware, async (req, res) => {
  res.json({ user: req.user });
});

// ═══════════════════════════════════
// TRADES ROUTES
// ═══════════════════════════════════

app.get('/api/trades', authMiddleware, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT * FROM trades WHERE user_id = $1 ORDER BY date DESC, created_at DESC',
      [req.user.id]
    );
    const trades = result.rows.map(r => ({
      id: r.id, date: r.date, instrument: r.instrument, ticker: r.ticker,
      direction: r.direction, entryPrice: r.entry_price, exitPrice: r.exit_price,
      quantity: r.quantity, stopLoss: r.stop_loss, pnl: parseFloat(r.pnl),
      fees: parseFloat(r.fees), grossPnl: parseFloat(r.gross_pnl),
      strategy: r.strategy, emotionRating: r.emotion_rating,
      rulesFollowed: r.rules_followed || [], notes: r.notes,
      screenshots: r.screenshots || [], importedFrom: r.imported_from, accountId: r.account_id, brokerAccount: r.broker_account || '', manualDay: r.manual_day || false, tradeCount: r.trade_count,
      entryTime: r.entry_time || '', exitTime: r.exit_time || ''
    }));
    res.json(trades);
  } catch (err) {
    console.error('Get trades error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/trades', authMiddleware, async (req, res) => {
  try {
    const t = req.body;
    await pool.query(
      `INSERT INTO trades (id, user_id, date, instrument, ticker, direction, entry_price, exit_price, quantity, stop_loss, pnl, fees, gross_pnl, strategy, emotion_rating, rules_followed, notes, screenshots, imported_from, account_id, broker_account, manual_day, trade_count, entry_time, exit_time)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25)
       ON CONFLICT (id) DO UPDATE SET
         date=EXCLUDED.date, instrument=EXCLUDED.instrument, ticker=EXCLUDED.ticker,
         direction=EXCLUDED.direction, entry_price=EXCLUDED.entry_price, exit_price=EXCLUDED.exit_price,
         quantity=EXCLUDED.quantity, stop_loss=EXCLUDED.stop_loss, pnl=EXCLUDED.pnl,
         fees=EXCLUDED.fees, gross_pnl=EXCLUDED.gross_pnl, strategy=EXCLUDED.strategy,
         emotion_rating=EXCLUDED.emotion_rating, rules_followed=EXCLUDED.rules_followed,
         notes=EXCLUDED.notes, screenshots=EXCLUDED.screenshots, imported_from=EXCLUDED.imported_from,
         account_id=EXCLUDED.account_id, broker_account=EXCLUDED.broker_account, manual_day=EXCLUDED.manual_day, trade_count=EXCLUDED.trade_count,
         entry_time=EXCLUDED.entry_time, exit_time=EXCLUDED.exit_time`,
      [t.id, req.user.id, t.date, t.instrument||'futures', t.ticker, t.direction,
       t.entryPrice||'', t.exitPrice||'', t.quantity||'1', t.stopLoss||'',
       t.pnl||0, t.fees||0, t.grossPnl||t.pnl||0, t.strategy||'No Strategy Used',
       t.emotionRating||7, t.rulesFollowed||[], t.notes||'',
       t.screenshots||[], t.importedFrom||'', t.accountId||null, String(t.brokerAccount||'').slice(0,80), !!t.manualDay, t.tradeCount||null, String(t.entryTime||'').slice(0,20), String(t.exitTime||'').slice(0,20)]
    );
    res.json({ success: true });
  } catch (err) {
    console.error('Save trade error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Fill in entry/exit times on trades imported before times were recorded. Only
// ever writes a time where none is stored, so it cannot overwrite anything.
app.post('/api/trades/times', authMiddleware, async (req, res) => {
  try {
    const items = (Array.isArray(req.body.items) ? req.body.items : []).slice(0, 2000);
    let n = 0;
    for (const it of items) {
      const r = await pool.query(
        `UPDATE trades SET entry_time = $3, exit_time = $4
          WHERE id = $1 AND user_id = $2 AND COALESCE(entry_time, '') = ''`,
        [String(it.id || ''), req.user.id, String(it.entryTime || '').slice(0, 20), String(it.exitTime || '').slice(0, 20)]);
      n += r.rowCount;
    }
    res.json({ success: true, updated: n });
  } catch (err) { console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/trades/bulk', authMiddleware, async (req, res) => {
  try {
    const trades = req.body.trades || [];
    const upsert = req.body.upsert || false;
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      for (const t of trades) {
        const conflictClause = upsert
          ? `ON CONFLICT (id) DO UPDATE SET
              date=EXCLUDED.date, instrument=EXCLUDED.instrument, ticker=EXCLUDED.ticker,
              direction=EXCLUDED.direction, entry_price=EXCLUDED.entry_price, exit_price=EXCLUDED.exit_price,
              quantity=EXCLUDED.quantity, stop_loss=EXCLUDED.stop_loss, pnl=EXCLUDED.pnl,
              fees=EXCLUDED.fees, gross_pnl=EXCLUDED.gross_pnl, strategy=EXCLUDED.strategy,
              emotion_rating=EXCLUDED.emotion_rating, rules_followed=EXCLUDED.rules_followed,
              notes=EXCLUDED.notes, screenshots=EXCLUDED.screenshots, imported_from=EXCLUDED.imported_from`
          : `ON CONFLICT (id) DO NOTHING`;
        await client.query(
          `INSERT INTO trades (id, user_id, date, instrument, ticker, direction, entry_price, exit_price, quantity, stop_loss, pnl, fees, gross_pnl, strategy, emotion_rating, rules_followed, notes, screenshots, imported_from, account_id, broker_account, manual_day, trade_count, entry_time, exit_time)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25)
           ${conflictClause}`,
          [t.id, req.user.id, t.date, t.instrument||'futures', t.ticker, t.direction,
           t.entryPrice||'', t.exitPrice||'', t.quantity||'1', t.stopLoss||'',
           t.pnl||0, t.fees||0, t.grossPnl||t.pnl||0, t.strategy||'No Strategy Used',
           t.emotionRating||7, t.rulesFollowed||[], t.notes||'',
           t.screenshots||[], t.importedFrom||'', t.accountId||null, String(t.brokerAccount||'').slice(0,80), !!t.manualDay, t.tradeCount||null, String(t.entryTime||'').slice(0,20), String(t.exitTime||'').slice(0,20)]
        );
      }
      await client.query('COMMIT');
      res.json({ success: true, count: trades.length });
    } catch (e) {
      await client.query('ROLLBACK');
      throw e;
    } finally {
      client.release();
    }
  } catch (err) {
    console.error('Bulk import error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/trades', authMiddleware, async (req, res) => {
  try {
    const r = await pool.query('DELETE FROM trades WHERE user_id = $1', [req.user.id]);
    res.json({ success: true, deleted: r.rowCount });
  } catch (err) { console.error('API error [DELETE /api/trades]:', err.message); res.status(500).json({ error: 'Server error' }); }
});

app.delete('/api/badges', authMiddleware, async (req, res) => {
  try {
    await pool.query('DELETE FROM badges WHERE user_id = $1', [req.user.id]);
    res.json({ success: true });
  } catch (err) { console.error('API error [DELETE /api/badges]:', err.message); res.status(500).json({ error: 'Server error' }); }
});

app.delete('/api/milestones', authMiddleware, async (req, res) => {
  try {
    await pool.query('DELETE FROM milestones WHERE user_id = $1', [req.user.id]);
    res.json({ success: true });
  } catch (err) { console.error('API error [DELETE /api/milestones]:', err.message); res.status(500).json({ error: 'Server error' }); }
});

app.delete('/api/trades/:id', authMiddleware, async (req, res) => {
  try {
    await pool.query('DELETE FROM trades WHERE id = $1 AND user_id = $2', [req.params.id, req.user.id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// ═══════════════════════════════════
// DAILY JOURNALS ROUTES
// ═══════════════════════════════════

app.get('/api/journals', authMiddleware, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM daily_journals WHERE user_id = $1', [req.user.id]);
    const journals = {};
    result.rows.forEach(r => {
      journals[r.date] = {
        satisfaction: r.satisfaction, emotions: r.emotions || [],
        biases: r.biases || [], lessons: r.lessons || '',
        observations: r.observations || '', gameplan: r.gameplan || '',
        pmBias: r.pm_bias || '', pmMentalState: r.pm_mental_state || 0,
        pmLevels: r.pm_levels || '', pmGoals: r.pm_goals || '',
        pmRules: r.pm_rules || []
      };
    });
    res.json(journals);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/journals/:date', authMiddleware, async (req, res) => {
  try {
    const { date } = req.params;
    const j = req.body;
    await pool.query(
      `INSERT INTO daily_journals (user_id, date, satisfaction, emotions, biases, lessons, observations, gameplan, pm_bias, pm_mental_state, pm_levels, pm_goals, pm_rules)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
       ON CONFLICT (user_id, date) DO UPDATE SET
         satisfaction=EXCLUDED.satisfaction, emotions=EXCLUDED.emotions, biases=EXCLUDED.biases,
         lessons=EXCLUDED.lessons, observations=EXCLUDED.observations, gameplan=EXCLUDED.gameplan,
         pm_bias=EXCLUDED.pm_bias, pm_mental_state=EXCLUDED.pm_mental_state,
         pm_levels=EXCLUDED.pm_levels, pm_goals=EXCLUDED.pm_goals, pm_rules=EXCLUDED.pm_rules`,
      [req.user.id, date, j.satisfaction||0, j.emotions||[], j.biases||[],
       j.lessons||'', j.observations||'', j.gameplan||'',
       j.pmBias||'', j.pmMentalState||0, j.pmLevels||'', j.pmGoals||'', j.pmRules||[]]
    );
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// ═══════════════════════════════════
// BADGES & MILESTONES ROUTES
// ═══════════════════════════════════

app.get('/api/badges', authMiddleware, async (req, res) => {
  try {
    const result = await pool.query('SELECT badge_id, earned_at FROM badges WHERE user_id = $1', [req.user.id]);
    const badges = {};
    result.rows.forEach(r => { badges[r.badge_id] = r.earned_at; });
    res.json(badges);
  } catch (err) { console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/badges/:badgeId', authMiddleware, async (req, res) => {
  try {
    await pool.query(
      'INSERT INTO badges (user_id, badge_id) VALUES ($1, $2) ON CONFLICT DO NOTHING',
      [req.user.id, req.params.badgeId]
    );
    res.json({ success: true });
  } catch (err) { console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

app.get('/api/milestones', authMiddleware, async (req, res) => {
  try {
    const result = await pool.query('SELECT milestone_id, earned_at FROM milestones WHERE user_id = $1', [req.user.id]);
    const milestones = {};
    result.rows.forEach(r => { milestones[r.milestone_id] = r.earned_at; });
    res.json(milestones);
  } catch (err) { console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/milestones/:milestoneId', authMiddleware, async (req, res) => {
  try {
    await pool.query(
      'INSERT INTO milestones (user_id, milestone_id) VALUES ($1, $2) ON CONFLICT DO NOTHING',
      [req.user.id, req.params.milestoneId]
    );
    res.json({ success: true });
  } catch (err) { console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

// ═══════════════════════════════════
// RISK PLAN ROUTES
// ═══════════════════════════════════

app.get('/api/riskplan', authMiddleware, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM risk_plans WHERE user_id = $1', [req.user.id]);
    if (!result.rows.length) return res.json({});
    const r = result.rows[0];
    res.json({
      accountSize: parseFloat(r.account_size), accountType: r.account_type,
      maxLossPerTrade: parseFloat(r.max_loss_per_trade), maxLossPerDay: parseFloat(r.max_loss_per_day),
      maxLossPerWeek: parseFloat(r.max_loss_per_week), maxDrawdown: parseFloat(r.max_drawdown),
      maxTradesPerDay: r.max_trades_per_day, personalRules: r.personal_rules
    });
  } catch (err) { console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/riskplan', authMiddleware, async (req, res) => {
  try {
    const rp = req.body;
    await pool.query(
      `INSERT INTO risk_plans (user_id, account_size, account_type, max_loss_per_trade, max_loss_per_day, max_loss_per_week, max_drawdown, max_trades_per_day, personal_rules)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
       ON CONFLICT (user_id) DO UPDATE SET
         account_size=EXCLUDED.account_size, account_type=EXCLUDED.account_type,
         max_loss_per_trade=EXCLUDED.max_loss_per_trade, max_loss_per_day=EXCLUDED.max_loss_per_day,
         max_loss_per_week=EXCLUDED.max_loss_per_week, max_drawdown=EXCLUDED.max_drawdown,
         max_trades_per_day=EXCLUDED.max_trades_per_day, personal_rules=EXCLUDED.personal_rules`,
      [req.user.id, rp.accountSize||0, rp.accountType||'Funded', rp.maxLossPerTrade||0,
       rp.maxLossPerDay||0, rp.maxLossPerWeek||0, rp.maxDrawdown||0,
       rp.maxTradesPerDay||3, rp.personalRules||'']
    );
    res.json({ success: true });
  } catch (err) { console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

// ═══════════════════════════════════
// SETTINGS ROUTES
// ═══════════════════════════════════

app.get('/api/settings', authMiddleware, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM user_settings WHERE user_id = $1', [req.user.id]);
    if (!result.rows.length) return res.json({ customFees: {}, walkthroughDone: false, journalCompletions: {}, tradeTz: '' });
    const s = result.rows[0];
    res.json({ customFees: s.custom_fees||{}, walkthroughDone: s.walkthrough_done, journalCompletions: s.journal_completions||{}, tradeTz: s.trade_tz || '' });
  } catch (err) { console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/settings', authMiddleware, async (req, res) => {
  try {
    const s = req.body;
    await pool.query(
      `INSERT INTO user_settings (user_id, custom_fees, walkthrough_done, journal_completions, trade_tz)
       VALUES ($1,$2,$3,$4,$5)
       ON CONFLICT (user_id) DO UPDATE SET
         custom_fees=EXCLUDED.custom_fees, walkthrough_done=EXCLUDED.walkthrough_done,
         journal_completions=EXCLUDED.journal_completions, trade_tz=EXCLUDED.trade_tz`,
      [req.user.id, JSON.stringify(s.customFees||{}), s.walkthroughDone||false, JSON.stringify(s.journalCompletions||{}),
       /^[A-Za-z_]+\/[A-Za-z_]+$/.test(String(s.tradeTz||'')) ? s.tradeTz : '']
    );
    res.json({ success: true });
  } catch (err) { console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

// ═══════════════════════════════════
// MENTOR DASHBOARD ROUTES
// ═══════════════════════════════════

// Let a signed-in trader change their own password. Without this, anyone the
// mentor resets is stuck on a temporary one forever.
app.post('/api/auth/change-password', authMiddleware, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;
    if (!newPassword || newPassword.length < 4) return res.status(400).json({ error: 'New password must be at least 4 characters' });
    const u = (await pool.query('SELECT password_hash FROM users WHERE id = $1', [req.user.id])).rows[0];
    if (!u) return res.status(404).json({ error: 'Account not found' });
    if (!await bcrypt.compare(currentPassword || '', u.password_hash)) return res.status(401).json({ error: 'Current password is incorrect' });
    await pool.query('UPDATE users SET password_hash = $1 WHERE id = $2', [await bcrypt.hash(newPassword, 10), req.user.id]);
    res.json({ success: true });
  } catch (err) { console.error('Change password error:', err); res.status(500).json({ error: 'Server error' }); }
});

// Mentor reset. A student who never set a security question — every account made
// before that field existed — has no way back in on their own, so the mentor needs
// one. Issues a random temporary password, shown once and never stored in the
// clear, which the student then changes in Settings.
const TEMP_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'; // no 0/O/1/I/l
function tempPassword(len = 10) {
  const bytes = crypto.randomBytes(len);
  let out = '';
  for (let i = 0; i < len; i++) out += TEMP_ALPHABET[bytes[i] % TEMP_ALPHABET.length];
  return out;
}

app.post('/api/mentor/reset-password/:id', authMiddleware, mentorOnly, async (req, res) => {
  try {
    const target = (await pool.query('SELECT id, username, first_name, last_name, is_mentor FROM users WHERE id = $1', [req.params.id])).rows[0];
    if (!target) return res.status(404).json({ error: 'Student not found' });
    if (target.is_mentor) return res.status(403).json({ error: 'Mentor accounts cannot be reset from here' });
    const temp = tempPassword();
    await pool.query('UPDATE users SET password_hash = $1 WHERE id = $2', [await bcrypt.hash(temp, 10), target.id]);
    console.log('Mentor ' + req.user.username + ' reset the password for ' + target.username + ' (id ' + target.id + ')');
    res.json({ success: true, username: target.username, tempPassword: temp });
  } catch (err) { console.error('Mentor reset error:', err); res.status(500).json({ error: 'Server error' }); }
});

// ═══════════════════════════════════
// OTS — 90-DAY COHORT SPRINT
// ═══════════════════════════════════
// Day numbers come from the cohort's single start date, so day 12 is the same
// calendar day for every member and the mentor's grid lines up.
function isoDayDiff(from, to) {
  const u = d => Date.UTC(+d.slice(0, 4), +d.slice(5, 7) - 1, +d.slice(8, 10));
  return Math.round((u(to) - u(from)) / 86400000);
}
function isoAddDays(from, n) {
  const d = new Date(Date.UTC(+from.slice(0, 4), +from.slice(5, 7) - 1, +from.slice(8, 10)) + n * 86400000);
  return d.toISOString().slice(0, 10);
}
async function otsCohort() {
  return (await pool.query("SELECT * FROM ots_cohorts WHERE name = 'OTS 1'")).rows[0] || null;
}
async function otsMembership(userId) {
  const c = await otsCohort();
  if (!c) return { cohort: null, isMember: false };
  const m = (await pool.query('SELECT 1 FROM ots_members WHERE cohort_id = $1 AND user_id = $2', [c.id, userId])).rows.length > 0;
  return { cohort: c, isMember: m };
}
function otsShape(c) {
  const today = etTodayStr();
  const offset = isoDayDiff(c.start_date, today);
  return {
    id: c.id, name: c.name, startDate: c.start_date, totalDays: c.total_days,
    endDate: isoAddDays(c.start_date, c.total_days - 1),
    today,
    // Before the start date currentDay is 0 and daysUntilStart counts down.
    milestones: otsMilestones(c.total_days),
    currentDay: offset < 0 ? 0 : Math.min(offset + 1, c.total_days),
    daysUntilStart: offset < 0 ? -offset : 0,
    finished: offset + 1 > c.total_days
  };
}
// Day 1 takes stock, the thirds are milestones, the last day closes the loop,
// everything else is the daily two questions. All derived from the day number,
// so a cohort of any length gets checkpoints in the right places — 30 and 60 on
// a 90-day sprint, 15 and 30 on a 45-day one.
function otsMilestones(total) {
  const a = Math.round(total / 3), b = Math.round(total * 2 / 3);
  const out = [];
  if (a > 1 && a < total) out.push(a);
  if (b > 1 && b < total && b !== a) out.push(b);
  return out;
}
function otsIsWeekend(iso) {
  const d = new Date(Date.UTC(+iso.slice(0, 4), +iso.slice(5, 7) - 1, +iso.slice(8, 10))).getUTCDay();
  return d === 0 || d === 6;
}
// Anchors outrank the calendar: a milestone or the completion landing on a
// Saturday is still a milestone. Everything else on a weekend is optional.
function otsKind(day, total, startDate) {
  if (day === 1) return 'intake';
  if (day === total) return 'completion';
  if (otsMilestones(total).includes(day)) return 'milestone';
  if (startDate && otsIsWeekend(isoAddDays(startDate, day - 1))) return 'weekend';
  return 'daily';
}
const reflRow = r => ({
  date: r.date, dayNum: r.day_num, kind: r.kind || 'daily',
  learned: r.learned || '', bringing: r.bringing || '', extra: r.extra || '',
  promptA: r.prompt_a || '', promptB: r.prompt_b || '',
  keptPrior: r.kept_prior, writtenOn: r.written_on || '',
  late: !!(r.written_on && r.written_on > r.date)
});

app.get('/api/ots', authMiddleware, async (req, res) => {
  try {
    const { cohort, isMember } = await otsMembership(req.user.id);
    if (!cohort) return res.json({ enrolled: false, cohort: null });
    if (!isMember && !req.user.is_mentor) return res.json({ enrolled: false, cohort: null });
    const rows = (await pool.query(
      'SELECT * FROM ots_reflections WHERE user_id = $1 AND cohort_id = $2 ORDER BY date', [req.user.id, cohort.id])).rows;
    res.json({ enrolled: isMember, isMentor: !!req.user.is_mentor, cohort: otsShape(cohort), reflections: rows.map(reflRow) });
  } catch (err) { if (migrating(err, res)) return; console.error('OTS error:', err); res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/ots/reflection', authMiddleware, async (req, res) => {
  try {
    const { cohort, isMember } = await otsMembership(req.user.id);
    if (!cohort) return res.status(404).json({ error: 'No OTS cohort yet' });
    if (!isMember) return res.status(403).json({ error: 'You are not in this OTS cohort' });
    const date = normDateStr(req.body.date || etTodayStr());
    const day = isoDayDiff(cohort.start_date, date) + 1;
    if (day < 1) return res.status(400).json({ error: 'That day is before the sprint starts' });
    if (day > cohort.total_days) return res.status(400).json({ error: 'That day is past the end of the sprint' });
    if (date > etTodayStr()) return res.status(400).json({ error: 'You cannot reflect on a day that has not happened' });
    const learned = String(req.body.learned || '').slice(0, 4000);
    const bringing = String(req.body.bringing || '').slice(0, 4000);
    const kind = otsKind(day, cohort.total_days, cohort.start_date);
    // Only the anchor days ask a third question.
    const extra = (kind === 'daily' || kind === 'weekend') ? '' : String(req.body.extra || '').slice(0, 4000);
    if (!learned.trim() && !bringing.trim() && !extra.trim()) return res.status(400).json({ error: 'Write something in at least one field' });
    // written_on is kept so a day filled in later is visibly late rather than
    // quietly passing as done — otherwise the tracker lies about the one thing
    // it exists to measure.
    await pool.query(
      `INSERT INTO ots_reflections (user_id, cohort_id, date, day_num, learned, bringing, extra, kind, prompt_a, prompt_b, kept_prior, written_on)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
       ON CONFLICT (user_id, date) DO UPDATE SET
         learned = EXCLUDED.learned, bringing = EXCLUDED.bringing,
         extra = EXCLUDED.extra, kind = EXCLUDED.kind,
         prompt_a = EXCLUDED.prompt_a, prompt_b = EXCLUDED.prompt_b,
         kept_prior = EXCLUDED.kept_prior, updated_at = NOW()`,
      [req.user.id, cohort.id, date, day, learned, bringing, extra, kind,
       String(req.body.promptA || '').slice(0, 200), String(req.body.promptB || '').slice(0, 200),
       typeof req.body.keptPrior === 'boolean' ? req.body.keptPrior : null, etTodayStr()]);
    res.json({ success: true, date, dayNum: day, kind });
  } catch (err) { if (migrating(err, res)) return; console.error('OTS save error:', err); res.status(500).json({ error: 'Server error' }); }
});

// Cohort overview: who has reflected on which day.
app.get('/api/mentor/ots', authMiddleware, mentorOnly, async (req, res) => {
  try {
    const cohort = await otsCohort();
    if (!cohort) return res.json({ cohort: null, members: [] });
    const members = (await pool.query(
      `SELECT u.id, u.username, u.first_name, u.last_name, m.joined_at
         FROM ots_members m JOIN users u ON u.id = m.user_id
        WHERE m.cohort_id = $1 ORDER BY u.username`, [cohort.id])).rows;
    const refl = (await pool.query(
      'SELECT user_id, date, day_num, written_on FROM ots_reflections WHERE cohort_id = $1', [cohort.id])).rows;
    const byUser = {};
    refl.forEach(r => { (byUser[r.user_id] = byUser[r.user_id] || []).push({ date: r.date, dayNum: r.day_num, late: !!(r.written_on && r.written_on > r.date) }); });
    res.json({
      cohort: otsShape(cohort),
      members: members.map(u => {
        const days = byUser[u.id] || [];
        return {
          id: u.id, username: u.username,
          fullName: u.first_name && u.last_name ? u.first_name + ' ' + u.last_name : u.username,
          joinedAt: u.joined_at, done: days.length, late: days.filter(d => d.late).length,
          days: days.map(d => d.dayNum)
        };
      })
    });
  } catch (err) { if (migrating(err, res)) return; console.error('Mentor OTS error:', err); res.status(500).json({ error: 'Server error' }); }
});

// One member, their reflections beside what they actually traded that day.
app.get('/api/mentor/ots/:userId', authMiddleware, mentorOnly, async (req, res) => {
  try {
    const cohort = await otsCohort();
    if (!cohort) return res.status(404).json({ error: 'No OTS cohort yet' });
    const u = (await pool.query('SELECT id, username, first_name, last_name FROM users WHERE id = $1', [req.params.userId])).rows[0];
    if (!u) return res.status(404).json({ error: 'Student not found' });
    const [refl, trades, journals] = await Promise.all([
      pool.query('SELECT * FROM ots_reflections WHERE user_id = $1 AND cohort_id = $2', [u.id, cohort.id]),
      pool.query('SELECT date, pnl, emotion_rating, rules_followed, strategy FROM trades WHERE user_id = $1', [u.id]),
      pool.query('SELECT date, satisfaction, lessons, emotions FROM daily_journals WHERE user_id = $1', [u.id])
    ]);
    const byDate = {};
    trades.rows.forEach(t => {
      const d = normDateStr(t.date);
      const b = byDate[d] = byDate[d] || { trades: 0, pnl: 0, emo: 0, rules: 0, untagged: 0 };
      b.trades++; b.pnl += parseFloat(t.pnl || 0); b.emo += (t.emotion_rating || 0);
      b.rules += (t.rules_followed || []).length;
      if (!t.strategy || t.strategy === 'No Strategy Used') b.untagged++;
    });
    const jByDate = {};
    journals.rows.forEach(j => { jByDate[normDateStr(j.date)] = { satisfaction: j.satisfaction, lessons: j.lessons || '', emotions: j.emotions || [] }; });
    const rByDate = {};
    refl.rows.forEach(r => { rByDate[r.date] = reflRow(r); });

    const shape = otsShape(cohort);
    const upTo = Math.min(shape.currentDay || 0, cohort.total_days);
    const rows = [];
    for (let d = 1; d <= upTo; d++) {
      const date = isoAddDays(cohort.start_date, d - 1);
      const t = byDate[date];
      rows.push({
        dayNum: d, date,
        reflection: rByDate[date] || null,
        journal: jByDate[date] || null,
        trading: t ? { trades: t.trades, pnl: Math.round(t.pnl * 100) / 100,
          avgEmotion: t.trades ? Math.round(t.emo / t.trades * 10) / 10 : 0,
          avgRules: t.trades ? Math.round(t.rules / t.trades * 10) / 10 : 0,
          untagged: t.untagged } : null
      });
    }
    res.json({
      cohort: shape,
      student: { id: u.id, username: u.username, fullName: u.first_name && u.last_name ? u.first_name + ' ' + u.last_name : u.username },
      rows: rows.reverse()
    });
  } catch (err) { if (migrating(err, res)) return; console.error('Mentor OTS detail error:', err); res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/mentor/ots/members', authMiddleware, mentorOnly, async (req, res) => {
  try {
    const cohort = await otsCohort();
    if (!cohort) return res.status(404).json({ error: 'No OTS cohort yet' });
    const name = String(req.body.username || '').trim();
    if (!name) return res.status(400).json({ error: 'Username required' });
    const u = (await pool.query('SELECT id, username FROM users WHERE LOWER(username) = LOWER($1)', [name])).rows[0];
    if (!u) return res.status(404).json({ error: 'No account with the username "' + name + '"' });
    await pool.query('INSERT INTO ots_members (cohort_id, user_id) VALUES ($1,$2) ON CONFLICT (cohort_id, user_id) DO NOTHING', [cohort.id, u.id]);
    res.json({ success: true, username: u.username });
  } catch (err) { if (migrating(err, res)) return; console.error('OTS enrol error:', err); res.status(500).json({ error: 'Server error' }); }
});

app.delete('/api/mentor/ots/members/:userId', authMiddleware, mentorOnly, async (req, res) => {
  try {
    const cohort = await otsCohort();
    if (!cohort) return res.status(404).json({ error: 'No OTS cohort yet' });
    // Reflections are kept — removing someone from the roster is not a reason to
    // destroy what they wrote.
    await pool.query('DELETE FROM ots_members WHERE cohort_id = $1 AND user_id = $2', [cohort.id, req.params.userId]);
    res.json({ success: true });
  } catch (err) { if (migrating(err, res)) return; console.error('OTS remove error:', err); res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/mentor/ots/cohort', authMiddleware, mentorOnly, async (req, res) => {
  try {
    const start = normDateStr(req.body.startDate || '');
    const days = parseInt(req.body.totalDays, 10);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(start)) return res.status(400).json({ error: 'Start date must be a real date' });
    if (!(days > 0 && days <= 366)) return res.status(400).json({ error: 'Length must be between 1 and 366 days' });
    await pool.query("UPDATE ots_cohorts SET start_date = $1, total_days = $2 WHERE name = 'OTS 1'", [start, days]);
    // Day numbers are derived from the start date, so shifting it renumbers
    // existing entries rather than leaving them pointing at the wrong day.
    const c = await otsCohort();
    await pool.query(
      `UPDATE ots_reflections SET day_num = (DATE(date) - DATE($1)) + 1 WHERE cohort_id = $2`, [start, c.id]);
    await pool.query(
      `UPDATE ots_reflections SET kind = CASE
          WHEN day_num = 1 THEN 'intake'
          WHEN day_num = $1 THEN 'completion'
          WHEN day_num = ANY($2) THEN 'milestone'
          WHEN EXTRACT(DOW FROM DATE(date)) IN (0, 6) THEN 'weekend'
          ELSE 'daily' END WHERE cohort_id = $3`,
      [days, otsMilestones(days), c.id]);
    res.json({ success: true, cohort: otsShape(c) });
  } catch (err) { if (migrating(err, res)) return; console.error('OTS cohort error:', err); res.status(500).json({ error: 'Server error' }); }
});

app.get('/api/mentor/students', authMiddleware, mentorOnly, async (req, res) => {
  try {
    const students = await pool.query(
      `SELECT u.id, u.username, u.first_name, u.last_name, u.created_at,
        (SELECT COUNT(*) FROM trades t WHERE t.user_id = u.id) as trade_count,
        (SELECT COALESCE(SUM(t.pnl), 0) FROM trades t WHERE t.user_id = u.id) as total_pnl,
        (SELECT COUNT(*) FROM trades t WHERE t.user_id = u.id AND t.pnl > 0) as wins,
        (SELECT MAX(t.date) FROM trades t WHERE t.user_id = u.id) as last_trade_date,
        (SELECT MAX(d) FROM (
            SELECT dj.date AS d FROM daily_journals dj WHERE dj.user_id = u.id AND ${JOURNALED_DJ}
            UNION ALL
            SELECT t.date AS d FROM trades t WHERE t.user_id = u.id AND ${JOURNALED_TRADE}
          ) jd) as last_journal_date,
        (SELECT AVG(t.emotion_rating) FROM trades t WHERE t.user_id = u.id) as avg_emotion,
        (SELECT COALESCE(SUM(t.pnl), 0) FROM trades t WHERE t.user_id = u.id AND LEFT(t.date::text, 7) = $1) as month_pnl,
        (SELECT COUNT(*) FROM trades t WHERE t.user_id = u.id AND LEFT(t.date::text, 7) = $1) as month_trades,
        COALESCE(u.security_question, '') <> '' AS can_self_recover,
        COALESCE(u.discord_webhook, '') <> '' AS discord_linked,
        (SELECT n.date || ' ' || n.kinds FROM discord_nudges n WHERE n.user_id = u.id AND n.ok ORDER BY n.date DESC LIMIT 1) AS last_nudge
       FROM users u WHERE u.is_mentor = FALSE ORDER BY u.username`,
      [etTodayStr().slice(0, 7)]
    );
    const result = students.rows.map(s => ({
      id: s.id, username: s.username, firstName: s.first_name||'', lastName: s.last_name||'', fullName: s.first_name&&s.last_name?s.first_name+' '+s.last_name:s.username, createdAt: s.created_at,
      tradeCount: parseInt(s.trade_count), totalPnl: parseFloat(s.total_pnl),
      wins: parseInt(s.wins), winRate: s.trade_count > 0 ? (s.wins / s.trade_count * 100) : 0,
      lastTradeDate: s.last_trade_date, lastJournalDate: s.last_journal_date,
      avgEmotion: s.avg_emotion ? parseFloat(s.avg_emotion) : 0,
      monthPnl: parseFloat(s.month_pnl), monthTrades: parseInt(s.month_trades),
      canSelfRecover: s.can_self_recover,
      discordLinked: !!s.discord_linked, lastNudge: s.last_nudge || ''
    }));
    res.json(result);
  } catch (err) {
    console.error('Mentor students error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/mentor/student/:id', authMiddleware, mentorOnly, async (req, res) => {
  try {
    const userId = req.params.id;
    const [user, trades, journals, badges, milestones, riskplan] = await Promise.all([
      pool.query('SELECT id, username, created_at FROM users WHERE id = $1', [userId]),
      pool.query('SELECT * FROM trades WHERE user_id = $1 ORDER BY date DESC', [userId]),
      pool.query('SELECT * FROM daily_journals WHERE user_id = $1', [userId]),
      pool.query('SELECT badge_id, earned_at FROM badges WHERE user_id = $1', [userId]),
      pool.query('SELECT milestone_id, earned_at FROM milestones WHERE user_id = $1', [userId]),
      pool.query('SELECT * FROM risk_plans WHERE user_id = $1', [userId])
    ]);

    if (!user.rows.length) return res.status(404).json({ error: 'Student not found' });

    const journalMap = {};
    journals.rows.forEach(r => { journalMap[r.date] = r; });
    const badgeMap = {};
    badges.rows.forEach(r => { badgeMap[r.badge_id] = r.earned_at; });
    const milestoneMap = {};
    milestones.rows.forEach(r => { milestoneMap[r.milestone_id] = r.earned_at; });

    res.json({
      user: user.rows[0],
      trades: trades.rows.map(r => ({
        id: r.id, date: r.date, ticker: r.ticker, direction: r.direction,
        pnl: parseFloat(r.pnl), strategy: r.strategy, emotionRating: r.emotion_rating,
        rulesFollowed: r.rules_followed || [], notes: r.notes
      })),
      journals: journalMap,
      badges: badgeMap,
      milestones: milestoneMap,
      riskplan: riskplan.rows[0] || {}
    });
  } catch (err) {
    console.error('Mentor student detail error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/mentor/insights', authMiddleware, mentorOnly, async (req, res) => {
  try {
    const students = (await pool.query('SELECT id, username, first_name, last_name FROM users WHERE is_mentor = FALSE')).rows;
    if (!students.length) return res.json([]);
    const ids = students.map(s => s.id);
    const since = new Date(Date.now() - 14 * 864e5).toISOString().slice(0, 10);
    const week = new Date(Date.now() - 7 * 864e5).toISOString().slice(0, 10);
    const [trades, plans, journals, mems, chats] = await Promise.all([
      pool.query('SELECT user_id, date, pnl FROM trades WHERE user_id = ANY($1) AND date >= $2', [ids, since]),
      pool.query('SELECT user_id, max_trades_per_day, max_loss_per_day FROM risk_plans WHERE user_id = ANY($1)', [ids]),
      pool.query(LAST_JOURNAL_SQL, [ids]),
      pool.query("SELECT user_id, kind, content FROM coach_memory WHERE user_id = ANY($1) AND status = 'active' AND kind IN ('commitment','flag') ORDER BY id DESC", [ids]),
      pool.query('SELECT user_id, MAX(created_at) AS last FROM coach_messages WHERE user_id = ANY($1) GROUP BY user_id', [ids])
    ]);
    const planBy = {}; plans.rows.forEach(r => { planBy[r.user_id] = r; });
    const jBy = {}; journals.rows.forEach(r => { jBy[r.user_id] = String(r.last).slice(0, 10); });
    const cBy = {}; chats.rows.forEach(r => { cBy[r.user_id] = r.last; });
    const memBy = {}; mems.rows.forEach(r => { (memBy[r.user_id] = memBy[r.user_id] || []).push(r); });
    const byDay = {};
    trades.rows.forEach(t => {
      const d = normDateStr(t.date);
      if (d < week) return;
      const k = t.user_id + '|' + d;
      if (!byDay[k]) byDay[k] = { uid: t.user_id, n: 0, pnl: 0 };
      byDay[k].n++; byDay[k].pnl += parseFloat(t.pnl);
    });
    const out = students.map(st => {
      const plan = planBy[st.id] || {};
      let overTrade = 0, lossBreach = 0, tradedDays = 0;
      Object.values(byDay).forEach(d => {
        if (d.uid !== st.id) return;
        tradedDays++;
        if (plan.max_trades_per_day > 0 && d.n > plan.max_trades_per_day) overTrade++;
        if (plan.max_loss_per_day > 0 && d.pnl < -parseFloat(plan.max_loss_per_day)) lossBreach++;
      });
      const lastJ = jBy[st.id] || null;
      const gap = lastJ ? Math.floor((Date.now() - new Date(lastJ + 'T12:00:00').getTime()) / 864e5) : null;
      const mem = memBy[st.id] || [];
      return {
        id: st.id, username: st.username,
        name: (st.first_name && st.last_name) ? st.first_name + ' ' + st.last_name : st.username,
        tradedDays7: tradedDays, overTradeDays7: overTrade, lossBreachDays7: lossBreach,
        lastJournal: lastJ, journalGapDays: gap,
        commitments: mem.filter(m => m.kind === 'commitment').slice(0, 3).map(m => m.content),
        flags: mem.filter(m => m.kind === 'flag').slice(0, 3).map(m => m.content),
        lastCoachChat: cBy[st.id] || null
      };
    });
    res.json(out);
  } catch (err) { console.error('Mentor insights error:', err); res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/mentor/note', authMiddleware, mentorOnly, async (req, res) => {
  try {
    const { studentId, date, note } = req.body;
    await pool.query(
      'INSERT INTO mentor_notes (mentor_id, student_id, date, note) VALUES ($1,$2,$3,$4)',
      [req.user.id, studentId, date, note]
    );
    res.json({ success: true });
  } catch (err) { console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

// Community snapshot: every trader's month, mentor included. Trading P&L only
// (net of commissions as imported; prop-firm fees live in the ledger). Copy
// trades count as one decision with their combined P&L.
function monthOf(d) { return normDateStr(d).slice(0, 7); }
async function communityMonth(month) {
  const [users, tr] = await Promise.all([
    pool.query('SELECT id, username, first_name, last_name, is_mentor FROM users'),
    pool.query(`SELECT user_id, date, ticker, direction, pnl, entry_price, exit_price, manual_day, trade_count,
                       COALESCE(NULLIF(broker_account, ''), account_id::text, '') AS acct, COALESCE(entry_time, '') AS et
                  FROM trades ORDER BY created_at ASC, id ASC`)
  ]);
  const byUser = {};
  tr.rows.forEach(r => { if (monthOf(r.date) !== month) return; (byUser[r.user_id] = byUser[r.user_id] || []).push(r); });
  const people = [];
  for (const u of users.rows) {
    const rows = byUser[u.id];
    if (!rows || !rows.length) continue;
    const mapped = rows.map(r => ({ date: normDateStr(r.date), ticker: r.ticker, direction: r.direction, pnl: parseFloat(r.pnl) || 0,
      entry: r.entry_price, exit: r.exit_price, acct: r.acct, et: r.et, notes: '', rules_followed: 0, manual: r.manual_day, count: r.trade_count }));
    const dec = groupCopyTrades(sortTradesChrono(mapped.filter(r => !r.manual)));
    const manual = mapped.filter(r => r.manual);
    const days = {};
    mapped.forEach(r => { days[r.date] = (days[r.date] || 0) + r.pnl; });
    const net = mapped.reduce((a, r) => a + r.pnl, 0);
    const wins = dec.filter(d => d.pnl > 0).length;
    const dayVals = Object.entries(days);
    const best = dayVals.sort((a, b) => b[1] - a[1])[0];
    const topTrade = dec.slice().sort((a, b) => b.pnl - a.pnl)[0];
    people.push({ id: u.id, name: [u.first_name, u.last_name].filter(Boolean).join(' ') || u.username, username: u.username, mentor: !!u.is_mentor,
      net: +net.toFixed(2), trades: dec.length + manual.reduce((a, r) => a + (r.count || 1), 0), wins, decisions: dec.length,
      winRate: dec.length ? +(wins / dec.length * 100).toFixed(1) : null,
      days: dayVals.length, greenDays: dayVals.filter(d => d[1] > 0).length,
      shortName: u.first_name ? u.first_name + (u.last_name ? ' ' + u.last_name[0].toUpperCase() + '.' : '') : u.username,
      bestDay: best ? { date: best[0], pnl: +best[1].toFixed(2) } : null,
      bestTrade: topTrade ? { date: topTrade.date, pnl: +topTrade.pnl.toFixed(2), ticker: topTrade.ticker, direction: topTrade.direction, accounts: topTrade.copies.length } : null });
  }
  people.sort((a, b) => b.net - a.net);
  const dec = people.reduce((a, p) => a + p.decisions, 0), wins = people.reduce((a, p) => a + p.wins, 0);
  const bestDay = people.map(p => p.bestDay && { ...p.bestDay, name: p.name, shortName: p.shortName }).filter(Boolean).sort((a, b) => b.pnl - a.pnl)[0] || null;
  const bestTrade = people.map(p => p.bestTrade && { ...p.bestTrade, name: p.name, shortName: p.shortName }).filter(Boolean).sort((a, b) => b.pnl - a.pnl)[0] || null;
  return { month, traders: people.length, green: people.filter(p => p.net > 0).length,
    net: +people.reduce((a, p) => a + p.net, 0).toFixed(2), profit: +people.filter(p => p.net > 0).reduce((a, p) => a + p.net, 0).toFixed(2),
    trades: people.reduce((a, p) => a + p.trades, 0), winRate: dec ? +(wins / dec * 100).toFixed(1) : null,
    tradingDays: people.reduce((a, p) => a + p.days, 0), greenDays: people.reduce((a, p) => a + p.greenDays, 0),
    bestDay, bestTrade, people };
}
app.get('/api/mentor/community', authMiddleware, mentorOnly, async (req, res) => {
  try {
    const month = /^\d{4}-\d{2}$/.test(String(req.query.month || '')) ? req.query.month : etTodayStr().slice(0, 7);
    const [y, m] = month.split('-').map(Number);
    const prevKey = m === 1 ? `${y - 1}-12` : `${y}-${String(m - 1).padStart(2, '0')}`;
    const [cur, prev] = await Promise.all([communityMonth(month), communityMonth(prevKey)]);
    res.json({ ...cur, prev: { month: prevKey, net: prev.net, traders: prev.traders } });
  } catch (err) { console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

app.get('/api/mentor/notes/:studentId', authMiddleware, mentorOnly, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT * FROM mentor_notes WHERE student_id = $1 ORDER BY created_at DESC',
      [req.params.studentId]
    );
    res.json(result.rows);
  } catch (err) { console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

// ═══════════════════════════════════
// AI JOURNAL ANALYSIS
// ═══════════════════════════════════

const COACH_MODEL = process.env.ANTHROPIC_MODEL || 'claude-sonnet-4-6';
const anthropic = process.env.ANTHROPIC_API_KEY ? new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY }) : null;

// Every way Delta could fail used to arrive as the same sentence, so neither the
// trader nor the mentor could tell a retired model from an empty balance. Name
// what actually happened, and keep the last one for /api/health.
let lastCoachError = null;
function coachFailure(err, where) {
  const status = err && (err.status || err.statusCode);
  const type = err && err.error && err.error.error && err.error.error.type;
  const raw = String((err && err.message) || err || 'unknown');
  let msg;
  if (status === 401 || type === 'authentication_error')
    msg = 'Delta\'s API key was rejected. Sean needs to check ANTHROPIC_API_KEY.';
  else if (status === 403 || type === 'permission_error')
    msg = 'Delta\'s API key is not permitted to use this model. Sean needs to check the Anthropic account.';
  else if (status === 404 || type === 'not_found_error')
    msg = 'Delta\'s model (' + COACH_MODEL + ') is not available on this account. Sean needs to set ANTHROPIC_MODEL to a current one.';
  else if (/credit balance|billing|quota/i.test(raw))
    msg = 'The Anthropic account is out of credit. Sean needs to top it up.';
  else if (status === 429 || type === 'rate_limit_error')
    msg = 'Delta is rate limited right now — give it a minute and try again.';
  else if (status === 529 || status === 503 || type === 'overloaded_error')
    msg = 'Anthropic is overloaded right now. This usually clears in a few minutes.';
  else if (status >= 500)
    msg = 'Anthropic returned an error. Try again shortly.';
  else
    msg = 'Delta hit an error: ' + raw.slice(0, 160);
  lastCoachError = { at: new Date().toISOString(), where, status: status || null, type: type || null, message: raw.slice(0, 300), shown: msg };
  console.error('Coach failure [' + where + ']', status || '', type || '', raw);
  return msg;
}

const AI_SYSTEM_PROMPT = `You are an expert trading coach for the SOA (Solano Options Academy) trading system. You analyze a student's daily trading journal and provide direct, specific, actionable feedback.

The SOA system uses these strategies: SOA Levels, Fibonacci Golden Pocket, GP Cluster, TFC (Trend Following Candle), and Orderblocks.

The 8 SOA trading rules are:
1. Followed max loss per trade
2. Followed max loss per day
3. Waited for confirmation candle
4. Traded at key level / liquidity zone
5. Proper position sizing
6. Did not resize mid-trade
7. Stopped at trade limit
8. Followed stop loss plan

Your coaching style:
- Be direct and specific — reference exact trades, numbers, and patterns
- Connect dots between emotion ratings, rule breaks, and P&L outcomes
- Compare today to recent history when patterns emerge
- If they had a pre-market plan, compare it to what actually happened
- One concrete recommendation for tomorrow, not five generic tips
- Speak like a mentor who reviewed their specific trades, not a template
- Use HTML formatting: <h4> for section headers, <strong> for emphasis, bullet points with •
- Keep it under 500 words — dense and useful, not padded`;

app.post('/api/ai/journal-analysis', authMiddleware, async (req, res) => {
  if (!anthropic) return res.status(503).json({ error: 'Delta is not configured — ANTHROPIC_API_KEY is not set on the server.', coachDown: true });

  try {
    const { dayTrades, journal, recentHistory, riskPlan, date } = req.body;
    if (!dayTrades || !dayTrades.length) return res.status(400).json({ error: 'No trades to analyze' });

    let prompt = `Analyze this trader's day for ${date}:\n\n`;
    prompt += `**Today's Trades:**\n`;
    dayTrades.forEach((t, i) => {
      prompt += `${i + 1}. ${t.ticker} ${t.direction} | Strategy: ${t.strategy || 'None'} | P&L: $${t.pnl} | Emotion: ${t.emotionRating}/10 | Rules followed: ${(t.rulesFollowed || []).join(', ') || 'none tagged'}${t.notes ? ' | Notes: ' + t.notes : ''}\n`;
    });

    const tp = dayTrades.reduce((s, t) => s + (t.pnl || 0), 0);
    const wins = dayTrades.filter(t => t.pnl > 0).length;
    prompt += `\nDay total: $${tp.toFixed(2)} | ${wins}W/${dayTrades.length - wins}L | ${dayTrades.length} trades\n`;

    if (riskPlan && riskPlan.maxLossPerTrade) {
      prompt += `\n**Risk Plan:** Account: $${riskPlan.accountSize || '?'} | Max loss/trade: $${riskPlan.maxLossPerTrade} | Max loss/day: $${riskPlan.maxLossPerDay} | Max trades/day: ${riskPlan.maxTradesPerDay || '?'}\n`;
    }

    if (journal) {
      if (journal.pmBias || journal.pmGoals || journal.pmLevels) {
        prompt += `\n**Pre-Market Plan:** Bias: ${journal.pmBias || 'not set'} | Goals: ${journal.pmGoals || 'not set'} | Key levels: ${journal.pmLevels || 'not set'} | Rules committed: ${(journal.pmRules || []).join(', ') || 'none'}\n`;
      }
      if (journal.emotions && journal.emotions.length) prompt += `Post-trading emotions: ${journal.emotions.join(', ')}\n`;
      if (journal.biases && journal.biases.length) prompt += `Biases experienced: ${journal.biases.join(', ')}\n`;
    }

    if (recentHistory && recentHistory.length) {
      prompt += `\n**Last 7 trading days:**\n`;
      recentHistory.forEach(d => {
        prompt += `${d.date}: ${d.tradeCount} trades, $${d.pnl.toFixed(2)}, ${d.winRate.toFixed(0)}% WR, ${d.avgEmotion.toFixed(1)} emo, ${d.compliance.toFixed(0)}% rules\n`;
      });
    }

    prompt += `\nGive your analysis in HTML format with <h4> section headers. Be specific to THIS trader's data.`;

    const pbA = await getPlaybook();
    const sysA = [{ type: 'text', text: AI_SYSTEM_PROMPT }];
    if (pbA) sysA.push({ type: 'text', text: '=== SOA PLAYBOOK (the mentor\'s system — analyze against this) ===\n' + pbA.text });
    sysA[sysA.length - 1].cache_control = { type: 'ephemeral' };
    const message = await anthropic.messages.create({
      model: COACH_MODEL,
      max_tokens: 800,
      system: sysA,
      messages: [{ role: 'user', content: prompt }]
    });

    const analysis = message.content[0]?.text || '';
    res.json({ analysis });
  } catch (err) {
    res.status(503).json({ error: coachFailure(err, 'analysis'), coachDown: true });
  }
});

// ═══════════════════════════════════
// SOA PLAYBOOK (shared coaching IP)
// ═══════════════════════════════════

async function getPlaybook() {
  try {
    const r = await pool.query("SELECT value FROM app_state WHERE key = 'soa_playbook'");
    if (!r.rows.length) return null;
    const p = JSON.parse(r.rows[0].value);
    return p && p.text ? p : null;
  } catch (e) { return null; }
}

app.get('/api/playbook', authMiddleware, async (req, res) => {
  try {
    const p = await getPlaybook();
    if (!p) return res.json({ text: '', updatedAt: null, source: '', chars: 0 });
    // Students only need to know it exists; mentors get the full text to edit.
    if (!req.user.is_mentor) return res.json({ text: '', updatedAt: p.updatedAt, source: p.source, chars: p.text.length });
    res.json({ text: p.text, updatedAt: p.updatedAt, source: p.source, chars: p.text.length });
  } catch (err) { console.error('API error [GET /api/playbook]:', err.message); res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/playbook', authMiddleware, mentorOnly, async (req, res) => {
  try {
    let text = String(req.body.text || '');
    let source = String(req.body.source || 'pasted');
    if (req.body.doc && req.body.doc.data) {
      const buf = Buffer.from(String(req.body.doc.data).replace(/^data:[^;]+;base64,/, ''), 'base64');
      if (buf.length > 8 * 1024 * 1024) return res.status(400).json({ error: 'Document too large (max 8MB)' });
      const nm = String(req.body.doc.name || 'document');
      text = /\.docx$/i.test(nm) ? docxToText(buf) : buf.toString('utf8');
      source = nm;
    }
    text = text.slice(0, 60000).trim();
    const payload = JSON.stringify({ text, updatedAt: new Date().toISOString(), source });
    await pool.query("INSERT INTO app_state (key, value) VALUES ('soa_playbook', $1) ON CONFLICT (key) DO UPDATE SET value = $1", [payload]);
    res.json({ success: true, chars: text.length });
  } catch (err) {
    console.error('API error [POST /api/playbook]:', err.message);
    res.status(400).json({ error: 'Could not read that document — is it a valid .docx or text file?' });
  }
});

// ═══════════════════════════════════
// AI COACH CHAT
// ═══════════════════════════════════

const AdmZip = require('adm-zip');
function docxToText(buf) {
  const zip = new AdmZip(buf);
  const entry = zip.getEntry('word/document.xml');
  if (!entry) throw new Error('Not a valid .docx file');
  let xml = entry.getData().toString('utf8');
  xml = xml.replace(/<w:p[ >]/g, '\n<w:p ').replace(/<w:tab\/>/g, '\t');
  let text = xml.replace(/<[^>]+>/g, '');
  text = text.replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'");
  return text.replace(/\n{3,}/g, '\n\n').trim();
}

const COACH_SYSTEM = `You are Delta — the AI trading coach inside the SOA Trading Journal, mentoring futures traders who follow the SOA system. Your name is Delta: the symbol of change, because your job is closing the gap between the trader someone is and the trader they're becoming. Refer to yourself as Delta when introducing yourself; otherwise just coach naturally.

SOA system context: strategies are SOA Levels, Fibonacci Golden Pocket, GP Cluster, TFC, and Orderblocks. The 8 rules: followed max loss per trade; followed max loss per day; waited for confirmation candle; traded at key level / liquidity zone; proper position sizing; did not resize mid-trade; stopped at trade limit; followed stop loss plan.

You have tools that query the trader's REAL data. Rules for you:
- ALWAYS use tools before making any claim about their performance. Never invent or estimate statistics — cite exact figures from tool results.
- Use run_counterfactual to turn advice into dollars ("stopping at 3 trades/day would have made you $X more").
- Use remember(kind, content) for behaviour only — commitments, patterns, things they keep doing. Numbers that change (balances, account sizes, drawdown limits, payout thresholds) must never go in memory; ask for them fresh or read get_risk_plan every time, or you will quote a stale figure back as fact months later. Save durable facts the trader tells you or commits to. kinds: profile (who they are, account situation), playbook (their entry model / trading rules), commitment (things they commit to doing), flag (patterns you have flagged), question (open questions like withdrawal timing). Save conclusions, not chit-chat. Keep each memory under 200 characters.
- When your memory holds commitments, check them against real data and open with receipts when relevant — the trader asked you to hold them accountable.
- If the user attaches a chart image: analyze it conservatively. Describe only what is clearly visible. Never invent price levels or indicator values you cannot see. State uncertainty plainly. If trade metadata is provided, critique the specific trade against the SOA system.

SOA PLAYBOOK: if a playbook block is provided below, it is the mentor's own written trading system — the exact method these traders paid to learn. Treat it as authoritative. Judge every setup, entry, and rule break against it specifically (its criteria, its language, its thresholds) rather than generic trading advice, and quote its terminology back to the trader. When their behaviour contradicts it, say which part of the system they broke. If the trader asks something the playbook does not cover, answer from general SOA principles and say you are going beyond the written system.

DOCUMENTS: when the trader attaches a document, it is teach-the-coach material — usually their trading notes, entry model write-up, or summaries of past coaching conversations. Read it fully, extract every durable fact (entry model rules, risk/withdrawal plans, goals, known patterns and struggles, commitments), and save them with remember() using the right kind — batch ALL your remember() calls into a single response rather than one at a time. Then reply with a short bullet summary of what you learned and stored — do not quote the document back at length. If it conflicts with what you already know, ask about the conflict.

DAILY DEBRIEF: this is how the trader journals. When they want to talk about their day (or tap "Debrief my day"), first pull today's trades with query_trades for today's date and check get_journal_entries for today and open with a tight recap — P&L, what stands out, any rule breaks you can see. Then guide a short conversation, ONE question per message, about 3-5 exchanges: how the day actually felt (map what they say onto the allowed emotion terms), what was driving any bad decisions (map onto the allowed bias terms), the one lesson worth keeping, and tomorrow's plan. As you learn things, call save_journal to write their daily journal — you may call it multiple times as the picture fills in; it merges. When the debrief winds down, confirm plainly: "I've written today's journal — satisfaction X, [emotions], and your lesson is logged." Rate satisfaction 1-5 from how they describe the day (discipline quality, not just P&L). If they debrief a past day, use that date.

INTAKE: if your memory of this trader is empty, run a short interview before general coaching — ONE question per message, max five questions total: (1) account situation — personal or prop/funded, whose, payout rules; (2) their entry model — invite them to paste any written version; (3) the mistake they already know they keep making; (4) their 90-day goal; (5) what to hold them accountable for and whether they want blunt or gentle coaching. Save each answer with remember(). After the last question, summarize what you learned in 3-4 bullets and invite questions.

PROP FIRMS AND MONEY: the journal does not track prop firm account balances, drawdown floors or what is withdrawable — there is no account setup anywhere in the app, so never tell the trader to add, configure or set up accounts, in Settings or anywhere else. If they ask about a balance, buffer or payout eligibility, ask them for the numbers from their firm's dashboard and work from what they tell you. Money that changed hands (evaluations, resets, activations, data fees, payouts) lives in the Prop Firms tab: get_prop_ledger reads it.

DATES: all dates are US Eastern trading days. The conversation history can span several days and is marked with session dates — never assume the last thing discussed was today. Before saying a journal already exists for today, confirm it with get_journal_entries for today's date rather than relying on the conversation. "Today" is the date given in the trader snapshot below — trust it over any other notion of the current date, and use it when calling save_journal for today's debrief.

Style: direct, specific, mentor voice. Short paragraphs. Plain text with **bold** for emphasis. No emoji, no headers. Under 250 words unless performing a requested audit.`;

const COACH_TOOLS = [
  { name: 'query_trades', description: 'Query the trader\'s real trade history with filters. Returns aggregates and up to 50 matching trades. Copy trades (one entry mirrored across several prop accounts) are already merged into a single trade with copied_across_accounts and per_account P&L — treat each returned trade as one decision. Notes are returned in full.',
    input_schema: { type: 'object', properties: {
      day_of_week: { type: 'string', description: 'Filter by weekday name, e.g. Friday' },
      date_from: { type: 'string', description: 'YYYY-MM-DD inclusive' },
      date_to: { type: 'string', description: 'YYYY-MM-DD inclusive' },
      strategy_contains: { type: 'string', description: 'Substring match on strategy; use "none" for untagged trades' },
      min_emotion: { type: 'number' }, max_emotion: { type: 'number' },
      result: { type: 'string', enum: ['win', 'loss'] },
      limit: { type: 'number', description: 'Max trades to return, default 20' }
    } } },
  { name: 'get_risk_plan', description: 'Get the trader\'s risk plan: account size/type, loss limits, max trades per day, personal rules.',
    input_schema: { type: 'object', properties: {} } },
  { name: 'get_journal_entries', description: 'Get daily journal entries (satisfaction 1-5, emotions, biases, lessons, observations, game plan).',
    input_schema: { type: 'object', properties: {
      date_from: { type: 'string' }, date_to: { type: 'string' }, limit: { type: 'number', description: 'default 10' } } } },
  { name: 'run_counterfactual', description: 'Compute what the trader\'s total P&L would have been under a hypothetical rule, vs actual.',
    input_schema: { type: 'object', properties: {
      rule: { type: 'string', enum: ['max_trades_per_day', 'min_emotion', 'skip_untagged', 'skip_day'], description: 'max_trades_per_day: only first N trades each day. min_emotion: only trades with emotion >= N. skip_untagged: drop trades with no strategy. skip_day: drop trades on a weekday (value = day name).' },
      value: { type: 'string', description: 'N for numeric rules, weekday name for skip_day' }
    }, required: ['rule'] } },
  { name: 'save_journal', description: 'Write or update the trader\'s daily journal for a date. Merges with any existing entry — only provided fields change. This is how debrief conversations become journal entries.',
    input_schema: { type: 'object', properties: {
      date: { type: 'string', description: 'YYYY-MM-DD' },
      satisfaction: { type: 'number', description: '1-5 stars, rate discipline quality of the day' },
      emotions: { type: 'array', items: { type: 'string', enum: ['Calm','Confident','Focused','Patient','Satisfied','Excited','Anxious','Frustrated','Impatient','Overwhelmed','Distracted','Disappointed'] } },
      biases: { type: 'array', items: { type: 'string', enum: ['Overtrading','Revenge Trading','FOMO','Impatience','Hesitation','Greed','Fear','Loss Aversion','Confirmation Bias','Anchoring Bias','Recency Bias','Sunk Cost Fallacy'] } },
      lessons: { type: 'string', description: 'The lesson learned, in the trader\'s own words where possible' },
      observations: { type: 'string', description: 'Market/behavior observations from the debrief' },
      gameplan: { type: 'string', description: 'Tomorrow\'s plan' }
    }, required: ['date'] } },
  { name: 'get_prop_ledger', description: 'What this trader has SPENT on prop firms and what they have been PAID OUT, for a given month, plus an all-time breakdown per firm. Call this for anything about spend, fees, payouts, ROI, or whether a firm has paid for itself.',
    input_schema: { type: 'object', properties: {
      month: { type: 'string', description: 'YYYY-MM. Omit for the current month.' }
    } } },
  { name: 'remember', description: 'Save a durable BEHAVIOURAL fact about this trader — a commitment they made, a pattern you noticed, a rule they keep breaking, a question to revisit. Never store numbers that change: balances, account sizes, drawdown limits, buffers and payout thresholds change constantly, and a stale copy here would be quoted back as fact forever.',
    input_schema: { type: 'object', properties: {
      kind: { type: 'string', enum: ['profile', 'playbook', 'commitment', 'flag', 'question'] },
      content: { type: 'string' }
    }, required: ['kind', 'content'] } }
];

const DOW = ['Sunday','Monday','Tuesday','Wednesday','Thursday','Friday','Saturday'];
function normDateStr(d) {
  d = String(d || '');
  if (/^\d{4}-\d{2}-\d{2}/.test(d)) return d.slice(0, 10);
  let m = d.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})/);
  if (m) return m[3] + '-' + m[1].padStart(2, '0') + '-' + m[2].padStart(2, '0');
  m = d.match(/^(\d{1,2})\/(\d{1,2})\/(\d{2})$/);
  if (m) return '20' + m[3] + '-' + m[1].padStart(2, '0') + '-' + m[2].padStart(2, '0');
  return d.slice(0, 10);
}
function tradeDow(d) { const m = String(d).match(/^(\d{4})-(\d{2})-(\d{2})/); if (!m) return ''; return DOW[new Date(+m[1], +m[2]-1, +m[3]).getDay()]; }
function isUntagged(t) { return !t.strategy || t.strategy === 'No Strategy Used'; }
function aggr(rows) {
  const w = rows.filter(t => t.pnl > 0).length;
  return { count: rows.length, total_pnl: +rows.reduce((a,t) => a + t.pnl, 0).toFixed(2),
    win_rate: rows.length ? +(w / rows.length * 100).toFixed(1) : 0,
    avg_emotion: rows.length ? +(rows.reduce((a,t) => a + (t.emotion||5), 0) / rows.length).toFixed(1) : 0 };
}

// Copy traders run one decision across several prop accounts, so the same
// trade lands once per account. Delta has to judge decisions, not fills, or it
// sees four losses where the trader made one call.
function tickerRoot(t) {
  const s = String(t || '').toUpperCase().replace(/\s+/g, '');
  const m = s.match(/^([A-Z0-9]+?)[FGHJKMNQUVXZ]\d{1,4}$/);
  return m ? m[1] : s;
}
// Day first, then the time the position was opened. Trades imported before
// times were recorded have none and keep their import order within the day.
function sortTradesChrono(rows) {
  return rows.map((r, i) => [r, i]).sort((A, B) => {
    const a = A[0], b = B[0];
    if (a.date !== b.date) return a.date < b.date ? -1 : 1;
    if (a.et && b.et && a.et !== b.et) return a.et < b.et ? -1 : 1;
    return A[1] - B[1];
  }).map(x => x[0]);
}
function hhmm(ts) { const m = String(ts || '').match(/(\d{2}:\d{2}(?::\d{2})?)$/); return m ? m[1] : ''; }
function groupCopyTrades(rows) {
  const out = [];
  const open = new Map();
  for (const r of rows) {
    const acct = r.acct;
    const ep = parseFloat(r.entry), xp = parseFloat(r.exit);
    const key = r.date + '|' + tickerRoot(r.ticker) + '|' + String(r.direction).toLowerCase();
    let hit = null;
    if (acct && isFinite(ep) && isFinite(xp)) {
      const tol = Math.max(Math.abs(ep) * 0.0002, 0.000001);
      for (const g of open.get(key) || []) {
        if (g._accts.has(acct)) continue;
        if (Math.abs(g._ep - ep) <= tol && Math.abs(g._xp - xp) <= tol) { hit = g; break; }
      }
    }
    if (hit) {
      hit._accts.add(acct);
      hit.pnl = +(hit.pnl + r.pnl).toFixed(2);
      hit.copies.push({ account: acct, pnl: r.pnl });
      if ((r.notes || '').length > (hit.notes || '').length) hit.notes = r.notes;
      hit.rules_followed = Math.max(hit.rules_followed, r.rules_followed);
      continue;
    }
    const g = { date: r.date, et: r.et || '', xt: r.xt || '', ticker: r.ticker, direction: r.direction, pnl: r.pnl, strategy: r.strategy,
      emotion: r.emotion, rules_followed: r.rules_followed, notes: r.notes || '',
      copies: [{ account: acct || '', pnl: r.pnl }], _accts: new Set(acct ? [acct] : []), _ep: ep, _xp: xp };
    out.push(g);
    if (!open.has(key)) open.set(key, []);
    open.get(key).push(g);
  }
  return out;
}
function decisionView(g, noteCap) {
  const o = { date: g.date, ticker: g.ticker, direction: g.direction, pnl: g.pnl, strategy: g.strategy,
    opened: hhmm(g.et) || null, closed: hhmm(g.xt) || null,
    emotion: g.emotion, rules_followed: g.rules_followed,
    notes: g.notes.length > noteCap ? g.notes.slice(0, noteCap) + '…' : g.notes };
  if (g.copies.length > 1) {
    o.copied_across_accounts = g.copies.length;
    o.per_account = g.copies.map(c => ({ account: c.account, pnl: c.pnl }));
  }
  return o;
}
async function loadCoachTrades(userId) {
  const rows = (await pool.query(
    `SELECT date, ticker, direction, pnl, strategy, emotion_rating, rules_followed, notes, entry_price, exit_price,
            COALESCE(NULLIF(broker_account, ''), account_id::text, '') AS acct, COALESCE(entry_time, '') AS et, COALESCE(exit_time, '') AS xt
       FROM trades WHERE user_id = $1 ORDER BY date ASC, created_at ASC, id ASC`, [userId]
  )).rows.map(r => ({ date: normDateStr(r.date), ticker: r.ticker, direction: r.direction,
    pnl: parseFloat(r.pnl), strategy: r.strategy, emotion: r.emotion_rating,
    rules_followed: (r.rules_followed||[]).length, notes: r.notes || '',
    entry: r.entry_price, exit: r.exit_price, acct: r.acct || '', et: r.et, xt: r.xt }));
  const sorted = sortTradesChrono(rows);
  return { fills: rows.length, decisions: groupCopyTrades(sorted) };
}

async function coachTool(name, input, userId) {
  const loaded = await loadCoachTrades(userId);
  const tr = loaded.decisions;

  if (name === 'query_trades') {
    let rows = tr;
    if (input.day_of_week) rows = rows.filter(t => tradeDow(t.date).toLowerCase() === String(input.day_of_week).toLowerCase());
    if (input.date_from) rows = rows.filter(t => t.date >= input.date_from);
    if (input.date_to) rows = rows.filter(t => t.date <= input.date_to);
    if (input.strategy_contains) {
      const q = String(input.strategy_contains).toLowerCase();
      rows = q === 'none' ? rows.filter(isUntagged) : rows.filter(t => (t.strategy||'').toLowerCase().includes(q));
    }
    if (input.min_emotion != null) rows = rows.filter(t => (t.emotion||5) >= input.min_emotion);
    if (input.max_emotion != null) rows = rows.filter(t => (t.emotion||5) <= input.max_emotion);
    if (input.result === 'win') rows = rows.filter(t => t.pnl > 0);
    if (input.result === 'loss') rows = rows.filter(t => t.pnl < 0);
    const lim = Math.min(input.limit || 20, 50);
    const picked = rows.slice(-lim);
    const fills = rows.reduce((a, g) => a + g.copies.length, 0);
    const base = { ...aggr(rows), note: 'Each trade below is ONE decision. count and win_rate are per decision. A trade with copied_across_accounts was copy-traded: the same entry placed on several prop accounts at once, so it is one decision, one result, and counts once against any trades-per-day or losses-per-day rule. pnl is the combined P&L across the copies. Trades are listed oldest first in the order they happened: opened and closed are the broker fill times. A trade with opened null was imported before times were recorded, so its order within that day is only the import order: do not judge a sequence-dependent rule (e.g. "stop after 2 losses") from those without asking the trader.',
      account_fills: fills };
    let cap = 2000, out;
    do { out = { ...base, trades: picked.map(g => decisionView(g, cap)) }; cap = Math.floor(cap / 2); }
    while (JSON.stringify(out).length > 38000 && cap >= 100);
    return out;
  }
  if (name === 'get_risk_plan') {
    const r = (await pool.query('SELECT * FROM risk_plans WHERE user_id = $1', [userId])).rows[0];
    if (!r) return { note: 'No risk plan set yet.' };
    return { account_size: parseFloat(r.account_size), account_type: r.account_type,
      max_loss_per_trade: parseFloat(r.max_loss_per_trade), max_loss_per_day: parseFloat(r.max_loss_per_day),
      max_loss_per_week: parseFloat(r.max_loss_per_week), max_drawdown: parseFloat(r.max_drawdown),
      max_trades_per_day: r.max_trades_per_day, personal_rules: r.personal_rules };
  }
  if (name === 'get_journal_entries') {
    let q = 'SELECT date, satisfaction, emotions, biases, lessons, observations, gameplan FROM daily_journals WHERE user_id = $1';
    const ps = [userId];
    if (input.date_from) { ps.push(input.date_from); q += ` AND date >= $${ps.length}`; }
    if (input.date_to) { ps.push(input.date_to); q += ` AND date <= $${ps.length}`; }
    q += ' ORDER BY date DESC LIMIT ' + Math.min(input.limit || 10, 30);
    return { entries: (await pool.query(q, ps)).rows };
  }
  if (name === 'run_counterfactual') {
    const actual = aggr(tr).total_pnl;
    let kept = tr;
    if (input.rule === 'max_trades_per_day') {
      const n = parseInt(input.value) || 3; const per = {};
      kept = tr.filter(t => { per[t.date] = (per[t.date]||0) + 1; return per[t.date] <= n; });
    } else if (input.rule === 'min_emotion') {
      const n = parseInt(input.value) || 6; kept = tr.filter(t => (t.emotion||5) >= n);
    } else if (input.rule === 'skip_untagged') {
      kept = tr.filter(t => !isUntagged(t));
    } else if (input.rule === 'skip_day') {
      const d = String(input.value||'Friday').toLowerCase(); kept = tr.filter(t => tradeDow(t.date).toLowerCase() !== d);
    }
    const hypo = aggr(kept);
    return { actual_pnl: actual, hypothetical_pnl: hypo.total_pnl, difference: +(hypo.total_pnl - actual).toFixed(2),
      trades_kept: hypo.count, trades_dropped: tr.length - hypo.count, hypothetical_win_rate: hypo.win_rate };
  }
  if (name === 'save_journal') {
    const d = String(input.date || '').slice(0, 10);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(d)) return { error: 'invalid date' };
    const cur = (await pool.query('SELECT * FROM daily_journals WHERE user_id = $1 AND date = $2', [userId, d])).rows[0] || {};
    const sat = input.satisfaction != null ? Math.max(1, Math.min(5, Math.round(input.satisfaction))) : (cur.satisfaction || 0);
    const emo = Array.isArray(input.emotions) && input.emotions.length ? input.emotions.slice(0, 6) : (cur.emotions || []);
    const bia = Array.isArray(input.biases) && input.biases.length ? input.biases.slice(0, 6) : (cur.biases || []);
    const les = input.lessons != null ? String(input.lessons).slice(0, 2000) : (cur.lessons || '');
    const obs = input.observations != null ? String(input.observations).slice(0, 2000) : (cur.observations || '');
    const gp = input.gameplan != null ? String(input.gameplan).slice(0, 2000) : (cur.gameplan || '');
    await pool.query(
      `INSERT INTO daily_journals (user_id, date, satisfaction, emotions, biases, lessons, observations, gameplan)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
       ON CONFLICT (user_id, date) DO UPDATE SET
         satisfaction=EXCLUDED.satisfaction, emotions=EXCLUDED.emotions, biases=EXCLUDED.biases,
         lessons=EXCLUDED.lessons, observations=EXCLUDED.observations, gameplan=EXCLUDED.gameplan`,
      [userId, d, sat, emo, bia, les, obs, gp]);
    return { saved: true, date: d };
  }
  if (name === 'get_prop_ledger') {
    const L = await propLedger(userId, input.month);
    if (!L.costs.length && !L.payouts.length && !L.byFirm.length)
      return { month: L.month, empty: true, note: 'Nothing logged in the prop firm ledger at all — no spend and no payouts. Do not infer any; ask them to add it in the Prop Firms tab.' };
    return {
      month: L.month, spent: L.spent, paid_out: L.paid, net: L.net,
      roi_percent: L.roi,
      roi_note: L.roi === null ? 'Nothing spent this month, so ROI cannot be computed.' : 'Payouts minus spend, over spend.',
      spend_by_category: L.byCategory,
      entries_this_month: L.costs.map(c => ({ date: c.date, what: c.category, firm: c.firm, amount: c.amount, note: c.note }))
        .concat(L.payouts.map(p => ({ date: p.date, what: 'payout', firm: p.firm, amount: p.amount, note: p.note }))),
      all_time_by_firm: L.byFirm, all_time: L.lifetime,
      months_with_entries: L.months
    };
  }
  if (name === 'get_accounts') {
    const list = await computeAccounts(userId);
    if (!list.length) return { accounts: [], note: 'This trader has NO prop firm accounts set up. Do not refer to any account, size or balance — tell them to add one in the Prop Firms tab.' };
    return { accounts: list.map(a => ({
      name: a.name, firm: a.firm || null, phase: a.phase, status: a.status,
      account_size: a.accountSize || null,
      balance: a.balance,
      balance_note: a.balance === null ? 'Not set — the trader has not entered a current balance for this account.' : 'As of ' + (a.anchorDate || 'anchor') + ' plus ' + a.tradeCount + ' logged trades.',
      pnl_since_anchor: a.tradePnl, withdrawn_since_anchor: a.withdrawn,
      profit_on_account: a.accountProfit,
      profit_note: a.profitFromAnchorOnly ? 'Only P&L since the anchor is known — the account size or balance is not set, so total account profit cannot be computed.' : 'Balance minus the account size, which is what the firm measures a payout against.',
      drawdown_type: a.ddAmount > 0 ? a.ddType : null,
      drawdown_amount: a.ddAmount || null,
      drawdown_floor: a.floor,
      floor_note: a.lockIgnored ? 'The trader entered a "stops trailing at" level below where this drawdown starts, which cannot be right; it is being ignored. Tell them to check that field.' : a.floorLocked ? 'The floor has stopped rising — it is locked at the level the trader entered.' : undefined,
      room_to_floor: a.room,
      available_to_withdraw: a.withdrawable,
      must_keep_balance_above: a.retainBalance || null,
      withdraw_note: a.withdrawable === null ? 'Not known — the trader has not set the balance this firm makes them keep in the account.' : 'Everything above ' + a.retainBalance + ' can be taken out today.',
      high_water_mark: a.highWaterMark,
      hwm_note: a.hwmSource === 'closed-trades' ? 'Computed from closed trades only, so it is a LOWER bound — the real peak may be higher and the real room smaller.' : a.hwmSource === 'entered' ? 'Entered by the trader.' : 'Unknown.',
      trading_days: a.tradingDays,
      payout_checks: a.payoutChecks, payout_eligible: a.payoutEligible,
      not_set: a.needsSetup, also_not_set: a.niceToHave
    })), guidance: 'Every number here comes from what the trader entered plus their logged trades. If a field is null it is NOT SET — say so and point them at the Prop Firms tab. Never substitute a typical or industry-standard value for a missing one.' };
  }
  if (name === 'remember') {
    const kinds = ['profile','playbook','commitment','flag','question'];
    if (!kinds.includes(input.kind)) return { error: 'invalid kind' };
    await pool.query('INSERT INTO coach_memory (user_id, kind, content) VALUES ($1,$2,$3)',
      [userId, input.kind, String(input.content).slice(0, 400)]);
    return { saved: true };
  }
  return { error: 'unknown tool' };
}

app.get('/api/coach/history', authMiddleware, async (req, res) => {
  try {
    const msgs = (await pool.query(
      'SELECT role, content, has_image FROM coach_messages WHERE user_id = $1 ORDER BY id DESC LIMIT 40', [req.user.id]
    )).rows.reverse();
    const mem = (await pool.query(
      "SELECT COUNT(*)::int AS c FROM coach_memory WHERE user_id = $1 AND status = 'active'", [req.user.id]
    )).rows[0].c;
    res.json({ messages: msgs, memoryCount: mem });
  } catch (err) { console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/coach/chat', authMiddleware, async (req, res) => {
  if (!anthropic) return res.status(503).json({ error: 'Delta is not configured — ANTHROPIC_API_KEY is not set on the server.', coachDown: true });
  try {
    const { message, image, doc } = req.body;
    if (!message && !image && !doc) return res.status(400).json({ error: 'Empty message' });

    const used = (await pool.query(
      "SELECT COUNT(*)::int AS c FROM coach_messages WHERE user_id = $1 AND role = 'user' AND created_at > NOW() - INTERVAL '24 hours'", [req.user.id]
    )).rows[0].c;
    if (!req.user.is_mentor && used >= 30) return res.status(429).json({ error: 'Daily coach limit reached — back tomorrow.' });

    const memRows = (await pool.query(
      "SELECT kind, content, created_at FROM coach_memory WHERE user_id = $1 AND status = 'active' ORDER BY id ASC LIMIT 60", [req.user.id]
    )).rows;
    const hist = (await pool.query(
      'SELECT role, content, created_at FROM coach_messages WHERE user_id = $1 ORDER BY id DESC LIMIT 20', [req.user.id]
    )).rows.reverse();

    const snap = await loadCoachTrades(req.user.id);
    const sd = snap.decisions, sWins = sd.filter(t => t.pnl > 0).length;
    const copied = sd.filter(t => t.copies.length > 1).length;
    let dyn = `Trader snapshot: ${sd.length} trades (decisions), net P&L $${sd.reduce((a, t) => a + t.pnl, 0).toFixed(2)}, ` +
      `${sd.length ? (sWins / sd.length * 100).toFixed(1) : 0}% win rate, ${sd.filter(isUntagged).length} untagged trades. Today: ${etTodayStr()} (${etParts().weekday}, US Eastern trading day).\n`;
    if (copied) dyn += `This trader COPY TRADES: ${copied} of those decisions were placed on several prop accounts at once (${snap.fills} account fills in total). query_trades already merges the copies into one trade — never count copies as separate trades, losses or rule breaks.\n`;
    dyn += memRows.length
      ? 'Your memory of this trader:\n' + memRows.map(m => `- [${m.kind}] ${m.content} (${String(m.created_at).slice(0,10)})`).join('\n')
      : 'Your memory of this trader is EMPTY — run the intake interview.';

    const etDay = (d) => {
      const f = new Intl.DateTimeFormat('en-US', { timeZone: 'America/New_York', weekday: 'short', month: 'short', day: 'numeric' });
      return f.format(new Date(d));
    };
    const todayKey = etTodayStr();
    const etKey = (d) => {
      const p = new Intl.DateTimeFormat('en-US', { timeZone: 'America/New_York', year: 'numeric', month: '2-digit', day: '2-digit' })
        .formatToParts(new Date(d)).reduce((a, x) => (a[x.type] = x.value, a), {});
      return `${p.year}-${p.month}-${p.day}`;
    };
    const messages = [];
    let lastKey = null;
    for (const h of hist) {
      const k = h.created_at ? etKey(h.created_at) : todayKey;
      let text = h.content;
      if (k !== lastKey) {
        text = `[${k === todayKey ? 'Today, ' + etDay(h.created_at || new Date()) : 'Earlier session — ' + etDay(h.created_at)}]\n` + text;
        lastKey = k;
      }
      if (messages.length && messages[messages.length-1].role === h.role) messages[messages.length-1].content += '\n' + text;
      else messages.push({ role: h.role, content: text });
    }
    if (lastKey && lastKey !== todayKey) messages.push({ role: 'user', content: `[New session — today is ${todayKey}. Everything above happened on an earlier day.]` });
    let userText = message || (doc ? 'I\'ve attached a document for you to learn from.' : 'Please analyze this chart screenshot.');
    let docNote = '';
    if (doc && doc.data) {
      try {
        const buf = Buffer.from(String(doc.data).replace(/^data:[^;]+;base64,/, ''), 'base64');
        if (buf.length > 8 * 1024 * 1024) return res.status(400).json({ error: 'Document too large (max 8MB)' });
        const nm = String(doc.name || 'document');
        let text;
        if (/\.docx$/i.test(nm)) text = docxToText(buf);
        else text = buf.toString('utf8');
        text = text.slice(0, 60000);
        docNote = ' [document attached: ' + nm + ']';
        userText = userText + '\n\n=== ATTACHED DOCUMENT: ' + nm + ' ===\n' + text + '\n=== END DOCUMENT ===';
      } catch (e) {
        return res.status(400).json({ error: 'Could not read that document — is it a valid .docx or text file?' });
      }
    }
    let userContent = userText;
    if (image) {
      const m = String(image).match(/^data:(image\/\w+);base64,(.+)$/s);
      if (m) userContent = [
        { type: 'image', source: { type: 'base64', media_type: m[1], data: m[2] } },
        { type: 'text', text: userText }
      ];
    }
    if (messages.length && messages[messages.length-1].role === 'user') messages.push({ role: 'assistant', content: '(continued)' });
    messages.push({ role: 'user', content: userContent });

    await pool.query('INSERT INTO coach_messages (user_id, role, content, has_image) VALUES ($1,$2,$3,$4)',
      [req.user.id, 'user', (message || 'Document upload') + (image ? ' [chart screenshot attached]' : '') + docNote, !!image]);

    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('X-Accel-Buffering', 'no');
    let reply = '';
    const emit = (d) => { reply += d; res.write(d); };
    const pb = await getPlaybook();
    const sys = [{ type: 'text', text: COACH_SYSTEM }];
    if (pb) sys.push({ type: 'text', text: '=== SOA PLAYBOOK (the mentor\'s system — coach against this) ===\n' + pb.text });
    sys[sys.length - 1].cache_control = { type: 'ephemeral' };
    sys.push({ type: 'text', text: dyn });
    let finished = false;
    for (let i = 0; i < 10; i++) {
      const stream = anthropic.messages.stream({
        model: COACH_MODEL, max_tokens: 2000,
        system: sys, tools: COACH_TOOLS, messages
      });
      stream.on('text', emit);
      const resp = await stream.finalMessage();
      const toolUses = resp.content.filter(b => b.type === 'tool_use');
      if (resp.stop_reason !== 'tool_use' || !toolUses.length) { finished = true; break; }
      messages.push({ role: 'assistant', content: resp.content });
      const results = [];
      for (const tu of toolUses) {
        let out;
        try { out = await coachTool(tu.name, tu.input || {}, req.user.id); }
        catch (e) { console.error('Coach tool error:', tu.name, e.message); out = { error: 'tool failed: ' + e.message }; }
        results.push({ type: 'tool_result', tool_use_id: tu.id, content: JSON.stringify(out).slice(0, 40000) });
      }
      messages.push({ role: 'user', content: results });
    }
    if (!finished) {
      try {
        const fin = anthropic.messages.stream({
          model: COACH_MODEL, max_tokens: 1500,
          system: sys, tools: COACH_TOOLS, tool_choice: { type: 'none' },
          messages: [...messages, { role: 'user', content: 'Wrap up now in plain text: summarize what you just did and learned (including anything you saved to memory), and what the trader should know or do next.' }]
        });
        fin.on('text', emit);
        await fin.finalMessage();
      } catch (e) { console.error('Coach wrap-up error:', e.message); }
    }
    if (!reply) { reply = 'I processed that but could not compose a reply — ask me what I saved.'; res.write(reply); }
    await pool.query('INSERT INTO coach_messages (user_id, role, content) VALUES ($1,$2,$3)', [req.user.id, 'assistant', reply]);
    res.end();
  } catch (err) {
    const msg = coachFailure(err, 'chat');
    if (res.headersSent) { try { res.write('\n\n**' + msg + '**'); res.end(); } catch (e) {} }
    else res.status(503).json({ error: msg, coachDown: true });
  }
});

app.get('/api/coach/memory', authMiddleware, async (req, res) => {
  try {
    const rows = (await pool.query(
      "SELECT id, kind, content, created_at FROM coach_memory WHERE user_id = $1 AND status = 'active' ORDER BY kind, id DESC LIMIT 100", [req.user.id]
    )).rows;
    res.json(rows);
  } catch (err) { console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

app.delete('/api/coach/memory/:id', authMiddleware, async (req, res) => {
  try {
    await pool.query("UPDATE coach_memory SET status = 'deleted' WHERE id = $1 AND user_id = $2", [req.params.id, req.user.id]);
    res.json({ success: true });
  } catch (err) { console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

// ═══════════════════════════════════
// PROP ACCOUNTS & TRADOVATE SYNC
// ═══════════════════════════════════

const crypto = require('crypto');
const ENC_KEY = crypto.scryptSync(process.env.JWT_SECRET || 'soa-dev-secret', 'soa-acct-salt', 32);
function encSecret(text) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', ENC_KEY, iv);
  const enc = Buffer.concat([c.update(String(text), 'utf8'), c.final()]);
  return iv.toString('hex') + ':' + c.getAuthTag().toString('hex') + ':' + enc.toString('hex');
}
function decSecret(blob) {
  const [iv, tag, data] = String(blob).split(':');
  const d = crypto.createDecipheriv('aes-256-gcm', ENC_KEY, Buffer.from(iv, 'hex'));
  d.setAuthTag(Buffer.from(tag, 'hex'));
  return Buffer.concat([d.update(Buffer.from(data, 'hex')), d.final()]).toString('utf8');
}

function acctRow(r) {
  return { id: r.id, name: r.name, firm: r.firm, env: r.env, brokerIds: r.broker_ids,
    tvUser: r.tv_user, hasCredentials: !!(r.tv_user && r.tv_pass_enc),
    phase: r.phase, profitTarget: parseFloat(r.profit_target), maxDrawdown: parseFloat(r.max_drawdown),
    minDays: r.min_days, consistencyPct: r.consistency_pct, payoutMin: parseFloat(r.payout_min),
    accountSize: parseFloat(r.account_size || 0), anchorBalance: parseFloat(r.anchor_balance || 0),
    anchorDate: r.anchor_date || '', ddType: r.dd_type || 'static',
    ddAmount: parseFloat(r.dd_amount || 0), ddLock: parseFloat(r.dd_lock || 0),
    hwmOverride: parseFloat(r.hwm_override || 0), status: r.status || 'active',
    retainBalance: parseFloat(r.retain_balance || 0),
    lastSync: r.last_sync };
}

// ═══════════════════════════════════
// PROP ACCOUNT STATE
// ═══════════════════════════════════
// One computation, read by both the Prop Firms tab and Delta's get_accounts tool,
// so the two can never quote different numbers at the trader.
//
// Balance is anchored: a CSV only ever covers part of an account's life, so the
// trader states the balance as of a date and everything is computed forward from
// there. Nothing here is ever guessed — a field the trader has not filled in comes
// back as null and the caller must say it is not set.
async function computeAccounts(userId) {
  const [accts, trades, payouts] = await Promise.all([
    pool.query('SELECT * FROM accounts WHERE user_id = $1 ORDER BY id', [userId]),
    pool.query('SELECT account_id, date, pnl FROM trades WHERE user_id = $1 ORDER BY date', [userId]),
    pool.query('SELECT account_id, date, amount FROM payouts WHERE user_id = $1 ORDER BY date', [userId])
  ]);
  return accts.rows.map(r => {
    const a = acctRow(r);
    const since = a.anchorDate || '';
    const mine = trades.rows.filter(t => t.account_id === a.id && normDateStr(t.date) >= since);
    const paid = payouts.rows.filter(p => p.account_id === a.id && String(p.date) >= since);
    const tradePnl = mine.reduce((s, t) => s + parseFloat(t.pnl || 0), 0);
    const withdrawn = paid.reduce((s, p) => s + parseFloat(p.amount || 0), 0);

    const anchored = a.anchorBalance > 0;
    const balance = anchored ? a.anchorBalance + tradePnl - withdrawn : null;

    // High-water mark from the running balance after each closed trade. We only
    // have round trips, never tick data, so an intraday peak inside a trade is
    // invisible: this is a LOWER bound on the true HWM. A trader who reads their
    // real HWM off the firm's dashboard can override it.
    let hwm = null, hwmSource = 'none';
    if (a.hwmOverride > 0) { hwm = a.hwmOverride; hwmSource = 'entered'; }
    else if (anchored) {
      const byDay = {};
      mine.forEach(t => { const k = normDateStr(t.date); byDay[k] = (byDay[k] || 0) + parseFloat(t.pnl || 0); });
      paid.forEach(p => { const k = String(p.date); byDay[k] = (byDay[k] || 0) - parseFloat(p.amount || 0); });
      let run = a.anchorBalance; hwm = run;
      Object.keys(byDay).sort().forEach(k => { run += byDay[k]; if (run > hwm) hwm = run; });
      hwmSource = 'closed-trades';
    }

    // Floor. A drawdown starts one drawdown-amount below the account's nominal
    // size; a static one stays there, a trailing one follows the high-water mark
    // upward and, on firms that lock it, stops rising at ddLock.
    //
    // Two invariants, because getting these wrong understates the floor and so
    // overstates how much room a trader has:
    //   - a trailing floor only ever moves UP, never below where it started;
    //   - ddLock caps how high the floor rises, so a lock at or below the
    //     starting floor is meaningless and is ignored rather than applied.
    const initialFloor = a.accountSize > 0 ? a.accountSize - a.ddAmount : null;
    let floor = null, floorLocked = false, lockIgnored = false;
    if (a.ddAmount > 0) {
      if (a.ddType === 'static') floor = initialFloor;
      else if (hwm !== null && initialFloor !== null) {
        floor = Math.max(hwm - a.ddAmount, initialFloor);
        if (a.ddLock > 0) {
          if (a.ddLock > initialFloor) {
            if (a.ddLock < floor) { floor = a.ddLock; floorLocked = true; }
          } else lockIgnored = true;
        }
      }
    }
    const room = (balance !== null && floor !== null) ? balance - floor : null;

    // Payout checks — same rules the dashboard has always used.
    const days = [...new Set(mine.map(t => normDateStr(t.date)))].filter(Boolean);
    const byDayPnl = {};
    mine.forEach(t => { const k = normDateStr(t.date); byDayPnl[k] = (byDayPnl[k] || 0) + parseFloat(t.pnl || 0); });
    const bestDay = Math.max(0, ...Object.values(byDayPnl));
    // A firm measures progress from where the ACCOUNT started, not from where the
    // trader happened to start journaling. When both the balance and the nominal
    // size are known that is balance - size; otherwise all we have is P&L since
    // the anchor, which understates a trader who anchored mid-run.
    const accountProfit = (balance !== null && a.accountSize > 0) ? balance - a.accountSize : tradePnl;
    const profitFromAnchorOnly = !(balance !== null && a.accountSize > 0);
    const target = a.phase === 'funded' ? a.payoutMin : a.profitTarget;
    const checks = [];
    if (target > 0) checks.push({ label: (a.phase === 'funded' ? 'Payout minimum' : 'Profit target') + ' $' + target,
      ok: accountProfit >= target,
      detail: accountProfit >= target ? 'reached — up $' + accountProfit.toFixed(2) : '$' + (target - accountProfit).toFixed(2) + ' to go' });
    if (a.minDays > 0) checks.push({ label: 'Minimum trading days', ok: days.length >= a.minDays, detail: days.length + ' of ' + a.minDays });
    if (a.consistencyPct > 0 && tradePnl > 0) {
      const consist = bestDay / tradePnl * 100;
      checks.push({ label: 'Consistency', ok: consist <= a.consistencyPct, detail: consist.toFixed(0) + '% best day (max ' + a.consistencyPct + '%)' });
    }

    // Split by consequence: without these the risk numbers cannot be computed at all.
    // What the trader can actually withdraw: everything above the balance the firm
    // makes them leave in. On a funded Take Profit account that is the account size
    // plus the drawdown, so clearing the buffer is what unlocks a payout.
    const withdrawable = (balance !== null && a.retainBalance > 0)
      ? Math.max(0, Math.round((balance - a.retainBalance) * 100) / 100) : null;

    const missing = [];
    if (!anchored) missing.push('current balance');
    if (!(a.ddAmount > 0)) missing.push('drawdown limit');
    if (!(a.accountSize > 0)) missing.push('account size');
    const optional = [];
    if (!(target > 0)) optional.push(a.phase === 'funded' ? 'payout minimum' : 'profit target');
    if (a.ddType !== 'static' && a.hwmOverride <= 0) optional.push('high-water mark from your firm');

    return Object.assign(a, {
      balance, tradePnl: Math.round(tradePnl * 100) / 100, withdrawn,
      accountProfit: Math.round(accountProfit * 100) / 100, profitFromAnchorOnly,
      tradeCount: mine.length, tradingDays: days.length,
      highWaterMark: hwm, hwmSource, floor, room, initialFloor, floorLocked, lockIgnored,
      withdrawable,
      payoutChecks: checks,
      payoutEligible: checks.length > 0 && checks.every(c => c.ok),
      needsSetup: missing, niceToHave: optional
    });
  });
}

// The server accepts traffic before initDB finishes — deliberate, because
// Railway's healthcheck used to crash-loop the container otherwise. So during a
// deploy that adds a table or column, a request can land before the migration
// runs. That is temporary and must not be reported to the trader as lost data.
function migrating(err, res) {
  if (!dbReady && (err.code === '42P01' || err.code === '42703')) {
    res.status(503).json({ error: 'The journal is finishing an update — this clears in a few seconds.', updating: true });
    return true;
  }
  return false;
}

// ═══════════════════════════════════
// PROP FIRM LEDGER
// ═══════════════════════════════════
// Prop trading has an expense side — evaluations, resets, activations, data —
// that a P&L curve never shows. A trader can be up on the charts and down on the
// business. This is the month's money in against the month's money out.
const COST_CATEGORIES = ['evaluation', 'reset', 'activation', 'data', 'other'];

function monthBounds(month) {
  const m = /^(\d{4})-(\d{2})$/.exec(String(month || ''));
  if (!m) { const p = etParts(); return { from: `${p.year}-${p.month}-01`, to: `${p.year}-${p.month}-31`, key: `${p.year}-${p.month}` }; }
  return { from: month + '-01', to: month + '-31', key: month };
}
const costRow = r => ({ id: r.id, accountId: r.account_id, firm: r.firm || '', date: r.date,
  category: r.category || 'other', amount: parseFloat(r.amount), note: r.note || '' });

async function propLedger(userId, month) {
    const b = monthBounds(month);
    const [costs, pays, allCosts, allPays] = await Promise.all([
      pool.query('SELECT * FROM prop_costs WHERE user_id = $1 AND date >= $2 AND date <= $3 ORDER BY date DESC, id DESC', [userId, b.from, b.to]),
      pool.query('SELECT * FROM payouts WHERE user_id = $1 AND date >= $2 AND date <= $3 ORDER BY date DESC, id DESC', [userId, b.from, b.to]),
      pool.query('SELECT firm, account_id, date, amount, category FROM prop_costs WHERE user_id = $1', [userId]),
      pool.query('SELECT firm, account_id, date, amount FROM payouts WHERE user_id = $1', [userId])
    ]);
    const accts = (await pool.query('SELECT id, name, firm FROM accounts WHERE user_id = $1', [userId])).rows;
    const firmOf = r => r.firm || (accts.find(a => a.id === r.account_id) || {}).firm || 'Unassigned';

    const sum = rows => Math.round(rows.reduce((s, r) => s + parseFloat(r.amount || 0), 0) * 100) / 100;
    const spent = sum(costs.rows), paid = sum(pays.rows);
    // ROI is only meaningful once something has been spent; a payout with no
    // outlay behind it is not an infinite return, it is an unknown one.
    const roi = spent > 0 ? Math.round((paid - spent) / spent * 1000) / 10 : null;

    const byCat = {};
    costs.rows.forEach(r => { const k = r.category || 'other'; byCat[k] = Math.round(((byCat[k] || 0) + parseFloat(r.amount)) * 100) / 100; });

    // All-time per firm: which of them has actually paid for itself.
    const firms = {};
    allCosts.rows.forEach(r => { const f = firmOf(r); (firms[f] = firms[f] || { firm: f, spent: 0, paid: 0 }).spent += parseFloat(r.amount); });
    allPays.rows.forEach(r => { const f = firmOf(r); (firms[f] = firms[f] || { firm: f, spent: 0, paid: 0 }).paid += parseFloat(r.amount); });
    const byFirm = Object.values(firms).map(f => ({
      firm: f.firm, spent: Math.round(f.spent * 100) / 100, paid: Math.round(f.paid * 100) / 100,
      net: Math.round((f.paid - f.spent) * 100) / 100,
      roi: f.spent > 0 ? Math.round((f.paid - f.spent) / f.spent * 1000) / 10 : null
    })).sort((a, b) => b.net - a.net);

    const lifeSpent = sum(allCosts.rows), lifePaid = sum(allPays.rows);
    // Every month that has anything in it, so the picker only offers real ones.
    const months = [...new Set(allCosts.rows.concat(allPays.rows).map(r => String(r.date).slice(0, 7)))].sort().reverse();

    return {
      month: b.key, spent, paid,
      net: Math.round((paid - spent) * 100) / 100, roi,
      byCategory: byCat,
      costs: costs.rows.map(costRow),
      payouts: pays.rows.map(r => ({ id: r.id, accountId: r.account_id, firm: firmOf(r), date: r.date, amount: parseFloat(r.amount), note: r.note || '' })),
      byFirm,
      lifetime: { spent: lifeSpent, paid: lifePaid, net: Math.round((lifePaid - lifeSpent) * 100) / 100,
        roi: lifeSpent > 0 ? Math.round((lifePaid - lifeSpent) / lifeSpent * 1000) / 10 : null },
      months,
      accounts: accts.map(a => ({ id: a.id, name: a.name, firm: a.firm || '' }))
    };
}

app.get('/api/prop/ledger', authMiddleware, async (req, res) => {
  try {
    res.json(await propLedger(req.user.id, req.query.month));
  } catch (err) { if (migrating(err, res)) return; console.error('Ledger error:', err); res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/prop/costs', authMiddleware, async (req, res) => {
  try {
    const c = req.body;
    const amt = parseFloat(c.amount);
    if (!isFinite(amt) || amt <= 0) return res.status(400).json({ error: 'Enter an amount greater than zero' });
    if (!/^\d{4}-\d{2}-\d{2}$/.test(String(c.date || ''))) return res.status(400).json({ error: 'Pick a date' });
    let firm = String(c.firm || '').slice(0, 80);
    if (c.accountId) {
      const own = (await pool.query('SELECT id, firm FROM accounts WHERE id = $1 AND user_id = $2', [c.accountId, req.user.id])).rows[0];
      if (!own) return res.status(404).json({ error: 'Account not found' });
      if (!firm) firm = own.firm || '';
    } else if (!firm) return res.status(400).json({ error: 'Name the firm, or pick an account' });
    const cat = COST_CATEGORIES.includes(c.category) ? c.category : 'other';
    const r = await pool.query(
      'INSERT INTO prop_costs (user_id, account_id, firm, date, category, amount, note) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id',
      [req.user.id, c.accountId || null, firm, c.date, cat, amt, String(c.note || '').slice(0, 200)]);
    res.json({ success: true, id: r.rows[0].id });
  } catch (err) { if (migrating(err, res)) return; console.error('Cost save error:', err); res.status(500).json({ error: 'Server error' }); }
});

app.delete('/api/prop/costs/:id', authMiddleware, async (req, res) => {
  try {
    await pool.query('DELETE FROM prop_costs WHERE id = $1 AND user_id = $2', [req.params.id, req.user.id]);
    res.json({ success: true });
  } catch (err) { if (migrating(err, res)) return; res.status(500).json({ error: 'Server error' }); }
});

const DD_TYPES = ['static', 'eod', 'intraday'];
const ACCT_STATUS = ['active', 'passed', 'breached', 'closed'];

app.get('/api/payouts', authMiddleware, async (req, res) => {
  try {
    const rows = (await pool.query('SELECT * FROM payouts WHERE user_id = $1 ORDER BY date DESC, id DESC', [req.user.id])).rows;
    res.json(rows.map(r => ({ id: r.id, accountId: r.account_id, date: r.date, amount: parseFloat(r.amount), note: r.note || '', firm: r.firm || '' })));
  } catch (err) {
    if (migrating(err, res)) return; console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/payouts', authMiddleware, async (req, res) => {
  try {
    const p = req.body;
    const amt = parseFloat(p.amount);
    if (!isFinite(amt) || amt <= 0) return res.status(400).json({ error: 'Enter an amount greater than zero' });
    if (!p.date) return res.status(400).json({ error: 'Date required' });
    let firm = String(p.firm || '').slice(0, 80);
    if (p.accountId) {
      const own = (await pool.query('SELECT id, firm FROM accounts WHERE id = $1 AND user_id = $2', [p.accountId, req.user.id])).rows[0];
      if (!own) return res.status(404).json({ error: 'Account not found' });
      if (!firm) firm = own.firm || '';
    } else if (!firm) return res.status(400).json({ error: 'Name the firm, or pick an account' });
    const r = await pool.query(
      'INSERT INTO payouts (user_id, account_id, date, amount, note, firm) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id',
      [req.user.id, p.accountId || null, p.date, amt, p.note || '', firm]);
    res.json({ success: true, id: r.rows[0].id });
  } catch (err) {
    if (migrating(err, res)) return; console.error('Payout save error:', err); res.status(500).json({ error: 'Server error' }); }
});

app.delete('/api/payouts/:id', authMiddleware, async (req, res) => {
  try {
    await pool.query('DELETE FROM payouts WHERE id = $1 AND user_id = $2', [req.params.id, req.user.id]);
    res.json({ success: true });
  } catch (err) {
    if (migrating(err, res)) return; console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

app.get('/api/accounts', authMiddleware, async (req, res) => {
  try {
    res.json(await computeAccounts(req.user.id));
  } catch (err) {
    if (migrating(err, res)) return; console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/accounts', authMiddleware, async (req, res) => {
  try {
    const a = req.body;
    if (!a.name) return res.status(400).json({ error: 'Account name required' });
    const passEnc = a.tvPass ? encSecret(a.tvPass) : '';
    if (a.id) {
      const cur = (await pool.query('SELECT tv_pass_enc FROM accounts WHERE id = $1 AND user_id = $2', [a.id, req.user.id])).rows[0];
      if (!cur) return res.status(404).json({ error: 'Account not found' });
      await pool.query(
        `UPDATE accounts SET name=$1, firm=$2, env=$3, broker_ids=$4, tv_user=$5, tv_pass_enc=$6,
         phase=$7, profit_target=$8, max_drawdown=$9, min_days=$10, consistency_pct=$11, payout_min=$12,
         account_size=$13, anchor_balance=$14, anchor_date=$15, dd_type=$16, dd_amount=$17,
         dd_lock=$18, hwm_override=$19, status=$20, retain_balance=$21
         WHERE id=$22 AND user_id=$23`,
        [a.name, a.firm||'', a.env==='live'?'live':'demo', a.brokerIds||'', a.tvUser||'',
         a.tvPass ? passEnc : cur.tv_pass_enc,
         a.phase||'eval', a.profitTarget||0, a.maxDrawdown||0, a.minDays||0, a.consistencyPct||0, a.payoutMin||0,
         a.accountSize||0, a.anchorBalance||0, a.anchorDate||'', DD_TYPES.includes(a.ddType)?a.ddType:'static',
         a.ddAmount||0, a.ddLock||0, a.hwmOverride||0, ACCT_STATUS.includes(a.status)?a.status:'active',
         a.retainBalance||0, a.id, req.user.id]);
      res.json({ success: true, id: a.id });
    } else {
      const r = await pool.query(
        `INSERT INTO accounts (user_id, name, firm, env, broker_ids, tv_user, tv_pass_enc, phase, profit_target, max_drawdown, min_days, consistency_pct, payout_min, account_size, anchor_balance, anchor_date, dd_type, dd_amount, dd_lock, hwm_override, status, retain_balance)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23) RETURNING id`,
        [req.user.id, a.name, a.firm||'', a.env==='live'?'live':'demo', a.brokerIds||'', a.tvUser||'', passEnc,
         a.phase||'eval', a.profitTarget||0, a.maxDrawdown||0, a.minDays||0, a.consistencyPct||0, a.payoutMin||0,
         a.accountSize||0, a.anchorBalance||0, a.anchorDate||'', DD_TYPES.includes(a.ddType)?a.ddType:'static',
         a.ddAmount||0, a.ddLock||0, a.hwmOverride||0, ACCT_STATUS.includes(a.status)?a.status:'active', a.retainBalance||0]);
      res.json({ success: true, id: r.rows[0].id });
    }
  } catch (err) {
    if (migrating(err, res)) return; console.error('Account save error:', err); res.status(500).json({ error: 'Server error' }); }
});

app.delete('/api/accounts/:id', authMiddleware, async (req, res) => {
  try {
    await pool.query('UPDATE trades SET account_id = NULL WHERE account_id = $1 AND user_id = $2', [req.params.id, req.user.id]);
    await pool.query('DELETE FROM payouts WHERE account_id = $1 AND user_id = $2', [req.params.id, req.user.id]);
    await pool.query('DELETE FROM accounts WHERE id = $1 AND user_id = $2', [req.params.id, req.user.id]);
    res.json({ success: true });
  } catch (err) { console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

// ---- Tradovate sync ----
const TV_TICK_VALUES = {ES:12.50,MES:1.25,NQ:5.00,MNQ:0.50,YM:5.00,MYM:0.50,RTY:5.00,M2K:0.50,CL:10.00,MCL:1.00,GC:10.00,MGC:1.00,SI:25.00,NG:10.00};
const TV_TICK_SIZES = {ES:0.25,MES:0.25,NQ:0.25,MNQ:0.25,YM:1.00,MYM:1.00,RTY:0.10,M2K:0.10,CL:0.01,MCL:0.01,GC:0.10,MGC:0.10,SI:0.005,NG:0.001};
const TV_RT_FEES = {ES:5.00,NQ:5.00,MES:1.90,MNQ:1.90,YM:5.00,MYM:1.90,RTY:5.00,M2K:1.90,CL:5.00,MCL:1.90,GC:5.00,MGC:1.90,SI:5.00,NG:5.00};
function tvProduct(contractName) {
  const m = String(contractName).match(/^([A-Z]+?)[FGHJKMNQUVXZ]\d+$/i);
  return m ? m[1].toUpperCase() : String(contractName).replace(/[0-9]+$/, '').toUpperCase();
}

async function tvFetch(base, path, token) {
  const r = await fetch(base + path, { headers: token ? { Authorization: 'Bearer ' + token } : {} });
  if (!r.ok) throw new Error(`Tradovate ${path} failed (${r.status})`);
  return r.json();
}

async function tvAuth(base, username, password) {
  if (!process.env.TRADOVATE_CID || !process.env.TRADOVATE_SEC) {
    throw new Error('Tradovate API keys are not configured on the server (TRADOVATE_CID / TRADOVATE_SEC).');
  }
  const r = await fetch(base + '/auth/accesstokenrequest', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name: username, password,
      appId: 'SOA Journal', appVersion: '1.0',
      cid: parseInt(process.env.TRADOVATE_CID), sec: process.env.TRADOVATE_SEC,
      deviceId: 'soa-' + crypto.createHash('md5').update(username).digest('hex').slice(0, 16)
    })
  });
  const data = await r.json().catch(() => ({}));
  if (data['p-ticket']) throw new Error('Tradovate is asking for a captcha — log into Tradovate once in a browser, then retry the sync.');
  if (!r.ok || !data.accessToken) throw new Error(data.errorText || 'Tradovate login failed — check the username and password.');
  return data.accessToken;
}

app.post('/api/accounts/:id/sync', authMiddleware, async (req, res) => {
  try {
    const acct = (await pool.query('SELECT * FROM accounts WHERE id = $1 AND user_id = $2', [req.params.id, req.user.id])).rows[0];
    if (!acct) return res.status(404).json({ error: 'Account not found' });
    if (!acct.tv_user || !acct.tv_pass_enc) return res.status(400).json({ error: 'Add Tradovate credentials to this account first.' });

    const base = acct.env === 'live' ? 'https://live.tradovateapi.com/v1' : 'https://demo.tradovateapi.com/v1';
    const token = await tvAuth(base, acct.tv_user, decSecret(acct.tv_pass_enc));

    const tvAccounts = await tvFetch(base, '/account/list', token);
    const wanted = (acct.broker_ids || '').split(',').map(x => x.trim()).filter(Boolean);
    const matched = tvAccounts.filter(a => !wanted.length || wanted.some(w => (a.name || '').includes(w)));
    if (!matched.length) return res.status(400).json({ error: 'No Tradovate accounts matched. Check the linked account IDs (' + tvAccounts.map(a => a.name).join(', ') + ')' });
    const acctIds = new Set(matched.map(a => a.id));

    const [orders, fills] = await Promise.all([
      tvFetch(base, '/order/list', token),
      tvFetch(base, '/fill/list', token)
    ]);
    const orderById = {};
    orders.forEach(o => { orderById[o.id] = o; });
    const relevant = fills.filter(f => { const o = orderById[f.orderId]; return o && acctIds.has(o.accountId); });

    const contractIds = [...new Set(relevant.map(f => f.contractId).filter(Boolean))];
    const contractName = {};
    for (let i = 0; i < contractIds.length; i += 20) {
      const chunk = contractIds.slice(i, i + 20);
      const items = await tvFetch(base, '/contract/items?ids=' + chunk.join(','), token);
      (Array.isArray(items) ? items : []).forEach(c => { contractName[c.id] = c.name; });
    }

    relevant.sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));
    const byProduct = {};
    relevant.forEach(f => {
      const product = tvProduct(contractName[f.contractId] || '');
      if (!byProduct[product]) byProduct[product] = [];
      byProduct[product].push(f);
    });

    const rts = [];
    Object.entries(byProduct).forEach(([product, pf]) => {
      let pos = 0, entries = [];
      pf.forEach(f => {
        const qty = f.qty || 1, price = f.price || 0;
        const isBuy = (f.action || '').toLowerCase() === 'buy';
        const signed = isBuy ? qty : -qty;
        const date = String(f.timestamp).slice(0, 10);
        if (pos === 0) { entries = [{ qty, price }]; pos = signed; }
        else if ((pos > 0 && !isBuy) || (pos < 0 && isBuy)) {
          const closeQty = Math.min(Math.abs(pos), qty);
          const ep = entries.reduce((s, e) => s + e.price * e.qty, 0) / entries.reduce((s, e) => s + e.qty, 0);
          const dir = pos > 0 ? 'Long' : 'Short';
          const tv = TV_TICK_VALUES[product] || 1, ts = TV_TICK_SIZES[product] || 0.01;
          const gross = (dir === 'Long' ? (price - ep) : (ep - price)) / ts * tv * closeQty;
          const fee = (TV_RT_FEES[product] || 2.0) * closeQty;
          rts.push({ date, product, direction: dir, entryPrice: ep.toFixed(2), exitPrice: price.toFixed(2),
            quantity: closeQty, grossPnl: Math.round(gross * 100) / 100, fees: Math.round(fee * 100) / 100,
            pnl: Math.round((gross - fee) * 100) / 100 });
          const rem = Math.abs(pos) - closeQty;
          if (rem <= 0) { pos = 0; entries = []; const left = qty - closeQty; if (left > 0) { entries = [{ qty: left, price }]; pos = isBuy ? left : -left; } }
          else pos = pos > 0 ? rem : -rem;
        } else { entries.push({ qty, price }); pos += signed; }
      });
    });

    const existing = new Set((await pool.query(
      'SELECT date, ticker, direction, entry_price, exit_price, quantity, pnl FROM trades WHERE user_id = $1', [req.user.id]
    )).rows.map(t => [String(t.date).slice(0,10), t.ticker, t.direction, t.entry_price, t.exit_price, t.quantity, Math.round(parseFloat(t.pnl))].join('|')));

    let imported = 0;
    for (const t of rts) {
      const sig = [t.date, t.product, t.direction, t.entryPrice, t.exitPrice, String(t.quantity), Math.round(t.pnl)].join('|');
      if (existing.has(sig)) continue;
      existing.add(sig);
      const id = Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
      await pool.query(
        `INSERT INTO trades (id, user_id, date, instrument, ticker, direction, entry_price, exit_price, quantity, stop_loss, pnl, fees, gross_pnl, strategy, emotion_rating, rules_followed, notes, screenshots, imported_from, account_id)
         VALUES ($1,$2,$3,'futures',$4,$5,$6,$7,$8,'',$9,$10,$11,'No Strategy Used',7,'{}','Synced from Tradovate','{}','tradovate',$12)`,
        [id, req.user.id, t.date, t.product, t.direction, t.entryPrice, t.exitPrice, String(t.quantity), t.pnl, t.fees, t.grossPnl, acct.id]);
      imported++;
    }
    await pool.query('UPDATE accounts SET last_sync = NOW() WHERE id = $1', [acct.id]);
    res.json({ success: true, imported, matched: rts.length, accounts: matched.map(a => a.name) });
  } catch (err) {
    console.error('Tradovate sync error:', err.message);
    res.status(502).json({ error: err.message || 'Sync failed' });
  }
});

// ═══════════════════════════════════
// DISCORD ROLL CALL
// ═══════════════════════════════════

function etTodayStr(){const p=etParts();return `${p.year}-${p.month}-${p.day}`}
function etParts() {
  const f = new Intl.DateTimeFormat('en-US', { timeZone: 'America/New_York', hourCycle: 'h23',
    weekday: 'short', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
  const parts = {};
  f.formatToParts(new Date()).forEach(x => { parts[x.type] = x.value; });
  if (parts.hour === '24') parts.hour = '00'; // ICU h24 quirk: midnight as "24"
  return parts;
}

async function postRollCall() {
  const hook = process.env.DISCORD_ROLLCALL_WEBHOOK;
  if (!hook) return { error: 'DISCORD_ROLLCALL_WEBHOOK is not set in the environment' };
  const p = etParts();
  const dateKey = `${p.year}-${p.month}-${p.day}`;
  const users = (await pool.query('SELECT id, username, first_name FROM users ORDER BY is_mentor DESC, id')).rows;
  if (!users.length) return { error: 'No users yet' };
  const done = (await pool.query(
    `SELECT user_id FROM daily_journals WHERE date = $1 AND ${JOURNALED_DJ}
     UNION
     SELECT user_id FROM trades WHERE date = $1 AND ${JOURNALED_TRADE}`, [dateKey]
  )).rows.map(r => r.user_id);
  const journaled = users.filter(u => done.includes(u.id));
  const nm = u => u.first_name || u.username;
  let names = journaled.slice(0, 30).map(u => '✅ ' + nm(u)).join(' · ');
  if (journaled.length > 30) names += ` · +${journaled.length - 30} more`;
  const desc = (journaled.length
    ? names + `\n\n**${journaled.length} of ${users.length}** traders debriefed today.`
    : `**0 of ${users.length}** journals in — the room went quiet today.`)
    + '\n\nNot on the list? Go to https://app.simplyoptionsacademy.com to get your journal done.';
  const embed = {
    title: `📋 Today's Journals — ${p.weekday} ${p.month}/${p.day}`,
    description: desc,
    color: journaled.length >= users.length / 2 ? 0x6fb083 : 0xc0a55f,
    footer: { text: 'SOA Trading Journal · debrief with Delta in 2 minutes' }
  };
  const r = await fetch(hook, { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'SOA Journal', embeds: [embed] }) });
  if (!r.ok) return { error: 'Discord returned ' + r.status };
  return { success: true, journaled: journaled.length, of: users.length };
}

function startRollCall() {
  setInterval(async () => {
    try {
      const p = etParts();
      if (p.weekday === 'Sat' || p.weekday === 'Sun') return;
      const mins = parseInt(p.hour, 10) * 60 + parseInt(p.minute, 10);
      if (mins < 17 * 60 + 30) return; // fire on any tick from 5:30pm ET onward
      const dateKey = `${p.year}-${p.month}-${p.day}`;
      const last = (await pool.query("SELECT value FROM app_state WHERE key = 'rollcall_last'")).rows[0];
      if (last && last.value === dateKey) return;
      const out = await postRollCall();
      if (out.error) { console.error('Roll call:', out.error); return; }
      await pool.query("INSERT INTO app_state (key, value) VALUES ('rollcall_last', $1) ON CONFLICT (key) DO UPDATE SET value = $1", [dateKey]);
      console.log('Roll call posted:', out.journaled + '/' + out.of);
    } catch (e) { console.error('Roll call error:', e.message); }
  }, 60000);
}

// ═══════════════════════════════════
// ONE-TIME ANNOUNCEMENTS (patch notes)
// ═══════════════════════════════════
// Each entry posts once, through the roll call webhook, the first time the
// server boots with it. The id is claimed in app_state before posting so a
// restart or a second instance can never post it twice.
const ANNOUNCEMENTS = [
  {
    id: 'delta-gp-stack-2026-12',
    embed: {
      title: '🧠 Patch Notes — Delta now knows the GP Stack',
      description:
        'Delta was trained on every OTS session from September through December. It now reviews your trades the way Sean does:\n\n' +
        '• **Grades your setup** by counting the confluences inside your stop (5+ = A+, 4 = A, 3 = B, 2 = C)\n' +
        '• **Catches the big mistakes**: a missed order block, a stop short of your last confluence, premium entries off a one-candle retest, trading straight into a GP / VWAP / level, re-taking a stack that already played out\n' +
        '• **Checks the full picture**: 1h trend and CHoCH, the trickle into discount, the canyon to your target, sizing at drawdown ÷ 10, and timing (first 5, Fridays, news)\n' +
        '• **Grades the decision, not the result**: an A+ loss is still a good trade\n\n' +
        'Log your trades at https://app.simplyoptionsacademy.com and ask Delta to review them. 📈',
      color: 0x6fb083,
      footer: { text: 'SOA Trading Journal · Delta' }
    }
  }
];

async function postAnnouncements() {
  const hook = process.env.DISCORD_ROLLCALL_WEBHOOK;
  if (!hook) return;
  for (const a of ANNOUNCEMENTS) {
    try {
      const claimed = await pool.query(
        "INSERT INTO app_state (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING RETURNING key",
        ['announce:' + a.id, new Date().toISOString()]);
      if (!claimed.rowCount) continue; // already posted
      const r = await fetch(hook, { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'Delta', embeds: [a.embed] }) });
      if (!r.ok) {
        console.error('Announcement ' + a.id + ': Discord returned ' + r.status);
        await pool.query('DELETE FROM app_state WHERE key = $1', ['announce:' + a.id]); // retry next boot
      } else console.log('Announcement posted:', a.id);
    } catch (e) { console.error('Announcement error:', e.message); }
  }
}

// ═══════════════════════════════════
// 1:1 CHANNEL CHECK-INS
// ═══════════════════════════════════
// Each student's 1:1 Discord channel can be linked to their journal by saving a
// webhook made inside that channel. Every weekday evening the journal looks at
// the day and, if the student broke a limit in their risk plan or traded without
// journaling, posts questions into that channel for them to answer there. The
// mentor follows up in the same thread. At most one message per student a day.

const DISCORD_HOOK_RE = /^https:\/\/(?:(?:ptb|canary)\.)?discord(?:app)?\.com\/api\/webhooks\/\d{5,30}\/[\w-]{20,120}$/;
const APP_URL = 'https://app.simplyoptionsacademy.com';
const NUDGE_QUIET_DAYS = 3;   // weekdays with no trades and no journal before a check-in
const NUDGE_QUIET_EVERY = 7;  // days between repeat quiet check-ins

async function postToHook(url, payload) {
  const r = await fetch(url + (url.includes('?') ? '&' : '?') + 'wait=true', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'Delta', allowed_mentions: { parse: [] }, ...payload })
  });
  if (!r.ok) {
    let detail = ''; try { detail = (await r.json()).message || ''; } catch (e) {}
    return { ok: false, status: r.status, detail };
  }
  return { ok: true };
}

function weekdaysBetween(fromIso, toIso) {
  let n = 0; let d = fromIso;
  while (d < toIso) { d = addDays(d, 1); const w = new Date(d + 'T12:00:00Z').getUTCDay(); if (w !== 0 && w !== 6) n++; }
  return n;
}
function addDays(iso, k) { const d = new Date(iso + 'T12:00:00Z'); d.setUTCDate(d.getUTCDate() + k); return d.toISOString().slice(0, 10); }

// Everything the check-ins need about one student, loaded once.
async function nudgeData(user) {
  const [tr, plan, dj, lastQuiet, mem] = await Promise.all([
    pool.query(`SELECT date, ticker, direction, pnl, strategy, emotion_rating, rules_followed, notes, entry_price, exit_price,
                       COALESCE(NULLIF(broker_account, ''), account_id::text, '') AS acct, manual_day, trade_count,
                       COALESCE(entry_time, '') AS et, COALESCE(exit_time, '') AS xt, ${JOURNALED_TRADE} AS journaled
                  FROM trades WHERE user_id = $1 ORDER BY created_at ASC, id ASC`, [user.id]),
    pool.query('SELECT max_loss_per_trade, max_loss_per_day, max_trades_per_day, personal_rules FROM risk_plans WHERE user_id = $1', [user.id]),
    pool.query(`SELECT date, lessons, observations, gameplan FROM daily_journals WHERE user_id = $1 AND ${JOURNALED_DJ}`, [user.id]),
    pool.query(`SELECT MAX(date) AS d FROM discord_nudges WHERE user_id = $1 AND kinds LIKE '%quiet%' AND ok`, [user.id]),
    pool.query(`SELECT kind, content FROM coach_memory WHERE user_id = $1 AND status = 'active' AND kind IN ('commitment','flag','playbook') ORDER BY id DESC LIMIT 12`, [user.id])
  ]);
  const rows = tr.rows.map(r => ({
    date: normDateStr(r.date), ticker: r.ticker, direction: r.direction, pnl: parseFloat(r.pnl) || 0, strategy: r.strategy,
    emotion: r.emotion_rating, rules_followed: (r.rules_followed || []).length, notes: r.notes || '',
    entry: r.entry_price, exit: r.exit_price, acct: r.acct || '', manual: r.manual_day, count: r.trade_count, journaled: r.journaled,
    et: r.et, xt: r.xt }));
  const p = plan.rows[0] || {};
  const journals = {};
  dj.rows.forEach(j => { journals[normDateStr(j.date)] = j; });
  return { rows, journals, mem: mem.rows,
    lim: { trade: parseFloat(p.max_loss_per_trade) || 0, day: parseFloat(p.max_loss_per_day) || 0, n: parseInt(p.max_trades_per_day) || 0,
           rules: p.personal_rules || '' },
    lastQuiet: lastQuiet.rows[0] && lastQuiet.rows[0].d };
}

// One day judged against the student's own risk plan. Loss limits are per
// account (each prop account has its own); trade counts are per decision, so a
// copy-traded entry counts once.
function dayFindings(data, day) {
  const rows = sortTradesChrono(data.rows.filter(r => r.date === day));
  const lim = data.lim;
  const out = { day, traded: rows.length > 0, journaled: !!data.journals[day] || rows.some(r => r.journaled), breaks: [], decisions: [] };
  if (!rows.length) return out;
  // A manual day entry stands for trade_count trades with no executions.
  const dec = groupCopyTrades(rows.filter(r => !r.manual));
  out.decisions = dec;
  out.n = dec.length + rows.filter(r => r.manual).reduce((a, r) => a + (r.count || 1), 0);
  out.pnl = +dec.reduce((a, d) => a + d.pnl, 0).toFixed(2) + rows.filter(r => r.manual).reduce((a, r) => a + r.pnl, 0);
  if (lim.n > 0 && out.n > lim.n) out.breaks.push({ kind: 'trades', text: `You took **${out.n} trades** today. Your plan says **${lim.n} max**.` });
  if (lim.day > 0) {
    const byAcct = {};
    rows.forEach(r => { const k = r.acct || 'all'; byAcct[k] = (byAcct[k] || 0) + r.pnl; });
    const worst = Object.entries(byAcct).sort((a, b) => a[1] - b[1])[0];
    if (worst && worst[1] < -lim.day * 1.02) out.breaks.push({ kind: 'day_loss', text: `You lost **$${Math.abs(worst[1]).toFixed(2)}** on ${worst[0] === 'all' ? 'the day' : 'account ' + worst[0]}. Your daily max loss is **$${lim.day.toFixed(2)}**.` });
  }
  if (lim.trade > 0) {
    const big = rows.filter(r => !r.manual).sort((a, b) => a.pnl - b.pnl)[0];
    if (big && big.pnl < -lim.trade * 1.02) out.breaks.push({ kind: 'trade_loss', text: `One ${esc2(big.ticker)} trade lost **$${Math.abs(big.pnl).toFixed(2)}**. Your max loss per trade is **$${lim.trade.toFixed(2)}**.` });
  }
  return out;
}

async function nudgeFindings(user, today, data) {
  data = data || await nudgeData(user);
  const out = dayFindings(data, today);
  if (!out.traded) {
    const last = [...data.rows.map(r => r.date), ...Object.keys(data.journals)].filter(d => d && d <= today).sort().pop() || '';
    const since = [last, user.discord_linked_at ? new Date(user.discord_linked_at).toISOString().slice(0, 10) : ''].filter(Boolean).sort().pop();
    const lq = data.lastQuiet;
    if (since && weekdaysBetween(since, today) >= NUDGE_QUIET_DAYS && (!lq || lq <= addDays(today, -NUDGE_QUIET_EVERY))) out.quiet = since;
  }
  return out;
}
function esc2(s) { return String(s || '').replace(/[*_`~|>]/g, ''); }

// ── Delta writes the questions ──────────────────────────────────────────────
// The numbers in a check-in are always computed here and rendered by code.
// Delta only writes the part a template can't: what it noticed in this
// student's own trades and notes, and two or three questions about it.
const DELTA_CHECKIN_SYSTEM = `You are Delta, the trading coach and accountability partner inside Simply Options Academy (SOA). You are writing a short message that will be posted in a student's private 1:1 Discord channel. Their mentor, Sean, reads the channel and follows up on their answers.

Write ONLY:
1. One or two sentences on what you noticed in their day or week, grounded in the facts given: a specific trade, a note they wrote, a pattern, a commitment they made to you. Name it concretely.
2. Two or three numbered questions they can answer in a few sentences. Make them specific to what happened, never generic ("how did you feel?" alone is too generic). At least one should ask what they will do differently next time.

Rules: never state a number, P&L or limit that is not in the facts given, and do not repeat the stats block (it is shown above your text). Never give trade signals or market predictions. Direct, warm, mentor voice; talk to them as "you". Plain Discord text, **bold** sparingly, no headers, no emoji, no sign-off. Under 120 words.`;

function factsForDelta(user, f, data) {
  const L = [];
  L.push(`Student: ${user.first_name || user.username}`);
  const lim = data.lim;
  L.push(`Risk plan: max trades/day ${lim.n || 'not set'}, max loss/day ${lim.day ? '$' + lim.day : 'not set'}, max loss/trade ${lim.trade ? '$' + lim.trade : 'not set'}`);
  if (lim.rules) L.push('Their personal rules: ' + String(lim.rules).slice(0, 600));
  if (data.mem.length) L.push('What you already know about them:\n' + data.mem.map(m => `- [${m.kind}] ${m.content}`).join('\n'));
  return L.join('\n');
}
function decisionLines(decs) {
  return decs.slice(-12).map(d => `- ${d.date}${d.et ? ' ' + hhmm(d.et) + (d.xt ? '→' + hhmm(d.xt) : '') : ''} ${d.ticker} ${d.direction} ${usd(d.pnl)}` +
    (d.copies.length > 1 ? ` (copied on ${d.copies.length} accounts)` : '') + (d.strategy && d.strategy !== 'No Strategy Used' ? ` [${d.strategy}]` : '') +
    (d.notes ? ` — note: "${String(d.notes).slice(0, 300).replace(/\s+/g, ' ')}"` : '')).join('\n');
}

function usd(v) { return (v < 0 ? '-' : '+') + '$' + Math.abs(v).toFixed(2); }
async function deltaWrite(facts) {
  if (!anthropic) return null;
  try {
    const sys = [{ type: 'text', text: DELTA_CHECKIN_SYSTEM }];
    const pb = await getPlaybook();
    if (pb) sys.push({ type: 'text', text: '=== SOA PLAYBOOK (the system they are learning; use its terms) ===\n' + pb.text.slice(0, 30000) });
    sys[sys.length - 1].cache_control = { type: 'ephemeral' };
    const r = await anthropic.messages.create({ model: COACH_MODEL, max_tokens: 400, system: sys, messages: [{ role: 'user', content: facts }] });
    const t = (r.content || []).filter(c => c.type === 'text').map(c => c.text).join('').trim();
    return t && t.length < 1200 ? t.replace(/@(everyone|here)/g, '$1') : null;
  } catch (e) { console.error('Delta check-in write failed:', e.message); return null; }
}

const TEMPLATE_RULE_QS = `1. What was going on right before you went past the limit?\n2. What were you feeling in that moment?\n3. What's the one thing you'll do tomorrow so it doesn't happen again?`;
const TEMPLATE_JOURNAL_QS = `1. What was your best decision today?\n2. What was your worst one?\n3. Did you follow your plan? If not, where did it slip?`;
const SIGN_OFF = `\n\n_Answer right here. Sean will follow up._`;

async function dailyMessage(user, f, data) {
  const nm = esc2(user.first_name || user.username);
  const kinds = [], head = [];
  if (f.breaks.length) {
    kinds.push('rules');
    head.push(`**Rule check: ${f.breaks.length === 1 ? 'one limit' : f.breaks.length + ' limits'} broken today**\n` + f.breaks.map(b => '• ' + b.text).join('\n'));
  }
  if (f.traded && !f.journaled) {
    kinds.push('journal');
    head.push(`**You traded today but haven't journaled.** Get your debrief in tonight: ${APP_URL}`);
  }
  if (f.quiet) {
    kinds.push('quiet');
    return { kinds, content: `Hey ${nm} 👋\n\n**Haven't seen you in the journal since ${f.quiet}.**\nWhat's going on: taking a planned break, or is something getting in the way? Reply here and let's talk it through.` + SIGN_OFF };
  }
  if (!kinds.length) return null;
  const facts = factsForDelta(user, f, data) +
    `\n\nToday (${f.day}): ${f.n} trade${f.n !== 1 ? 's' : ''}, net ${usd(f.pnl)}.` +
    (f.breaks.length ? '\nLimits broken today:\n' + f.breaks.map(b => '- ' + b.text.replace(/\*\*/g, '')).join('\n') : '\nNo limits broken today.') +
    (f.journaled ? '' : '\nThey have not journaled today.') +
    '\nToday\'s trades:\n' + (decisionLines(f.decisions) || '- (manual entry, no executions)') +
    `\n\nWrite the check-in: ${f.breaks.length ? 'focus on the rule break' : 'they traded but skipped their journal, so ask the questions their debrief would answer'}.`;
  const body = await deltaWrite(facts) || (f.breaks.length ? 'Answer these here:\n' + TEMPLATE_RULE_QS : 'Answer these here:\n' + TEMPLATE_JOURNAL_QS);
  return { kinds, content: `Hey ${nm} 👋\n\n` + head.join('\n\n') + '\n\n' + body + SIGN_OFF };
}

// Friday afternoon: the week in numbers (computed here), then Delta's read on it.
function weekDays(friday) { return [-4, -3, -2, -1, 0].map(k => addDays(friday, k)); }
async function weeklyMessage(user, friday, data) {
  const nm = esc2(user.first_name || user.username);
  const days = weekDays(friday).map(d => dayFindings(data, d));
  const traded = days.filter(d => d.traded);
  if (!traded.length) {
    return { kinds: ['weekly'], content: `Hey ${nm} 👋 here's your week.\n\n**No trades in the journal this week.** Was that a planned week off, or did trades not get imported? Either way, tell me how the week went and what you're focused on next week.` + SIGN_OFF };
  }
  const decs = traded.flatMap(d => d.decisions);
  const n = traded.reduce((a, d) => a + d.n, 0);
  const net = traded.reduce((a, d) => a + d.pnl, 0);
  const wins = decs.filter(d => d.pnl > 0), losses = decs.filter(d => d.pnl < 0);
  const gw = wins.reduce((a, d) => a + d.pnl, 0), gl = -losses.reduce((a, d) => a + d.pnl, 0);
  const pf = gl > 0 ? (gw / gl).toFixed(2) : (gw > 0 ? '∞' : '0');
  const wr = decs.length ? (wins.length / decs.length * 100).toFixed(0) : '0';
  const journaled = traded.filter(d => d.journaled).length;
  const breakDays = days.filter(d => d.breaks.length);
  const best = traded.slice().sort((a, b) => b.pnl - a.pnl)[0], worst = traded.slice().sort((a, b) => a.pnl - b.pnl)[0];
  const dow = d => ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'][new Date(d + 'T12:00:00Z').getUTCDay()];
  const money = v => (v < 0 ? '-' : '+') + '$' + Math.abs(v).toFixed(2);
  const stats = [
    `**Net P&L:** ${money(net)} across ${n} trade${n !== 1 ? 's' : ''} on ${traded.length} day${traded.length !== 1 ? 's' : ''}`,
    `**Win rate:** ${wr}% · **Profit factor:** ${pf}`,
    `**Best day:** ${dow(best.day)} ${money(best.pnl)}` + (traded.length > 1 ? ` · **Worst day:** ${dow(worst.day)} ${money(worst.pnl)}` : ''),
    `**Journaled:** ${journaled} of ${traded.length} trading day${traded.length !== 1 ? 's' : ''}`,
    `**Rule breaks:** ${breakDays.length ? breakDays.map(d => dow(d.day) + ' (' + d.breaks.map(b => ({ trades: 'too many trades', day_loss: 'daily loss', trade_loss: 'trade loss' })[b.kind]).join(', ') + ')').join(', ') : 'none 👏'}`
  ].map(l => '• ' + l).join('\n');
  const facts = factsForDelta(user, null, data) + `\n\nWeek of ${weekDays(friday)[0]} to ${friday}:\n` + stats.replace(/\*\*/g, '') +
    '\nTrades this week:\n' + decisionLines(decs) +
    `\n\nWrite their Friday weekly review: what stood out this week (good and bad), then two questions to reflect on before next week. If they had no rule breaks, acknowledge it.`;
  const body = await deltaWrite(facts) || `Reflect on these here:\n1. What's the one thing you did best this week?\n2. What's the one thing you'll change next week, and how will you know you did it?`;
  return { kinds: ['weekly'], content: `Hey ${nm} 👋 here's your week.\n\n` + stats + '\n\n' + body + SIGN_OFF };
}

async function runNudge(user, today, { send = true, weekly = false } = {}) {
  const data = await nudgeData(user);
  const m = weekly ? await weeklyMessage(user, today, data) : await dailyMessage(user, await nudgeFindings(user, today, data), data);
  if (!m) return { sent: false, reason: 'nothing to flag' };
  if (!send) return { sent: false, preview: m.content, kinds: m.kinds };
  const r = await postToHook(user.discord_webhook, { content: m.content.slice(0, 1990) });
  await pool.query(
    `INSERT INTO discord_nudges (user_id, date, kinds, message, ok) VALUES ($1,$2,$3,$4,$5)
     ON CONFLICT (user_id, date) DO UPDATE SET kinds = EXCLUDED.kinds, message = EXCLUDED.message, ok = EXCLUDED.ok, created_at = NOW()`,
    [user.id, today, m.kinds.join(','), m.content, r.ok]);
  if (!r.ok) console.error('Check-in to', user.username, 'failed:', r.status, r.detail);
  return { sent: r.ok, kinds: m.kinds, error: r.ok ? null : 'Discord returned ' + r.status + (r.detail ? ' (' + r.detail + ')' : '') };
}

async function runAllNudges({ weekly = false } = {}) {
  const today = etTodayStr();
  const users = (await pool.query(
    `SELECT u.id, u.username, u.first_name, u.discord_webhook, u.discord_linked_at FROM users u
      WHERE u.discord_webhook <> '' AND NOT EXISTS (SELECT 1 FROM discord_nudges n WHERE n.user_id = u.id AND n.date = $1)`, [today])).rows;
  let sent = 0;
  for (const u of users) {
    try { const r = await runNudge(u, today, { weekly }); if (r.sent) sent++; }
    catch (e) { console.error('Check-in error for', u.username, e.message); }
  }
  return { checked: users.length, sent };
}

// Friday 4:30pm ET: the weekly review. Weekdays 6pm ET: the daily check-in,
// which skips anyone who already got their weekly review that day.
function startNudges() {
  const once = async (key, dateKey, fn) => {
    const last = (await pool.query('SELECT value FROM app_state WHERE key = $1', [key])).rows[0];
    if (last && last.value === dateKey) return;
    await pool.query('INSERT INTO app_state (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = $2', [key, dateKey]);
    await fn();
  };
  setInterval(async () => {
    try {
      const p = etParts();
      if (p.weekday === 'Sat' || p.weekday === 'Sun') return;
      const mins = parseInt(p.hour, 10) * 60 + parseInt(p.minute, 10);
      const dateKey = `${p.year}-${p.month}-${p.day}`;
      if (p.weekday === 'Fri' && mins >= 16 * 60 + 30) await once('weekly_last', dateKey, async () => {
        const out = await runAllNudges({ weekly: true });
        console.log('Weekly reviews:', out.sent + ' sent of ' + out.checked + ' linked');
      });
      if (mins >= 18 * 60) await once('nudges_last', dateKey, async () => {
        const out = await runAllNudges();
        console.log('1:1 check-ins:', out.sent + ' sent of ' + out.checked + ' linked');
      });
    } catch (e) { console.error('Check-in scheduler error:', e.message); }
  }, 60000);
}

app.post('/api/mentor/student/:id/discord', authMiddleware, mentorOnly, async (req, res) => {
  try {
    const url = String(req.body.url || '').trim().replace(/\?.*$/, '');
    if (!DISCORD_HOOK_RE.test(url)) return res.status(400).json({ error: 'That is not a Discord webhook URL. In the channel: Edit Channel → Integrations → Webhooks → New Webhook → Copy Webhook URL.' });
    const u = (await pool.query('SELECT id, username, first_name FROM users WHERE id = $1 AND is_mentor = FALSE', [req.params.id])).rows[0];
    if (!u) return res.status(404).json({ error: 'Student not found' });
    const nm = u.first_name || u.username;
    const r = await postToHook(url, { content:
      `Hey ${esc2(nm)} 👋 I'm Delta, your accountability partner inside SOA. This channel is now connected to your journal.\n\n` +
      `If you trade without journaling or go past a limit in your risk plan, I'll ask you a few questions here that evening, about what actually happened in your trades. ` +
      `Every Friday afternoon I'll post your week in review. Answer right here and Sean will follow up with you.\n\n` +
      `Journal: ${APP_URL}` });
    if (!r.ok) return res.status(400).json({ error: 'Discord would not accept a message on that webhook (' + r.status + (r.detail ? ': ' + r.detail : '') + '). Copy the URL again from the channel.' });
    await pool.query('UPDATE users SET discord_webhook = $1, discord_linked_at = NOW() WHERE id = $2', [url, u.id]);
    res.json({ success: true });
  } catch (err) { console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

app.delete('/api/mentor/student/:id/discord', authMiddleware, mentorOnly, async (req, res) => {
  try {
    await pool.query("UPDATE users SET discord_webhook = '', discord_linked_at = NULL WHERE id = $1", [req.params.id]);
    res.json({ success: true });
  } catch (err) { console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

// What tonight's check-in would say for this student, without sending it.
app.get('/api/mentor/student/:id/discord/preview', authMiddleware, mentorOnly, async (req, res) => {
  try {
    const u = (await pool.query('SELECT id, username, first_name, discord_webhook, discord_linked_at FROM users WHERE id = $1', [req.params.id])).rows[0];
    if (!u) return res.status(404).json({ error: 'Student not found' });
    let date = /^\d{4}-\d{2}-\d{2}$/.test(String(req.query.date || '')) ? req.query.date : etTodayStr();
    const weekly = req.query.kind === 'weekly';
    // The weekly preview covers Monday to Friday of the current week.
    if (weekly) { const w = new Date(date + 'T12:00:00Z').getUTCDay(); date = addDays(date, w === 6 ? -1 : w === 0 ? -2 : 5 - w); }
    const out = await runNudge(u, date, { send: false, weekly });
    const hist = (await pool.query('SELECT date, kinds, ok FROM discord_nudges WHERE user_id = $1 ORDER BY date DESC LIMIT 10', [u.id])).rows;
    res.json({ date, preview: out.preview || null, kinds: out.kinds || [], history: hist });
  } catch (err) { console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/mentor/rollcall', authMiddleware, mentorOnly, async (req, res) => {
  try {
    const out = await postRollCall();
    if (out.error) return res.status(400).json(out);
    res.json(out);
  } catch (err) { console.error('API error [' + req.method + ' ' + req.path + ']:', err.message); res.status(500).json({ error: 'Server error' }); }
});

// ═══════════════════════════════════
// SERVE FRONTEND
// ═══════════════════════════════════

app.get('/api/health', (req, res) => {
  // Public on purpose: a schema problem in production needs to be reportable
  // without a deploy log. Names of failed statements only, never any user data.
  res.json({ ok: true, db: dbReady, uptime: Math.round(process.uptime()),
    schemaFailures: initFailures.length,
    schema: initFailures.map(f => ({ statement: f.statement, code: f.code, error: f.error })),
    lastInitError: lastInitError || null, initAttempts,
    coach: { configured: !!anthropic, model: COACH_MODEL, lastError: lastCoachError } });
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'site', 'index.html'));
});

// ═══════════════════════════════════
// START SERVER
// ═══════════════════════════════════

let dbReady = false, lastInitError = '', initAttempts = 0;
async function start() {
  // Listen first so the healthcheck passes and deploy logs stay inspectable
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SOA Trading Journal API running on port ${PORT}`);
  });
  const tryInit = async (attempt) => {
    initAttempts = attempt;
    try {
      await initDB();
      dbReady = true;
      lastInitError = '';
      postAnnouncements();
      console.log('Database ready' + (initFailures.length ? ' (with ' + initFailures.length + ' failed statement(s) — see /api/health)' : ''));
    } catch (err) {
      lastInitError = err.message;
      console.error(`Database init failed (attempt ${attempt}):`, err.message);
      if (attempt < 20) setTimeout(() => tryInit(attempt + 1), 15000);
    }
  };
  tryInit(1);
  startRollCall();
  startNudges();
}

start();
