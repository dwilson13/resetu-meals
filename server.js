const express = require("express");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const path = require("path");
const { Pool } = require("pg");

const app = express();
app.use(express.json({ limit: "25mb" }));
app.use(express.static(path.join(__dirname, "public")));

const PORT = process.env.PORT || 3000;
const MODEL = process.env.MODEL || "claude-sonnet-5";
const ANTHROPIC_API_KEY = process.env.ANTHROPIC_API_KEY;
const COACH_PASSWORD = process.env.COACH_PASSWORD || "";

if (!process.env.DATABASE_URL) {
  console.error("DATABASE_URL is missing. Add a Postgres database in Railway before deploying.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL.includes("localhost") ? false : { rejectUnauthorized: false },
});

/* ---------------------------------------------------------------
   Database
--------------------------------------------------------------- */

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      name TEXT,
      age INTEGER,
      sex TEXT,
      height_in NUMERIC,
      weight_lb NUMERIC,
      activity TEXT,
      goal TEXT,
      target_kcal INTEGER,
      target_protein INTEGER,
      target_fiber INTEGER,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS meals (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      eaten_on DATE NOT NULL,
      slot TEXT,
      title TEXT,
      items JSONB,
      kcal INTEGER,
      protein_g INTEGER,
      carbs_g INTEGER,
      fat_g INTEGER,
      fiber_g INTEGER,
      sodium_mg INTEGER,
      structure JSONB,
      add_next TEXT,
      coach_note TEXT,
      confidence TEXT,
      thumb TEXT,
      user_note TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  await pool.query(`CREATE INDEX IF NOT EXISTS meals_user_date ON meals(user_id, eaten_on DESC);`);
  console.log("Database ready");
}

/* ---------------------------------------------------------------
   Targets

   Mifflin-St Jeor, then an activity multiplier, then a goal
   adjustment. Two floors are applied on purpose and cannot be
   overridden from the client:
     1. Never below resting metabolic rate.
     2. Never below 1500 (male) / 1200 (female) absolute.
   A fat-loss goal is capped at a 15% deficit for the same reason.
--------------------------------------------------------------- */

const ACTIVITY = {
  sedentary: 1.2,
  light: 1.375,
  moderate: 1.55,
  high: 1.725,
};

const GOAL_ADJUST = {
  maintain: 1.0,
  recomp: 1.0,
  strength: 1.1,
  performance: 1.15,
  fatloss: 0.85,
};

function computeTargets({ age, sex, height_in, weight_lb, activity, goal }) {
  const kg = Number(weight_lb) * 0.453592;
  const cm = Number(height_in) * 2.54;
  const a = Number(age);

  const bmr =
    sex === "female"
      ? 10 * kg + 6.25 * cm - 5 * a - 161
      : 10 * kg + 6.25 * cm - 5 * a + 5;

  const tdee = bmr * (ACTIVITY[activity] || 1.375);
  let target = tdee * (GOAL_ADJUST[goal] ?? 1.0);

  const absoluteFloor = sex === "female" ? 1200 : 1500;
  target = Math.max(target, bmr, absoluteFloor);

  // 0.8 g per lb bodyweight, a normal performance target
  const protein = Math.round(Number(weight_lb) * 0.8);
  const fiber = Math.round((target / 1000) * 14);

  return {
    target_kcal: Math.round(target / 10) * 10,
    target_protein: protein,
    target_fiber: fiber,
  };
}

/* ---------------------------------------------------------------
   Auth
--------------------------------------------------------------- */

async function auth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.replace(/^Bearer\s+/i, "").trim();
  if (!token) return res.status(401).json({ error: "Sign in to continue." });

  const { rows } = await pool.query(
    `SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = $1`,
    [token]
  );
  if (!rows.length) return res.status(401).json({ error: "Your session expired. Sign in again." });

  req.user = rows[0];
  next();
}

function coachAuth(req, res, next) {
  const supplied = req.headers["x-coach-password"] || "";
  if (!COACH_PASSWORD) return res.status(500).json({ error: "COACH_PASSWORD is not set on the server." });
  if (supplied !== COACH_PASSWORD) return res.status(401).json({ error: "Wrong password." });
  next();
}

async function newSession(userId) {
  const token = crypto.randomBytes(32).toString("hex");
  await pool.query(`INSERT INTO sessions (token, user_id) VALUES ($1, $2)`, [token, userId]);
  return token;
}

function publicUser(u) {
  return {
    id: u.id,
    email: u.email,
    name: u.name,
    age: u.age,
    sex: u.sex,
    height_in: u.height_in,
    weight_lb: u.weight_lb,
    activity: u.activity,
    goal: u.goal,
    target_kcal: u.target_kcal,
    target_protein: u.target_protein,
    target_fiber: u.target_fiber,
  };
}

/* ---------------------------------------------------------------
   Routes: accounts
--------------------------------------------------------------- */

app.post("/api/signup", async (req, res) => {
  try {
    const { email, password, name, age, sex, height_in, weight_lb, activity, goal } = req.body;

    if (!email || !password) return res.status(400).json({ error: "Email and password are required." });
    if (String(password).length < 8) return res.status(400).json({ error: "Use at least 8 characters." });

    const exists = await pool.query(`SELECT id FROM users WHERE email = $1`, [email.toLowerCase()]);
    if (exists.rows.length) return res.status(400).json({ error: "That email already has an account." });

    const targets = computeTargets({ age, sex, height_in, weight_lb, activity, goal });
    const hash = await bcrypt.hash(password, 10);

    const { rows } = await pool.query(
      `INSERT INTO users (email, password_hash, name, age, sex, height_in, weight_lb, activity, goal, target_kcal, target_protein, target_fiber)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING *`,
      [
        email.toLowerCase(), hash, name, age, sex, height_in, weight_lb, activity, goal,
        targets.target_kcal, targets.target_protein, targets.target_fiber,
      ]
    );

    const token = await newSession(rows[0].id);
    res.json({ token, user: publicUser(rows[0]) });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Could not create the account." });
  }
});

app.post("/api/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    const { rows } = await pool.query(`SELECT * FROM users WHERE email = $1`, [String(email || "").toLowerCase()]);
    if (!rows.length) return res.status(401).json({ error: "No account with that email." });

    const ok = await bcrypt.compare(String(password || ""), rows[0].password_hash);
    if (!ok) return res.status(401).json({ error: "Wrong password." });

    const token = await newSession(rows[0].id);
    res.json({ token, user: publicUser(rows[0]) });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Could not sign in." });
  }
});

app.get("/api/me", auth, (req, res) => res.json({ user: publicUser(req.user) }));

app.post("/api/profile", auth, async (req, res) => {
  try {
    const { name, age, sex, height_in, weight_lb, activity, goal } = req.body;
    const targets = computeTargets({ age, sex, height_in, weight_lb, activity, goal });
    const { rows } = await pool.query(
      `UPDATE users SET name=$1, age=$2, sex=$3, height_in=$4, weight_lb=$5, activity=$6, goal=$7,
       target_kcal=$8, target_protein=$9, target_fiber=$10 WHERE id=$11 RETURNING *`,
      [name, age, sex, height_in, weight_lb, activity, goal,
       targets.target_kcal, targets.target_protein, targets.target_fiber, req.user.id]
    );
    res.json({ user: publicUser(rows[0]) });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Could not save your profile." });
  }
});

/* ---------------------------------------------------------------
   Claude vision
--------------------------------------------------------------- */

const SYSTEM_PROMPT = `You are the nutrition estimator inside ResetU Meal Scan, used by coaching clients to log meals from a photo.

Estimate what is on the plate and return structured data. Be practical, not perfect. Portion estimation from a photo is inherently approximate, so use common serving sizes as your anchor and set the confidence field honestly.

Rules:
- Identify each distinct food item you can see, with a plain-language portion estimate.
- Estimate calories and macros per item, then total them.
- Judge plate structure: is there a protein source, a vegetable or fruit, a fiber source, a whole grain or starch.
- add_next is one short, concrete, additive sentence about what to include at the NEXT meal. Always additive. Never tell the user to compensate for, burn off, skip, or make up for what they just ate.
- coach_note is one neutral observation a coach would find useful. Describe the food, not the person. No praise, no judgment, no moralizing language about "good" or "bad" or "clean" or "cheat" foods.
- If the photo does not contain food, set not_food to true and leave the rest at zero.

Return ONLY valid JSON matching this shape, with no markdown fences and no preamble:

{
  "not_food": false,
  "title": "short name for this meal, 2-5 words",
  "slot": "breakfast" | "lunch" | "dinner" | "snack",
  "confidence": "high" | "medium" | "low",
  "items": [
    {"name": "grilled chicken breast", "portion": "about 6 oz", "kcal": 280, "protein_g": 52, "carbs_g": 0, "fat_g": 6, "fiber_g": 0}
  ],
  "totals": {"kcal": 0, "protein_g": 0, "carbs_g": 0, "fat_g": 0, "fiber_g": 0, "sodium_mg": 0},
  "structure": {"protein": true, "vegetable": false, "fiber": false, "whole_grain": false},
  "add_next": "",
  "coach_note": ""
}`;

async function callClaude(messages, maxTokens = 2000) {
  const r = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-api-key": ANTHROPIC_API_KEY,
      "anthropic-version": "2023-06-01",
    },
    body: JSON.stringify({ model: MODEL, max_tokens: maxTokens, system: SYSTEM_PROMPT, messages }),
  });

  if (!r.ok) {
    const body = await r.text();
    throw new Error(`Anthropic ${r.status}: ${body.slice(0, 400)}`);
  }

  const data = await r.json();
  return (data.content || []).filter((b) => b.type === "text").map((b) => b.text).join("");
}

function parseJson(text) {
  const cleaned = text.replace(/```json/gi, "").replace(/```/g, "").trim();
  try {
    return JSON.parse(cleaned);
  } catch {
    const start = cleaned.indexOf("{");
    const end = cleaned.lastIndexOf("}");
    if (start !== -1 && end > start) return JSON.parse(cleaned.slice(start, end + 1));
    throw new Error("Model did not return usable JSON");
  }
}

app.post("/api/analyze", auth, async (req, res) => {
  try {
    const { image, media_type, user_note, eaten_on } = req.body;
    if (!image) return res.status(400).json({ error: "No photo received." });
    if (!ANTHROPIC_API_KEY) return res.status(500).json({ error: "ANTHROPIC_API_KEY is not set on the server." });

    const content = [
      { type: "image", source: { type: "base64", media_type: media_type || "image/jpeg", data: image } },
      {
        type: "text",
        text: user_note
          ? `The client added this note about the meal: "${user_note}". Use it to sharpen your portion and ingredient estimates.`
          : "Estimate this meal.",
      },
    ];

    let parsed;
    try {
      parsed = parseJson(await callClaude([{ role: "user", content }]));
    } catch {
      // one retry, asking plainly for JSON only
      parsed = parseJson(
        await callClaude([
          { role: "user", content },
          { role: "assistant", content: "{" },
        ])
      );
    }

    if (parsed.not_food) {
      return res.status(400).json({ error: "That photo doesn't look like food. Try another shot." });
    }

    const t = parsed.totals || {};
    const day = eaten_on || new Date().toISOString().slice(0, 10);
    const thumb = image.length > 1500000 ? null : image;

    const { rows } = await pool.query(
      `INSERT INTO meals (user_id, eaten_on, slot, title, items, kcal, protein_g, carbs_g, fat_g, fiber_g, sodium_mg, structure, add_next, coach_note, confidence, thumb, user_note)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) RETURNING *`,
      [
        req.user.id, day, parsed.slot || "snack", parsed.title || "Meal",
        JSON.stringify(parsed.items || []),
        Math.round(t.kcal || 0), Math.round(t.protein_g || 0), Math.round(t.carbs_g || 0),
        Math.round(t.fat_g || 0), Math.round(t.fiber_g || 0), Math.round(t.sodium_mg || 0),
        JSON.stringify(parsed.structure || {}),
        parsed.add_next || "", parsed.coach_note || "", parsed.confidence || "medium",
        thumb, user_note || null,
      ]
    );

    res.json({ meal: rows[0] });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Could not read that meal. Try a clearer, closer photo." });
  }
});

/* ---------------------------------------------------------------
   Routes: meals
--------------------------------------------------------------- */

app.get("/api/day", auth, async (req, res) => {
  const day = req.query.date || new Date().toISOString().slice(0, 10);
  const { rows } = await pool.query(
    `SELECT * FROM meals WHERE user_id = $1 AND eaten_on = $2 ORDER BY created_at ASC`,
    [req.user.id, day]
  );
  res.json({ date: day, meals: rows });
});

app.get("/api/history", auth, async (req, res) => {
  const { rows } = await pool.query(
    `SELECT eaten_on,
            SUM(kcal)::int AS kcal,
            SUM(protein_g)::int AS protein_g,
            SUM(fiber_g)::int AS fiber_g,
            COUNT(*)::int AS meals
     FROM meals WHERE user_id = $1
     GROUP BY eaten_on ORDER BY eaten_on DESC LIMIT 30`,
    [req.user.id]
  );

  const streak = await pool.query(
    `SELECT COUNT(DISTINCT eaten_on)::int AS days FROM meals
     WHERE user_id = $1 AND eaten_on > CURRENT_DATE - INTERVAL '7 days'`,
    [req.user.id]
  );

  res.json({ days: rows, logged_last_7: streak.rows[0].days });
});

app.delete("/api/meals/:id", auth, async (req, res) => {
  await pool.query(`DELETE FROM meals WHERE id = $1 AND user_id = $2`, [req.params.id, req.user.id]);
  res.json({ ok: true });
});

/* ---------------------------------------------------------------
   Routes: coach
--------------------------------------------------------------- */

app.get("/api/coach/clients", coachAuth, async (req, res) => {
  const { rows } = await pool.query(`
    SELECT u.id, u.name, u.email, u.goal, u.target_kcal, u.target_protein, u.created_at,
           COUNT(m.id)::int AS total_meals,
           COUNT(DISTINCT m.eaten_on)::int AS days_logged,
           COUNT(DISTINCT m.eaten_on) FILTER (WHERE m.eaten_on > CURRENT_DATE - INTERVAL '7 days')::int AS days_last_7,
           MAX(m.eaten_on) AS last_log,
           COALESCE(ROUND(AVG(d.kcal)), 0)::int AS avg_kcal,
           COALESCE(ROUND(AVG(d.protein_g)), 0)::int AS avg_protein
    FROM users u
    LEFT JOIN meals m ON m.user_id = u.id
    LEFT JOIN (
      SELECT user_id, eaten_on, SUM(kcal) AS kcal, SUM(protein_g) AS protein_g
      FROM meals GROUP BY user_id, eaten_on
    ) d ON d.user_id = u.id
    GROUP BY u.id ORDER BY MAX(m.eaten_on) DESC NULLS LAST
  `);

  const totals = await pool.query(`
    SELECT COUNT(DISTINCT id)::int AS clients FROM users
  `);
  const mealCount = await pool.query(`SELECT COUNT(*)::int AS meals FROM meals`);
  const activeCount = await pool.query(`
    SELECT COUNT(DISTINCT user_id)::int AS active FROM meals WHERE eaten_on > CURRENT_DATE - INTERVAL '7 days'
  `);

  res.json({
    clients: rows,
    stats: {
      clients: totals.rows[0].clients,
      meals: mealCount.rows[0].meals,
      active_7: activeCount.rows[0].active,
    },
  });
});

app.get("/api/coach/client/:id", coachAuth, async (req, res) => {
  const user = await pool.query(`SELECT * FROM users WHERE id = $1`, [req.params.id]);
  if (!user.rows.length) return res.status(404).json({ error: "No such client." });

  const meals = await pool.query(
    `SELECT * FROM meals WHERE user_id = $1 ORDER BY eaten_on DESC, created_at DESC LIMIT 60`,
    [req.params.id]
  );

  const days = await pool.query(
    `SELECT eaten_on, SUM(kcal)::int AS kcal, SUM(protein_g)::int AS protein_g, SUM(fiber_g)::int AS fiber_g, COUNT(*)::int AS meals
     FROM meals WHERE user_id = $1 GROUP BY eaten_on ORDER BY eaten_on DESC LIMIT 21`,
    [req.params.id]
  );

  res.json({ client: publicUser(user.rows[0]), meals: meals.rows, days: days.rows });
});

/* ---------------------------------------------------------------
   Health
--------------------------------------------------------------- */

app.get("/api/health", async (req, res) => {
  let database = false;
  try {
    await pool.query("SELECT 1");
    database = true;
  } catch {}
  res.json({
    ok: true,
    database,
    api_key: Boolean(ANTHROPIC_API_KEY),
    coach_password: Boolean(COACH_PASSWORD),
    model: MODEL,
  });
});

initDb()
  .then(() => app.listen(PORT, () => console.log(`ResetU Meal Scan listening on ${PORT}`)))
  .catch((e) => {
    console.error("Startup failed:", e);
    process.exit(1);
  });
