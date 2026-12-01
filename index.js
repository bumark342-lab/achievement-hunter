const express = require('express');
const axios = require('axios');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { AsyncLocalStorage } = require('async_hooks');
const app = express();
const port = process.env.PORT || 3000;

// Пути к данным
// Данные каждого пользователя лежат в своей папке: <DATA_DIR>/users/<SteamID64>/ (кто именно, определяет сессия)
const dataRoot = process.env.DATA_DIR || (process.pkg ? path.join(path.dirname(process.execPath), 'data') : __dirname);
const als = new AsyncLocalStorage();
const madeDirs = new Set();
function userDir() {
  const st = als.getStore();
  const dir = path.join(dataRoot, 'users', st && st.steamId ? st.steamId : '_guest');
  if (!madeDirs.has(dir)) { fs.mkdirSync(dir, { recursive: true }); madeDirs.add(dir); }
  return dir;
}
const userFile = name => () => path.join(userDir(), name);
const dataFile = userFile('data.json');
const configFile = userFile('config.json');
const feedFile = userFile('feed.json');
const goalsFile = userFile('goals.json');
const friendFile = userFile('friend_data.json');
const heatmapFile = userFile('heatmap.json');
const customAchFile = userFile('custom_achievements.json');
const pearlsFile = userFile('pearls.json');
const challengesFile = userFile('challenges.json');
const progressionFile = userFile('progression.json');
// Если на сервере задан STEAM_API_KEY, пользователям не нужен свой ключ: достаточно войти через Steam
const HOSTED = !!process.env.STEAM_API_KEY;

app.use(express.urlencoded({ extended: true }));
app.use(express.json());

// ---- Оформление: эмодзи -> SVG-иконки, viewport, сброс кэша стилей ----
const EMOJI_ICONS = {"🏆": "trophy", "🔥": "flame", "⚔": "swords", "💎": "gem", "🎯": "target", "📜": "scroll", "📅": "calendar", "🎮": "gamepad", "🎁": "gift", "🔍": "search", "🌟": "star", "👑": "crown", "❓": "help", "⚙": "sliders", "🗓": "calendar-range", "♾": "infinity", "⭐": "star", "🔄": "refresh", "⚡": "zap", "🌱": "sprout", "🧭": "compass", "🏹": "crosshair", "🛡": "shield", "💠": "diamond", "🎖": "medal", "🟫": "sq-bronze", "⬜": "sq-silver", "🟨": "sq-gold", "🟪": "sq-purple", "⏳": "hourglass", "📝": "note", "👀": "eye", "💯": "badge", "🎲": "dice", "📈": "trending", "🎨": "palette", "🗄": "database"};
const EMOJI_RE = new RegExp('(' + Object.keys(EMOJI_ICONS).join('|') + ')\\uFE0F?', 'gu');
function iconize(html) {
  const parts = html.split(/(<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>|<[^>]*>)/i);
  let skip = false;
  for (let i = 0; i < parts.length; i++) {
    const t = parts[i];
    if (i % 2 === 1) { const m = /^<\s*(\/?)\s*(title|option|textarea)\b/i.exec(t); if (m) skip = !m[1]; continue; }
    if (t) parts[i] = t.replace(EMOJI_RE, (m, e) => skip ? '' : '<i class=ic-' + EMOJI_ICONS[e] + '></i>');
  }
  return parts.join('');
}
app.use((req, res, next) => {
  const send = res.send.bind(res);
  res.send = (body) => {
    if (typeof body === 'string' && /^\s*<!DOCTYPE html/i.test(body)) {
      let v = 1; try { v = Math.round(fs.statSync(path.join(__dirname, 'public', 'style.css')).mtimeMs); } catch (e) {}
      if (res.setHeader) res.setHeader('Cache-Control', 'no-store');
      body = iconize(body).replace('<meta charset="UTF-8">', '<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">').replace('href="/style.css"', 'href="/style.css?v=' + v + '"');
    }
    return send(body);
  };
  next();
});
app.use(express.static(path.join(__dirname, 'public')));

// ---- Сессии: подписанный cookie с SteamID ----
let _secret = null;
function sessionSecret() {
  if (_secret) return _secret;
  if (process.env.SESSION_SECRET) return (_secret = process.env.SESSION_SECRET);
  const f = path.join(dataRoot, 'session.secret');
  try { if (fs.existsSync(f)) return (_secret = fs.readFileSync(f, 'utf8').trim()); } catch (e) {}
  _secret = crypto.randomBytes(32).toString('hex');
  try { fs.mkdirSync(dataRoot, { recursive: true }); fs.writeFileSync(f, _secret, 'utf8'); } catch (e) {}
  return _secret;
}
const signId = id => crypto.createHmac('sha256', sessionSecret()).update(id).digest('hex');
function readSession(req) {
  const raw = String((req.headers && req.headers.cookie) || '').split(';').map(x => x.trim()).find(x => x.startsWith('sid='));
  if (!raw) return null;
  const [id, sig] = decodeURIComponent(raw.slice(4)).split('.');
  if (!/^\d{17}$/.test(id || '') || !sig) return null;
  const good = signId(id); if (sig.length !== good.length) return null;
  return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good)) ? id : null;
}
const SECURE_COOKIE = /^https:/i.test(process.env.PUBLIC_URL || '');
function setSession(res, steamId) { res.setHeader('Set-Cookie', 'sid=' + steamId + '.' + signId(steamId) + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=' + 60 * 60 * 24 * 180 + (SECURE_COOKIE ? '; Secure' : '')); }
function clearSession(res) { res.setHeader('Set-Cookie', 'sid=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0'); }
if (process.env.TRUST_PROXY && app.set) app.set('trust proxy', 1);
const baseUrl = req => (process.env.PUBLIC_URL || (req.protocol + '://' + req.get('host'))).replace(/\/+$/, '');

// Всё, кроме страницы входа и авторизации, требует сессию; код ниже выполняется в контексте пользователя
app.use((req, res, next) => {
  const steamId = readSession(req); req.steamId = steamId;
  if (!steamId && !/^\/($|auth\/|logout$|save-settings$)/.test(req.path)) return res.redirect('/');
  als.run({ steamId }, next);
});

// Данные, накопленные до появления входа (в корне папки данных), переносятся владельцу при первом входе (копией)
function migrateLegacy(steamId) {
  try {
    const legacy = path.join(dataRoot, 'config.json'); if (!fs.existsSync(legacy)) return;
    if (String(JSON.parse(fs.readFileSync(legacy, 'utf8')).steamId) !== String(steamId)) return;
    const dir = path.join(dataRoot, 'users', steamId); if (fs.existsSync(path.join(dir, 'config.json'))) return;
    fs.mkdirSync(dir, { recursive: true });
    ['config.json', 'data.json', 'feed.json', 'goals.json', 'friend_data.json', 'heatmap.json', 'custom_achievements.json', 'pearls.json', 'challenges.json', 'progression.json'].forEach(f => { const src = path.join(dataRoot, f); if (fs.existsSync(src)) fs.copyFileSync(src, path.join(dir, f)); });
  } catch (e) { console.error('[migrate]', e.message); }
}

// Вход через Steam (OpenID 2.0): Steam подтверждает, кто пользователь, пароль нам не передаётся
app.get('/auth/steam', (req, res) => {
  const base = baseUrl(req);
  const q = new URLSearchParams({ 'openid.ns': 'http://specs.openid.net/auth/2.0', 'openid.mode': 'checkid_setup', 'openid.return_to': base + '/auth/steam/return', 'openid.realm': base, 'openid.identity': 'http://specs.openid.net/auth/2.0/identifier_select', 'openid.claimed_id': 'http://specs.openid.net/auth/2.0/identifier_select' });
  res.redirect('https://steamcommunity.com/openid/login?' + q.toString());
});
app.get('/auth/steam/return', async (req, res) => {
  try {
    const p = req.query || {}; const base = baseUrl(req);
    const m = /^https:\/\/steamcommunity\.com\/openid\/id\/(\d{17})$/.exec(p['openid.claimed_id'] || '');
    if (!m || p['openid.mode'] !== 'id_res' || p['openid.return_to'] !== base + '/auth/steam/return') return res.redirect('/?err=1');
    const form = new URLSearchParams(); Object.keys(p).forEach(k => { if (k.startsWith('openid.')) form.append(k, String(p[k])); }); form.set('openid.mode', 'check_authentication');
    const r = await axios.post('https://steamcommunity.com/openid/login', form.toString(), { headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, timeout: 10000 });
    if (!/is_valid\s*:\s*true/.test(String(r.data))) return res.redirect('/?err=1');
    const steamId = m[1]; if (!HOSTED) migrateLegacy(steamId); setSession(res, steamId);
    const next = als.run({ steamId }, () => { const cfg = getConfig(); return !cfg.apiKey ? '/' : (fs.existsSync(dataFile()) ? '/dashboard' : '/api/sync'); });
    res.redirect(next);
  } catch (e) { console.error('[auth]', e.message); res.redirect('/?err=1'); }
});
app.get('/logout', (req, res) => { clearSession(res); res.redirect('/'); });

function getConfig() {
  const cfg = fs.existsSync(configFile()) ? JSON.parse(fs.readFileSync(configFile(), 'utf8')) : { steamId: '', apiKey: '', friendId: '', bonusXp: 0 };
  const st = als.getStore(); if (st && st.steamId) cfg.steamId = st.steamId; // SteamID берётся из сессии
  if (process.env.STEAM_API_KEY) cfg.apiKey = process.env.STEAM_API_KEY;
  return cfg;
}
function saveConfig(config) { const c = { ...config }; if (process.env.STEAM_API_KEY && c.apiKey === process.env.STEAM_API_KEY) delete c.apiKey; fs.writeFileSync(configFile(), JSON.stringify(c, null, 2), 'utf8'); }
function getCustomAchievements() {
  if (fs.existsSync(customAchFile())) return JSON.parse(fs.readFileSync(customAchFile(), 'utf8'));
  return {};
}

// ==========================================
// УТИЛИТЫ
// ==========================================
function getDifficulty(globalPercent, maxGamePercent = 100) {
  if (globalPercent === null) return 5;
  let num = Number(globalPercent), maxNum = Number(maxGamePercent);
  if (maxNum <= 0) maxNum = 100;
  let relativePercent = (num / maxNum) * 100;
  if (relativePercent > 100) relativePercent = 100;
  if (relativePercent >= 80) return 1; if (relativePercent >= 50) return 2; if (relativePercent >= 25) return 3;
  if (relativePercent >= 10) return 5; if (relativePercent >= 5) return 7; if (relativePercent >= 1) return 8;
  return 10;
}
function formatDate(unixTimestamp) {
  if (!unixTimestamp || unixTimestamp === 0) return 'Дата неизвестна';
  return new Date(unixTimestamp * 1000).toLocaleDateString('ru-RU', { day: 'numeric', month: 'short', year: 'numeric' });
}

// ==========================================
// RPG СИСТЕМА ПРОГРЕССИИ
// ==========================================
const RANKS = [
  { id: 1, name: 'Новичок', min: 1, max: 10, color: '#a0a0a0', icon: '🌱', desc: 'Только начинаешь свой путь.' },
  { id: 2, name: 'Искатель', min: 11, max: 20, color: '#2ecc71', icon: '🔍', desc: 'Ищешь легкие ачивки.' },
  { id: 3, name: 'Следопыт', min: 21, max: 30, color: '#3498db', icon: '🧭', desc: 'Идешь по следу платины.' },
  { id: 4, name: 'Охотник', min: 31, max: 40, color: '#9b59b6', icon: '🏹', desc: 'Уверенно добываешь трофеи.' },
  { id: 5, name: 'Ветеран', min: 41, max: 50, color: '#e67e22', icon: '🛡️', desc: 'Закален в сотнях битв.' },
  { id: 6, name: 'Эксперт', min: 51, max: 60, color: '#e74c3c', icon: '⚔️', desc: 'Знаешь толк в хардкоре.' },
  { id: 7, name: 'Мастер', min: 61, max: 70, color: '#f1c40f', icon: '🌟', desc: 'Повелитель ачивок.' },
  { id: 8, name: 'Элита', min: 71, max: 80, color: '#1abc9c', icon: '💠', desc: 'Входишь в избранный круг.' },
  { id: 9, name: 'Легенда', min: 81, max: 90, color: '#fd79a8', icon: '🔥', desc: 'О тебе слагают легенды.' },
  { id: 10, name: 'Миф', min: 91, max: 100, color: '#ffffff', icon: '👑', desc: 'Достиг абсолютного предела.' }
];

const LEVEL_REWARDS = {
   3: { type: 'badge', name: 'Первый шаг', icon: '🌱' },
   5: { type: 'badge', name: 'Значок новичка', icon: '🎖️' },
   8: { type: 'badge', name: 'Любопытный', icon: '🧭' },
  10: { type: 'frame', name: 'Бронзовая рамка', icon: '🟫', frame: 'bronze' },
  12: { type: 'badge', name: 'Меткий глаз', icon: '🏹' },
  15: { type: 'title', name: 'Титул: Любитель', icon: '📜' },
  18: { type: 'badge', name: 'Огонёк', icon: '🔥' },
  20: { type: 'title', name: 'Титул: Искатель', icon: '📜' },
  23: { type: 'badge', name: 'Коллекционер', icon: '🎮' },
  25: { type: 'frame', name: 'Изумрудная рамка', icon: '🟩', frame: 'emerald' },
  28: { type: 'badge', name: 'Молния', icon: '⚡' },
  30: { type: 'frame', name: 'Серебряная рамка', icon: '⬜', frame: 'silver' },
  35: { type: 'title', name: 'Титул: Следопыт', icon: '📜' },
  38: { type: 'badge', name: 'Стойкий', icon: '🛡️' },
  40: { type: 'badge', name: 'Эмблема охотника', icon: '💎' },
  42: { type: 'frame', name: 'Сапфировая рамка', icon: '🟦', frame: 'sapphire' },
  45: { type: 'title', name: 'Титул: Профи', icon: '📜' },
  48: { type: 'badge', name: 'Дуэлянт', icon: '⚔️' },
  50: { type: 'frame', name: 'Золотая рамка', icon: '🟨', frame: 'gold' },
  55: { type: 'badge', name: 'Чемпион', icon: '💯' },
  60: { type: 'title', name: 'Титул: Эксперт', icon: '📜' },
  65: { type: 'frame', name: 'Рубиновая рамка', icon: '🟥', frame: 'ruby' },
  68: { type: 'badge', name: 'Наблюдатель', icon: '👀' },
  70: { type: 'badge', name: 'Значок Мастера', icon: '🏆' },
  75: { type: 'title', name: 'Титул: Мастер охоты', icon: '📜' },
  78: { type: 'badge', name: 'Неутомимый', icon: '♾️' },
  80: { type: 'frame', name: 'Легендарная рамка', icon: '🟪', frame: 'purple' },
  85: { type: 'badge', name: 'Королевский', icon: '👑' },
  88: { type: 'frame', name: 'Платиновая рамка', icon: '⬜', frame: 'platinum' },
  90: { type: 'title', name: 'Титул: Легенда', icon: '📜' },
  93: { type: 'badge', name: 'Звезда коллекции', icon: '🌟' },
  95: { type: 'title', name: 'Титул: Платиновый', icon: '📜' },
  98: { type: 'badge', name: 'Бриллиант', icon: '💠' },
  100: { type: 'frame', name: 'Мифическая рамка', icon: '👑', frame: 'mythic' }
};

const FRAME_CLS = { '🟫': 'bronze', '⬜': 'silver', '🟨': 'gold', '🟪': 'purple', '👑': 'mythic' };
// Самая высокая из открытых рамок (она автоматически надевается на аватар)
function activeFrame(level) {
  const lv = Object.keys(LEVEL_REWARDS).map(Number).filter(l => LEVEL_REWARDS[l].type === 'frame' && l <= level).pop();
  return lv ? { level: lv, cls: LEVEL_REWARDS[lv].frame || FRAME_CLS[LEVEL_REWARDS[lv].icon] || 'bronze' } : null;
}
// Титул (самый высокий из открытых) и все полученные значки: показываются в профиле рядом с рамкой
function profileFlair(level) {
  const lv = Object.keys(LEVEL_REWARDS).map(Number).filter(l => l <= level);
  const of = t => lv.filter(l => LEVEL_REWARDS[l].type === t);
  const titleLevel = of('title').pop() || null;
  return {
    titleLevel,
    title: titleLevel ? LEVEL_REWARDS[titleLevel].name.replace(/^Титул:\s*/, '') : null,
    badges: of('badge').map(l => LEVEL_REWARDS[l])
  };
}
function flairTitleHtml(level) { const f = profileFlair(level); return f.title ? '<div class="profile-title">' + f.title + '</div>' : ''; }
function flairBadgesHtml(level) {
  const f = profileFlair(level); if (!f.badges.length) return '';
  const shown = f.badges.slice(-6), rest = f.badges.slice(0, -6); // показываем шесть последних, остальные - счётчиком
  return '<div class="badge-row">' + (rest.length ? '<span class="badge-chip badge-more" title="' + rest.map(b => b.name).join(', ') + '">+' + rest.length + '</span>' : '') + shown.map(b => '<span class="badge-chip" title="' + b.name + '">' + b.icon + '</span>').join('') + '</div>';
}
function avatarWithFrame(src, level, rankColor, imgClass) {
  const f = activeFrame(level);
  return '<div class="avatar-ring' + (f ? ' frame-' + f.cls : '') + '"' + (f ? '' : ' style="--rc: ' + rankColor + ';"') + '><img src="' + src + '" class="' + imgClass + '" alt=""></div>';
}

const RANK_CHALLENGES = {
  2: { desc: 'Получить 50 ачивок', type: 'ach', target: 50 },
  3: { desc: 'Закрыть 2 игры на 100%', type: 'plat', target: 2 },
  4: { desc: 'Найти 5 жемчужин', type: 'pearl', target: 5 },
  5: { desc: 'Получить 200 ачивок', type: 'ach', target: 200 },
  6: { desc: 'Закрыть 5 игр на 100%', type: 'plat', target: 5 },
  7: { desc: 'Найти 15 жемчужин', type: 'pearl', target: 15 },
  8: { desc: 'Получить 500 ачивок', type: 'ach', target: 500 },
  9: { desc: 'Закрыть 15 игр на 100%', type: 'plat', target: 15 },
  10: { desc: 'Найти 30 жемчужин', type: 'pearl', target: 30 }
};

const XP_TABLE = [];
for (let l = 1; l < 100; l++) { XP_TABLE[l] = 100 + 20 * (l - 1) + 2 * Math.pow(l - 1, 2); }

function getProgression() {
  if (fs.existsSync(progressionFile())) {
    let prog = JSON.parse(fs.readFileSync(progressionFile(), 'utf8'));
    if (!prog.claimed_challenges) prog.claimed_challenges = [];
    if (!prog.claimed_achievements) prog.claimed_achievements = [];
    if (!prog.unlocked_rewards) prog.unlocked_rewards = [];
    if (!prog.rank_challenge_progress) prog.rank_challenge_progress = 0;
    return prog;
  }
  let allGames = []; if (fs.existsSync(dataFile())) allGames = JSON.parse(fs.readFileSync(dataFile(), 'utf8'));
  let totalAch = 0, perfectGames = 0; allGames.forEach(g => { if (g.unlocked) totalAch += g.unlocked; if (g.percent === 100) perfectGames++; });
  let oldXp = (totalAch * 10) + (perfectGames * 500) + (getConfig().bonusXp || 0);
  
  let migrated = { user_id: 'local_user', lifetime_xp: oldXp, current_xp: 0, level: 1, rank_id: 1, prestige_level: 0, claimed_achievements: [], claimed_challenges: [], unlocked_rewards: [], history: [], rank_challenge_progress: 0 };
  let tempXp = oldXp;
  while (tempXp >= XP_TABLE[migrated.level] && migrated.level < 100) { tempXp -= XP_TABLE[migrated.level]; migrated.level++; }
  migrated.current_xp = tempXp;
  migrated.rank_id = RANKS.find(r => migrated.level >= r.min && migrated.level <= r.max).id;
  
  fs.writeFileSync(progressionFile(), JSON.stringify(migrated, null, 2), 'utf8');
  return migrated;
}
function saveProgression(data) { fs.writeFileSync(progressionFile(), JSON.stringify(data, null, 2), 'utf8'); }

// Ранг повышается сам, когда выполнены оба условия следующего ранга: нужный уровень и его испытание.
// (Раньше rank_id выставлялся только при миграции и больше никогда не менялся, поэтому ранг «застревал».)
function rankChallengeValue(ch, st) { return ch.type === 'ach' ? st.totalAch : (ch.type === 'plat' ? st.totalPlat : st.totalPearls); }
function getProgressionSynced() {
  const prog = getProgression(); const st = getQuestStats(); let changed = false;
  if (!RANKS.some(r => r.id === prog.rank_id)) { prog.rank_id = 1; changed = true; }
  for (;;) {
    const next = RANKS.find(r => r.id === prog.rank_id + 1); if (!next) break;
    const ch = RANK_CHALLENGES[next.id];
    if (prog.level >= next.min && (!ch || rankChallengeValue(ch, st) >= ch.target)) { prog.rank_id = next.id; changed = true; } else break;
  }
  if (changed) saveProgression(prog);
  return prog;
}

function addXp(amount, sourceType, sourceId, description) {
  let prog = getProgression();
  
  if (sourceType === 'achievement' && prog.claimed_achievements.includes(sourceId)) return false;
  if (sourceType === 'challenge' && prog.claimed_challenges.includes(sourceId)) return false;

  if (sourceType === 'achievement') prog.claimed_achievements.push(sourceId);
  if (sourceType === 'challenge') prog.claimed_challenges.push(sourceId);

  prog.lifetime_xp += amount; 
  prog.current_xp += amount;
  
  let leveledUp = false;
  while (prog.current_xp >= XP_TABLE[prog.level] && prog.level < 100) {
    prog.current_xp -= XP_TABLE[prog.level]; 
    prog.level++;
    leveledUp = true;
    
    // Выдача награды за уровень
    if (LEVEL_REWARDS[prog.level]) {
      const reward = LEVEL_REWARDS[prog.level];
      if (!prog.unlocked_rewards.find(r => r.level === prog.level)) {
        prog.unlocked_rewards.push({ level: prog.level, ...reward });
      }
    }
  }
  
  prog.history.push({ date: Date.now(), amount, desc: description });
  saveProgression(prog);
  return { success: true, leveledUp };
}

// ==========================================
// ЦЕЛИ: награда XP за закрытие игры на 100% к выбранной дате
// ==========================================
// Цель выполнена, если игра дошла до 100% не позже конца выбранного дня (время берётся по последней
// полученной ачивке, поэтому успех засчитывается, даже если приложение открыли позже). Иначе цель провалена.
function resolveGoals() {
  try {
    if (!fs.existsSync(goalsFile())) return;
    const goals = JSON.parse(fs.readFileSync(goalsFile(), 'utf8'));
    const games = fs.existsSync(dataFile()) ? JSON.parse(fs.readFileSync(dataFile(), 'utf8')) : [];
    const now = Date.now(); const toPay = [];
    goals.forEach(g => {
      if (g.status !== 'active') return;
      const game = games.find(x => String(x.appid) === String(g.appid));
      const deadline = new Date(g.targetDate + 'T23:59:59').getTime();
      if (game && game.percent === 100) {
        g.completedAt = game.platinumAt || now; g.notified = false;
        if (g.completedAt <= deadline) { g.status = 'completed'; toPay.push(g); } else g.status = 'failed';
      } else if (now > deadline) { g.status = 'failed'; g.notified = false; }
    });
    if (goals.some(g => g.notified === false && g.status !== 'active')) {
      fs.writeFileSync(goalsFile(), JSON.stringify(goals, null, 2), 'utf8'); // сначала статус, потом XP: награда не выдастся дважды
      toPay.forEach(g => addXp(g.xpReward, 'goal', 'goal_' + g.appid + '_' + g.targetDate, 'Цель выполнена: ' + g.gameName));
    }
  } catch (e) { console.error('[goals]', e.message); }
}
// Итоги целей, о которых пользователь ещё не узнал (показываются один раз всплывающими уведомлениями)
function consumeGoalNotices() {
  const notes = [];
  try {
    if (!fs.existsSync(goalsFile())) return notes;
    const goals = JSON.parse(fs.readFileSync(goalsFile(), 'utf8')); let changed = false;
    goals.forEach(g => {
      if (g.status === 'active' || g.notified !== false) return;
      g.notified = true; changed = true;
      notes.push(g.status === 'completed' ? { type: 'success', text: 'Цель выполнена: ' + g.gameName + ' · +' + g.xpReward + ' XP' } : { type: 'error', text: 'Цель не выполнена: ' + g.gameName });
    });
    if (changed) fs.writeFileSync(goalsFile(), JSON.stringify(goals, null, 2), 'utf8');
  } catch (e) { console.error('[goals]', e.message); }
  return notes;
}

// ==========================================
// СИСТЕМА КВЕСТОВ
// ==========================================
function getQuestStats() {
  let totalAch = 0, totalPlat = 0, totalPearls = 0, totalGames = 0, totalMin = 0, goalsDone = 0;
  try { if (fs.existsSync(dataFile())) { const all = JSON.parse(fs.readFileSync(dataFile(), 'utf8')); totalGames = all.length; all.forEach(g => { if (g.unlocked) totalAch += g.unlocked; if (g.percent === 100) totalPlat++; totalMin += g.playtimeMin || 0; }); } } catch (e) {}
  try { if (fs.existsSync(pearlsFile())) totalPearls = JSON.parse(fs.readFileSync(pearlsFile(), 'utf8')).length; } catch (e) {}
  try { if (fs.existsSync(goalsFile())) goalsDone = JSON.parse(fs.readFileSync(goalsFile(), 'utf8')).filter(g => g.status === 'completed').length; } catch (e) {}
  return { totalAch, totalPlat, totalPearls, totalGames, totalHours: Math.floor(totalMin / 60), goalsDone };
}

// Каталоги вечных и уровневых заданий. Новое задание из каталога выдаётся автоматически,
// если его ещё нет и оно не было получено (id хранятся в claimed_challenges).
const ETERNAL_CATALOG = [
  // достижения
  { id: 'ea100', title: 'Сотня', desc: 'Получить 100 достижений', targetType: 'ach', target: 100, xp: 300, rarity: 'common' },
  { id: 'ea250', title: 'Собиратель', desc: 'Получить 250 достижений', targetType: 'ach', target: 250, xp: 600, rarity: 'common' },
  { id: 'ea500', title: 'Полтысячи', desc: 'Получить 500 достижений', targetType: 'ach', target: 500, xp: 2000, rarity: 'rare' },
  { id: 'e1', title: 'Бог войны', desc: 'Получить 1000 достижений', targetType: 'ach', target: 1000, xp: 5000, rarity: 'legendary' },
  { id: 'ea2500', title: 'Одержимый', desc: 'Получить 2500 достижений', targetType: 'ach', target: 2500, xp: 8000, rarity: 'legendary' },
  { id: 'ea5000', title: 'Легенда ачивок', desc: 'Получить 5000 достижений', targetType: 'ach', target: 5000, xp: 15000, rarity: 'legendary' },
  { id: 'ea10000', title: 'Вне категорий', desc: 'Получить 10000 достижений', targetType: 'ach', target: 10000, xp: 30000, rarity: 'legendary' },
  // платины
  { id: 'ep1', title: 'Первая платина', desc: 'Закрыть 1 игру на 100%', targetType: 'plat', target: 1, xp: 200, rarity: 'common' },
  { id: 'ep5', title: 'Пятёрка', desc: 'Закрыть 5 игр на 100%', targetType: 'plat', target: 5, xp: 800, rarity: 'rare' },
  { id: 'ep10', title: 'Десятка', desc: 'Закрыть 10 игр на 100%', targetType: 'plat', target: 10, xp: 1500, rarity: 'rare' },
  { id: 'e2', title: 'Платиновый магнат', desc: 'Собрать 20 платин', targetType: 'plat', target: 20, xp: 3000, rarity: 'legendary' },
  { id: 'ep35', title: 'Платиновая полка', desc: 'Закрыть 35 игр на 100%', targetType: 'plat', target: 35, xp: 5000, rarity: 'legendary' },
  { id: 'ep50', title: 'Полсотни', desc: 'Закрыть 50 игр на 100%', targetType: 'plat', target: 50, xp: 8000, rarity: 'legendary' },
  { id: 'ep75', title: 'Три четверти сотни', desc: 'Закрыть 75 игр на 100%', targetType: 'plat', target: 75, xp: 12000, rarity: 'legendary' },
  { id: 'ep100', title: 'Сотня платин', desc: 'Закрыть 100 игр на 100%', targetType: 'plat', target: 100, xp: 20000, rarity: 'legendary' },
  // жемчужины
  { id: 'el1', title: 'Жемчужинка', desc: 'Найти 1 жемчужину', targetType: 'pearl', target: 1, xp: 300, rarity: 'common' },
  { id: 'el5', title: 'Ловец жемчуга', desc: 'Найти 5 жемчужин', targetType: 'pearl', target: 5, xp: 800, rarity: 'rare' },
  { id: 'el10', title: 'Острый глаз', desc: 'Найти 10 жемчужин', targetType: 'pearl', target: 10, xp: 1500, rarity: 'epic' },
  { id: 'el25', title: 'Охотник за редкостями', desc: 'Найти 25 жемчужин', targetType: 'pearl', target: 25, xp: 3500, rarity: 'epic' },
  { id: 'el50', title: 'Жемчужный король', desc: 'Найти 50 жемчужин', targetType: 'pearl', target: 50, xp: 8000, rarity: 'legendary' },
  // библиотека
  { id: 'eg25', title: 'Начало коллекции', desc: 'Иметь в библиотеке 25 игр', targetType: 'games', target: 25, xp: 150, rarity: 'common' },
  { id: 'eg50', title: 'Полка', desc: 'Иметь в библиотеке 50 игр', targetType: 'games', target: 50, xp: 300, rarity: 'common' },
  { id: 'eg100', title: 'Сотня игр', desc: 'Иметь в библиотеке 100 игр', targetType: 'games', target: 100, xp: 700, rarity: 'rare' },
  { id: 'eg200', title: 'Библиотекарь', desc: 'Иметь в библиотеке 200 игр', targetType: 'games', target: 200, xp: 1500, rarity: 'epic' },
  { id: 'eg500', title: 'Хранитель', desc: 'Иметь в библиотеке 500 игр', targetType: 'games', target: 500, xp: 4000, rarity: 'legendary' },
  // время в играх
  { id: 'eh100', title: 'Первая сотня часов', desc: 'Наиграть 100 часов', targetType: 'hours', target: 100, xp: 300, rarity: 'common' },
  { id: 'eh500', title: 'Втянулся', desc: 'Наиграть 500 часов', targetType: 'hours', target: 500, xp: 800, rarity: 'rare' },
  { id: 'eh1000', title: 'Тысяча часов', desc: 'Наиграть 1000 часов', targetType: 'hours', target: 1000, xp: 1800, rarity: 'epic' },
  { id: 'eh2500', title: 'Заядлый', desc: 'Наиграть 2500 часов', targetType: 'hours', target: 2500, xp: 4000, rarity: 'epic' },
  { id: 'eh5000', title: 'Без выходных', desc: 'Наиграть 5000 часов', targetType: 'hours', target: 5000, xp: 9000, rarity: 'legendary' },
  // задания и цели
  { id: 'eq10', title: 'Исполнитель', desc: 'Выполнить 10 заданий', targetType: 'quests', target: 10, xp: 300, rarity: 'common' },
  { id: 'eq50', title: 'Трудяга', desc: 'Выполнить 50 заданий', targetType: 'quests', target: 50, xp: 1000, rarity: 'rare' },
  { id: 'eq100', title: 'Сотня заданий', desc: 'Выполнить 100 заданий', targetType: 'quests', target: 100, xp: 2500, rarity: 'epic' },
  { id: 'eo1', title: 'Слово держу', desc: 'Выполнить 1 цель', targetType: 'goals', target: 1, xp: 300, rarity: 'common' },
  { id: 'eo5', title: 'Целеустремлённый', desc: 'Выполнить 5 целей', targetType: 'goals', target: 5, xp: 1200, rarity: 'rare' },
  { id: 'eo10', title: 'Стратег', desc: 'Выполнить 10 целей', targetType: 'goals', target: 10, xp: 3000, rarity: 'epic' }
];
const LEVEL_CATALOG = [
  { id: 'l1', title: 'Новичок', reqLevel: 5, xp: 200, rarity: 'common' },
  { id: 'l10', title: 'Освоился', reqLevel: 10, xp: 350, rarity: 'common' },
  { id: 'l20', title: 'Опытный', reqLevel: 20, xp: 600, rarity: 'common' },
  { id: 'l30', title: 'Бывалый', reqLevel: 30, xp: 1000, rarity: 'rare' },
  { id: 'l40', title: 'Закалённый', reqLevel: 40, xp: 1500, rarity: 'rare' },
  { id: 'l50', title: 'Полтинник', reqLevel: 50, xp: 2500, rarity: 'epic' },
  { id: 'l60', title: 'Профессионал', reqLevel: 60, xp: 3500, rarity: 'epic' },
  { id: 'l70', title: 'Мастер', reqLevel: 70, xp: 5000, rarity: 'epic' },
  { id: 'l80', title: 'Элита', reqLevel: 80, xp: 7000, rarity: 'legendary' },
  { id: 'l90', title: 'Почти легенда', reqLevel: 90, xp: 10000, rarity: 'legendary' },
  { id: 'l100', title: 'Предел', reqLevel: 100, xp: 15000, rarity: 'legendary' }
].map(c => ({ ...c, desc: 'Достигните ' + c.reqLevel + ' уровня', target: c.reqLevel }));

// Приводит квесты из старых версий файла к актуальному формату:
// тип берётся из массива, в котором квест лежит, а у квестов без id он создаётся стабильно (по названию)
const QUEST_LISTS = ['daily', 'weekly', 'eternal', 'game', 'level'];
function normalizeQuests(d) {
  QUEST_LISTS.concat('history').forEach(k => { if (!Array.isArray(d[k])) d[k] = []; });
  QUEST_LISTS.forEach(k => d[k].forEach(q => {
    if (!q || typeof q !== 'object') return;
    q.type = k;
    if (q.target == null) q.target = 1; // у уровневых квестов цели нет: считаем «выполнено / нет»
    if (!q.id) { let h = 0; const t = String(q.title || ''); for (let i = 0; i < t.length; i++) h = (h * 31 + t.charCodeAt(i)) >>> 0; q.id = 'lg_' + k + '_' + h; }
  }));
  QUEST_LISTS.forEach(k => { d[k] = d[k].filter(q => q && typeof q === 'object'); });
  return d;
}

// Один цвет на редкость: рамка, подпись, XP, полоска и свечение берут его отсюда
const TIER_ORDER = ['legendary', 'epic', 'rare', 'common'];
const rarityColor = r => r === 'legendary' ? '#f1c40f' : (r === 'epic' ? '#9b59b6' : (r === 'rare' ? '#3498db' : '#95a5a6'));
// Профиль игрока из Steam (имя, аватар) с кэшем на 10 минут; если Steam недоступен - нейтральная заглушка
const AVATAR_PLACEHOLDER = 'data:image/svg+xml,' + encodeURIComponent("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'><rect width='64' height='64' fill='#24242a'/><circle cx='32' cy='24' r='11' fill='#4a4a55'/><path d='M10 58c2-13 11-19 22-19s20 6 22 19z' fill='#4a4a55'/></svg>");
const playerCache = new Map();
async function getPlayer(steamId, apiKey) {
  const hit = playerCache.get(steamId); if (hit && Date.now() - hit.t < 600000) return hit.p;
  let p = { personaname: '', avatarfull: AVATAR_PLACEHOLDER };
  try {
    const r = await axios.get(`https://api.steampowered.com/ISteamUser/GetPlayerSummaries/v2/?key=${apiKey}&steamids=${steamId}`, { timeout: 10000 });
    const pl = r.data.response.players[0]; if (pl) { p = pl; playerCache.set(steamId, { t: Date.now(), p }); }
  } catch (e) { console.error('Ошибка получения профиля Steam', e.message); }
  return p;
}
const RARITY_RU = { legendary: 'Легендарный', epic: 'Эпический', rare: 'Редкий', common: 'Обычный' };
const TYPE_RU = { daily: 'Ежедневное', weekly: 'Еженедельное', eternal: 'Вечное', game: 'Игровое', level: 'Уровневое' };
const esc = t => String(t == null ? '' : t).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
// Для игровых квестов показываем количество достижений, а не проценты
function questProgressText(q) {
  if (q.type === 'level' && q.reqLevel) return 'Уровень ' + q.progress + ' / ' + q.reqLevel;
  if (q.type === 'game' && q.total) return (q.unlocked || 0) + ' / ' + q.total + ' ачивок';
  const UNIT = { hours: ' ч', games: ' игр' };
  return Math.min(q.progress, q.target) + ' / ' + q.target + (UNIT[q.targetType] || ''); // выше цели не показываем
}

function getChallengesData() {
  const defaultData = { daily: [], weekly: [], eternal: [], level: [], game: [], history: [], lastDaily: 0, lastWeekly: 0, streak: 0, lastStreakCheck: 0 };
  if (fs.existsSync(challengesFile())) {
    try {
      let data = JSON.parse(fs.readFileSync(challengesFile(), 'utf8'));
      if (Array.isArray(data)) return defaultData;
      return normalizeQuests({ ...defaultData, ...data });
    } catch(e) {}
  }
  return defaultData;
}
function saveChallengesData(data) { fs.writeFileSync(challengesFile(), JSON.stringify(data, null, 2), 'utf8'); }

function generateGameQuests(data, prog) {
  let allGames = []; if (fs.existsSync(dataFile())) allGames = JSON.parse(fs.readFileSync(dataFile(), 'utf8'));
  const titles = ["Покоритель", "Легенда", "Мастер", "Хроники", "Путь", "Наследие"];
  allGames.forEach(game => {
    if (game.total > 0) {
      const questId = 'gq_' + game.appid;
      // Не создаем квест, если он уже есть в активных или в истории/полученных
      if (game.percent < 100 && !data.game.find(q => q.id === questId) && !data.history.find(q => q.id === questId) && !prog.claimed_challenges.includes(questId)) {
        const randomTitle = titles[Math.floor(Math.random() * titles.length)];
        data.game.push({ id: questId, title: randomTitle + ': ' + game.name, desc: 'Доведите игру до 100%.', type: 'game', appid: game.appid, gameName: game.name, target: 100, progress: game.percent || 0, unlocked: game.unlocked || 0, total: game.total, xp: 1000 + (game.total * 10), rarity: game.total > 50 ? 'legendary' : (game.total > 20 ? 'rare' : 'common'), status: game.percent === 100 ? 'completed' : 'active' });
      } else if (data.game.find(q => q.id === questId)) {
        let q = data.game.find(q => q.id === questId); 
        q.progress = game.percent || 0; q.unlocked = game.unlocked || 0; q.total = game.total; 
        if (q.progress >= 100 && q.status !== 'completed') q.status = 'completed';
      }
    }
  });
}

function checkAndResetChallenges() {
  let data = getChallengesData();
  let prog = getProgression();
  const now = Date.now(); const DAY = 24 * 60 * 60 * 1000; const WEEK = 7 * DAY;
  
  if (now - data.lastStreakCheck > DAY && now - data.lastStreakCheck < DAY * 2) { data.streak++; data.lastStreakCheck = now; } 
  else if (now - data.lastStreakCheck >= DAY * 2) { data.streak = 1; data.lastStreakCheck = now; }

  // Генерируем новые ежедневные ТОЛЬКО если прошел день (не проверяем на пустоту, чтобы не спамить)
  if (now - data.lastDaily > DAY) {
    const genId = Date.now();
    data.daily = [
      { id: 'd1_' + genId, title: 'Разминка', desc: 'Получить 3 достижения', type: 'daily', targetType: 'ach', target: 3, xp: 50, rarity: 'common', status: 'active', progress: 0 },
      { id: 'd2_' + genId, title: 'Искатель', desc: 'Найти 1 жемчужину', type: 'daily', targetType: 'pearl', target: 1, xp: 100, rarity: 'rare', status: 'active', progress: 0 }
    ];
    data.lastDaily = now; { const b = getQuestStats(); data.daily.forEach(q => q.base = { ...b }); }
  }
  
  if (now - data.lastWeekly > WEEK) {
    const genId = Date.now();
    data.weekly = [{ id: 'w1_' + genId, title: 'Марафонец', desc: 'Получить 20 достижений', type: 'weekly', targetType: 'ach', target: 20, xp: 300, rarity: 'rare', status: 'active', progress: 0 }];
    data.lastWeekly = now; { const b = getQuestStats(); data.weekly.forEach(q => q.base = { ...b }); }
  }
  
  // Вечные и уровневые задания выдаются из каталога: добавляем те, которых ещё нет и которые не были получены
  const known = new Set([...data.daily, ...data.weekly, ...data.eternal, ...data.level, ...data.game, ...data.history].map(q => q.id));
  ETERNAL_CATALOG.forEach(c => { if (!known.has(c.id) && !prog.claimed_challenges.includes(c.id)) data.eternal.push({ ...c, type: 'eternal', status: 'active', progress: 0 }); });
  LEVEL_CATALOG.forEach(c => { if (!known.has(c.id) && !prog.claimed_challenges.includes(c.id)) data.level.push({ ...c, type: 'level', status: 'active', progress: 0 }); });

  generateGameQuests(data, prog);
  saveChallengesData(data);
  return data;
}

function updateQuestProgress(data, stats) {
  let updated = false;
  stats = { ...getQuestStats(), ...stats, questsDone: data.history.length };
  const VAL = { ach: stats.totalAch, plat: stats.totalPlat, pearl: stats.totalPearls, games: stats.totalGames, hours: stats.totalHours, quests: stats.questsDone, goals: stats.goalsDone };
  const check = (q) => {
    if (q.status === 'completed') return;
    let current = 0;
    if (q.targetType in VAL) current = VAL[q.targetType] || 0;
    if (q.type === 'daily' || q.type === 'weekly') {
      // считаем прирост с момента выдачи, а не общий итог за всё время
      if (!q.base) { q.base = { totalAch: stats.totalAch, totalPlat: stats.totalPlat, totalPearls: stats.totalPearls }; updated = true; }
      const key = q.targetType === 'ach' ? 'totalAch' : (q.targetType === 'plat' ? 'totalPlat' : 'totalPearls');
      current = Math.max(0, current - (q.base[key] || 0));
    }
    if (q.type === 'level') { // прогресс - текущий уровень относительно нужного
      q.target = q.reqLevel; q.progress = Math.min(stats.level, q.reqLevel);
      if (stats.level >= q.reqLevel) { q.status = 'completed'; updated = true; }
      return;
    }
    if (q.type !== 'game') { 
      q.progress = current; 
      if (current >= q.target) { q.status = 'completed'; updated = true; } 
    }
  };
  data.daily.forEach(check); data.weekly.forEach(check); data.eternal.forEach(check); data.level.forEach(check);
  return updated;
}

// ==========================================
// ТЕПЛОВАЯ КАРТА И STEAM API
// ==========================================
function generateHeatmapHTML() {
  let heatmapData = []; if (fs.existsSync(heatmapFile())) heatmapData = JSON.parse(fs.readFileSync(heatmapFile(), 'utf8'));
  const dailyCounts = {};
  heatmapData.forEach(item => { const d = new Date(item.unlockTime * 1000); const dateStr = d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0'); dailyCounts[dateStr] = (dailyCounts[dateStr] || 0) + 1; });
  let minDate = new Date(), maxDate = new Date();
  if (heatmapData.length > 0) { const timestamps = heatmapData.map(item => item.unlockTime * 1000); minDate = new Date(Math.min(...timestamps)); const last = new Date(Math.max(...timestamps)); if (last > maxDate) maxDate = last; } else { minDate.setMonth(minDate.getMonth() - 3); }
  minDate = new Date(minDate.getFullYear(), minDate.getMonth(), 1); maxDate = new Date(maxDate.getFullYear(), maxDate.getMonth(), 1);
  let monthsToShow = [], current = new Date(minDate);
  while (current <= maxDate) { monthsToShow.push(new Date(current)); current.setMonth(current.getMonth() + 1); }
  if (monthsToShow.length > 12) monthsToShow = monthsToShow.slice(-12);
  let monthsHtml = '';
  monthsToShow.forEach(monthDate => {
    const year = monthDate.getFullYear(), month = monthDate.getMonth();
    const monthName = monthDate.toLocaleDateString('ru-RU', { month: 'short', year: 'numeric' });
    const daysInMonth = new Date(year, month + 1, 0).getDate(); let cells = '';
    for (let day = 1; day <= daysInMonth; day++) {
      const dateStr = year + '-' + String(month + 1).padStart(2, '0') + '-' + String(day).padStart(2, '0');
      const count = dailyCounts[dateStr] || 0;
      let c = count > 5 ? 'cell-3' : (count > 2 ? 'cell-2' : (count > 0 ? 'cell-1' : 'cell-0'));
      cells += '<div class="heat-cell ' + c + '" title="' + day + ' ' + monthName + ': ' + count + ' ачивок"></div>';
    }
    monthsHtml += '<div class="heatmap-month"><div class="heatmap-month-title">' + monthName + '</div><div class="heatmap-grid">' + cells + '</div></div>';
  });
  return '<div class="widget-card"><div class="widget-title">🔥 Активность</div><div class="heatmap-scroll-container">' + monthsHtml + '</div><div style="font-size: 10px; color: var(--text-muted); text-align: center; margin-top: 10px;">← Листай вбок →</div></div>';
}

async function fetchAndSaveGameData(appId, gameName, config) {
  try {
    const schemaRes = await axios.get('https://api.steampowered.com/ISteamUserStats/GetSchemaForGame/v2/?key=' + config.apiKey + '&appid=' + appId + '&l=russian');
    const schemaAch = schemaRes.data?.game?.availableGameStats?.achievements || [];
    if (schemaAch.length === 0) { try { if (fs.existsSync(dataFile())) { const sv = JSON.parse(fs.readFileSync(dataFile(), 'utf8')); const i = sv.findIndex(g => String(g.appid) === String(appId)); if (i !== -1) { sv[i].noAch = true; fs.writeFileSync(dataFile(), JSON.stringify(sv, null, 2), 'utf8'); } } } catch (e) {} return null; }
    let playerStats = null;
    try { const pRes = await axios.get('https://api.steampowered.com/ISteamUserStats/GetPlayerAchievements/v1/?key=' + config.apiKey + '&steamid=' + config.steamId + '&appid=' + appId + '&l=russian'); playerStats = pRes.data?.playerstats; } catch (e) { console.error('[ach] GetPlayerAchievements appid=' + appId + ':', e.response ? e.response.status : e.message); }
    let globalPerc = {}, maxGamePerc = 100;
    try {
      const gRes = await axios.get('https://api.steampowered.com/ISteamUserStats/GetGlobalAchievementPercentagesForApp/v2/?gameid=' + appId);
      const gStats = gRes.data?.achievementpercentages?.achievements || [];
      if (gStats.length > 0) maxGamePerc = Math.max(...gStats.map(s => Number(s.percent)));
      gStats.forEach(stat => { globalPerc[stat.name] = stat.percent; });
    } catch (e) {}
    
    const customAch = getCustomAchievements()[appId] || {};
    let achList = [];
    if (playerStats && playerStats.achievements) {
      achList = playerStats.achievements.map(pAch => {
        const sAch = schemaAch.find(s => s.name === pAch.apiname) || {};
        const gP = globalPerc[pAch.apiname];
        if (pAch.achieved === 1 && gP !== undefined) {
            let xp = 10; const p = Number(gP);
            if (p <= 1) xp = 100; else if (p <= 5) xp = 60; else if (p <= 10) xp = 35; else if (p <= 25) xp = 20;
            addXp(xp, 'achievement', appId + '_' + pAch.apiname, 'Ачивка: ' + (sAch.displayName || 'Скрытая'));
        }
        return { schemaAch: sAch, isUnlocked: pAch.achieved === 1, unlockTime: pAch.unlocktime, globalPercent: gP || null, difficulty: getDifficulty(gP, maxGamePerc), customDesc: customAch[pAch.apiname] };
      });
    } else {
      achList = schemaAch.map(sAch => { const gP = globalPerc[sAch.name]; return { schemaAch: sAch, isUnlocked: false, unlockTime: 0, globalPercent: gP || null, difficulty: getDifficulty(gP, maxGamePerc), customDesc: customAch[sAch.name] }; });
    }

    let pearls = []; if (fs.existsSync(pearlsFile())) { try { pearls = JSON.parse(fs.readFileSync(pearlsFile(), 'utf8')); } catch(e){} }
    achList.filter(a => a.isUnlocked && a.globalPercent !== null).forEach(ach => {
      let p = Number(ach.globalPercent);
      if (p > 0 && p <= 5 && !pearls.find(pr => String(pr.appid) === String(appId) && pr.apiname === ach.schemaAch.name)) {
        pearls.push({ appid: appId, gameName, apiname: ach.schemaAch.name, title: ach.schemaAch.displayName || 'Скрытое', icon: ach.schemaAch.icon, globalPercent: p });
      }
    });
    pearls.sort((a, b) => a.globalPercent - b.globalPercent); fs.writeFileSync(pearlsFile(), JSON.stringify(pearls.slice(0, 50), null, 2), 'utf8');

    let total = schemaAch.length, unlocked = achList.filter(a => a.isUnlocked).length;
    let percent = total > 0 ? Math.round((unlocked / total) * 100) : 0, isPlatinum = percent === 100;
    if (isPlatinum) addXp(500, 'achievement', 'plat_' + appId, 'Платина: ' + gameName);

    const remAchs = achList.filter(a => !a.isUnlocked);

    let hv = 0;
    if (isPlatinum) hv = 100; else if (total > 0 && remAchs.length > 0) {
      const comp = unlocked / total, avgDiff = remAchs.reduce((s, a) => s + a.difficulty, 0) / remAchs.length;
      const ease = 1 - (avgDiff / 10); let avgRar = 0; if (maxGamePerc > 10) avgRar = remAchs.reduce((s, a) => s + (100 - Number(a.globalPercent || 50)), 0) / remAchs.length;
      hv = Math.round(((comp * 0.4) + (ease * 0.4) + (Math.min(1, avgRar / 50) * 0.2)) * 100);
    }

    let cNote = '';
    if (fs.existsSync(dataFile())) {
      let saved = JSON.parse(fs.readFileSync(dataFile(), 'utf8')); let idx = saved.findIndex(g => String(g.appid) === String(appId));
      if (idx !== -1) { Object.assign(saved[idx], { total, unlocked, percent, hunterValue: hv, lastSynced: Date.now(), needsRefresh: undefined, platinumAt: isPlatinum ? ((Math.max(0, ...achList.map(a => a.unlockTime || 0)) * 1000) || saved[idx].platinumAt || undefined) : undefined }); cNote = saved[idx].note || ''; fs.writeFileSync(dataFile(), JSON.stringify(saved, null, 2), 'utf8'); if (isPlatinum) resolveGoals(); }
    }
    
    let heatmapData = []; if (fs.existsSync(heatmapFile())) heatmapData = JSON.parse(fs.readFileSync(heatmapFile(), 'utf8'));
    achList.filter(a => a.isUnlocked && a.unlockTime > 0).forEach(ach => { if (!heatmapData.find(h => h.appid === appId && h.apiname === ach.schemaAch.name)) heatmapData.push({ appid: appId, apiname: ach.schemaAch.name, unlockTime: ach.unlockTime }); });
    fs.writeFileSync(heatmapFile(), JSON.stringify(heatmapData, null, 2), 'utf8');

    let feed = []; if (fs.existsSync(feedFile())) feed = JSON.parse(fs.readFileSync(feedFile(), 'utf8'));
    achList.filter(a => a.isUnlocked && a.unlockTime > 0).forEach(ach => { if (!feed.find(f => f.appid === appId && f.achName === ach.schemaAch.displayName)) feed.push({ appid: appId, gameName, achName: ach.schemaAch.displayName || 'Скрытое', icon: ach.schemaAch.icon, unlockTime: ach.unlockTime }); });
    feed.sort((a, b) => b.unlockTime - a.unlockTime); fs.writeFileSync(feedFile(), JSON.stringify(feed.slice(0, 15), null, 2), 'utf8');

    return { achList, total, unlocked, percent, isPlatinum, hunterValue: hv, playerStats, currentNote: cNote };
  } catch (error) { throw error; }
}

setInterval(async () => {
  let ids = []; try { ids = fs.readdirSync(path.join(dataRoot, 'users')).filter(d => /^\d{17}$/.test(d)); } catch (e) {}
  for (const id of ids) await als.run({ steamId: id }, async () => {
  const config = getConfig(); if (!config.steamId || !config.apiKey) return;
  let allGames = []; if (fs.existsSync(dataFile())) allGames = JSON.parse(fs.readFileSync(dataFile(), 'utf8'));
  const stale = allGames.filter(g => g.total > 0 && (!g.lastSynced || (Date.now() - g.lastSynced > 2 * 60 * 60 * 1000)));
  if (stale.length === 0) return;
  for (let game of stale) { try { await fetchAndSaveGameData(game.appid, game.name, config); await new Promise(r => setTimeout(r, 1500)); } catch(e) {} }
  });
}, 30 * 60 * 1000);

const themeScript = '<script>(function() { const savedTheme = localStorage.getItem("app-theme"); if (savedTheme && savedTheme !== "neon") { document.addEventListener("DOMContentLoaded", () => { document.body.classList.add("theme-" + savedTheme); }); } })();</script>';

// ==========================================
// РОУТЫ
// ==========================================
app.get('/', (req, res) => {
  const logged = !!req.steamId; const cfg = logged ? getConfig() : null; const needKey = logged && !cfg.apiKey;
  let inner;
  if (!logged) {
    inner = `<h1>Achievement Hunter</h1><p class="welcome-subtitle">Статистика, уровни и задания по вашей библиотеке Steam.</p>
      ${req.query.err ? '<div class="login-error">Не получилось подтвердить вход через Steam. Попробуйте ещё раз.</div>' : ''}
      <a href="/auth/steam" class="btn-enter">Войти через Steam</a>
      <p class="login-note">Вход проходит на сайте Steam. Пароль приложению не передаётся, оно узнаёт только ваш публичный SteamID.</p>
      ${HOSTED ? '' : `<details class="manual"><summary>Ввести данные вручную</summary>
        <form action="/save-settings" method="POST">
          <div class="input-group"><label>SteamID64</label><input type="text" name="steamId" class="input-field" placeholder="7656119..." pattern="\\d{17}" required><div class="field-link"><a href="https://steamid.io" target="_blank" rel="noopener">Где узнать?</a></div></div>
          <div class="input-group"><label>Steam API Key</label><input type="text" name="apiKey" class="input-field" placeholder="A1B2C3D4..." required><div class="field-link"><a href="https://steamcommunity.com/dev/apikey" target="_blank" rel="noopener">Где получить?</a></div></div>
          <button class="btn btn-secondary" style="width: 100%;">Продолжить</button>
        </form></details>`}`;
  } else if (needKey) {
    inner = `<h1>Почти готово</h1><p class="welcome-subtitle">Вы вошли как <b class="num">${esc(req.steamId)}</b>. Остался один шаг: вставьте ключ Steam Web API. Он нужен, чтобы приложение могло читать вашу статистику, и вводится один раз.</p>
      <form action="/save-key" method="POST"><div class="input-group"><label>Steam API Key</label><input type="text" name="apiKey" class="input-field" placeholder="A1B2C3D4..." required autofocus><div class="field-link"><a href="https://steamcommunity.com/dev/apikey" target="_blank" rel="noopener">Где получить ключ?</a></div></div>
      <button class="btn-enter">Продолжить</button></form>
      <p class="login-note"><a href="/logout">Выйти</a></p>`;
  } else {
    inner = `<h1>Вы вошли</h1><p class="welcome-subtitle">SteamID <b class="num">${esc(req.steamId)}</b></p>
      <a href="/dashboard" class="btn-enter">Открыть дашборд</a>
      ${HOSTED ? '' : `<details class="manual"><summary>Сменить API-ключ</summary><form action="/save-key" method="POST"><div class="input-group"><input type="text" name="apiKey" class="input-field" placeholder="Новый ключ" required></div><button class="btn btn-secondary" style="width: 100%;">Сохранить</button></form></details>`}
      <p class="login-note"><a href="/logout">Выйти или сменить аккаунт</a></p>`;
  }
  res.send(`
    <!DOCTYPE html><html lang="ru"><head><meta charset="UTF-8"><title>Вход - Achievement Hunter</title><link rel="icon" type="image/svg+xml" href="/favicon.svg?v=2"><link rel="stylesheet" href="/style.css">${themeScript}</head>
    <body class="welcome-bg"><div class="welcome-box">${inner}</div></body></html>
  `);
});

// Ключ API: нужен только если на сервере нет общего (STEAM_API_KEY)
app.post('/save-key', (req, res) => {
  const key = String((req.body && req.body.apiKey) || '').trim();
  if (!HOSTED && key) saveConfig({ ...getConfig(), apiKey: key });
  res.redirect(fs.existsSync(dataFile()) ? '/dashboard' : '/api/sync');
});
// Ручной ввод (только при локальном запуске без общего ключа)
app.post('/save-settings', (req, res) => {
  if (HOSTED) return res.redirect('/');
  const steamId = String((req.body && req.body.steamId) || '').trim(); const apiKey = String((req.body && req.body.apiKey) || '').trim();
  if (!/^\d{17}$/.test(steamId) || !apiKey) return res.redirect('/?err=1');
  migrateLegacy(steamId); setSession(res, steamId);
  const next = als.run({ steamId }, () => { saveConfig({ ...getConfig(), steamId, apiKey }); return fs.existsSync(dataFile()) ? '/dashboard' : '/api/sync'; });
  res.redirect(next);
});

app.get('/dashboard', async (req, res) => {
  const config = getConfig(); if (!config.steamId || !config.apiKey) return res.redirect('/');
  let allGames = []; if (fs.existsSync(dataFile())) allGames = JSON.parse(fs.readFileSync(dataFile(), 'utf8'));
  let savedGames = allGames.filter(g => g.total > 0 || g.percent === null);
  const filter = req.query.filter || 'close'; const sortType = req.query.sort || 'percent';

  let totalAch = 0, perfectGames = 0; savedGames.forEach(g => { if (g.unlocked) totalAch += g.unlocked; if (g.percent === 100) perfectGames++; });
  let pearlsCount = 0; if (fs.existsSync(pearlsFile())) { try { pearlsCount = JSON.parse(fs.readFileSync(pearlsFile(), 'utf8')).length; } catch(e){} }
  const prog = getProgressionSynced();
  
  let challengesData = checkAndResetChallenges();
  if (updateQuestProgress(challengesData, { totalAch, totalPlat: perfectGames, totalPearls: pearlsCount, level: prog.level })) saveChallengesData(challengesData);

  resolveGoals(); const goalNotices = consumeGoalNotices();
  let activeGoals = []; if (fs.existsSync(goalsFile())) activeGoals = JSON.parse(fs.readFileSync(goalsFile(), 'utf8')).filter(g => g.status === 'active');
  const currentRank = RANKS.find(r => r.id === prog.rank_id) || RANKS[0];

  const player = { ...(await getPlayer(config.steamId, config.apiKey)) }; if (!player.personaname) player.personaname = 'Охотник';

  let filteredGames = [...savedGames];
  if (filter === 'close') filteredGames = filteredGames.filter(g => g.percent !== null && g.percent > 50 && g.percent < 100);
  else if (filter === 'perfect') filteredGames = filteredGames.filter(g => g.percent === 100);
  if (sortType === 'hunter') { if (filter !== 'perfect') filteredGames = filteredGames.filter(g => g.percent !== 100); filteredGames.sort((a, b) => (b.hunterValue || 0) - (a.hunterValue || 0)); }
  else { filteredGames.sort((a, b) => (b.percent || 0) - (a.percent || 0)); }

  let gamesHtml = filteredGames.map((game) => {
    const done = game.percent === 100;
    const hv = game.hunterValue !== undefined && !done ? '<span class="chip chip-' + (game.hunterValue >= 70 ? 'good' : (game.hunterValue >= 40 ? 'mid' : 'low')) + '" title="Выгода: чем выше число, тем меньше усилий на одно достижение"><span class="chip-k">выгода</span> ' + game.hunterValue + '</span>' : '';
    const note = game.note ? '<i class=ic-note title="Есть заметка"></i>' : '';
    const goal = activeGoals.some(g => String(g.appid) === String(game.appid)) ? '<i class=ic-target title="Есть цель"></i>' : '';
    return '<a href="/api/achievements/' + game.appid + '?name=' + encodeURIComponent(game.name) + '" class="game-cover-card ' + (done ? 'platinum-card' : '') + '">' +
      '<img src="https://cdn.akamai.steamstatic.com/steam/apps/' + game.appid + '/header.jpg" class="game-cover-img" loading="lazy" alt="" onerror="this.onerror=null;this.src=\'https://community.cloudflare.steamstatic.com/public/images/apps/0/0_header.jpg\'">' +
      '<div class="game-cover-overlay">' +
        '<div class="game-cover-title">' + note + goal + (done ? '<i class=ic-trophy></i>' : '') + '<span class="gt">' + esc(game.name) + '</span></div>' +
        '<div class="game-cover-progress-row">' + (game.percent !== null ? '<span class="num">' + game.unlocked + ' / ' + game.total + '</span><span class="num pct">' + game.percent + '%</span>' : '<span class="muted">Откройте, чтобы загрузить</span>') + '</div>' +
        '<div class="game-cover-bar"><div class="game-cover-bar-fill" style="width: ' + (game.percent || 0) + '%;"></div></div>' +
        '<div class="game-cover-meta">' + hv + '</div>' +
      '</div></a>';
  }).join('');
  if (filteredGames.length === 0) gamesHtml = '<div class="empty-state"><h2>Здесь пока пусто</h2><p>Попробуйте другой фильтр или загрузите игры и достижения в настройках.</p></div>';

  const closestToPlatinum = savedGames.filter(g => g.percent !== null && g.percent < 100 && g.percent > 0).sort((a, b) => b.percent - a.percent)[0];
  const topHunter = savedGames.filter(g => g.percent !== null && g.percent < 100 && g.hunterValue !== undefined).sort((a, b) => b.hunterValue - a.hunterValue).slice(0, 3);
  let recentFeed = []; if (fs.existsSync(feedFile())) recentFeed = JSON.parse(fs.readFileSync(feedFile(), 'utf8'));
  const thumb = id => '<img src="https://cdn.akamai.steamstatic.com/steam/apps/' + id + '/header.jpg" alt="" loading="lazy">';

  let leftHtml = '<div class="top-widgets">';
  if (pearlsCount > 0) {
    let pearls = JSON.parse(fs.readFileSync(pearlsFile(), 'utf8')).slice(0, 3);
    leftHtml += '<section class="widget-card"><div class="widget-title"><i class=ic-gem></i>Жемчужины</div>' + pearls.map(p =>
      '<a href="/api/achievements/' + p.appid + '" class="widget-item" style="align-items: flex-start;">' + thumb(p.appid) +
      '<div class="widget-item-info"><div class="widget-item-title">' + esc(p.gameName) + '</div><div class="widget-item-sub wi-wrap">' + esc(p.title) + '</div><div class="wi-rare">есть у <b>' + p.globalPercent.toFixed(1) + '%</b> игроков</div></div></a>').join('') + '</section>';
  }
  if (closestToPlatinum) {
    leftHtml += '<section class="widget-card"><div class="widget-title"><i class=ic-target></i>Ближайшая платина</div><a href="/api/achievements/' + closestToPlatinum.appid + '?name=' + encodeURIComponent(closestToPlatinum.name) + '" class="widget-item">' + thumb(closestToPlatinum.appid) +
      '<div class="widget-item-info"><div class="widget-item-title">' + esc(closestToPlatinum.name) + '</div><div class="widget-item-sub"><span class="num">' + closestToPlatinum.percent + '%</span> · осталось ' + (closestToPlatinum.total - closestToPlatinum.unlocked) + '</div></div></a>' +
      '<div class="progress-track" style="margin-top: 12px;"><div class="progress-fill" style="width: ' + closestToPlatinum.percent + '%;"></div></div></section>';
  }
  if (topHunter.length > 0) {
    leftHtml += '<section class="widget-card"><div class="widget-title"><i class=ic-trophy></i>Топ по выгоде</div>' + topHunter.map(g => '<a href="/api/achievements/' + g.appid + '?name=' + encodeURIComponent(g.name) + '" class="widget-item">' + thumb(g.appid) +
      '<div class="widget-item-info"><div class="widget-item-title">' + esc(g.name) + '</div><div class="widget-item-sub">выгода <b class="num">' + g.hunterValue + '</b></div></div></a>').join('') + '</section>';
  }
  leftHtml += '</div>';

  let feedHtml = '';
  if (recentFeed.length > 0) {
    feedHtml = '<section class="widget-card"><div class="widget-title"><i class=ic-calendar></i>Последние достижения</div><div class="feed-carousel">' + recentFeed.slice(0, 6).map(item =>
      '<div class="feed-card"><img src="' + item.icon + '" class="feed-icon" alt=""><div class="feed-info"><div class="feed-ach-name">' + esc(item.achName) + '</div><div class="feed-game-name">' + esc(item.gameName) + '</div><div class="feed-date">' + formatDate(item.unlockTime) + '</div></div></div>').join('') + '</div></section>';
  }

  const xpPerc = prog.level === 100 ? 100 : Math.round((prog.current_xp / XP_TABLE[prog.level]) * 100);
  const readyQuests = [...challengesData.daily, ...challengesData.weekly, ...challengesData.eternal, ...challengesData.game, ...challengesData.level].filter(q => q.status === 'completed').length;
  // ---- Инфографика библиотеки ----
  const hasPT = allGames.some(g => g.playtimeMin !== undefined);
  const fmtH = min => { const h = (min || 0) / 60; return (h >= 10 ? Math.round(h).toLocaleString('ru-RU') : (Math.round(h * 10) / 10).toString().replace('.', ',')) + ' ч'; };
  let insightsHtml;
  if (!hasPT) {
    insightsHtml = '<div class="widget-card insight-note"><div class="widget-title"><i class=ic-trending></i>Библиотека в цифрах</div><p>Чтобы показать время в играх, один раз обновите базу: Настройки → «Обновить базу».</p><a href="/settings" class="btn btn-secondary btn-sm" style="align-self: flex-start;">Открыть настройки</a></div>';
  } else {
    const cnt = { plat: 0, prog: 0, none: 0, noach: 0 };
    allGames.forEach(g => { if (g.percent === 100) cnt.plat++; else if (g.noAch || (g.total === 0 && g.percent !== null)) cnt.noach++; else if (!(g.playtimeMin > 0) && !g.unlocked) cnt.none++; else cnt.prog++; });
    const total = allGames.length || 1;
    const parts = [['Платина', cnt.plat, 'var(--gold)'], ['В процессе', cnt.prog, 'var(--accent)'], ['Не запущено', cnt.none, 'var(--line-2)'], ['Без ачивок', cnt.noach, 'var(--surface-3)']].filter(p => p[1] > 0);
    let acc = 0; const stops = parts.map(([, n, c]) => { const a = acc; acc += n / total * 100; return c + ' ' + a.toFixed(2) + '% ' + acc.toFixed(2) + '%'; }).join(', ');
    const legend = parts.map(([label, n, c]) => '<div class="legend-row"><span class="legend-dot" style="background: ' + c + ';"></span><span class="legend-k">' + label + '</span><span class="num legend-n">' + n + '</span><span class="num legend-p">' + Math.round(n / total * 100) + '%</span></div>').join('');
    const top = allGames.filter(g => g.playtimeMin > 0).sort((a, b) => b.playtimeMin - a.playtimeMin).slice(0, 5);
    const totalMin = allGames.reduce((sum, g) => sum + (g.playtimeMin || 0), 0);
    const topMax = top.length ? top[0].playtimeMin : 1;
    const topHtml = top.length ? top.map(g => '<a href="/api/achievements/' + g.appid + '?name=' + encodeURIComponent(g.name) + '" class="top-row">' + thumb(g.appid) +
      '<div class="top-main"><div class="top-name">' + esc(g.name) + '</div><div class="top-bar"><div style="width: ' + Math.max(2, Math.round(g.playtimeMin / topMax * 100)) + '%;"></div></div></div>' +
      '<div class="top-val"><span class="num">' + fmtH(g.playtimeMin) + '</span>' + (g.percent !== null && !g.noAch && g.total > 0 ? '<span class="num muted">' + g.percent + '%</span>' : '') + '</div></a>').join('') : '<p class="muted">Пока нет данных о времени в играх.</p>';
    const topShare = totalMin > 0 ? Math.round(top.reduce((sum, g) => sum + g.playtimeMin, 0) / totalMin * 100) : 0;
    insightsHtml = '<details class="insights-wrap" id="insightsWrap" open><summary>Библиотека в цифрах</summary><div class="insights">' +
      '<section class="widget-card"><div class="widget-title"><i class=ic-target></i>Прогресс по играм</div><div class="donut-row"><div class="donut" style="background: conic-gradient(' + stops + ');"><div class="donut-center"><b class="num">' + allGames.length + '</b><span>игр</span></div></div><div class="legend">' + legend + '</div></div></section>' +
      '<section class="widget-card"><div class="widget-title"><i class=ic-hourglass></i>Больше всего времени</div><div class="top-list">' + topHtml + '</div><div class="insight-foot">Всего в библиотеке <b class="num">' + fmtH(totalMin) + '</b>' + (top.length > 1 && topShare > 0 ? ' · на топ-5 приходится <b class="num">' + topShare + '%</b>' : '') + '</div></section>' +
    '</div></details>';
  }
  const seg = (items, cur) => items.map(([k, label, href]) => '<a href="' + href + '" class="' + (cur === k ? 'is-active' : '') + '">' + label + '</a>').join('');

  res.send(`
    <!DOCTYPE html><html lang="ru"><head><meta charset="UTF-8"><title>Дашборд - Achievement Hunter</title><link rel="icon" type="image/svg+xml" href="/favicon.svg?v=2"><link rel="stylesheet" href="/style.css">${themeScript}</head>
    <body><div id="toast-container" class="toast-container"></div><div class="container"><div class="dashboard-layout">
      <div class="left-column">${leftHtml}${feedHtml}</div>
      <div class="center-column">
        ${insightsHtml}
        <div class="toolbar">
          <div class="seg">${seg([['close', 'Близкие к 100%', '/dashboard?filter=close&sort=' + sortType], ['all', 'Все игры', '/dashboard?filter=all&sort=' + sortType], ['perfect', 'Платины', '/dashboard?filter=perfect&sort=' + sortType]], filter)}</div>
          <div class="seg">${seg([['percent', 'По прогрессу', '/dashboard?filter=' + filter + '&sort=percent'], ['hunter', 'По выгоде', '/dashboard?filter=' + filter + '&sort=hunter']], sortType)}</div>
        </div>
        <div class="search-row"><input type="text" id="searchInput" class="search-box" placeholder="Поиск игры..." onkeyup="filterGames()"></div>
        <div class="games-grid">${gamesHtml}</div>
      </div>
      <div class="right-column"><aside class="sidebar-profile">
        <div class="profile-top">${avatarWithFrame(player.avatarfull, prog.level, currentRank.color, 'avatar')}<div><h1>${esc(player.personaname)}</h1>${flairTitleHtml(prog.level)}<a class="profile-link" href="https://steamcommunity.com/profiles/${config.steamId}" target="_blank">Профиль Steam ↗</a></div></div>
        ${flairBadgesHtml(prog.level)}
        <div class="rank-container"><div class="rank-info"><span style="color: ${currentRank.color};">${currentRank.icon} Ур. ${prog.level} · ${currentRank.name}</span><span class="num">${prog.lifetime_xp} XP</span></div><div class="rank-bar"><div class="rank-fill" style="width: ${xpPerc}%; background: ${currentRank.color};"></div></div></div>
        <div class="stat-grid"><div class="stat"><span class="stat-v num">${totalAch}</span><span class="stat-k">ачивок</span></div><div class="stat"><span class="stat-v num is-gold">${perfectGames}</span><span class="stat-k">платин</span></div><div class="stat"><span class="stat-v num">${allGames.length}</span><span class="stat-k">игр</span></div></div>
        <nav class="nav-list">
          <a href="/challenges" class="nav-link"><i class=ic-flame></i>Испытания${readyQuests ? '<span class="nav-badge" title="Готово к получению">' + readyQuests + '</span>' : ''}</a>
          <a href="/progression" class="nav-link"><i class=ic-trophy></i>Прогрессия<span class="nav-meta">ур. ${prog.level}</span></a>
          <a href="/goals" class="nav-link"><i class=ic-target></i>Мои цели</a>
          <a href="/compare" class="nav-link"><i class=ic-swords></i>Сравнить с другом</a>
          <button onclick="randomGame()" class="nav-link"><i class=ic-dice></i>Случайная игра</button>
          <div class="nav-sep"></div>
          <a href="/faq" class="nav-link"><i class=ic-help></i>FAQ</a>
          <a href="/settings" class="nav-link"><i class=ic-sliders></i>Настройки</a>
          <a href="/logout" class="nav-link"><i class=ic-arrow-left></i>Выйти</a>
        </nav>
      </aside></div>
    </div></div>
    <script>
      function filterGames() { const q = document.getElementById('searchInput').value.toLowerCase(); document.querySelectorAll('.game-cover-card').forEach(c => { c.style.display = c.querySelector('.game-cover-title').textContent.toLowerCase().includes(q) ? '' : 'none'; }); }
      function showToast(msg, type) { const c = document.getElementById('toast-container'); const t = document.createElement('div'); t.className = 'toast ' + (type || ''); t.textContent = msg; c.appendChild(t); setTimeout(() => { t.style.animation = 'fadeOut .3s forwards'; setTimeout(() => t.remove(), 300); }, 7000); }
      const GOAL_NOTICES = ${JSON.stringify(goalNotices).replace(/</g, '\\u003c')};
      GOAL_NOTICES.forEach((n, i) => setTimeout(() => showToast(n.text, n.type), 400 + i * 600));
      (function () { const w = document.getElementById('insightsWrap'); if (!w) return; try { if (localStorage.getItem('insights-closed') === '1') w.open = false; w.addEventListener('toggle', () => localStorage.setItem('insights-closed', w.open ? '0' : '1')); } catch (e) {} })();
      function randomGame() { const c = Array.from(document.querySelectorAll('.game-cover-card')).filter(x => x.style.display !== 'none'); if(c.length) window.location.href = c[Math.floor(Math.random() * c.length)].href; }
    </script></body></html>
  `);
});

app.get('/challenges', (req, res) => {
  const config = getConfig(); if (!config.steamId || !config.apiKey) return res.redirect('/');
  
  // ПРИНУДИТЕЛЬНОЕ ОБНОВЛЕНИЕ ПРОГРЕССА ПЕРЕД ПОКАЗОМ
  let allGames = []; if (fs.existsSync(dataFile())) allGames = JSON.parse(fs.readFileSync(dataFile(), 'utf8'));
  let totalAch = 0, perfectGames = 0; allGames.forEach(g => { if (g.unlocked) totalAch += g.unlocked; if (g.percent === 100) perfectGames++; });
  let pearlsCount = 0; if (fs.existsSync(pearlsFile())) { try { pearlsCount = JSON.parse(fs.readFileSync(pearlsFile(), 'utf8')).length; } catch(e){} }
  const prog = getProgressionSynced();

  let data = checkAndResetChallenges();
  if (updateQuestProgress(data, { totalAch, totalPlat: perfectGames, totalPearls: pearlsCount, level: prog.level })) saveChallengesData(data);

  let allQ = [...data.daily, ...data.weekly, ...data.eternal, ...data.game, ...data.level];
  let fType = req.query.type || 'all'; let sBy = req.query.sort || 'default';
  const readyList = allQ.filter(q => q.status === 'completed'); const readyXp = readyList.reduce((a, q) => a + (q.xp || 0), 0);
  let filtered = allQ; if (fType !== 'all') filtered = filtered.filter(q => q.type === fType);
  if (sBy === 'xp') filtered.sort((a,b) => b.xp - a.xp); else if (sBy === 'progress') filtered.sort((a,b) => (b.progress/b.target) - (a.progress/a.target));
  else { // по умолчанию: готовые к получению первыми, затем блоки по типу, внутри блока карточки одной редкости идут подряд
    const ti = t => QUEST_LISTS.indexOf(t), tr = r => { const i = TIER_ORDER.indexOf(r); return i === -1 ? TIER_ORDER.length : i; };
    filtered.sort((a, b) => ((b.status === 'completed') - (a.status === 'completed')) || (ti(a.type) - ti(b.type)) || (tr(a.rarity) - tr(b.rarity)));
  }

  const render = (q) => {
    const p = Math.max(0, Math.min(100, Math.round((q.progress / q.target) * 100) || 0));
    const rC = rarityColor(q.rarity); const isC = q.status === 'completed';
    const cover = q.type === 'game' && q.appid ? '<img class="quest-cover" src="https://cdn.akamai.steamstatic.com/steam/apps/' + q.appid + '/header.jpg" alt="" loading="lazy" onerror="this.style.display=\'none\'">' : '';
    return '<div class="quest' + (isC ? ' is-ready' : '') + '" style="--tier: ' + rC + ';" onclick="window.location.href=\'/challenge/' + encodeURIComponent(q.id) + '\'">' +
      '<div class="quest-head">' + cover + '<div class="quest-meta"><div class="quest-kind"><span>' + (TYPE_RU[q.type] || 'Квест') + '</span><span class="quest-tier">' + (RARITY_RU[q.rarity] || 'Обычный') + '</span></div><div class="quest-title">' + esc(q.title) + '</div></div></div>' +
      '<div class="quest-desc">' + esc(q.desc) + '</div>' +
      '<div class="quest-progress"><span class="num">' + questProgressText(q) + '</span><span class="quest-xp num">+' + q.xp + ' XP</span></div>' +
      '<div class="progress-track"><div class="progress-fill" style="width: ' + p + '%;"></div></div>' +
      '<div class="quest-foot">' + (isC ? '<a href="/api/challenge/claim/' + q.type + '/' + encodeURIComponent(q.id) + '" class="btn btn-primary btn-sm" onclick="event.stopPropagation();"><i class=ic-gift></i>Забрать</a>' : 'В процессе') + '</div>' +
    '</div>';
  };

  const TABS = [['all', 'Все'], ['daily', 'Ежедневные'], ['weekly', 'Еженедельные'], ['eternal', 'Вечные'], ['game', 'Игровые'], ['level', 'Уровневые']];
  const tabsHtml = TABS.map(([k, label]) => { const n = k === 'all' ? allQ.length : allQ.filter(q => q.type === k).length; return '<a href="/challenges?type=' + k + '" class="' + (fType === k ? 'is-active' : '') + '">' + label + '<span class="num muted">' + n + '</span></a>'; }).join('');
  const sub = readyList.length ? 'К получению: <span class="num">' + readyList.length + '</span> · <span class="num">+' + readyXp + ' XP</span>' : 'Пока нечего забирать';

  res.send(`
    <!DOCTYPE html><html lang="ru"><head><meta charset="UTF-8"><title>Испытания</title><link rel="stylesheet" href="/style.css">${themeScript}</head>
    <body><div class="container">
      <header class="page-head"><div><h1><i class=ic-flame></i>Испытания</h1><div class="page-sub">${sub}</div></div>
        <div style="display: flex; gap: 8px;">${readyList.length > 1 ? '<a href="/api/challenge/claim-all" class="btn btn-primary btn-sm"><i class=ic-gift></i>Забрать всё</a>' : ''}<a href="/dashboard" class="btn btn-secondary btn-sm"><i class=ic-arrow-left></i>Назад</a></div></header>
      <div class="toolbar"><div class="seg">${tabsHtml}</div></div>
      <div class="quest-grid">${filtered.map(render).join('') || '<div class="empty-state"><h2>Здесь пусто</h2></div>'}</div>
    </div></body></html>
  `);
});

app.get('/challenge/:id', (req, res) => {
  const config = getConfig(); if (!config.steamId || !config.apiKey) return res.redirect('/');
  let data = checkAndResetChallenges(); let allQ = [...data.daily, ...data.weekly, ...data.eternal, ...data.game, ...data.level, ...data.history];
  let q = allQ.find(x => x.id === req.params.id); if (!q) return res.redirect('/challenges');
  const rC = rarityColor(q.rarity);
  const pct = Math.max(0, Math.min(100, Math.round((q.progress / q.target) * 100) || 0));
  const isGame = q.type === 'game' && q.appid;
  const claimed = data.history.some(h => h.id === q.id);
  const done = q.status === 'completed';
  const left = isGame && q.total ? Math.max(0, q.total - (q.unlocked || 0)) : null;
  const sideText = left !== null ? (left > 0 ? 'осталось ' + left : 'все получены') : pct + '%';
  const action = claimed ? '<span style="color: var(--good); font-weight: 500;">Получено</span>'
    : (done ? '<a href="/api/challenge/claim/' + q.type + '/' + encodeURIComponent(q.id) + '" class="btn btn-primary"><i class=ic-gift></i>Забрать</a>' : '<span class="muted">В процессе</span>');
  const cover = isGame ? '<img class="quest-detail-cover" src="https://cdn.akamai.steamstatic.com/steam/apps/' + q.appid + '/header.jpg" alt="" onerror="this.style.display=\'none\'">' : '';
  const gameLink = isGame ? '<a href="/api/achievements/' + q.appid + '?name=' + encodeURIComponent(q.gameName || q.title) + '" class="btn btn-secondary btn-sm" style="margin-top: 16px;">Открыть достижения игры</a>' : '';
  res.send(`
    <!DOCTYPE html><html lang="ru"><head><meta charset="UTF-8"><title>${esc(q.title)}</title><link rel="stylesheet" href="/style.css">${themeScript}</head>
    <body><div class="container" style="max-width: 860px;">
      <header class="page-head"><div class="page-sub" style="margin: 0;">Испытания</div><a href="/challenges" class="btn btn-secondary btn-sm"><i class=ic-arrow-left></i>Назад</a></header>
      <div class="quest-detail" style="--tier: ${rC};">
        <div class="quest-detail-top">
          ${cover}
          <div class="quest-detail-body">
            <div class="quest-kind"><span>${TYPE_RU[q.type] || 'Квест'}</span><span class="quest-tier">${RARITY_RU[q.rarity] || 'Обычный'}</span></div>
            <h1>${esc(q.title)}</h1>
            <p>${esc(q.desc)}</p>
            ${gameLink}
          </div>
        </div>
        <div class="quest-detail-progress">
          <div class="row"><span class="big num" style="color: ${done ? 'var(--good)' : 'var(--text)'};">${questProgressText(q)}</span><span class="muted num">${sideText}</span></div>
          <div class="progress-track" style="height: 8px;"><div class="progress-fill" style="width: ${pct}%;"></div></div>
        </div>
        <div class="quest-detail-foot"><span class="xp num">+${q.xp} XP</span>${action}</div>
      </div>
    </div></body></html>
  `);
});

app.get('/api/challenge/claim-all', (req, res) => {
  let data = getChallengesData();
  QUEST_LISTS.forEach(k => { data[k] = data[k].filter(q => {
    if (q.status !== 'completed') return true;
    const r = addXp(q.xp, 'challenge', q.id, 'Квест: ' + q.title);
    if (r === false || r.success) { q.completedAt = Date.now(); data.history.push(q); return false; }
    return true;
  }); });
  saveChallengesData(data);
  res.redirect('/challenges?claimed=true');
});

app.get('/api/challenge/claim/:type/:id', (req, res) => {
  const { type, id } = req.params; let data = getChallengesData();
  let list = [], idx = -1;
  for (const k of QUEST_LISTS) { const i = data[k].findIndex(c => c.id === id && c.status === 'completed'); if (i !== -1) { list = data[k]; idx = i; break; } }
  
  if (idx !== -1) { 
    const q = list[idx]; 
    // Проверка, что опыт реально начислился (защита от дублей)
    const xpResult = addXp(q.xp, 'challenge', q.id, 'Квест: ' + q.title); 
    if (xpResult === false || xpResult.success) {
      list.splice(idx, 1); 
      q.completedAt = Date.now(); 
      data.history.push(q); 
      saveChallengesData(data); 
    }
  }
  res.redirect('/challenges?claimed=true');
});

// ==========================================
// СТРАНИЦА ПРОГРЕССИИ (КРАСИВАЯ)
// ==========================================
app.post('/api/prestige', (req, res) => {
  let prog = getProgression();
  if (prog.level >= 100) {
    prog.prestige_level = (prog.prestige_level || 0) + 1;
    prog.level = 1;
    prog.current_xp = 0;
    // Ранг сбрасывается на первый
    prog.rank_id = 1;
    prog.history.push({ date: Date.now(), amount: 0, desc: 'Совершен Престиж ' + prog.prestige_level });
    saveProgression(prog);
  }
  res.redirect('/progression');
});

app.get('/progression', (req, res) => {
  const config = getConfig(); if (!config.steamId || !config.apiKey) return res.redirect('/');
  let prog = getProgressionSynced(); 
  let currentRank = RANKS.find(r => r.id === prog.rank_id) || RANKS[0];
  let nextRank = RANKS.find(r => r.id === currentRank.id + 1);
  let xpN = XP_TABLE[prog.level] || 0; 
  let p = prog.level === 100 ? 100 : Math.min(100, Math.round((prog.current_xp / xpN) * 100));

  // Следующая награда
  let nextRewardLevel = Object.keys(LEVEL_REWARDS).find(l => Number(l) > prog.level);
  let nextReward = nextRewardLevel ? { level: nextRewardLevel, ...LEVEL_REWARDS[nextRewardLevel] } : null;

  // Испытание ранга
  let rankChall = nextRank ? RANK_CHALLENGES[nextRank.id] : null;
  const stNow = getQuestStats();
  const chVal = rankChall ? Math.min(rankChall.target, rankChallengeValue(rankChall, stNow)) : 0;
  const chPct = rankChall ? Math.round(chVal / rankChall.target * 100) : 100;
  const lvlOk = nextRank ? prog.level >= nextRank.min : true;
  const reqRow = (ok, text, val) => '<div class="req ' + (ok ? 'is-ok' : '') + '"><span class="req-mark">' + (ok ? '<i class=ic-check></i>' : '') + '</span><span>' + text + '</span><span class="num">' + val + '</span></div>';
  const rankWidget = nextRank ? '<div class="feature-name" style="color: ' + nextRank.color + ';">Ранг «' + nextRank.name + '»</div><div class="req-list">' + reqRow(lvlOk, 'Уровень ' + nextRank.min, prog.level + ' / ' + nextRank.min) + (rankChall ? reqRow(chPct >= 100, rankChall.desc, chVal + ' / ' + rankChall.target) : '') + '</div>' + (rankChall ? '<div class="progress-track" style="margin-top: 14px;"><div class="progress-fill" style="width: ' + chPct + '%; background: ' + nextRank.color + ';"></div></div>' : '') : '<p class="muted">Достигнут максимальный ранг.</p>';

  const nodes = RANKS.map(r => '<div class="rank-node ' + (r.id === currentRank.id ? 'active' : (r.id < currentRank.id ? 'completed' : '')) + '" style="--c: ' + r.color + ';"><div class="rank-node-icon">' + r.icon + '</div><div class="rank-node-name">' + r.name + '</div></div>').join('');
  // Награды: рамки показываются как реальные кольца вокруг аватара, значки и титулы - иконкой
  const frameNow = activeFrame(prog.level); const flairNow = profileFlair(prog.level);
  const KIND_RU = { badge: 'Значок', frame: 'Рамка', title: 'Титул' };
  const rewardArt = r => r.type === 'frame' ? '<span class="ring ring-' + (r.frame || FRAME_CLS[r.icon] || 'bronze') + '"></span>' : r.icon;
  const rewardLevels = Object.keys(LEVEL_REWARDS).map(Number);
  const gotCount = rewardLevels.filter(l => prog.level >= l).length;
  const nextLvl = rewardLevels.find(l => l > prog.level);
  const rewards = rewardLevels.map(l => {
    const r = LEVEL_REWARDS[l]; const got = prog.level >= l;
    const state = (frameNow && l === frameNow.level) ? 'Надета' : (l === flairNow.titleLevel) ? 'Надет' : got ? '<i class=ic-check></i>' : (l === nextLvl ? 'ещё ' + (l - prog.level) : '');
    return '<div class="reward ' + (got ? 'is-got' : (l === nextLvl ? 'is-next' : 'is-locked')) + '" data-type="' + r.type + '"><div class="reward-art">' + rewardArt(r) + '</div><div class="reward-info"><div class="reward-name">' + r.name + '</div><div class="reward-kind">' + (KIND_RU[r.type] || 'Награда') + ' · ур. ' + l + '</div></div><div class="reward-state num">' + state + '</div></div>';
  }).join('');
  const typeCount = t => rewardLevels.filter(l => LEVEL_REWARDS[l].type === t).length;
  const rewardTabs = [['all', 'Все', rewardLevels.length], ['badge', 'Значки', typeCount('badge')], ['frame', 'Рамки', typeCount('frame')], ['title', 'Титулы', typeCount('title')]].map(([k, label, n], i) => '<button type="button" data-type="' + k + '" class="' + (i === 0 ? 'is-active' : '') + '">' + label + '<span class="num muted">' + n + '</span></button>').join('');

  res.send(`
    <!DOCTYPE html><html lang="ru"><head><meta charset="UTF-8"><title>Прогрессия</title><link rel="stylesheet" href="/style.css">${themeScript}</head>
    <body><div class="container">
      <header class="page-head"><h1><i class=ic-trophy></i>Прогрессия</h1><a href="/dashboard" class="btn btn-secondary btn-sm"><i class=ic-arrow-left></i>Назад</a></header>

      <div class="rank-hero" style="--rank: ${currentRank.color};">
        <div class="rank-emblem">${currentRank.icon}</div>
        <div class="rank-hero-body">
          <div class="rank-title">${currentRank.name}</div>
          <div class="rank-desc">${currentRank.desc}</div>
          <div class="rank-level">Уровень <b>${prog.level}</b>${prog.prestige_level > 0 ? '<span class="chip">Престиж ' + prog.prestige_level + '</span>' : ''}</div>
          <div class="progress-track"><div class="progress-fill" style="width: ${p}%;"></div></div>
          <div class="rank-xp-line"><span>${prog.current_xp} / ${xpN} XP</span><span>всего ${prog.lifetime_xp} XP</span></div>
          ${prog.level >= 100 ? '<form action="/api/prestige" method="POST" style="margin-top: 18px;"><button class="btn btn-primary"><i class=ic-star></i>Совершить престиж</button></form>' : ''}
        </div>
      </div>

      <div class="rank-path">${nodes}</div>

      <div class="grid-2">
        <div class="widget-card">
          <div class="widget-title"><i class=ic-trending></i>Следующая награда</div>
          ${nextReward ? '<div class="feature"><div class="feature-icon">' + rewardArt(nextReward) + '</div><div><div class="feature-name">' + nextReward.name + '</div><div class="feature-sub">откроется на ' + nextReward.level + ' уровне</div></div></div>' : '<p class="muted">Все награды открыты.</p>'}
        </div>
        <div class="widget-card">
          <div class="widget-title"><i class=ic-swords></i>Испытание ранга</div>
          ${rankWidget}
        </div>
      </div>

      <div class="widget-card">
        <div class="widget-title"><i class=ic-gift></i>Коллекция наград<span class="widget-title-meta num">${gotCount} / ${rewardLevels.length}</span></div>
        <div class="toolbar" style="margin-bottom: 14px;"><div class="seg" id="rewardTabs">${rewardTabs}</div></div>
        <div class="reward-grid">${rewards}</div>
      </div>
    </div>
    <script>
      document.querySelectorAll('#rewardTabs button').forEach(b => b.addEventListener('click', () => {
        const t = b.dataset.type;
        document.querySelectorAll('#rewardTabs button').forEach(x => x.classList.toggle('is-active', x === b));
        document.querySelectorAll('.reward').forEach(r => { r.style.display = (t === 'all' || r.dataset.type === t) ? '' : 'none'; });
      }));
    </script></body></html>
  `);
});

app.get('/settings', (req, res) => {
  const config = getConfig(); if (!config.steamId || !config.apiKey) return res.redirect('/');
  let all = []; if (fs.existsSync(dataFile())) all = JSON.parse(fs.readFileSync(dataFile(), 'utf8'));
  const loadedCount = all.filter(g => g.percent !== null).length;
  const noAchCount = all.filter(g => g.noAch || (g.total === 0 && g.percent !== null)).length;
  const gWithAch = all.filter(g => g.total > 0).map(g => g.appid);
  const gStale = all.filter(g => g.needsRefresh && !g.noAch).map(g => ({ appid: g.appid, name: g.name }));

  res.send(`
    <!DOCTYPE html><html lang="ru"><head><meta charset="UTF-8"><title>Настройки</title><link rel="stylesheet" href="/style.css">${themeScript}</head>
    <body><div id="toast-container" class="toast-container"></div><div class="container"><header class="page-head"><h1>⚙️ Настройки</h1><a href="/dashboard" class="btn btn-secondary btn-sm"><i class=ic-arrow-left></i>Назад</a></header>
      <div class="settings-grid">
        <div class="widget-card"><div class="widget-title">🎨 Тема</div><div class="theme-selector" style="justify-content:flex-start;"><div class="theme-btn theme-neon" onclick="setTheme('neon')"></div><div class="theme-btn theme-steam" onclick="setTheme('steam')"></div><div class="theme-btn theme-toxic" onclick="setTheme('toxic')"></div><div class="theme-btn theme-blood" onclick="setTheme('blood')"></div></div></div>
        
        <div class="widget-card"><div class="widget-title">🗄️ База Steam</div><p style="color:var(--text-muted);font-size:13px;margin-bottom:15px;">Синхронизирует список игр и время в них, затем сам загружает ачивки: у новых игр и у тех, где ты играл с прошлого раза.</p><p class="sync-stat">В библиотеке <b>${all.length}</b> игр · ачивки загружены для <b>${loadedCount}</b>${noAchCount ? ' · без ачивок <b>' + noAchCount + '</b>' : ''}</p><a href="/api/sync" class="btn btn-secondary" style="width:100%;">🔄 Обновить базу</a><div id="prog-sync" class="sync-progress"></div><a href="/api/refresh-all" class="sync-all">Перепроверить ачивки во всех играх</a></div>
        
        
        <div class="widget-card"><div class="widget-title">💎 Жемчужины</div><p style="color:var(--text-muted);font-size:13px;margin-bottom:15px;">Игр с ачивками: <b>${gWithAch.length}</b>.</p><button onclick="loadPearls()" class="btn btn-secondary" style="width:100%;border-color:var(--accent);color:var(--accent);">💎 Найти все жемчужины</button><div id="prog-pearls" style="text-align:center;margin-top:10px;"></div></div>
      </div>
    </div>
    <script>
      const staleAch = ${JSON.stringify(gStale).replace(/</g, '\\u003c')};
      const gamesWithAch = ${JSON.stringify(gWithAch)};
      function showToast(m,t='info'){const c=document.getElementById('toast-container'),ts=document.createElement('div');ts.className='toast '+t;ts.innerText=m;c.appendChild(ts);setTimeout(()=>ts.remove(),3000);} 
      function markTheme(t){document.querySelectorAll('.theme-btn').forEach(b=>b.classList.toggle('active',b.classList.contains('theme-'+t)));}
      function setTheme(t){localStorage.setItem('app-theme',t);document.body.className=(t==='neon'?'':'theme-'+t);markTheme(t);showToast('Тема изменена','success');}
      document.addEventListener('DOMContentLoaded',()=>markTheme(localStorage.getItem('app-theme')||'neon')); 
      async function refreshStale(){
        const p=document.getElementById('prog-sync'); let gained=0, games=0;
        for(let i=0;i<staleAch.length;i++){
          p.textContent='Обновляю ачивки: '+(i+1)+' из '+staleAch.length+' · '+staleAch[i].name;
          try{const r=await (await fetch('/api/sync-bg/'+staleAch[i].appid)).json(); if(r.gained>0){gained+=r.gained;games++;}}catch(e){}
          await new Promise(r=>setTimeout(r,200));
        }
        const pl=(n,a)=>{const m=n%100,k=n%10;return (m>10&&m<20)?a[2]:(k===1?a[0]:(k>=2&&k<=4?a[1]:a[2]));};
        p.textContent=gained>0?('Готово: +'+gained+' '+pl(gained,['новое достижение','новых достижения','новых достижений'])+' в '+games+' '+(games%10===1&&games%100!==11?'игре':'играх')):'Готово: новых достижений нет';
        showToast(p.textContent,'success'); setTimeout(()=>location.reload(),2500);
      }
      document.addEventListener('DOMContentLoaded',()=>{ if(staleAch.length) refreshStale(); });
      async function loadPearls(){const p=document.getElementById('prog-pearls');for(let i=0;i<gamesWithAch.length;i++){p.innerText='Сканируем ' + (i+1) + ' из ' + gamesWithAch.length + '...';try{await fetch('/api/pearls/collect/'+gamesWithAch[i]);}catch(e){}await new Promise(r=>setTimeout(r,200));}p.innerText='Готово!';setTimeout(()=>location.reload(),1500);}
    </script></body></html>
  `);
});

app.get('/api/refresh-all', (req, res) => {
  try {
    if (fs.existsSync(dataFile())) {
      const all = JSON.parse(fs.readFileSync(dataFile(), 'utf8'));
      all.forEach(g => { if (g.percent !== null && !g.noAch) g.needsRefresh = true; });
      fs.writeFileSync(dataFile(), JSON.stringify(all, null, 2), 'utf8');
    }
  } catch (e) { console.error('[refresh-all]', e.message); }
  res.redirect('/settings?auto=1');
});

app.get('/api/sync-bg/:appid', async (req, res) => {
  const config = getConfig(); if (!config.steamId || !config.apiKey) return res.status(401).json({error:'Unauth'});
  let name = 'Игра'; if(fs.existsSync(dataFile())){const a=JSON.parse(fs.readFileSync(dataFile(),'utf8'));const f=a.find(g=>String(g.appid)===String(req.params.appid));if(f)name=f.name;}
  let prevUnlocked = 0; try { if (fs.existsSync(dataFile())) { const f = JSON.parse(fs.readFileSync(dataFile(), 'utf8')).find(g => String(g.appid) === String(req.params.appid)); if (f) prevUnlocked = f.unlocked || 0; } } catch (e) {}
  try { const d = await fetchAndSaveGameData(req.params.appid, name, config); const now = d && d.achList ? d.achList.filter(a => a.isUnlocked).length : prevUnlocked; res.json({ success: true, gained: Math.max(0, now - prevUnlocked) }); } catch (e) { res.json({ success: false }); }
});

app.get('/api/pearls/collect/:appid', async (req, res) => {
  const config = getConfig(); if (!config.steamId || !config.apiKey) return res.status(401).json({error:'Unauth'});
  const appId = req.params.appid; let gameName = 'Игра';
  if (fs.existsSync(dataFile())) { const all = JSON.parse(fs.readFileSync(dataFile(), 'utf8')); const f = all.find(g => String(g.appid) === String(appId)); if(f) gameName = f.name; }
  try {
    const pRes = await axios.get(`https://api.steampowered.com/ISteamUserStats/GetPlayerAchievements/v1/?key=${config.apiKey}&steamid=${config.steamId}&appid=${appId}&l=russian`);
    const pStats = pRes.data?.playerstats;
    if (pStats && pStats.achievements) {
      const gRes = await axios.get(`https://api.steampowered.com/ISteamUserStats/GetGlobalAchievementPercentagesForApp/v2/?gameid=${appId}`);
      const gStats = gRes.data?.achievementpercentages?.achievements || [];
      const gPerc = {}; gStats.forEach(s => { gPerc[s.name] = s.percent; });
      const sRes = await axios.get(`https://api.steampowered.com/ISteamUserStats/GetSchemaForGame/v2/?key=${config.apiKey}&appid=${appId}&l=russian`);
      const sAch = sRes.data?.game?.availableGameStats?.achievements || [];
      let pearls = []; if (fs.existsSync(pearlsFile())) { try { pearls = JSON.parse(fs.readFileSync(pearlsFile(), 'utf8')); } catch(e){} }
      let upd = false;
      pStats.achievements.forEach(pAch => {
        if (pAch.achieved === 1) {
          const gP = gPerc[pAch.apiname];
          if (gP !== undefined) {
            const p = Number(gP);
            if (p > 0 && p <= 5 && !pearls.find(pr => String(pr.appid) === String(appId) && pr.apiname === pAch.apiname)) {
              const sch = sAch.find(s => s.name === pAch.apiname) || {};
              pearls.push({ appid: appId, gameName, apiname: pAch.apiname, title: sch.displayName || 'Скрытое', icon: sch.icon, globalPercent: p });
              upd = true;
            }
          }
        }
      });
      if (upd) { pearls.sort((a, b) => a.globalPercent - b.globalPercent); fs.writeFileSync(pearlsFile(), JSON.stringify(pearls.slice(0, 50), null, 2), 'utf8'); }
    }
    res.json({ success: true });
  } catch (error) { res.json({ success: false }); }
});

app.get('/api/sync', async (req, res) => {
  const config = getConfig(); if (!config.steamId || !config.apiKey) return res.redirect('/');
  try {
    const r = await axios.get('https://api.steampowered.com/IPlayerService/GetOwnedGames/v1/?key=' + config.apiKey + '&steamid=' + config.steamId + '&include_appinfo=true&include_played_free_games=true');
    let ext = {}; if(fs.existsSync(dataFile())){JSON.parse(fs.readFileSync(dataFile(),'utf8')).forEach(g=>{ext[g.appid]=g;});}
    const owned = r.data && r.data.response && r.data.response.games; if (!owned) { console.error('[sync] GetOwnedGames вернул пустой ответ: проверь SteamID64, API-ключ и что в Steam открыты "Данные об играх" (Конфиденциальность)'); return res.redirect('/settings'); }
    let stale = 0;
    let sd = owned.map(g => {
      const base = ext[g.appid] || { appid: g.appid, name: g.name || 'Игра', total: 0, unlocked: 0, percent: null };
      const pt = g.playtime_forever || 0;
      // Игра уже загружена, и в неё играли после последней загрузки ачивок: пометить на автообновление
      const playedSince = (g.rtime_last_played || 0) * 1000 > (base.lastSynced || 0) || (base.playtimeMin !== undefined && pt > base.playtimeMin);
      const notLoaded = base.percent === null || base.hunterValue === undefined; // ачивки ещё ни разу не загружались
      if (!base.noAch && (notLoaded || playedSince)) { base.needsRefresh = true; }
      if (base.needsRefresh) stale++;
      base.playtimeMin = pt; return base;
    });
    fs.writeFileSync(dataFile(), JSON.stringify(sd, null, 2), 'utf8'); res.redirect('/settings' + (stale ? '?auto=1' : ''));
  } catch (e) { console.error('[sync] ошибка:', e.response ? e.response.status : e.message); res.redirect('/settings'); }
});

app.get('/api/achievements/:appid', async (req, res) => {
  const config = getConfig(); if (!config.steamId || !config.apiKey) return res.redirect('/');
  let name = req.query.name || 'Игра';
  try { if (fs.existsSync(dataFile())) { const sg = JSON.parse(fs.readFileSync(dataFile(), 'utf8')).find(g => String(g.appid) === String(req.params.appid)); if (sg && sg.name) name = sg.name; } } catch (e) {} // настоящее название игры (в ссылках поиска нужно оно)
  try {
    const data = await fetchAndSaveGameData(req.params.appid, name, config);
    if(!data) return res.send(`<!DOCTYPE html><html lang="ru"><head><meta charset="UTF-8"><title>Нет достижений</title><link rel="stylesheet" href="/style.css">${themeScript}</head><body><div class="container" style="max-width: 560px; padding-top: 80px !important;"><div class="empty-state"><h2>У этой игры нет достижений</h2><p style="margin-bottom: 16px;">Steam не отдал для неё список.</p><a href="/dashboard" class="btn btn-secondary">Назад</a></div></div></body></html>`);
    const html = data.achList.map(a => {
      const icon = a.schemaAch.icon ? (a.isUnlocked ? a.schemaAch.icon : a.schemaAch.icongray) : '';
      // У неполученных ачивок: поиск по «название игры + название ачивки» на YouTube, в Steam (руководства игры) и в Google
      const achName = a.schemaAch.displayName || 'hidden achievement';
      const q = encodeURIComponent(name + ' ' + achName);
      const links = a.isUnlocked ? '' : '<span class="ach-links">' +
        '<a class="btn-yt" href="https://www.youtube.com/results?search_query=' + q + '" target="_blank" rel="noopener noreferrer">YT</a>' +
        '<a class="btn-steam" href="https://steamcommunity.com/app/' + encodeURIComponent(req.params.appid) + '/guides/?searchText=' + encodeURIComponent(achName) + '" target="_blank" rel="noopener noreferrer">Steam</a>' +
        '<a class="btn-google" href="https://www.google.com/search?q=' + q + '" target="_blank" rel="noopener noreferrer">Google</a></span>';
      return `<div class="ach-card ${a.isUnlocked ? 'unlocked' : 'locked'}"><img src="${icon}" class="ach-icon"><div class="ach-content"><div class="ach-title-row"><h3 class="ach-title">${a.schemaAch.displayName || 'Скрытое'}</h3></div><p class="ach-desc">${a.customDesc || a.schemaAch.description || 'Описание скрыто'}</p><div class="ach-footer"><span class="${a.isUnlocked ? 'ach-status-unlocked' : 'ach-status-locked'}">${a.isUnlocked ? 'ПОЛУЧЕНО' : 'НЕ ПОЛУЧЕНО'}</span>${links}</div></div></div>`;
    }).join('');
    const unlockedN = data.achList.filter(a => a.isUnlocked).length;
    res.send(`<!DOCTYPE html><html lang="ru"><head><meta charset="UTF-8"><title>${esc(name)}</title><link rel="stylesheet" href="/style.css">${themeScript}</head><body><div class="container" style="max-width: 900px;"><header class="page-head"><div><h1>${esc(name)}</h1><div class="page-sub"><span class="num">${unlockedN} / ${data.achList.length}</span> достижений · <span class="num">${data.percent}%</span></div></div><a href="/dashboard" class="btn btn-secondary btn-sm"><i class=ic-arrow-left></i>Назад</a></header><div class="progress-track" style="margin: -6px 0 20px; height: 6px;"><div class="progress-fill" style="width: ${data.percent}%;"></div></div><div>${html}</div></div></body></html>`);
  } catch(e) { console.error('[achievements]', e.response ? e.response.status : e.message); res.send('Ошибка загрузки: ' + (e.response ? 'Steam ответил ' + e.response.status : e.message) + '. Подробности в консоли сервера.'); }
});

app.get('/goals', async (req, res) => {
  const config = getConfig(); if (!config.steamId || !config.apiKey) return res.redirect('/');
  resolveGoals();
  let all = []; if(fs.existsSync(dataFile())) all = JSON.parse(fs.readFileSync(dataFile(), 'utf8'));
  let saved = all.filter(g => g.total > 0 && g.percent !== null && g.percent < 100).sort((a,b) => a.name.localeCompare(b.name));
  let goals = []; if(fs.existsSync(goalsFile())) goals = JSON.parse(fs.readFileSync(goalsFile(), 'utf8'));
  let opts = saved.map(g => `<option value="${g.appid}" data-rem="${g.total - g.unlocked}">${g.name} (осталось ${g.total - g.unlocked})</option>`).join('');
  const heat = generateHeatmapHTML();
  const doneGoals = goals.filter(g => g.status === 'completed' || g.status === 'failed').sort((a, b) => (b.completedAt || 0) - (a.completedAt || 0)).slice(0, 10);
  const historyHtml = doneGoals.length ? '<div class="widget-card"><div class="widget-title">История</div>' + doneGoals.map(g => '<div class="goal-row"><div class="goal-main"><b>' + esc(g.gameName) + '</b><span class="goal-meta">срок до ' + new Date(g.targetDate).toLocaleDateString('ru-RU') + (g.completedAt && g.status === 'completed' ? ' · закрыта ' + new Date(g.completedAt).toLocaleDateString('ru-RU') : '') + '</span></div>' + (g.status === 'completed' ? '<span class="chip chip-good">+' + g.xpReward + ' XP</span>' : '<span class="chip chip-low">не успел</span>') + '</div>').join('') + '</div>' : '';
  const goalRow = g => {
    const daysLeft = Math.ceil((new Date(g.targetDate) - new Date()) / 86400000);
    return `<div class="goal-row"><div class="goal-main"><b>${esc(g.gameName)}</b><span class="goal-meta">до ${new Date(g.targetDate).toLocaleDateString('ru-RU')} · <span class="num">${g.xpReward}</span> XP · ${daysLeft < 0 ? '<span class="goal-late">просрочена</span>' : 'осталось <span class="num">' + daysLeft + '</span> дн.'}</span></div><form action="/api/goal/cancel" method="POST" onsubmit="return confirm('Отменить цель?')"><input type="hidden" name="appid" value="${esc(g.appid)}"><button class="btn btn-secondary btn-sm">Отменить</button></form></div>`;
  };

  res.send(`
    <!DOCTYPE html><html lang="ru"><head><meta charset="UTF-8"><title>Цели</title><link rel="stylesheet" href="/style.css">${themeScript}</head>
    <body><div class="container"><header class="page-head"><h1>🎯 Цели</h1><a href="/dashboard" class="btn btn-secondary btn-sm"><i class=ic-arrow-left></i>Назад</a></header>
      <div class="goals-layout">
        <div class="stack-col">
          <div class="widget-card"><div class="widget-title">Новая цель</div><form action="/api/goal/add" method="POST" style="display:flex;flex-direction:column;gap:10px;"><select name="appid" class="goal-input" required>${opts}</select><input type="date" name="targetDate" class="goal-input" required min="${new Date().toISOString().split('T')[0]}"><button class="btn btn-primary">Установить</button></form></div>
          ${heat}
        </div>
        <div class="stack-col">
          <div class="widget-card"><div class="widget-title">🔥 Активные</div>${goals.filter(g => g.status === 'active').map(goalRow).join('') || '<p class="muted">Нет целей</p>'}</div>
          ${historyHtml}
        </div>
      </div>
    </div></body></html>
  `);
});

app.post('/api/goal/cancel', (req, res) => {
  const appid = String(req.body.appid || '');
  try {
    if (fs.existsSync(goalsFile())) {
      const goals = JSON.parse(fs.readFileSync(goalsFile(), 'utf8'));
      fs.writeFileSync(goalsFile(), JSON.stringify(goals.filter(g => !(String(g.appid) === appid && g.status === 'active')), null, 2), 'utf8');
    }
  } catch (e) { console.error('[goal] отмена:', e.message); }
  res.redirect('/goals');
});

app.post('/api/goal/add', (req, res) => {
  const { appid, targetDate } = req.body; let all = []; if(fs.existsSync(dataFile())) all = JSON.parse(fs.readFileSync(dataFile(), 'utf8'));
  const game = all.find(g => String(g.appid) === String(appid)); if(!game || game.percent === 100) return res.redirect('/goals');
  const days = Math.ceil((new Date(targetDate) - new Date()) / (1000*60*60*24));
  if (!isFinite(days) || days < 0) return res.redirect('/goals');
  let mult = days <= 7 ? 2.5 : (days <= 14 ? 2.0 : (days <= 30 ? 1.5 : 1.0));
  let goals = []; if(fs.existsSync(goalsFile())) goals = JSON.parse(fs.readFileSync(goalsFile(), 'utf8'));
  goals = goals.filter(g => String(g.appid) !== String(appid));
  goals.push({ appid: String(appid), gameName: game.name, targetDate, xpReward: Math.round((game.total - game.unlocked) * 50 * mult), status: 'active' });
  fs.writeFileSync(goalsFile(), JSON.stringify(goals, null, 2), 'utf8'); res.redirect('/goals');
});

app.get('/compare', async (req, res) => {
  const config = getConfig(); if (!config.steamId || !config.apiKey) return res.redirect('/');
  let myD = fs.existsSync(dataFile()) ? JSON.parse(fs.readFileSync(dataFile(), 'utf8')) : []; let fD = []; if(fs.existsSync(friendFile())) fD = JSON.parse(fs.readFileSync(friendFile(), 'utf8'));
  let myA = 0, myP = 0; myD.forEach(g => { if(g.unlocked) myA += g.unlocked; if(g.percent === 100) myP++; });
  let fA = 0, fP = 0; fD.forEach(g => { if(g.unlocked) fA += g.unlocked; if(g.percent === 100) fP++; });
  const prog = getProgressionSynced(); const myRank = RANKS.find(r => r.id === prog.rank_id) || RANKS[0];
  const me = await getPlayer(config.steamId, config.apiKey); const friend = config.friendId ? await getPlayer(config.friendId, config.apiKey) : null;

  res.send(`
    <!DOCTYPE html><html lang="ru"><head><meta charset="UTF-8"><title>Дуэль</title><link rel="stylesheet" href="/style.css">${themeScript}</head>
    <body><div class="container"><header class="page-head"><h1>⚔️ Дуэль</h1><a href="/dashboard" class="btn btn-secondary btn-sm"><i class=ic-arrow-left></i>Назад</a></header>
      <div class="widget-card" style="margin-bottom:20px;"><form action="/api/friend/set" method="POST" style="display:flex;gap:10px;"><input type="text" name="friendId" class="input-field" placeholder="SteamID друга" value="${config.friendId||''}" style="flex-grow:1;"><button class="btn btn-primary">Сохранить</button></form>${config.friendId?`<a href="/api/friend/sync" class="btn btn-success" style="margin-top:10px;align-self:flex-start;">🔄 Синхронизировать</a>`:''}</div>
      ${config.friendId && fD.length > 0 ? `<div class="vs-container"><div class="vs-side ${myA>=fA?'winner':''}">${avatarWithFrame(me.avatarfull, prog.level, myRank.color, 'vs-avatar')}<div class="vs-name">${esc(me.personaname) || 'Вы'}</div>${flairTitleHtml(prog.level)}<div class="vs-rank" style="color:${myRank.color};">${myRank.icon} Ур.${prog.level}</div>${flairBadgesHtml(prog.level)}<div class="vs-stats"><div><span>Ачивок</span><b>${myA}</b></div><div><span>Платин</span><b>${myP}</b></div></div></div><div class="vs-vs">VS</div><div class="vs-side ${fA>myA?'winner':''}"><img src="${esc(friend.avatarfull)}" class="vs-avatar" alt=""><div class="vs-name">${esc(friend.personaname) || 'Друг'}</div><div class="vs-stats"><div><span>Ачивок</span><b>${fA}</b></div><div><span>Платин</span><b>${fP}</b></div></div></div></div>` : '<div class="empty-state"><h2>Соперника пока нет</h2><p>Введите SteamID друга и синхронизируйте его достижения.</p></div>'}
    </div></body></html>
  `);
});

app.post('/api/friend/set', (req, res) => { saveConfig({ ...getConfig(), friendId: req.body.friendId.trim() }); res.redirect('/compare'); });

app.get('/api/friend/sync', async (req, res) => {
  const config = getConfig(); if (!config.friendId || !config.apiKey) return res.redirect('/compare');
  try {
    const r = await axios.get('https://api.steampowered.com/IPlayerService/GetOwnedGames/v1/?key=' + config.apiKey + '&steamid=' + config.friendId + '&include_appinfo=true&include_played_free_games=true');
    let fD = [];
    for(let g of (r.data.response.games||[])) { if(g.playtime_forever>0){ try { const a = await axios.get('https://api.steampowered.com/ISteamUserStats/GetPlayerAchievements/v1/?key=' + config.apiKey + '&steamid=' + config.friendId + '&appid=' + g.appid); if(a.data?.playerstats?.achievements){ const t=a.data.playerstats.achievements.length, u=a.data.playerstats.achievements.filter(x=>x.achieved===1).length; if(t>0) fD.push({appid:g.appid,name:g.name,total:t,unlocked:u,percent:Math.round((u/t)*100)}); } } catch(e){} await new Promise(r=>setTimeout(r,300)); } }
    fs.writeFileSync(friendFile(), JSON.stringify(fD, null, 2), 'utf8'); res.redirect('/compare');
  } catch (e) { res.send('Ошибка'); }
});

app.get('/faq', (req, res) => {
  const config = getConfig(); if (!config.steamId || !config.apiKey) return res.redirect('/');
  // Таблицы и списки собираются из тех же данных, что использует приложение, поэтому всегда совпадают с настройками
  const rankRows = RANKS.map(r => '<tr><td><b style="color: ' + r.color + ';">' + r.name + '</b></td><td class="num">' + (r.min === 1 ? 'с начала' : 'с ' + r.min + ' ур.') + '</td><td>' + (RANK_CHALLENGES[r.id] ? RANK_CHALLENGES[r.id].desc : '—') + '</td></tr>').join('');
  const rewardList = type => Object.keys(LEVEL_REWARDS).map(Number).filter(l => LEVEL_REWARDS[l].type === type).map(l => '<b>' + l + '</b> ' + LEVEL_REWARDS[l].name.replace('Титул: ', '')).join(' · ');
  const xpExamples = [1, 10, 25, 50, 75, 99].map(l => '<code>' + l + ' → ' + (l + 1) + '</code>: ' + XP_TABLE[l] + ' XP').join('<br>');

  const SECTIONS = [
    { title: 'Начало работы', items: [
      ['Что это за приложение и где хранятся мои данные?', `<p>Achievement Hunter работает у вас на компьютере (адрес <code>http://localhost:3000</code>) и берёт данные из Steam Web API. Уровень, ранг, задания, цели и всё остальное, что считает приложение, лежит в обычных файлах рядом с ним, у каждого пользователя в своей папке. Наружу уходят только запросы к Steam.</p>`],
      ['Как войти в приложение?', `<p>Нажмите <b>«Войти через Steam»</b> на главной странице. Откроется сайт Steam, где нужно подтвердить вход. Пароль приложению не передаётся: оно узнаёт только ваш публичный SteamID64. После входа библиотека загрузится автоматически.</p>`],
      ['Нужен ли мне Steam API Key?', `<p>Зависит от того, как запущено приложение. Если владелец сервера задал общий ключ, вам ничего делать не нужно. Если приложение запущено у вас без общего ключа, после входа попросят вставить свой ключ один раз: получить его можно на <a href="https://steamcommunity.com/dev/apikey" target="_blank" rel="noopener">steamcommunity.com/dev/apikey</a> (в поле домена можно написать <code>localhost</code>).</p><div class="faq-note">Ключ личный: не публикуйте и не передавайте его. Он хранится в папке вашего пользователя и нигде не показывается.</div>`],
      ['Как выйти или сменить аккаунт?', `<p>Нажмите «Выйти» в боковом меню. Данные каждого аккаунта хранятся отдельно, поэтому при повторном входе всё будет на месте. Сменить API-ключ можно на главной странице после входа.</p>`],
      ['Можно ли обойтись без входа через Steam?', `<p>При запуске у себя без общего ключа на главной странице есть пункт <b>«Ввести данные вручную»</b>: SteamID64 (его показывает <a href="https://steamid.io" target="_blank" rel="noopener">steamid.io</a>) и API-ключ. На сервере с общим ключом ручной вход отключён.</p>`],
      ['Почему ничего не загружается или список игр пустой?', `<p>Почти всегда причина в приватности профиля. В Steam откройте <b>Профиль → Редактировать профиль → Приватность</b> и сделайте <b>открытыми</b> «Данные об играх» (Game details). Иначе Steam отдаёт пустой список или ошибку 403.</p><ul><li>Если у всех игр время «0 ч», выключите опцию «Всегда скрывать общее время в игре».</li><li>Для режима «Дуэль» профиль друга тоже должен быть открытым.</li></ul>`]
    ]},
    { title: 'Обновление данных', items: [
      ['Как обновить библиотеку и ачивки?', `<p>Откройте <b>Настройки → «Обновить базу»</b>. Приложение:</p><ol><li>забирает из Steam список ваших игр и время в них;</li><li>помечает игры, в которые вы играли после прошлого обновления, и игры, ачивки которых ещё ни разу не загружались;</li><li>сразу подтягивает ачивки для всех помеченных игр и показывает ход загрузки, а в конце итог вроде «+2 новых достижения в 1 игре».</li></ol><p>За новые ачивки начисляется XP, обновляются лента, цели и задания.</p>`],
      ['Нужно ли открывать каждую игру, чтобы обновить ачивки?', `<p>Нет. Помимо кнопки «Обновить базу» работают ещё два механизма:</p><ul><li>пока приложение запущено, раз в 30 минут оно само обновляет игры, данные которых старше 2 часов;</li><li>страница любой игры при открытии получает свежие данные именно по ней.</li></ul>`],
      ['Зачем нужна ссылка «Перепроверить ачивки во всех играх»?', `<p>Обычное обновление выбирает игры по времени последнего запуска. Если ачивка пришла без запуска игры (например, синхронизировался офлайн-прогресс), она может не заметиться. Ссылка помечает все загруженные игры и проверяет их по очереди. Это дольше, но надёжнее.</p>`],
      ['Почему первая загрузка такая долгая?', `<p>На каждую игру нужно несколько запросов к Steam (список ачивок, ваш прогресс, глобальные проценты), и между играми есть небольшие паузы, чтобы не упереться в лимиты. Для библиотеки в 200 игр это несколько минут. Вкладку можно оставить в фоне. Если её закрыть, загрузка продолжится с того же места при следующем заходе в настройки.</p>`],
      ['Я купил или удалил игру. Что будет?', `<p>После «Обновить базу» список игр совпадает с вашей библиотекой: новые появляются и загружаются, удалённые пропадают вместе со своими данными (временем и ачивками). Уже начисленный XP остаётся.</p>`]
    ]},
    { title: 'Дашборд', items: [
      ['Что значат «Близкие к 100%», «Все игры» и «Платины»?', `<ul><li><b>Близкие к 100%</b>: игры с прогрессом выше 50%, но ещё не закрытые.</li><li><b>Все игры</b>: всё, у чего есть ачивки.</li><li><b>Платины</b>: игры на 100%.</li></ul><p>Рядом переключается сортировка: <b>по прогрессу</b> или <b>по выгоде</b>. В режиме выгоды закрытые игры скрыты, если не выбран фильтр «Платины».</p>`],
      ['Что такое «выгода»?', `<p>Число от 0 до 100: насколько игра «выгодна» для охоты на 100%. Чем выше, тем меньше усилий на одно оставшееся достижение. Оно складывается из трёх частей:</p><ul><li><b>40%</b>: насколько игра уже пройдена;</li><li><b>40%</b>: лёгкость оставшихся ачивок (по шкале сложности ниже);</li><li><b>20%</b>: насколько оставшиеся ачивки распространены среди игроков.</li></ul><p>Цвет: <b style="color: var(--good);">зелёный</b> от 70, <b style="color: var(--warn);">жёлтый</b> от 40, <b style="color: var(--bad);">красный</b> ниже. У закрытых игр выгода не показывается. Подсказка есть при наведении на значок.</p>`],
      ['Как считается сложность ачивки?', `<p>Сложность от 1 до 10 считается не по абсолютному проценту, а <b>относительно самой частой ачивки игры</b> (обычно это первая, обучающая). Если её получило, например, 60% игроков, то ачивка с 6% считается как «10% от максимума».</p><table class="faq-table"><tr><th>Доля от самой частой</th><th>Сложность</th></tr><tr><td>80% и выше</td><td class="num">1</td></tr><tr><td>50–79%</td><td class="num">2</td></tr><tr><td>25–49%</td><td class="num">3</td></tr><tr><td>10–24%</td><td class="num">5</td></tr><tr><td>5–9%</td><td class="num">7</td></tr><tr><td>1–4%</td><td class="num">8</td></tr><tr><td>меньше 1%</td><td class="num">10</td></tr></table>`],
      ['Что такое жемчужины?', `<p>Это ваши <b>редкие ачивки: полученные вами, которые есть не больше чем у 5% игроков</b>. Они копятся по мере обновления игр, а кнопка <b>«Найти все жемчужины»</b> в настройках проходит по всей библиотеке и собирает их разом. Хранятся 50 самых редких. В виджете «Жемчужины» на дашборде видна тройка самых редких.</p>`],
      ['Что показывает блок «Библиотека в цифрах»?', `<ul><li><b>Кольцо</b>: платина (игра на 100%), в процессе (есть время или ачивки), не запущено (0 часов и 0 ачивок), без ачивок (Steam не отдал для игры список). Сумма всех сегментов равна числу игр в библиотеке.</li><li><b>Больше всего времени</b>: топ-5 игр по общему времени, процент справа это прогресс ачивок. Внизу общее время всей библиотеки и доля топ-5.</li></ul><p>Время берётся из Steam при «Обновить базу». Блок сворачивается по заголовку, выбор запоминается.</p>`],
      ['Что за «Последние достижения» и тепловая карта?', `<p>Лента показывает последние полученные ачивки (в базе хранятся 15 свежих, на дашборде видны шесть). Тепловая карта на странице «Мои цели» показывает, сколько ачивок вы получали в каждый день: чем ярче клетка, тем больше.</p>`],
      ['Что за кнопки «YT», «Steam» и «Google» у ачивок?', `<p>Они есть у <b>неполученных</b> ачивок на странице игры и открывают поиск в новой вкладке:</p><ul><li><b>YT</b>: YouTube по запросу «название игры + название ачивки»;</li><li><b>Google</b>: такой же запрос в Google;</li><li><b>Steam</b>: поиск по руководствам сообщества этой игры с названием ачивки.</li></ul>`],
      ['Как работают поиск и «Случайная игра»?', `<p>Поиск фильтрует плитки по названию прямо на странице. «Случайная игра» выбирает одну из <b>видимых сейчас</b> плиток, то есть учитывает активный фильтр и поиск. Например, при фильтре «Близкие к 100%» она предложит игру из этого списка.</p>`]
    ]},
    { title: 'Опыт, уровни и ранги', items: [
      ['За что начисляется XP?', `<ul><li><b>Ачивка</b> (один раз за каждую): от 10 до 100 XP в зависимости от редкости: обычная 10, у ≤25% игроков 20, у ≤10% 35, у ≤5% 60, у ≤1% 100.</li><li><b>Платина</b> (игра на 100%): +500 XP сверху.</li><li><b>Испытания</b> и <b>цели</b>: сумма, указанная в карточке.</li></ul><p>Каждая ачивка и каждое испытание оплачиваются один раз, повторное открытие игры XP не добавляет.</p>`],
      ['Сколько XP нужно до следующего уровня?', `<p>Уровней 100. XP на переход растёт: <code>100 + 20·(L−1) + 2·(L−1)²</code>, где L это текущий уровень. Примеры:</p><p>${xpExamples}</p>`],
      ['Как работают ранги?', `<p>Рангов десять. Ранг повышается <b>сам</b>, когда выполнены оба условия следующего: нужный уровень и его испытание. Считаются итоги за всё время.</p><table class="faq-table"><tr><th>Ранг</th><th>Уровень</th><th>Испытание</th></tr>${rankRows}</table><p>Ранг не перескакивает: если уровня хватает, а испытание не выполнено, он остановится. Страница «Прогрессия» показывает, чего не хватает.</p>`],
      ['Какие награды дают за уровни и как они работают?', `<p>Наград 34: значки, рамки и титулы. Они открываются по уровню автоматически.</p><ul><li><b>Рамки</b> (вокруг аватара): ${rewardList('frame')}. Надевается самая высокая из открытых.</li><li><b>Титулы</b> (под ником): ${rewardList('title')}. Надевается самый высокий.</li><li><b>Значки</b>: ${rewardList('badge')}. В профиле видны шесть последних, остальные свёрнуты в счётчик «+N».</li></ul><p>Полный список с вкладками «Значки / Рамки / Титулы» находится на странице «Прогрессия».</p>`],
      ['Что такое престиж?', `<p>На 100 уровне на странице «Прогрессия» появляется кнопка престижа. Она <b>сбрасывает уровень на 1 и ранг на «Новичок»</b>, а счётчик престижа растёт на единицу. XP за всё время, полученные задания и цели остаются.</p><div class="faq-note">Награды (рамка, титул, значки) определяются <b>текущим уровнем</b>, поэтому после престижа они исчезнут с профиля, пока вы снова не поднимете уровень.</div>`],
      ['Почему мой ранг не растёт при высоком уровне?', `<p>Для следующего ранга нужны сразу два условия: уровень и испытание ранга (например, «найти 15 жемчужин»). Откройте «Прогрессия»: блок «Испытание ранга» показывает оба условия с галочками и счётчиками. Как только оба выполнены, ранг обновится при следующем заходе на дашборд или в прогрессию.</p>`]
    ]},
    { title: 'Испытания', items: [
      ['Какие бывают испытания?', `<ul><li><b>Ежедневные</b>: обновляются раз в сутки («Разминка»: 3 ачивки, «Искатель»: 1 жемчужина).</li><li><b>Еженедельные</b>: обновляются раз в 7 дней («Марафонец»: 20 ачивок).</li><li><b>Вечные</b>: 36 долгосрочных целей по линейкам: ачивки, платины, жемчужины, размер библиотеки, часы в играх, выполненные задания и цели.</li><li><b>Игровые</b>: по одному на каждую игру с ачивками, которая ещё не на 100%. Награда <code>1000 + 10 × число ачивок</code> XP.</li><li><b>Уровневые</b>: за достижение уровней от 5 до 100.</li></ul>`],
      ['Как считается прогресс?', `<ul><li><b>Ежедневные и еженедельные</b>: только то, что вы набрали <b>после</b> выдачи задания.</li><li><b>Вечные и уровневые</b>: общий итог за всё время, поэтому часть из них готова сразу.</li><li><b>Игровые</b>: число ачивок игры, «31 / 147 ачивок».</li></ul>`],
      ['Как забрать награду?', `<p>Нажмите «Забрать» на карточке или на странице задания. Если готовых несколько, вверху страницы есть кнопка <b>«Забрать всё»</b>. Готовые задания всегда идут первыми, а на дашборде рядом с «Испытаниями» стоит счётчик готовых.</p>`],
      ['Что означают цвета на карточках?', `<p>Цвет показывает редкость: <b style="color: #95a5a6;">серый</b> обычное, <b style="color: #3498db;">синий</b> редкое, <b style="color: #9b59b6;">фиолетовый</b> эпическое, <b style="color: #f1c40f;">золотой</b> легендарное. Игровые задания считаются легендарными при больше 50 ачивок в игре, редкими при больше 20.</p>`],
      ['Почему сразу столько готовых заданий?', `<p>Вечные и уровневые считают общий итог, а у вас он накоплен за годы. Это не ошибка: так вы получаете заслуженную награду за то, что уже сделали.</p>`]
    ]},
    { title: 'Цели', items: [
      ['Как поставить цель и сколько XP она даёт?', `<p>Откройте «Мои цели», выберите игру и дату. Награда: <code>(осталось ачивок) × 50 × множитель</code>, где множитель зависит от срока:</p><table class="faq-table"><tr><th>До срока</th><th>Множитель</th></tr><tr><td>до 7 дней</td><td class="num">× 2,5</td></tr><tr><td>до 14 дней</td><td class="num">× 2,0</td></tr><tr><td>до 30 дней</td><td class="num">× 1,5</td></tr><tr><td>больше 30 дней</td><td class="num">× 1,0</td></tr></table><p>На одну игру одна цель (новая заменяет старую). Нельзя поставить цель на игру, которая уже на 100%, и на прошедшую дату.</p>`],
      ['Когда цель считается выполненной или проваленной?', `<p>Цель выполнена, если игра дошла до 100% <b>не позже конца выбранного дня</b>: вы получаете сумму XP. Время берётся по последней полученной ачивке, поэтому цель засчитается, даже если вы откроете приложение позже срока. Если срок прошёл, а игра не закрыта, цель считается проваленной (XP не начисляется и не списывается). Итог показывается всплывающим уведомлением и попадает в «Историю» на странице целей.</p>`],
      ['Как отменить цель?', `<p>На странице «Мои цели» у каждой активной цели справа есть кнопка <b>«Отменить»</b>. Награда за отменённую цель не выдаётся.</p>`]
    ]},
    { title: 'Дуэль', items: [
      ['Как сравнить себя с другом?', `<p>Откройте «Сравнить с другом», введите его SteamID64, нажмите «Сохранить», затем «Синхронизировать». Профиль друга должен быть <b>открытым</b>. Синхронизация делает запрос на каждую его игру с наигранным временем, поэтому у друга с большой библиотекой может занять несколько минут. После этого видны ачивки и платины обоих, а тот, у кого больше, помечен «Лидирует».</p>`]
    ]},
    { title: 'Оформление и данные', items: [
      ['Как сменить тему?', `<p>В «Настройках» есть четыре темы. Выбор запоминается в браузере и применяется на всех страницах.</p>`],
      ['Какие файлы хранит приложение и как сделать резервную копию?', `<p>Данные каждого аккаунта лежат в папке <code>users/ваш_SteamID64/</code> рядом с приложением. Для резервной копии достаточно скопировать эти файлы:</p><ul><li><code>config.json</code>: SteamID, ключ, друг;</li><li><code>data.json</code>: игры, ачивки, время;</li><li><code>progression.json</code>: XP, уровень, ранг, полученное;</li><li><code>challenges.json</code>, <code>goals.json</code>: задания и цели;</li><li><code>pearls.json</code>, <code>feed.json</code>, <code>heatmap.json</code>, <code>friend_data.json</code>: жемчужины, лента, активность, друг.</li></ul>`],
      ['Как сбросить прогресс и начать с нуля?', `<p>Остановите приложение и удалите <code>progression.json</code> (XP, уровень, ранг), <code>challenges.json</code> (задания) и при желании <code>goals.json</code>. <code>data.json</code> можно оставить, это просто библиотека.</p><div class="faq-note">Сделайте копию перед удалением. После сброса XP за ачивки начислится заново по мере обновления игр.</div>`]
    ]},
    { title: 'Если что-то не работает', items: [
      ['Пустой дашборд или «Игр нет»', `<p>Откройте «Настройки → Обновить базу». Если список всё равно пуст, проверьте приватность профиля (см. «Начало работы») и правильность SteamID64 и ключа на главной странице.</p>`],
      ['У игры пишет «Нет достижений»', `<p>Либо у игры их правда нет, либо Steam не отдал для неё список. Такие игры помечаются «Без ачивок» и больше не перезапрашиваются.</p>`],
      ['Цифры устарели или страница выглядит по-старому', `<p>Страницы приложения не кэшируются, но стили браузер может держать. Обновите страницу с очисткой кэша: <code>Ctrl + F5</code> (на Mac <code>Cmd + Shift + R</code>).</p>`],
      ['Ошибки или пустые данные от Steam (403, лимиты)', `<p>403 почти всегда значит закрытый профиль или неверный ключ. Если ошибки приходят пачками, у Steam мог сработать лимит запросов: подождите несколько минут и повторите. Подробности ошибок пишутся в консоль, где запущено приложение.</p>`],
      ['Приложение не запускается или порт занят', `<p>Приложение слушает порт <code>3000</code>. Если он занят другой программой, закройте её или задайте другой через переменную окружения <code>PORT</code> и перезапустите.</p>`]
    ]}
  ];

  const body = SECTIONS.map(sec => '<section class="faq-section"><h2 class="faq-h">' + sec.title + '</h2>' + sec.items.map(([q, a]) => '<details><summary>' + q + '</summary><div class="details-content">' + a + '</div></details>').join('') + '</section>').join('');
  const total = SECTIONS.reduce((n, s) => n + s.items.length, 0);

  res.send(`
    <!DOCTYPE html><html lang="ru"><head><meta charset="UTF-8"><title>FAQ</title><link rel="stylesheet" href="/style.css">${themeScript}</head>
    <body><div class="container"><header class="page-head"><div><h1>❓ FAQ</h1><div class="page-sub">${total} ответов о том, как всё устроено</div></div><a href="/dashboard" class="btn btn-secondary btn-sm"><i class=ic-arrow-left></i>Назад</a></header>
      <div class="faq-container">
        <div class="faq-top"><input type="text" id="faqSearch" class="search-box" placeholder="Поиск по вопросам и ответам..." autocomplete="off"><button type="button" class="btn btn-secondary btn-sm" id="faqToggle">Развернуть всё</button></div>
        ${body}
        <div class="empty-state" id="faqEmpty" style="display: none;"><h2>Ничего не найдено</h2><p>Попробуйте другое слово.</p></div>
      </div>
    </div>
    <script>
      const items = Array.from(document.querySelectorAll('.faq-container details')), secs = Array.from(document.querySelectorAll('.faq-section'));
      const input = document.getElementById('faqSearch'), toggle = document.getElementById('faqToggle');
      function apply() {
        const q = input.value.trim().toLowerCase(); let shown = 0;
        items.forEach(d => { const hit = !q || d.textContent.toLowerCase().includes(q); d.style.display = hit ? '' : 'none'; if (hit) shown++; if (q) d.open = hit; });
        secs.forEach(s => { s.style.display = Array.from(s.querySelectorAll('details')).some(d => d.style.display !== 'none') ? '' : 'none'; });
        document.getElementById('faqEmpty').style.display = shown ? 'none' : '';
      }
      input.addEventListener('input', apply);
      toggle.addEventListener('click', () => { const open = toggle.dataset.open !== '1'; items.forEach(d => { if (d.style.display !== 'none') d.open = open; }); toggle.dataset.open = open ? '1' : '0'; toggle.textContent = open ? 'Свернуть всё' : 'Развернуть всё'; });
    </script></body></html>
  `);
});

// Локально слушаем только этот компьютер; на сервере (задан STEAM_API_KEY) - все интерфейсы. Переопределяется через HOST.
const host = process.env.HOST || (HOSTED ? '0.0.0.0' : '127.0.0.1');
const server = app.listen(port, host, () => {
  console.log('\nСервер запущен! http://localhost:' + port + '\nНе закрывайте это окно, пока пользуетесь приложением.\n');
  if (process.pkg || process.env.OPEN_BROWSER) { // у собранного exe сразу открываем браузер
    const url = 'http://localhost:' + port;
    const cmd = process.platform === 'win32' ? 'start "" "' + url + '"' : (process.platform === 'darwin' ? 'open "' + url + '"' : 'xdg-open "' + url + '"');
    require('child_process').exec(cmd, () => {});
  }
});
server.on('error', (e) => {
  console.error('\nНе удалось запустить сервер: ' + (e.code === 'EADDRINUSE' ? 'порт ' + port + ' уже занят (возможно, приложение уже запущено). Откройте http://localhost:' + port + ' или закройте другую копию.' : e.message));
  setTimeout(() => process.exit(1), 20000); // даём время прочитать сообщение, если окно открыто двойным кликом
});
module.exports = server;