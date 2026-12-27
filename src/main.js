import './style.css';
import { analyzeFile, escapeHtml, formatBytes } from './core/analyzer.js';
import { supabase, signInWithGoogle, registerAuthDeepLinks, SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY } from './auth.js';
import { LEGAL_DOCUMENTS, LEGAL_VERSION, LEGAL_UPDATED } from './legal.js';
import { isAppInspectorAvailable, loadInstalledApps } from './core/app-inspector.js';

const $ = selector => document.querySelector(selector);
const STORAGE_KEY = 'aurex-ai.history.v1';
const SETTINGS_KEY = 'aurex-ai.settings.v1';
const AI_STORAGE_KEY = 'aurex-ai.chat.v1';
const FIRST_RUN_KEY = 'aurex-ai.intro-complete.v1';
const LEGAL_ACCEPT_KEY = 'aurex-ai.legal-consent.v1';
const GUEST_MODE_KEY = 'aurex-ai.guest-mode.v1';
const SYNC_TABLE = 'aurex_user_data';

const MAX_FILES = 20;
const MAX_FILE_SIZE = 500 * 1024 * 1024;
const MAX_CLOUD_FILE_SIZE = 50 * 1024 * 1024;
const CLOUD_BUCKET = 'aurex-cloud-quarantine';
const CLOUD_TUS_ENDPOINT = 'https://fslmcxlsfmqbdpprryob.storage.supabase.co/storage/v1/upload/resumable';
const APP_VERSION = '0.4.0';

function hasLegalConsent() {
  try {
    const consent = JSON.parse(localStorage.getItem(LEGAL_ACCEPT_KEY) || 'null');
    return consent?.version === LEGAL_VERSION;
  } catch { return false; }
}

function initialPage() {
  if (localStorage.getItem(FIRST_RUN_KEY) !== 'true') return 'welcome';
  if (!hasLegalConsent()) return 'legal';
  return localStorage.getItem(GUEST_MODE_KEY) === 'true' ? 'home' : 'auth';
}

const state = {
  page: initialPage(),
  queue: [],
  reports: loadHistory(),
  activeReportId: null,
  activeFindingIndex: null,
  progress: { percent: 0, stage: 'Ожидание', detail: 'Добавьте файл для проверки', current: 0, total: 0, fileName: '' },
  scanning: false,
  search: '',
  toast: '',
  settings: loadSettings(),
  aiMessages: loadAiMessages(),
  aiSending: false,
  user: null,
  authMode: 'guest',
  syncStatus: 'off',
  syncTimer: null,
  legalDoc: 'agreement',
  legalReturnPage: 'auth',
  consentTerms: false,
  consentPrivacy: false,
  consentPersonalData: false,
  consentCloudScan: false,
  inspectorApps: [],
  inspectorLoading: false,
  inspectorError: '',
  inspectorSearch: '',
  inspectorLoadedAt: null,
  expandedInspectorPackage: '',
};

function loadHistory() {
  try {
    const value = JSON.parse(localStorage.getItem(STORAGE_KEY) || '[]');
    return Array.isArray(value) ? value.slice(0, 30) : [];
  } catch { return []; }
}

function loadSettings() {
  try { return JSON.parse(localStorage.getItem(SETTINGS_KEY) || '{}'); } catch { return {}; }
}

function loadAiMessages() {
  try {
    const value = JSON.parse(localStorage.getItem(AI_STORAGE_KEY) || '[]');
    return Array.isArray(value) ? value.slice(-40) : [];
  } catch { return []; }
}

function persistAiMessages() {
  try {
    if (state.settings.saveAiHistory === false) localStorage.removeItem(AI_STORAGE_KEY);
    else localStorage.setItem(AI_STORAGE_KEY, JSON.stringify(state.aiMessages.slice(-40)));
    queueCloudSync();
  } catch { notify('Не удалось сохранить историю AI-чата'); }
}

function persistHistory() {
  if (state.settings.storeHistory === false) return;
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(state.reports.slice(0, 30)));
    queueCloudSync();
  } catch { notify('Недостаточно места для сохранения истории'); }
}

function persistSettings() {
  localStorage.setItem(SETTINGS_KEY, JSON.stringify(state.settings));
  queueCloudSync();
}

function queueCloudSync() {
  if (!state.user || state.settings.syncEnabled !== true) return;
  window.clearTimeout(state.syncTimer);
  state.syncTimer = window.setTimeout(() => syncCloudData(false), 900);
}

function mergeByKey(remote = [], local = [], keyFn = item => item.id) {
  const values = new Map();
  [...remote, ...local].forEach(item => {
    if (!item) return;
    const key = keyFn(item);
    if (key) values.set(key, item);
  });
  return [...values.values()];
}

async function syncCloudData(showToast = false) {
  if (!state.user || state.settings.syncEnabled !== true) {
    state.syncStatus = 'off';
    return;
  }
  if (state.syncStatus === 'syncing') return;
  state.syncStatus = 'syncing';
  try {
    const { data, error } = await supabase.from(SYNC_TABLE)
      .select('payload, updated_at')
      .eq('user_id', state.user.id)
      .maybeSingle();
    if (error) throw error;
    const remote = data?.payload || {};
    const reports = mergeByKey(remote.reports || [], state.reports || [], item => item.id || item.sha256)
      .sort((a, b) => new Date(b.analyzedAt || 0) - new Date(a.analyzedAt || 0))
      .slice(0, 30);
    const aiMessages = mergeByKey(remote.aiMessages || [], state.aiMessages || [],
      item => [item.role, item.at, item.content].join('|'))
      .sort((a, b) => Number(a.at || 0) - Number(b.at || 0)).slice(-40);
    state.reports = reports;
    state.aiMessages = state.settings.saveAiHistory === false ? [] : aiMessages;
    state.settings = { ...(remote.settings || {}), ...state.settings, syncEnabled: true };
    localStorage.setItem(STORAGE_KEY, JSON.stringify(state.reports));
    localStorage.setItem(SETTINGS_KEY, JSON.stringify(state.settings));
    if (state.settings.saveAiHistory === false) localStorage.removeItem(AI_STORAGE_KEY);
    else localStorage.setItem(AI_STORAGE_KEY, JSON.stringify(state.aiMessages));
    const payload = {
      version: 1,
      reports: state.reports,
      settings: state.settings,
      aiMessages: state.aiMessages,
      updatedAt: new Date().toISOString()
    };
    const { error: saveError } = await supabase.from(SYNC_TABLE).upsert({
      user_id: state.user.id,
      payload,
      updated_at: new Date().toISOString()
    }, { onConflict: 'user_id' });
    if (saveError) throw saveError;
    state.syncStatus = 'synced';
    if (showToast) notify('Синхронизация завершена');
  } catch (error) {
    console.error('AUREX cloud sync:', error);
    state.syncStatus = 'error';
    if (showToast) notify('Синхронизация не выполнена: ' + (error?.message || 'ошибка сервера'));
  }
  if (state.page === 'settings' || state.page === 'profile') render();
}

async function saveLegalConsents() {
  if (!state.user) return;
  const marker = 'aurex-ai.consents-saved.' + state.user.id + '.' + LEGAL_VERSION + '.cloud-' + (state.settings.cloudScanConsent === true ? 'yes' : 'no');
  if (localStorage.getItem(marker) === 'true') return;
  let accepted;
  try { accepted = JSON.parse(localStorage.getItem(LEGAL_ACCEPT_KEY) || 'null'); } catch { accepted = null; }
  if (!accepted || accepted.version !== LEGAL_VERSION) return;
  const consentTypes = ['terms', 'privacy', 'personal_data'];
  if (state.settings.cloudScanConsent === true) consentTypes.push('cloud_file_scan');
  const records = consentTypes.map(document_type => ({
    user_id: state.user.id,
    document_type,
    document_version: LEGAL_VERSION,
    accepted_at: accepted.acceptedAt || new Date().toISOString()
  }));
  const { error } = await supabase.from('aurex_legal_consents').upsert(records, { onConflict: 'user_id,document_type,document_version', ignoreDuplicates: true });
  if (error) {
    console.warn('AUREX consent record:', error);
    return;
  }
  localStorage.setItem(marker, 'true');
}

function handleAuthSession(session) {
  if (session?.user) {
    state.user = session.user;
    state.authMode = 'account';
    void saveLegalConsents();
    localStorage.removeItem(GUEST_MODE_KEY);
    if (hasLegalConsent()) {
      state.page = 'home';
      if (state.settings.syncEnabled === true) window.setTimeout(() => syncCloudData(false), 0);
    } else state.page = 'legal';
  } else {
    state.user = null;
    state.authMode = 'guest';
    if (state.settings.cloudScanEnabled === true) { state.settings.cloudScanEnabled = false; persistSettings(); }
    if (hasLegalConsent() && localStorage.getItem(GUEST_MODE_KEY) !== 'true') state.page = 'auth';
  }
  render();
}

async function bootApp() {
  try {
    await registerAuthDeepLinks(message => notify(message));
  } catch (error) {
    console.warn('AUREX deep link listener:', error);
  }
  supabase.auth.onAuthStateChange((event, session) => {
    if (event === 'SIGNED_IN' || event === 'TOKEN_REFRESHED' || event === 'INITIAL_SESSION' || event === 'SIGNED_OUT') {
      handleAuthSession(session);
    }
  });
  try {
    const { data, error } = await supabase.auth.getSession();
    if (error) throw error;
    if (data.session?.user) {
      state.user = data.session.user;
      state.authMode = 'account';
      localStorage.removeItem(GUEST_MODE_KEY);
      state.page = hasLegalConsent() ? 'home' : 'legal';
      if (state.page === 'home' && state.settings.syncEnabled === true) await syncCloudData(false);
    } else if (hasLegalConsent() && localStorage.getItem(GUEST_MODE_KEY) !== 'true') {
      state.page = 'auth';
    }
  } catch (error) {
    console.warn('AUREX session restore:', error);
    if (hasLegalConsent() && localStorage.getItem(GUEST_MODE_KEY) !== 'true') state.page = 'auth';
  }
  render();
}

function welcomePage() {
  const content = '<section class="welcome-screen"><div class="welcome-mark">A</div><div class="eyebrow">AUREX AI · FILE SECURITY</div><h1>Безопасность,<br><span>основанная на фактах.</span></h1><p>Проверяйте файлы локально, изучайте технические признаки и получайте понятные объяснения от AI Analyst.</p><div class="welcome-points"><div><span>' + icon('shield', 18) + '</span><b>Выбор режима проверки</b><small>Локально или через облачный движок AUREX по отдельному согласию.</small></div><div><span>' + icon('chart', 18) + '</span><b>Понятные отчёты</b><small>Показываем проверки, находки и ограничения.</small></div><div><span>' + icon('lock', 18) + '</span><b>Контроль данных</b><small>Синхронизация включается только по вашему выбору.</small></div></div><button class="primary-button" data-intro-next>Продолжить <span>' + icon('arrow', 17) + '</span></button><small class="welcome-version">ПЕРВОЕ ЗНАКОМСТВО · 1 / 2</small></section>';
  return shell(content, 'Добро пожаловать', 'Знакомство с AUREX AI', true);
}

function legalPage() {
  const checked = state.consentTerms && state.consentPrivacy && state.consentPersonalData;
  const content = '<section class="page-intro compact-intro"><div class="eyebrow">ПЕРЕД НАЧАЛОМ РАБОТЫ</div><h1>Условия и данные</h1><p>Ознакомьтесь с документами и подтвердите согласие. Вы сможете открыть их позднее в настройках.</p></section>' +
    '<div class="legal-doc-links"><button data-legal-doc="agreement"><span>' + icon('file', 18) + '</span><b>Пользовательское соглашение</b>' + icon('arrow', 16) + '</button><button data-legal-doc="privacy"><span>' + icon('lock', 18) + '</span><b>Политика конфиденциальности</b>' + icon('arrow', 16) + '</button><button data-legal-doc="consent"><span>' + icon('shield', 18) + '</span><b>Согласие на обработку данных</b>' + icon('arrow', 16) + '</button><button data-legal-doc="offer"><span>' + icon('file', 18) + '</span><b>Публичная оферта</b>' + icon('arrow', 16) + '</button></div>' +
    '<section class="consent-panel"><label class="consent-check"><input id="consent-terms" type="checkbox" data-consent="terms" ' + (state.consentTerms ? 'checked' : '') + '><span><b>Принимаю пользовательское соглашение</b><small>Подтверждаю, что ознакомился с условиями использования AUREX AI.</small></span></label><label class="consent-check"><input id="consent-privacy" type="checkbox" data-consent="privacy" ' + (state.consentPrivacy ? 'checked' : '') + '><span><b>Ознакомлен с политикой конфиденциальности</b><small>Понимаю, какие данные обрабатываются, где они хранятся и какие внешние сервисы участвуют в работе.</small></span></label><label class="consent-check"><input id="consent-personal-data" type="checkbox" data-consent="personalData" ' + (state.consentPersonalData ? 'checked' : '') + '><span><b>Даю согласие на обработку персональных данных</b><small>Отдельно ознакомился с целями, составом данных и условиями обработки, изложенными в документе согласия.</small></span></label><label class="consent-check consent-check-optional"><input id="consent-cloud-scan" type="checkbox" data-consent="cloudScan" ' + (state.consentCloudScan ? 'checked' : '') + '><span><b>Разрешаю автоматическую облачную проверку AUREX AI</b><small>После согласия облачная проверка включится автоматически: выбранные файлы до 50 МБ будут загружаться на сервер AUREX AI в Ирландии (ЕС), проверяться и удаляться после анализа. Её можно отключить в настройках. Без этого выбора файлы остаются только на устройстве. Внешним антивирусным компаниям они не передаются.</small></span></label><button class="primary-button" data-legal-accept ' + (!checked ? 'disabled' : '') + '>Принять и продолжить <span>' + icon('arrow', 17) + '</span></button></section>' +
    '<p class="fine-print">Документы содержат поля оператора, которые необходимо заполнить до публичного запуска. Проверьте разделы документов перед подтверждением.</p>';
  return shell(content, 'Документы', 'Соглашения и конфиденциальность', true);
}

function authPage() {
  const content = '<section class="auth-screen"><div class="auth-mark">A</div><div class="eyebrow">AUREX AI ACCOUNT</div><h1>Ваше пространство<br><span>безопасности.</span></h1><p>Войдите через Google, чтобы сохранять профиль и синхронизировать данные между устройствами.</p><button class="google-button" data-google-login><span class="google-g">G</span><b>Продолжить с Google</b><span>' + icon('arrow', 17) + '</span></button><div class="auth-divider"><span>или</span></div><button class="guest-button" data-guest-mode>Войти как гость</button><small class="auth-note">Гостевой режим работает без аккаунта. История остаётся на этом устройстве, пока вы не очистите данные приложения.</small><div class="auth-legal"><button data-legal-doc="agreement">Соглашение</button><span>·</span><button data-legal-doc="privacy">Конфиденциальность</button><span>·</span><button data-legal-doc="consent">Обработка данных</button></div></section>';
  return shell(content, 'Вход', 'Аккаунт AUREX AI', true);
}

function legalDocumentPage() {
  const doc = LEGAL_DOCUMENTS[state.legalDoc] || LEGAL_DOCUMENTS.agreement;
  const content = '<section class="page-intro compact-intro"><div class="eyebrow">AUREX AI · ДОКУМЕНТЫ</div><h1>' + escapeHtml(doc.title) + '</h1><p>' + escapeHtml(doc.subtitle) + '</p></section><section class="legal-text-card"><div class="legal-version">Редакция ' + LEGAL_VERSION + ' · ' + LEGAL_UPDATED + '</div><pre>' + escapeHtml(doc.body) + '</pre></section><button class="secondary-button" data-back>Вернуться назад</button>';
  return shell(content, doc.title, 'Правовая информация', true);
}

function icon(name, size = 20) {
  const paths = {
    home: '<path d="m3 10 9-7 9 7v10a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z"/>',
    scan: '<circle cx="11" cy="11" r="7"/><path d="m20 20-4-4M11 7v8M7 11h8"/>',
    vault: '<path d="M4 5.5A2.5 2.5 0 0 1 6.5 3H20v18H6.5A2.5 2.5 0 0 1 4 18.5z"/><path d="M4 6h16M8 3v18m6-11h3"/>',
    spark: '<path d="m12 3 1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8z"/><path d="m19 15 .9 2.1L22 18l-2.1.9L19 21l-.9-2.1L16 18l2.1-.9z"/>',
    user: '<circle cx="12" cy="8" r="3.5"/><path d="M5 21a7 7 0 0 1 14 0"/>',
    shield: '<path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11z"/><path d="m9 12 2 2 4-4"/>',
    file: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h8"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    bell: '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9"/><path d="M10 21h4"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="m19.4 15 .1.1 1.4 1.1-1.4 2.4-1.7-.7a8 8 0 0 1-1.7 1l-.3 1.9h-2.8l-.3-1.9a8 8 0 0 1-1.7-1l-1.7.7-1.4-2.4 1.4-1.1a7 7 0 0 1 0-2l-1.4-1.1 1.4-2.4 1.7.7a8 8 0 0 1 1.7-1l.3-1.9h2.8l.3 1.9a8 8 0 0 1 1.7 1l1.7-.7 1.4 2.4-1.4 1.1a7 7 0 0 1 0 2z"/>',
    chart: '<path d="M4 19V5M4 19h17"/><path d="m7 15 4-4 3 2 5-6"/>',
    arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
    back: '<path d="m15 18-6-6 6-6"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    close: '<path d="m6 6 12 12M18 6 6 18"/>',
    check: '<path d="m5 12 4 4L19 6"/>',
    search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/>',
    lock: '<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 1 1 8 0v3"/>',
    info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>',
    upload: '<path d="M12 16V4m-5 5 5-5 5 5"/><path d="M4 16v4h16v-4"/>',
    trash: '<path d="M3 6h18M8 6V4h8v2m3 0-1 15H6L5 6m4 4v7m6-7v7"/>',
    message: '<path d="M21 11.5a8.4 8.4 0 0 1-.9 3.8 8.5 8.5 0 0 1-7.6 4.7 8.4 8.4 0 0 1-3.8-.9L3 21l1.9-5.7a8.4 8.4 0 0 1-.9-3.8 8.5 8.5 0 0 1 4.7-7.6 8.4 8.4 0 0 1 3.8-.9h.5a8.5 8.5 0 0 1 8 8z"/>'
  };
  return '<svg class="icon" width="' + size + '" height="' + size + '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + (paths[name] || paths.info) + '</svg>';
}

function formatDate(value) {
  try { return new Intl.DateTimeFormat('ru-RU', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' }).format(new Date(value)); }
  catch { return '—'; }
}

function verdictText(report) {
  if (report.verdict === 'attention') return 'Требует внимания';
  if (report.verdict === 'review') return 'Есть признаки для проверки';
  return 'Явных признаков не выявлено';
}

function verdictClass(report) {
  return report.verdict === 'attention' ? 'danger' : report.verdict === 'review' ? 'warning' : 'neutral';
}

function findingIcon(severity) {
  return severity === 'high' ? '!' : severity === 'medium' ? '•' : severity === 'low' ? 'i' : '✓';
}

function notify(message) {
  state.toast = message;
  const toast = $('#toast');
  if (toast) {
    toast.textContent = message;
    toast.classList.add('visible');
    window.clearTimeout(notify.timer);
    notify.timer = window.setTimeout(() => { state.toast = ''; const current = $('#toast'); if (current) current.classList.remove('visible'); }, 2600);
  }
}

function activeReport() {
  return state.reports.find(report => report.id === state.activeReportId) || state.reports[0] || null;
}

function navItem(page, label, iconName) {
  return '<button class="nav-item ' + (state.page === page || (state.page === 'report' && page === 'vault') ? 'active' : '') + '" data-page="' + page + '">' + icon(iconName, 19) + '<span>' + label + '</span></button>';
}

function header(title, subtitle, back = false, action = '') {
  return '<header class="topbar">' +
    (back ? '<button class="icon-button back-button" data-back aria-label="Назад">' + icon('back') + '</button>' : '<button class="brand" data-page="home" aria-label="AUREX AI — главная"><span class="brand-mark">A</span><span class="brand-copy"><b>AUREX</b><small>AI SECURITY</small></span></button>') +
    '<div class="topbar-title"><b>' + title + '</b><small>' + (subtitle || '') + '</small></div>' +
    (action || '<button class="icon-button" data-page="notifications" aria-label="Уведомления">' + icon('bell', 19) + '</button>') +
    '</header>';
}

function shell(content, title, subtitle, back = false, action = '') {
  return '<div class="app-shell">' + header(title, subtitle, back, action) + '<main class="page-content">' + content + '</main>' +
    (['welcome','legal','auth','legal-document'].includes(state.page) ? '' : '<nav class="bottom-nav" aria-label="Основная навигация">' +
      navItem('home', 'Главная', 'home') + navItem('scanner', 'Сканер', 'scan') + navItem('vault', 'Vault', 'vault') + navItem('ai', 'AI Analyst', 'spark') + navItem('profile', 'Профиль', 'user') +
    '</nav>') + '<div id="toast" class="toast" role="status" aria-live="polite"></div></div>';
}

function recentCard(report) {
  return '<button class="recent-card" data-report="' + escapeHtml(report.id) + '">' +
    '<span class="file-type-icon">' + icon('file', 18) + '</span>' +
    '<span class="recent-info"><b>' + escapeHtml(report.name) + '</b><small>' + escapeHtml(report.type?.label || 'Файл') + ' · ' + formatDate(report.analyzedAt) + '</small></span>' +
    '<span class="status-pill ' + verdictClass(report) + '">' + (report.verdict === 'attention' ? 'Внимание' : report.verdict === 'review' ? 'Проверить' : 'Без явных') + '</span>' +
    '</button>';
}


function securityScore() {
  if (!state.reports.length) return null;
  const recent = state.reports.slice(0, 10);
  const values = recent.map(report => {
    const counts = report.counts || {};
    const risk = Math.min(85, (counts.high || 0) * 22 + (counts.medium || 0) * 9 + (counts.low || 0) * 2);
    const coveragePenalty = Math.min(12, (report.limitations || []).length * 2);
    return Math.max(0, 100 - risk - coveragePenalty);
  });
  return Math.round(values.reduce((sum, value) => sum + value, 0) / values.length);
}

function quickSearchResults(query) {
  const value = String(query || '').trim().toLowerCase();
  if (!value) return [];
  return state.reports.filter(report =>
    String(report.name || '').toLowerCase().includes(value) ||
    String(report.sha256 || '').toLowerCase().includes(value) ||
    String(report.type?.label || '').toLowerCase().includes(value)
  ).slice(0, 5);
}

function homePage() {
  const reports = state.reports.slice(0, 3);
  const totalFindings = state.reports.reduce((sum, item) => sum + (item.counts?.high || 0) + (item.counts?.medium || 0), 0);
  const score = securityScore();
  const content = '<section class="security-pulse"><div class="pulse-visual"><span class="pulse-orbit pulse-orbit-one"></span><span class="pulse-orbit pulse-orbit-two"></span><span class="pulse-core">' + icon('shield', 25) + '</span><span class="pulse-sweep"></span></div><div class="pulse-content"><small>AUREX SECURITY PULSE</small><b>Система готова к проверке</b><span>Состояние сканера · ' + state.reports.length + ' отчётов в истории</span></div><span class="pulse-status"><i></i> READY</span></section>' +
    '<section class="greeting"><div class="eyebrow">PERSONAL FILE SECURITY</div><h1>Проверяйте спокойно.<br><span>Доверяйте фактам.</span></h1><p>Понятный анализ файлов и конкретные технические доказательства.</p></section>' +
    '<section class="protection-card"><div class="protection-icon">' + icon('shield', 25) + '</div><div class="protection-copy"><small>' + (state.settings.cloudScanEnabled === true ? 'LOCAL + AUREX CLOUD' : 'ЛОКАЛЬНЫЙ СКАНЕР') + '</small><b>Готов к проверке</b><span>' + (state.settings.cloudScanEnabled === true ? 'Локальный анализ и облачные правила AUREX' : 'Файлы анализируются на этом устройстве') + '</span></div><span class="ready-dot"></span></section>' +
    '<section class="score-card"><div class="score-ring" style="--score:' + (score ?? 0) + '"><b>' + (score === null ? '—' : score) + '</b><small>/ 100</small></div><div class="score-copy"><small>AUREX SECURITY SCORE</small><b>' + (score === null ? 'Ожидает данных' : score >= 80 ? 'Хорошие результаты проверок' : score >= 55 ? 'Есть поводы для внимания' : 'Обнаружены значимые признаки') + '</b><span>' + (score === null ? 'Появится после первой проверки' : 'Индекс последних ' + Math.min(state.reports.length, 10) + ' отчётов · не гарантия безопасности') + '</span></div></section>' +
    '<button class="inspector-shortcut" data-page="app-inspector"><span class="inspector-shortcut-icon">' + icon('smartphone', 21) + '</span><span><b>App Inspector</b><small>Проверить установленные приложения и их разрешения</small></span>' + icon('arrow', 18) + '</button>' +
    '<section class="quick-tools"><label class="search-field quick-search"><span>' + icon('search', 18) + '</span><input id="quick-search" type="search" placeholder="Поиск по имени, SHA-256 или формату" value="' + escapeHtml(state.quickSearch || '') + '"></label><div id="quick-search-results"></div><div class="quick-action-grid"><button data-page="scanner">' + icon('scan', 18) + '<span>Сканировать файл</span></button><button data-page="vault">' + icon('vault', 18) + '<span>История проверок</span></button></div></section>' +
    '<section class="stats-grid"><article class="stat-card"><small>Проверено файлов</small><b>' + state.reports.length + '</b><span>в этой истории</span></article><article class="stat-card"><small>Требуют внимания</small><b>' + totalFindings + '</b><span>серьёзные и средние признаки</span></article></section>' +
    '<section class="section-heading"><div><small>БЫСТРЫЙ ДОСТУП</small><h2>Проверка файла</h2></div><button class="text-button" data-page="scanner">Открыть сканер ' + icon('arrow', 15) + '</button></section>' +
    '<button class="upload-card" data-page="scanner"><span class="upload-icon">' + icon('upload', 23) + '</span><b>Выберите файл для анализа</b><span>APK · EXE · ZIP · PDF · документы и другие форматы</span><small>Поддерживается выбор нескольких файлов</small></button>' +
    '<section class="section-heading recent-heading"><div><small>ВАША АКТИВНОСТЬ</small><h2>Последние проверки</h2></div><button class="text-button" data-page="vault">Все ' + icon('arrow', 15) + '</button></section>' +
    (reports.length ? '<div class="recent-list">' + reports.map(recentCard).join('') + '</div>' : '<div class="empty-card"><span>' + icon('clock', 22) + '</span><b>Пока нет проверок</b><p>После первого анализа отчёт появится здесь.</p></div>') +
    '<button class="ai-shortcut" data-page="ai"><span class="ai-shortcut-icon">' + icon('spark', 21) + '</span><span><b>AI Analyst</b><small>Разбор результатов и объяснение технических признаков</small></span>' + icon('arrow', 18) + '</button>' +
    '<p class="fine-print">Локальная проверка не заменяет коммерческий антивирус. Отсутствие найденных индикаторов не гарантирует безопасность файла.</p>';
  return shell(content, 'Обзор', 'Центр безопасности файлов');
}

function fileRow(file, index) {
  const extension = file.name.split('.').pop().slice(0, 5).toUpperCase() || 'FILE';
  return '<div class="queue-row"><span class="queue-ext">' + escapeHtml(extension) + '</span><span class="queue-meta"><b>' + escapeHtml(file.name) + '</b><small>' + formatBytes(file.size) + ' · ' + (file.size > 100 * 1024 * 1024 ? 'крупный файл' : 'готов к проверке') + '</small></span><span class="queue-controls"><button class="icon-button small" data-move-file="' + index + '" data-direction="up" aria-label="Выше" ' + (index === 0 || state.scanning ? 'disabled' : '') + '>↑</button><button class="icon-button small" data-move-file="' + index + '" data-direction="down" aria-label="Ниже" ' + (index === state.queue.length - 1 || state.scanning ? 'disabled' : '') + '>↓</button><button class="icon-button small" data-remove-file="' + index + '" aria-label="Удалить файл" ' + (state.scanning ? 'disabled' : '') + '>' + icon('close', 16) + '</button></span></div>';
}

function progressCard() {
  return '<section class="progress-card"><div class="progress-top"><div><small>АНАЛИЗ ВЫПОЛНЯЕТСЯ</small><b>' + escapeHtml(state.progress.fileName) + '</b></div><strong>' + Math.round(state.progress.percent) + '%</strong></div>' +
    '<div class="progress-track"><span style="width:' + state.progress.percent + '%"></span></div>' +
    '<div class="progress-bottom"><span class="progress-pulse"></span><span>' + escapeHtml(state.progress.detail) + '</span><small>' + state.progress.current + ' / ' + state.progress.total + '</small></div></section>';
}

function scannerPage() {
  const content = '<section class="page-intro"><div class="eyebrow">' + (state.settings.cloudScanEnabled === true ? 'LOCAL + AUREX CLOUD INSPECTION' : 'LOCAL STATIC INSPECTION') + '</div><h1>Сканер файлов</h1><p>' + (state.settings.cloudScanEnabled === true ? 'Локальный статический анализ и дополнительная облачная проверка AUREX для файлов до 50 МБ. Загрузка выполняется автоматически после вашего предварительного согласия.' : 'Локальная проверка структуры, хеширование и поиск статических индикаторов. Облачная проверка отключена.') + '</p></section>' +
    '<section class="scanner-panel"><div class="panel-top"><div><small>ДОБАВЛЕНИЕ ФАЙЛОВ</small><h2>Выберите объекты анализа</h2></div><span class="panel-symbol">' + icon('scan', 23) + '</span></div>' +
    '<label class="drop-zone" for="file-picker" id="drop-zone"><span class="drop-symbol">' + icon('upload', 24) + '</span><b>Перетащите файлы сюда</b><span>или выберите их на устройстве</span><small>До ' + MAX_FILES + ' файлов · до ' + (MAX_FILE_SIZE / 1024 / 1024) + ' МБ каждый</small></label><input id="file-picker" type="file" multiple hidden>' +
    (state.queue.length ? '<div class="queue-heading"><b>Очередь анализа</b><span>' + state.queue.length + ' файлов · последовательная проверка</span></div><div class="queue-list">' + state.queue.map(fileRow).join('') + '</div>' + (!state.scanning ? '<button class="text-button queue-clear" data-clear-queue>Очистить очередь</button>' : '') : '') +
    '<button class="primary-button scan-button" id="start-scan" ' + (!state.queue.length || state.scanning ? 'disabled' : '') + '>' + (state.scanning ? 'АНАЛИЗ...' : 'НАЧАТЬ ПРОВЕРКУ') + '<span>' + icon('arrow', 17) + '</span></button>' +
    (state.scanning ? progressCard() : '') + '</section>' +
    '<section class="method-card"><div class="method-title">' + icon('lock', 18) + '<b>Приватность и ограничения</b></div><p>Файл обрабатывается локально. Сейчас доступны SHA-256, распознавание форматов, базовый разбор ZIP/APK и PE, PDF-маркеры и эвристический поиск строк. Если облачная проверка включена, файл дополнительно проверяется серверным движком AUREX Cloud Rules. Это собственные эвристики, а не коммерческие антивирусные движки; полноценные YARA-базы и динамическая песочница пока не подключены.</p></section>' +
    '<section class="supported-card"><small>ПОДДЕРЖИВАЕМЫЕ КАТЕГОРИИ</small><div class="format-tags"><span>APK / ZIP</span><span>EXE / DLL</span><span>PDF</span><span>ELF</span><span>Office</span><span>Scripts</span><span>Images</span><span>Other files</span></div></section>';
  return shell(content, 'Сканер', 'Проверка на устройстве');
}

function reportSummary(report) {
  const high = report.counts?.high || 0;
  const medium = report.counts?.medium || 0;
  const low = report.counts?.low || 0;
  const info = report.counts?.info || 0;
  const total = high + medium + low + info;
  const status = report.verdict === 'attention' ? 'Обнаружены признаки высокого внимания' : report.verdict === 'review' ? 'Есть признаки для проверки' : 'Явных признаков не найдено';
  const tone = report.verdict === 'attention' ? 'danger' : report.verdict === 'review' ? 'warning' : 'neutral';
  const cloudCompleted = report.cloudScan?.status === 'completed';
  const explanation = report.verdict === 'attention'
    ? 'В файле найдены статические признаки высокого приоритета. Они требуют проверки, но сами по себе не подтверждают заражение.'
    : report.verdict === 'review'
      ? 'Найдены особенности структуры или поведения, которые могут быть легитимными. Ниже показано, что именно обнаружено.'
      : cloudCompleted ? 'Локальные и облачные правила AUREX не нашли явных индикаторов. Это не сертификат безопасности и не гарантия обнаружения всех угроз.' : 'Активные локальные правила не нашли явных индикаторов. Это не сертификат безопасности и не результат проверки антивирусными движками.';
  return '<section class="report-verdict-card ' + tone + '">' +
    '<div class="report-verdict-top"><span class="report-verdict-icon">' + icon(report.verdict === 'attention' ? 'info' : 'shield', 27) + '</span><span class="report-verdict-label">' + (cloudCompleted ? 'ИТОГ ЛОКАЛЬНОЙ И ОБЛАЧНОЙ ПРОВЕРКИ' : 'ИТОГ ЛОКАЛЬНОЙ ПРОВЕРКИ') + '</span><span class="status-pill ' + tone + '">' + (report.verdict === 'attention' ? 'Внимание' : report.verdict === 'review' ? 'Проверить' : 'Без находок') + '</span></div>' +
    '<h2>' + status + '</h2><p>' + explanation + '</p>' +
    '<div class="report-count-grid">' +
      '<div><b class="metric-high">' + high + '</b><span>Высокий</span></div><div><b class="metric-medium">' + medium + '</b><span>Средний</span></div><div><b>' + low + '</b><span>Низкий</span></div><div><b>' + info + '</b><span>Инфо</span></div>' +
    '</div><div class="report-findings-total"><b>' + total + '</b><span>сработавших правил</span><small>Это не количество антивирусных движков</small></div>' +
  '</section>';
}

function reportCheckRow(title, detail, status, tone = 'done') {
  const label = tone === 'done' ? 'Выполнено' : tone === 'partial' ? 'Частично' : tone === 'skip' ? 'Не выполнялось' : 'Не удалось';
  return '<div class="report-check-row"><span class="report-check-mark ' + tone + '">' + (tone === 'done' ? icon('check', 16) : tone === 'partial' ? icon('info', 16) : tone === 'skip' ? '—' : '!') + '</span><span class="report-check-copy"><b>' + escapeHtml(title) + '</b><small>' + escapeHtml(detail) + '</small></span><span class="report-check-status ' + tone + '">' + label + '</span></div>';
}

function reportChecks(report) {
  const checks = [];
  const technicalChecks = [];
  checks.push(reportCheckRow('SHA-256', 'Полный файл обработан для вычисления контрольной суммы.', 'done'));
  const knownType = report.type?.id && report.type.id !== 'unknown' && report.type.id !== 'apk-unknown';
  checks.push(reportCheckRow('Определение формата', knownType ? 'Формат распознан по сигнатуре содержимого: ' + (report.type?.label || report.type.id) + '.' : 'Формат не удалось надёжно подтвердить по сигнатуре.', knownType ? 'done' : 'partial'));
  checks.push(reportCheckRow('Статические строки и индикаторы', 'Поиск известных строковых шаблонов в доступной области файла.', 'done'));
  if (report.size > 8 * 1024 * 1024) checks.push(reportCheckRow('Область строкового анализа', 'Проверены первые 8 МБ; оставшаяся часть не проходила строковый поиск.', 'partial'));
  if (report.archive) {
    checks.push(reportCheckRow('Структура ZIP-контейнера', report.archive.valid ? 'Каталог прочитан. Элементов: ' + (report.archive.total || 0) + '.' : 'Не удалось корректно прочитать каталог архива.', report.archive.valid ? (report.archive.truncated ? 'partial' : 'done') : 'failed'));
    if (report.archive.apkLike) checks.push(reportCheckRow('Структура Android APK', 'Найдены AndroidManifest.xml и DEX-файлы; извлечены доступные строки и проверены найденные разрешения.', 'done'));
    if (report.archive.officeMacros) checks.push(reportCheckRow('Наличие VBA-проекта', 'Внутри контейнера найден файл проекта VBA; содержимое макросов полностью не разбиралось.', 'partial'));
    const encrypted = (report.archive.entries || []).filter(entry => entry.encrypted).length;
    if (encrypted) checks.push(reportCheckRow('Зашифрованные элементы', encrypted + ' элементов нельзя проверить без пароля.', 'partial'));
  }
  if (report.pe) {
    checks.push(reportCheckRow('Заголовки Windows PE', report.pe.valid ? 'Заголовок PE распознан.' : 'Структура PE неполная или повреждена.', report.pe.valid ? 'done' : 'failed'));
    if (report.pe.valid) checks.push(reportCheckRow('Секции и импорты PE', 'Получено секций: ' + (report.pe.sectionCount || 0) + '; импортируемых библиотек: ' + (report.pe.imports || []).length + '.', 'done'));
  }
  if (report.type?.id === 'pdf') checks.push(reportCheckRow('PDF-маркеры', 'Проверены строки и маркеры JavaScript, автоматических действий, Launch и вложений; полный разбор PDF не выполнялся.', 'partial'));
  if (report.cloudScan?.status === 'completed') checks.push(reportCheckRow('AUREX Cloud Engine', 'Серверные правила проверили ' + formatBytes(report.cloudScan.scannedBytes || 0) + '; найдено признаков: ' + (report.cloudScan.findings || []).length + '.', 'done'));
  else if (report.cloudScan?.status === 'error') checks.push(reportCheckRow('AUREX Cloud Engine', report.cloudScan.message || 'Облачная проверка завершилась ошибкой.', 'failed'));
  else if (report.cloudScan?.status === 'skipped') checks.push(reportCheckRow('AUREX Cloud Engine', report.cloudScan.reason || 'Облачная проверка не выполнялась.', 'skip'));
  else checks.push(reportCheckRow('AUREX Cloud Engine', 'Облачная проверка не включена для этого файла.', 'skip'));
  technicalChecks.push(reportCheckRow('Коммерческие антивирусные движки', 'Сторонние лицензированные AV-движки не подключены; облачный результат не является multi-engine verdict.', 'skip'));
  technicalChecks.push(reportCheckRow('Поведенческая песочница', 'Файл не запускался; поведение во время выполнения не исследовалось.', 'skip'));
  return '<section class="report-section report-checks-section"><div class="report-section-title"><div><small>МЕТОДЫ АНАЛИЗА</small><h2>Что именно проверено</h2></div><span class="count-badge">' + checks.length + '</span></div><div class="report-check-list">' + checks.join('') + '</div><details class="report-method-details"><summary>Технические ограничения и пропуски</summary><div class="report-check-list">' + technicalChecks.join('') + '</div></details></section>';
}


function cloudScanSection(report) {
  const cloud = report.cloudScan;
  if (!cloud) return '';
  const status = cloud.status === 'completed' ? 'Проверка завершена' : cloud.status === 'error' ? 'Ошибка проверки' : 'Не выполнялась';
  const details = cloud.status === 'completed'
    ? '<div class="report-detail-grid"><div><span>Движок</span><b>AUREX Cloud</b></div><div><span>Обработано</span><b>' + formatBytes(cloud.scannedBytes || 0) + '</b></div><div><span>Обнаружено</span><b>' + (cloud.findings || []).length + '</b></div><div><span>Время</span><b>' + formatDate(cloud.checkedAt) + '</b></div></div>'
    : '<p>' + escapeHtml(cloud.reason || cloud.message || 'Для этого файла облачная проверка не выполнялась.') + '</p>';
  const technical = '<p>Облачная проверка использует собственные статические правила AUREX. Она не является независимым multi-engine-сканированием.</p>' + (cloud.limitations?.length ? '<ul>' + cloud.limitations.map(item => '<li>' + escapeHtml(item) + '</li>').join('') + '</ul>' : '');
  return '<section class="report-section cloud-scan-card"><div class="report-section-title"><div><small>AUREX CLOUD SECURITY</small><h2>' + status + '</h2></div><span class="status-pill ' + (cloud.status === 'completed' ? 'neutral' : cloud.status === 'error' ? 'danger' : 'warning') + '">' + (cloud.status === 'completed' ? 'AUREX Cloud' : cloud.status === 'error' ? 'Ошибка' : 'Пропуск') + '</span></div>' + details + '<details class="report-method-details"><summary>Подробности облачной проверки</summary>' + technical + '</details></section>';
}

function reportPage() {
  const report = activeReport();
  if (!report) return shell('<div class="empty-card"><b>Отчёт не найден</b><button class="primary-button" data-page="vault">Открыть историю</button></div>', 'Отчёт', 'Результаты анализа', true);
  const findings = report.findings || [];
  const count = report.counts || {};
  const content = '<section class="report-file report-file-prominent"><span class="file-type-icon large">' + icon('file', 24) + '</span><div class="report-file-main"><b>' + escapeHtml(report.name) + '</b><small>' + escapeHtml(report.type?.label || 'Формат не определён') + ' · ' + formatBytes(report.size) + '</small><span>' + escapeHtml(report.mime || 'MIME не указан') + '</span></div><button class="icon-button" data-copy-hash="' + escapeHtml(report.sha256 || '') + '" title="Копировать SHA-256">' + icon('file', 18) + '</button></section>' +
    reportSummary(report) +
    '<div class="report-action-row"><button class="secondary-button" data-print-report>' + icon('file', 16) + ' Сохранить отчёт</button><button class="secondary-button" data-page="ai">' + icon('spark', 16) + ' Спросить AI</button></div>' +
    '<section class="report-section report-file-details"><div class="report-section-title"><div><small>ИДЕНТИФИКАЦИЯ</small><h2>Сведения о файле</h2></div></div>' +
      '<div class="report-detail-grid"><div><span>Размер</span><b>' + formatBytes(report.size) + '</b></div><div><span>Тип содержимого</span><b>' + escapeHtml(report.mime || 'Не указан') + '</b></div><div><span>Формат</span><b>' + escapeHtml(report.type?.label || 'Не определён') + '</b></div><div><span>Время проверки</span><b>' + formatDate(report.analyzedAt) + '</b></div></div>' +
      '<div class="report-hash-line"><span>SHA-256</span><code>' + escapeHtml(report.sha256 || '—') + '</code><button class="text-button" data-copy-hash="' + escapeHtml(report.sha256 || '') + '">Копировать</button></div>' +
    '</section>' +
    reportChecks(report) + cloudScanSection(report) +
    '<section class="report-section report-findings-section"><div class="report-section-title"><div><small>РЕЗУЛЬТАТЫ СКАНИРОВАНИЯ</small><h2>Обнаруженные признаки</h2><p>Нажмите на пункт, чтобы увидеть доказательство, смещение и объяснение.</p></div><span class="count-badge">' + findings.length + '</span></div>' +
    (findings.length ? '<div class="report-finding-list">' + findings.map((item, index) => '<button class="report-finding-card" data-finding="' + index + '"><span class="severity-icon ' + item.severity + '">' + findingIcon(item.severity) + '</span><span class="report-finding-content"><span class="report-finding-heading"><b>' + escapeHtml(item.title) + '</b><em class="finding-level ' + item.severity + '">' + (item.severity === 'high' ? 'Высокий' : item.severity === 'medium' ? 'Средний' : item.severity === 'low' ? 'Низкий' : 'Информация') + '</em></span><span class="report-finding-explanation">' + escapeHtml(item.explanation || 'Требуется ручная проверка контекста.') + '</span><small>' + escapeHtml(item.source || report.name) + ((item.occurrences || 1) > 1 ? ' · совпадений: ' + item.occurrences : '') + ((item.sources || []).length > 1 ? ' · ещё мест: ' + (item.sources.length - 1) : '') + (Number.isFinite(item.offset) ? ' · смещение 0x' + item.offset.toString(16).toUpperCase() : '') + '</small></span>' + icon('arrow', 17) + '</button>').join('') + '</div>' : '<div class="report-no-findings"><span>' + icon('check', 20) + '</span><b>' + (report.cloudScan?.status === 'completed' ? 'Локальные и облачные правила AUREX не нашли активных индикаторов' : 'Активные локальные правила ничего не обнаружили') + '</b><p>' + (report.cloudScan?.status === 'completed' ? 'Проверенные правила не обнаружили совпадений. Это не исключает неизвестные угрозы или скрытый код.' : 'Это означает только отсутствие совпадений в выполненных локальных проверках. Не исключает неизвестные угрозы или скрытый код.') + '</p></div>') +
    '</section>' +
    archiveSection(report) + peSection(report) +
    '<section class="report-section report-limitations"><div class="report-section-title"><div><small>ПРОЗРАЧНОСТЬ РЕЗУЛЬТАТА</small><h2>Ограничения проверки</h2></div></div><ul>' + (report.limitations || []).map(text => '<li>' + escapeHtml(text) + '</li>').join('') + '</ul></section>' +
    '<button class="secondary-button report-back-button" data-page="vault">Вернуться в историю</button>';
  return shell(content, 'Отчёт о проверке', 'Подробный анализ файла', true);
}

function archiveSection(report) {
  if (!report.archive) return '';
  const rows = (report.archive.entries || []).slice(0, 30).map(entry => '<div class="archive-row"><span>' + (entry.encrypted ? icon('lock', 14) : icon('file', 14)) + '</span><b>' + escapeHtml(entry.name) + '</b><small>' + formatBytes(entry.size) + '</small></div>').join('');
  return '<section class="structure-card"><div class="section-heading"><div><small>КОНТЕЙНЕР</small><h2>Содержимое архива</h2></div><span class="count-badge">' + report.archive.total + '</span></div>' + (rows || '<p>Не удалось прочитать список элементов.</p>') + (report.archive.truncated ? '<p class="fine-print">Показана только часть содержимого.</p>' : '') + '</section>';
}

function peSection(report) {
  if (!report.pe) return '';
  const sections = (report.pe.sections || []).map(item => '<div class="archive-row"><span>' + icon('file', 14) + '</span><b>' + escapeHtml(item.name || '(без имени)') + '</b><small>' + formatBytes(item.rawSize) + '</small></div>').join('');
  const imports = (report.pe.imports || []).slice(0, 30).map(item => '<span class="import-tag">' + escapeHtml(item) + '</span>').join('');
  return '<section class="structure-card"><div class="section-heading"><div><small>WINDOWS PE</small><h2>Секции и импорты</h2></div><span class="count-badge">' + (report.pe.sectionCount || 0) + '</span></div><div class="archive-list">' + sections + '</div><small class="subsection-label">ИМПОРТИРУЕМЫЕ БИБЛИОТЕКИ</small><div class="import-list">' + (imports || '<span class="fine-print">Не удалось получить список импортов.</span>') + '</div></section>';
}

function findingPage() {
  const report = activeReport();
  const finding = report?.findings?.[state.activeFindingIndex];
  if (!finding) return reportPage();
  const content = '<div class="finding-detail-head"><span class="severity-icon large ' + finding.severity + '">' + findingIcon(finding.severity) + '</span><div><small>ТЕХНИЧЕСКОЕ ОБНАРУЖЕНИЕ</small><h1>' + escapeHtml(finding.title) + '</h1><span class="status-pill ' + (finding.severity === 'high' ? 'danger' : finding.severity === 'medium' ? 'warning' : 'neutral') + '">' + (finding.severity === 'high' ? 'Высокий уровень' : finding.severity === 'medium' ? 'Средний уровень' : finding.severity === 'low' ? 'Низкий уровень' : 'Информация') + '</span></div></div>' +
    '<section class="detail-block"><small>ОБЪЕКТ / ИСТОЧНИК</small><b>' + escapeHtml(finding.source || report.name) + '</b>' + ((finding.sources || []).length > 1 ? '<p>' + escapeHtml(finding.sources.slice(1).join(' · ')) + '</p>' : '') + ((finding.occurrences || 1) > 1 ? '<p>Повторений индикатора: ' + finding.occurrences + '</p>' : '') + '</section>' +
    '<section class="detail-block"><small>ПОЧЕМУ ЭТО ОБНАРУЖЕНО</small><p>' + escapeHtml(finding.explanation) + '</p></section>' +
    '<section class="detail-block"><small>ДОКАЗАТЕЛЬСТВО</small><pre class="evidence-code">' + escapeHtml(finding.evidence || 'Структурный индикатор') + '</pre><div class="offset-row"><span>Смещение</span><b>' + (Number.isFinite(finding.offset) ? '0x' + finding.offset.toString(16).toUpperCase() + ' (' + finding.offset + ')' : '—') + '</b><button class="text-button" data-copy="' + (finding.offset || 0) + '">Копировать</button></div></section>' +
    '<section class="detail-block"><small>КОНТЕКСТ И ОГРАНИЧЕНИЯ</small><p>Этот признак не является самостоятельным доказательством заражения. Он показывает конкретную строку или структуру файла, которую нужно сопоставить с поведением программы, источником и остальным кодом.</p></section>' +
    '<button class="secondary-button" data-page="report">Назад к отчёту</button>';
  return shell(content, 'Code Details', 'Детали обнаружения', true);
}

function vaultPage() {
  const filtered = state.reports.filter(report => !state.search || report.name.toLowerCase().includes(state.search.toLowerCase()) || report.sha256.includes(state.search.toLowerCase()));
  const content = '<section class="page-intro compact-intro"><div class="eyebrow">LOCAL SECURITY VAULT</div><h1>Мои файлы</h1><p>История результатов и сведения о файлах хранятся локально на устройстве.</p></section>' +
    '<div class="search-field">' + icon('search', 18) + '<input id="vault-search" type="search" placeholder="Поиск по имени или SHA-256" value="' + escapeHtml(state.search) + '">' + (state.search ? '<button class="icon-button small" data-clear-search>' + icon('close', 15) + '</button>' : '') + '</div>' +
    (filtered.length ? '<div class="vault-list">' + filtered.map(report => '<button class="vault-card" data-report="' + escapeHtml(report.id) + '"><span class="vault-file-icon">' + icon('file', 19) + '</span><span class="vault-info"><b>' + escapeHtml(report.name) + '</b><small>' + escapeHtml(report.type?.label || 'Файл') + ' · ' + formatBytes(report.size) + '</small><small>' + formatDate(report.analyzedAt) + '</small></span><span class="status-pill ' + verdictClass(report) + '">' + (report.verdict === 'attention' ? 'Внимание' : report.verdict === 'review' ? 'Проверить' : 'Без явных') + '</span>' + icon('arrow', 16) + '</button>').join('') + '</div>' : '<div class="empty-card"><span>' + icon('vault', 22) + '</span><b>' + (state.search ? 'Ничего не найдено' : 'Vault пока пуст') + '</b><p>' + (state.search ? 'Измените поисковый запрос.' : 'Проверенные файлы и отчёты появятся здесь.') + '</p></div>') +
    (state.reports.length ? '<button class="text-button clear-history" data-clear-history>' + icon('trash', 15) + ' Очистить историю</button>' : '');
  return shell(content, 'Security Vault', 'Файлы и отчёты');
}

function compactReport(report) {
  if (!report) return null;
  return {
    name: report.name,
    type: report.type?.label,
    size: report.size,
    sha256: report.sha256,
    verdict: report.verdict,
    counts: report.counts,
    findings: (report.findings || []).slice(0, 35).map(item => ({
      title: item.title, severity: item.severity, source: item.source,
      explanation: item.explanation, evidence: item.evidence, offset: item.offset
    })),
    archive: report.archive ? {
      total: report.archive.total,
      apkLike: report.archive.apkLike,
      hasManifest: report.archive.hasManifest,
      entries: (report.archive.entries || []).slice(0, 40).map(item => item.name)
    } : undefined,
    pe: report.pe ? {
      valid: report.pe.valid, sectionCount: report.pe.sectionCount,
      sections: (report.pe.sections || []).slice(0, 30).map(item => item.name),
      imports: (report.pe.imports || []).slice(0, 40)
    } : undefined,
    limitations: (report.limitations || []).slice(0, 20)
  };
}

function aiMessageHtml(message) {
  return '<article class="ai-message ' + (message.role === 'user' ? 'user' : 'assistant') + '">' +
    '<small>' + (message.role === 'user' ? 'ВЫ' : 'AUREX AI') + '</small>' +
    '<p>' + escapeHtml(message.content).replace(/\n/g, '<br>') + '</p></article>';
}

function aiPage() {
  const report = activeReport();
  const context = report ? '<div class="ai-context"><span class="ai-context-icon">' + icon('file', 17) + '</span><div><small>КОНТЕКСТ ПРОВЕРКИ</small><b>' + escapeHtml(report.name) + '</b><span>' + (report.findings?.length || 0) + ' признаков · ' + verdictText(report) + '</span></div><button class="text-button" data-report="' + escapeHtml(report.id) + '">Открыть</button></div>' : '';
  const messages = state.aiMessages.length
    ? state.aiMessages.map(aiMessageHtml).join('')
    : '<div class="ai-welcome"><span class="ai-status-mark">' + icon('spark', 22) + '</span><b>Чем могу помочь?</b><p>Задайте вопрос о безопасности файла, APK, моде или попросите объяснить результат последней проверки.</p></div>';
  const content = '<section class="page-intro compact-intro"><div class="eyebrow">AUREX INTELLIGENCE</div><h1>AI Analyst</h1><p>Технический помощник по анализу файлов и результатов проверки.</p></section>' +
    '<div class="ai-chat-toolbar"><span class="status-pill ' + (state.aiSending ? 'warning' : 'neutral') + '">' + (state.aiSending ? 'Формируется ответ…' : 'Серверный AI-чат') + '</span><button class="text-button" data-clear-ai-chat ' + (!state.aiMessages.length || state.aiSending ? 'disabled' : '') + '>Очистить чат</button></div>' +
    context +
    '<section class="ai-chat-window" aria-live="polite">' + messages + (state.aiSending ? '<article class="ai-message assistant"><small>AUREX AI</small><p class="ai-typing">Анализирую запрос…</p></article>' : '') + '</section>' +
    '<form class="ai-compose" id="ai-chat-form"><textarea id="ai-chat-input" rows="2" maxlength="2000" placeholder="Напишите вопрос…" ' + (state.aiSending ? 'disabled' : '') + '></textarea><button type="submit" aria-label="Отправить сообщение" ' + (state.aiSending ? 'disabled' : '') + '>' + icon('arrow', 18) + '</button></form>' +
    '<p class="fine-print">В чат передаются текст сообщений и краткий технический отчёт, если он выбран. Сам файл и его содержимое не отправляются. Не используйте AI-ответ как единственное подтверждение безопасности.</p>';
  return shell(content, 'AI Analyst', 'Контекстный анализ');
}

async function sendAiMessage(text) {
  const question = String(text || '').trim();
  if (state.aiSending || question.length < 2) return;
  if (state.settings.privacyNotice !== false && localStorage.getItem('aurex-ai.ai-disclaimer.v1') !== 'true') {
    const accepted = window.confirm('Для ответа AI Analyst на сервер передаются текст вашего сообщения и краткий технический отчёт выбранной проверки. Исходный файл не отправляется. Продолжить?');
    if (!accepted) return;
    localStorage.setItem('aurex-ai.ai-disclaimer.v1', 'true');
  }
  state.aiMessages.push({ role: 'user', content: question.slice(0, 2000), at: Date.now() });
  state.aiMessages = state.aiMessages.slice(-40);
  state.aiSending = true;
  persistAiMessages();
  render();
  try {
    const response = await fetch(SUPABASE_URL + '/functions/v1/aurex-ai-chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'apikey': SUPABASE_PUBLISHABLE_KEY },
      body: JSON.stringify({
        messages: state.aiMessages.slice(-12).map(item => ({ role: item.role, content: item.content })),
        report: compactReport(activeReport())
      })
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || 'AI-сервис временно недоступен (' + response.status + ')');
    if (typeof data.answer !== 'string' || !data.answer.trim()) throw new Error('AI вернул пустой ответ');
    state.aiMessages.push({ role: 'assistant', content: data.answer.trim(), at: Date.now() });
    state.aiMessages = state.aiMessages.slice(-40);
    persistAiMessages();
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Не удалось связаться с AI-сервисом';
    state.aiMessages.push({ role: 'assistant', content: 'Не удалось получить ответ: ' + message, at: Date.now(), error: true });
    state.aiMessages = state.aiMessages.slice(-40);
    persistAiMessages();
  } finally {
    state.aiSending = false;
    render();
  }
}

function profilePage() {
  const identity = state.user ? (state.user.email || 'Google аккаунт') : 'Гостевой режим';
  const content = '<section class="profile-hero"><span class="profile-avatar">A</span><div><small>SECURITY WORKSPACE</small><h1>AUREX AI</h1><p>' + escapeHtml(identity) + '</p></div></section>' +
    '<section class="profile-menu">' +
    '<button data-page="analytics">' + icon('chart', 19) + '<span><b>Статистика</b><small>История и результаты анализа</small></span>' + icon('arrow', 16) + '</button>' +
    '<button data-page="notifications">' + icon('bell', 19) + '<span><b>Уведомления</b><small>События проверок</small></span>' + icon('arrow', 16) + '</button>' +
    '<button data-page="settings">' + icon('settings', 19) + '<span><b>Настройки</b><small>Приватность и параметры</small></span>' + icon('arrow', 16) + '</button>' +
    '<button data-page="legal">' + icon('file', 19) + '<span><b>Документы</b><small>Соглашение и политика конфиденциальности</small></span>' + icon('arrow', 16) + '</button>' +
    '<button data-page="subscription">' + icon('lock', 19) + '<span><b>Подписка AUREX Premium</b><small>Тарифы и дополнительные возможности</small></span>' + icon('arrow', 16) + '</button>' +
    '</section>' +
    '<section class="about-card"><small>О ПРИЛОЖЕНИИ</small><b>AUREX AI</b><p>Профессиональный анализ файлов с акцентом на прозрачные технические доказательства.</p><span class="about-note">Package: com.aurexai.app</span></section>';
  return shell(content, 'Профиль', 'Аккаунт и параметры');
}


function analyticsPage() {
  const total = state.reports.length;
  const high = state.reports.reduce((sum, item) => sum + (item.counts?.high || 0), 0);
  const medium = state.reports.reduce((sum, item) => sum + (item.counts?.medium || 0), 0);
  const safeLike = state.reports.filter(item => item.verdict === 'no-obvious').length;
  const content = '<section class="page-intro compact-intro"><div class="eyebrow">SECURITY ANALYTICS</div><h1>Статистика</h1><p>Показатели основаны только на сохранённых локальных отчётах.</p></section>' +
    '<section class="analytics-grid"><article><small>Всего проверок</small><b>' + total + '</b></article><article><small>Высокий риск</small><b class="metric-high">' + high + '</b></article><article><small>Средний риск</small><b class="metric-medium">' + medium + '</b></article><article><small>Без явных признаков</small><b>' + safeLike + '</b></article></section>' +
    '<section class="method-card"><div class="method-title">' + icon('info', 18) + '<b>Как читать статистику</b></div><p>Число находок — это количество сработавших статических правил, а не количество подтверждённых вирусов. Один файл может содержать несколько признаков.</p></section>';
  return shell(content, 'Analytics', 'Статистика безопасности', true);
}

function settingsPage() {
  const rows = [
    ['storeHistory', 'Сохранять историю проверок', 'Хранить отчёты и метаданные на устройстве'],
    ['saveAiHistory', 'Сохранять историю AI Analyst', 'Запоминать диалоги на этом устройстве и в синхронизации'],
    ['syncEnabled', 'Облачная синхронизация', 'Синхронизировать отчёты и настройки между устройствами'],
    ['cloudScanEnabled', 'Облачная проверка AUREX', 'Автоматически проверять выбранные файлы на сервере AUREX (до 50 МБ)'],
    ['privacyNotice', 'Напоминания о приватности', 'Показывать предупреждения перед внешними AI-запросами']
  ];
  const syncLabel = state.syncStatus === 'syncing' ? 'Выполняется…' : state.syncStatus === 'synced' ? 'Синхронизировано' : state.syncStatus === 'error' ? 'Ошибка синхронизации' : 'Отключена';
  const accountLabel = state.user ? (state.user.email || 'Google аккаунт') : 'Гостевой режим';
  const content = '<section class="page-intro compact-intro"><div class="eyebrow">PREFERENCES & ACCOUNT</div><h1>Настройки</h1><p>Управление аккаунтом, данными, синхронизацией и приватностью.</p></section>' +
    '<section class="settings-account"><div><small>ТЕКУЩИЙ ПРОФИЛЬ</small><b>' + escapeHtml(accountLabel) + '</b><span>' + (state.user ? 'Аккаунт подключён' : 'Данные хранятся локально') + '</span></div>' + (state.user ? '<button class="text-button" data-sign-out>Выйти</button>' : '<button class="text-button" data-page="auth">Войти</button>') + '</section>' +
    '<section class="settings-group"><div class="settings-group-title">ДАННЫЕ И ПРИВАТНОСТЬ</div><div class="settings-list">' + rows.map(row => '<label class="setting-row"><span><b>' + row[1] + '</b><small>' + row[2] + '</small></span><input type="checkbox" data-setting="' + row[0] + '" ' + (((row[0] === 'syncEnabled' || row[0] === 'cloudScanEnabled') ? state.settings[row[0]] === true : state.settings[row[0]] !== false) ? 'checked' : '') + (row[0] === 'cloudScanEnabled' && (!state.user || state.settings.cloudScanConsent !== true) ? ' disabled' : '') + '><i></i></label>').join('') + '</div></section>' +
    '<section class="sync-status-card"><div><small>ОБЛАЧНАЯ СИНХРОНИЗАЦИЯ</small><b>' + syncLabel + '</b><span>' + (state.user ? 'Данные аккаунта защищены правилами доступа пользователя.' : 'Войдите через Google и включите синхронизацию, чтобы использовать её.') + '</span></div><button class="secondary-button compact" data-sync-now ' + (!state.user || state.settings.syncEnabled !== true ? 'disabled' : '') + '>Синхронизировать</button></section>' +
    '<section class="settings-group"><div class="settings-group-title">БЕЗОПАСНОСТЬ УСТРОЙСТВА</div><div class="settings-action-list"><button data-page="app-inspector"><span>' + icon('smartphone', 18) + '</span><span><b>App Inspector</b><small>Список приложений и запрошенные разрешения</small></span>' + icon('arrow', 16) + '</button></div></section>' +
    '<section class="settings-group"><div class="settings-group-title">УПРАВЛЕНИЕ ДАННЫМИ</div><div class="settings-action-list"><button data-export-data><span>' + icon('file', 18) + '</span><span><b>Экспортировать данные</b><small>Скачать локальные отчёты и настройки в JSON</small></span>' + icon('arrow', 16) + '</button><button data-clear-history><span>' + icon('trash', 18) + '</span><span><b>Очистить историю проверок</b><small>Удалить сохранённые локальные отчёты</small></span>' + icon('arrow', 16) + '</button>' + (state.user ? '<button data-delete-cloud><span>' + icon('lock', 18) + '</span><span><b>Удалить облачные данные</b><small>Удалить синхронизированную запись аккаунта</small></span>' + icon('arrow', 16) + '</button>' : '') + '</div></section>' +
    '<section class="settings-group"><div class="settings-group-title">ЮРИДИЧЕСКАЯ ИНФОРМАЦИЯ</div><div class="settings-action-list">' + Object.entries(LEGAL_DOCUMENTS).map(([key, doc]) => '<button data-legal-doc="' + key + '"><span>' + icon('file', 18) + '</span><span><b>' + escapeHtml(doc.title) + '</b><small>' + escapeHtml(doc.subtitle) + '</small></span>' + icon('arrow', 16) + '</button>').join('') + '</div></section>' +
    '<section class="method-card"><div class="method-title">' + icon('lock', 18) + '<b>Как работают данные</b></div><p>Локальная проверка всегда остаётся доступной. При отдельном согласии и включённой настройке «Облачная проверка AUREX» файлы до 50 МБ автоматически отправляются на сервер проекта в Ирландии (ЕС), проходят проверку AUREX Cloud Rules и удаляются после обработки. Эта функция доступна только после входа в аккаунт. Коммерческие сторонние антивирусные движки пока не подключены. Синхронизация отчётов и AI-чата настраивается отдельно. До публичного запуска необходимо проверить применимые требования к локализации и трансграничной передаче данных.</p></section>' +
    '<section class="settings-group"><div class="settings-group-title">О ПРИЛОЖЕНИИ</div><div class="settings-list"><div class="setting-row"><span><b>Версия приложения</b><small>AUREX AI · установленная версия</small></span><strong class="app-version-value">' + APP_VERSION + '</strong></div><div class="setting-row"><span><b>Package name</b><small>Идентификатор Android-приложения</small></span><strong class="app-version-value">com.aurexai.app</strong></div></div></section>' +
     '<p class="fine-print">Юридические документы требуют заполнения реквизитов оператора перед публичной публикацией.</p>';
  return shell(content, 'Настройки', 'Приватность и приложение', true);
}

function notificationsPage() {
  const reports = state.reports.slice(0, 8);
  const content = '<section class="page-intro compact-intro"><div class="eyebrow">ACTIVITY CENTER</div><h1>Уведомления</h1><p>События, связанные с анализом файлов.</p></section>' +
    (reports.length ? '<div class="notification-list">' + reports.map(report => '<button class="notification-row" data-report="' + escapeHtml(report.id) + '"><span class="notification-dot ' + verdictClass(report) + '"></span><span><b>Анализ завершён: ' + escapeHtml(report.name) + '</b><small>' + verdictText(report) + ' · ' + formatDate(report.analyzedAt) + '</small></span>' + icon('arrow', 16) + '</button>').join('') + '</div>' : '<div class="empty-card"><b>Новых событий нет</b><p>После проверки файла здесь появится уведомление.</p></div>');
  return shell(content, 'Уведомления', 'События безопасности', true);
}

function subscriptionPage() {
  const content = '<section class="page-intro compact-intro"><div class="eyebrow">AUREX PREMIUM</div><h1>Больше глубины.<br><span>Больше контроля.</span></h1><p>Планы расширения возможностей AUREX AI.</p></section>' +
    '<section class="plan-card"><div class="plan-label">БАЗОВЫЙ ДОСТУП</div><h2>Local Scan</h2><p>Локальный анализ, хеши, структура поддерживаемых форматов и история отчётов.</p><span class="plan-current">Доступен сейчас</span></section>' +
    '<section class="plan-card premium-plan"><div class="plan-label">ПЛАНИРУЕТСЯ</div><h2>AUREX Premium</h2><p>Расширенные движки проверки, серверный AI-анализ, облачная репутация и расширенные forensic-отчёты.</p><span class="status-pill warning">Платежи ещё не подключены</span></section>' +
    '<p class="fine-print">Тарифы, цены и покупки не активны. Они появятся только после подключения реальной серверной и платёжной инфраструктуры.</p>';
  return shell(content, 'Подписка', 'Возможности AUREX', true);
}


function inspectorRiskLabel(app) {
  return app.riskLevel === 'attention' ? 'Повышенное внимание' : app.riskLevel === 'review' ? 'Проверить разрешения' : 'Без необычных разрешений';
}

function appInspectorList() {
  const query = String(state.inspectorSearch || '').trim().toLowerCase();
  const apps = state.inspectorApps.filter(app =>
    String(app.name || '').toLowerCase().includes(query) ||
    String(app.packageName || '').toLowerCase().includes(query)
  );
  if (!apps.length) return '<div class="empty-card"><span>' + icon('search', 22) + '</span><b>Ничего не найдено</b><p>Измените поисковый запрос.</p></div>';
  return '<div class="inspector-app-list">' + apps.map(app => {
    const expanded = state.expandedInspectorPackage === app.packageName;
    const permissions = app.requestedPermissions || [];
    const riskClass = app.riskLevel === 'attention' ? 'risk-high' : app.riskLevel === 'review' ? 'risk-medium' : 'risk-low';
    const details = expanded
      ? '<div class="inspector-details"><div class="inspector-meta-grid"><span><small>Пакет</small><b>' + escapeHtml(app.packageName) + '</b></span><span><small>Версия</small><b>' + escapeHtml(app.versionName || 'Не указана') + '</b></span><span><small>Источник установки</small><b>' + escapeHtml(app.installer || 'Не определён') + '</b></span><span><small>Тип</small><b>' + (app.systemApp ? 'Системное' : 'Пользовательское') + '</b></span></div><div class="inspector-permissions-title">ЗАПРОШЕННЫЕ РАЗРЕШЕНИЯ · ' + permissions.length + '</div>' + (permissions.length ? '<ul>' + permissions.map(permission => '<li>' + escapeHtml((app.permissionLabels || []).find((label, index) => permissions[index] === permission) || permission) + '</li>').join('') + '</ul>' : '<p>Приложение не запрашивает разрешений из AndroidManifest.</p>') + '<p class="inspector-disclaimer">Это разрешения, объявленные приложением, а не подтверждение того, что они выданы или использовались.</p></div>'
      : '';
    return '<article class="inspector-app-card"><button class="inspector-app-head" data-app-detail="' + escapeHtml(app.packageName) + '"><span class="inspector-app-icon">' + icon('app-window', 19) + '</span><span class="inspector-app-copy"><b>' + escapeHtml(app.name || app.packageName) + '</b><small>' + escapeHtml(app.packageName) + '</small><small>' + (app.systemApp ? 'Системное приложение' : 'Установленное приложение') + ' · ' + permissions.length + ' разреш.</small></span><span class="inspector-risk ' + riskClass + '">' + (app.riskLevel === 'attention' ? 'Внимание' : app.riskLevel === 'review' ? 'Проверить' : 'Обычный') + '</span><span class="inspector-chevron">' + icon(expanded ? 'chevron-up' : 'chevron-down', 16) + '</span></button>' + details + '</article>';
  }).join('') + '</div>';
}

function appInspectorPage() {
  const supported = isAppInspectorAvailable();
  const content = '<section class="page-intro compact-intro"><div class="eyebrow">DEVICE SECURITY</div><h1>App Inspector</h1><p>Обзор приложений на устройстве и разрешений, которые они запрашивают.</p></section>' +
    (!supported
      ? '<section class="method-card"><div class="method-title">' + icon('smartphone', 19) + '<b>Нужна Android-версия</b></div><p>Этот раздел использует системный интерфейс Android и доступен в установленном приложении AUREX AI.</p></section>'
      : '<section class="inspector-summary"><div><small>НАЙДЕНО ПРИЛОЖЕНИЙ</small><b>' + state.inspectorApps.length + '</b></div><div><small>ТРЕБУЮТ ПРОВЕРКИ</small><b>' + state.inspectorApps.filter(app => app.riskLevel !== 'low').length + '</b></div><button class="secondary-button compact" data-inspector-refresh ' + (state.inspectorLoading ? 'disabled' : '') + '>' + (state.inspectorLoading ? 'Сканирование…' : 'Обновить список') + '</button></section>' +
      '<label class="search-field inspector-search"><span>' + icon('search', 18) + '</span><input id="inspector-search" type="search" placeholder="Поиск приложения или пакета" value="' + escapeHtml(state.inspectorSearch) + '"></label>' +
      (state.inspectorError ? '<div class="method-card"><p>' + escapeHtml(state.inspectorError) + '</p></div>' : '') +
      (state.inspectorLoading && !state.inspectorApps.length ? '<div class="empty-card"><span>' + icon('loader', 22) + '</span><b>Получаем список приложений</b><p>Читаем системные сведения Android.</p></div>' : '<div id="inspector-results">' + appInspectorList() + '</div>') +
      '<section class="method-card inspector-method"><div class="method-title">' + icon('info', 18) + '<b>Что именно проверяется</b></div><p>AUREX показывает приложения с иконкой запуска, их версии, источник установки и разрешения, объявленные в манифесте. Оценка разрешений — ориентир для ручной проверки, а не вердикт о вирусе. Android не предоставляет этому приложению доступ к закрытому коду и приватным данным других приложений.</p></section>');
  return shell(content, 'App Inspector', 'Приложения устройства', true);
}

async function refreshAppInspector() {
  if (!isAppInspectorAvailable()) return;
  state.inspectorLoading = true;
  state.inspectorError = '';
  render();
  try {
    state.inspectorApps = await loadInstalledApps();
    state.inspectorLoadedAt = Date.now();
  } catch (error) {
    state.inspectorError = error?.message || 'Не удалось получить список приложений.';
  } finally {
    state.inspectorLoading = false;
    render();
  }
}

function render() {
  let html;
  if (state.page === 'welcome') html = welcomePage();
  else if (state.page === 'legal') html = legalPage();
  else if (state.page === 'auth') html = authPage();
  else if (state.page === 'legal-document') html = legalDocumentPage();
  else if (state.page === 'home') html = homePage();
  else if (state.page === 'scanner') html = scannerPage();
  else if (state.page === 'vault') html = vaultPage();
  else if (state.page === 'report') html = reportPage();
  else if (state.page === 'finding') html = findingPage();
  else if (state.page === 'ai') html = aiPage();
  else if (state.page === 'profile') html = profilePage();
  else if (state.page === 'analytics') html = analyticsPage();
  else if (state.page === 'settings') html = settingsPage();
  else if (state.page === 'app-inspector') html = appInspectorPage();
  else if (state.page === 'notifications') html = notificationsPage();
  else if (state.page === 'subscription') html = subscriptionPage();
  else html = homePage();
  $('#app').innerHTML = html;
  bindEvents();
  if (state.toast) notify(state.toast);
}

function go(page) {
  state.page = page;
  render();
  if (page === 'app-inspector' && state.inspectorLoadedAt === null && !state.inspectorLoading) window.setTimeout(() => refreshAppInspector(), 0);
  window.scrollTo({ top: 0, behavior: 'instant' });
}

function addFiles(fileList) {
  if (state.scanning) return;
  const incoming = Array.from(fileList || []);
  let added = 0;
  for (const file of incoming) {
    if (state.queue.length >= MAX_FILES) { notify('Можно добавить не более ' + MAX_FILES + ' файлов'); break; }
    if (file.size > MAX_FILE_SIZE) { notify(file.name + ': превышен лимит ' + (MAX_FILE_SIZE / 1024 / 1024) + ' МБ'); continue; }
    if (state.queue.some(item => item.name === file.name && item.size === file.size && item.lastModified === file.lastModified)) continue;
    state.queue.push(file);
    added += 1;
  }
  if (added) notify('Добавлено файлов: ' + added);
  render();
}

function updateProgress(info) {
  state.progress.percent = info.progress || state.progress.percent;
  state.progress.detail = info.detail || info.stage || '';
  const track = $('.progress-track span');
  const percent = $('.progress-top strong');
  const detail = $('.progress-bottom span:not(.progress-pulse)');
  if (track) track.style.width = state.progress.percent + '%';
  if (percent) percent.textContent = Math.round(state.progress.percent) + '%';
  if (detail) detail.textContent = state.progress.detail;
}


function base64Utf8(value) {
  const bytes = new TextEncoder().encode(value);
  let binary = '';
  for (let index = 0; index < bytes.length; index += 1) binary += String.fromCharCode(bytes[index]);
  return btoa(binary);
}

async function uploadCloudFile(file, path, onProgress = () => {}) {
  const { data: { session } } = await supabase.auth.getSession();
  if (!session?.access_token) throw new Error('Для облачной проверки войдите через Google');
  const contentType = file.type || 'application/octet-stream';
  const metadata = [
    'bucketName ' + base64Utf8(CLOUD_BUCKET),
    'objectName ' + base64Utf8(path),
    'contentType ' + base64Utf8(contentType),
    'cacheControl ' + base64Utf8('60')
  ].join(',');
  const created = await fetch(CLOUD_TUS_ENDPOINT, {
    method: 'POST',
    headers: {
      apikey: SUPABASE_PUBLISHABLE_KEY,
      Authorization: 'Bearer ' + session.access_token,
      'Tus-Resumable': '1.0.0',
      'Upload-Length': String(file.size),
      'Upload-Metadata': metadata
    }
  });
  if (!created.ok) throw new Error('Не удалось создать облачную загрузку: HTTP ' + created.status);
  const location = created.headers.get('Location');
  if (!location) throw new Error('Хранилище не вернуло адрес продолжения загрузки');
  const uploadUrl = new URL(location, CLOUD_TUS_ENDPOINT).toString();
  const chunkSize = 6 * 1024 * 1024;
  let offset = 0;
  while (offset < file.size) {
    const end = Math.min(file.size, offset + chunkSize);
    const response = await fetch(uploadUrl, {
      method: 'PATCH',
      headers: {
        apikey: SUPABASE_PUBLISHABLE_KEY,
        Authorization: 'Bearer ' + session.access_token,
        'Tus-Resumable': '1.0.0',
        'Upload-Offset': String(offset),
        'Content-Type': 'application/offset+octet-stream'
      },
      body: file.slice(offset, end)
    });
    if (!response.ok) throw new Error('Ошибка передачи файла в облако: HTTP ' + response.status);
    offset = Number(response.headers.get('Upload-Offset') || end);
    onProgress(Math.min(100, Math.round(offset / file.size * 100)));
  }
}

async function scanFileInCloud(file, report, onProgress = () => {}) {
  if (!state.user || state.settings.cloudScanConsent !== true || state.settings.cloudScanEnabled !== true) {
    return { status: 'skipped', reason: 'Облачная проверка не включена или пользователь работает без аккаунта.' };
  }
  if (file.size > MAX_CLOUD_FILE_SIZE) {
    return { status: 'skipped', reason: 'Файл больше 50 МБ. Текущий тариф Supabase Free ограничивает облачную загрузку 50 МБ; локальный анализ до 500 МБ продолжает работать.' };
  }
  const safeName = file.name.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 100) || 'file.bin';
  const path = state.user.id + '/' + crypto.randomUUID() + '-' + safeName;
  let uploaded = false;
  try {
    onProgress({ stage: 'cloud-upload', progress: 5, detail: 'Защищённая загрузка в AUREX Cloud' });
    uploaded = true;
    await uploadCloudFile(file, path, percent => onProgress({
      stage: 'cloud-upload',
      progress: 5 + percent * 0.55,
      detail: 'Передача файла на сервер AUREX: ' + percent + '%'
    }));
    onProgress({ stage: 'cloud-engine', progress: 65, detail: 'Серверный движок AUREX проверяет содержимое' });
    const { data, error } = await supabase.functions.invoke('aurex-cloud-scan', {
      body: { path, sha256: report.sha256, size: file.size, name: file.name }
    });
    if (error) throw new Error(error.message || 'Серверный движок недоступен');
    if (!data || data.status !== 'completed') throw new Error(data?.message || 'Сервер не вернул подтверждённый результат');
    onProgress({ stage: 'cloud-complete', progress: 96, detail: 'Облачный анализ AUREX завершён' });
    return data;
  } catch (error) {
    if (uploaded) {
      try { await supabase.storage.from(CLOUD_BUCKET).remove([path]); } catch {}
    }
    throw error;
  }
}

function applyCloudFindings(report, cloud) {
  report.cloudScan = cloud;
  if (cloud.status !== 'completed') {
    report.limitations.push(cloud.reason || cloud.message || 'Облачная проверка AUREX не была выполнена.');
    return;
  }
  const aliases = {
    'powershell-encoded-command': 'encoded-powershell',
    'process-injection-api': 'win-process-injection',
    'credential-dumping': 'credential-access'
  };
  for (const item of cloud.findings || []) {
    const localId = aliases[item.id] || item.id;
    const duplicate = report.findings.some(existing =>
      existing.id === localId ||
      (existing.evidence && item.evidence && (
        existing.evidence.includes(item.evidence) || item.evidence.includes(existing.evidence)
      ))
    );
    if (duplicate) continue;
    report.findings.push({
      ...item,
      id: 'cloud-' + item.id,
      source: 'AUREX Cloud Engine · ' + (item.source || 'Содержимое файла'),
      engine: 'AUREX Cloud Rules',
      kind: item.kind || 'cloud-static'
    });
  }
  const rank = { high: 0, medium: 1, low: 2, info: 3 };
  report.findings.sort((a, b) => (rank[a.severity] ?? 4) - (rank[b.severity] ?? 4));
  report.counts = {
    high: report.findings.filter(item => item.severity === 'high').length,
    medium: report.findings.filter(item => item.severity === 'medium').length,
    low: report.findings.filter(item => item.severity === 'low').length,
    info: report.findings.filter(item => item.severity === 'info').length
  };
  report.score = Math.min(100, report.findings.reduce((sum, item) => sum + (item.severity === 'high' ? 28 : item.severity === 'medium' ? 13 : item.severity === 'low' ? 4 : 0), 0));
  report.verdict = report.counts.high ? 'attention' : report.counts.medium ? 'review' : 'no-obvious';
  for (const item of cloud.limitations || []) report.limitations.push(item);
  report.limitations.push('Облачный результат получен от одного собственного эвристического движка AUREX Cloud Rules; независимые коммерческие AV-движки не подключены.');
}

async function startScan() {
  if (state.scanning || !state.queue.length) return;
  state.scanning = true;
  const files = state.queue.slice();
  state.progress = { percent: 0, stage: 'start', detail: 'Подготовка очереди', current: 0, total: files.length, fileName: '' };
  render();
  let lastReport = null;
  try {
    for (let index = 0; index < files.length; index += 1) {
      const file = files[index];
      state.progress.current = index + 1;
      state.progress.fileName = file.name;
      state.progress.percent = 2;
      state.progress.detail = 'Чтение файла и определение формата';
      updateProgress(state.progress);
      try {
        const report = await analyzeFile(file, info => {
          state.progress.percent = ((index + (info.progress / 100) * (state.settings.cloudScanEnabled === true ? 0.78 : 1)) / files.length) * 100;
          state.progress.detail = info.detail;
          updateProgress(state.progress);
        });
        if (state.settings.cloudScanEnabled === true) {
          try {
            const cloud = await scanFileInCloud(file, report, info => {
              state.progress.percent = ((index + 0.78 + (info.progress / 100) * 0.2) / files.length) * 100;
              state.progress.detail = info.detail;
              updateProgress(state.progress);
            });
            applyCloudFindings(report, cloud);
          } catch (cloudError) {
            console.error('AUREX cloud scan error:', file.name, cloudError);
            applyCloudFindings(report, { status: 'error', message: cloudError?.message || 'Ошибка облачной проверки' });
          }
        } else {
          applyCloudFindings(report, { status: 'skipped', reason: 'Облачная проверка отключена в настройках.' });
        }
        state.reports.unshift(report);
        state.reports = state.reports.slice(0, 30);
        persistHistory();
        lastReport = report;
      } catch (fileError) {
        console.error('AUREX file scan error:', file.name, fileError);
        notify('Ошибка при проверке ' + file.name + '. Очередь продолжится.');
      }
      state.queue = files.slice(index + 1);
      if (state.page === 'scanner') {
        const queue = $('.queue-list');
        if (queue) queue.innerHTML = state.queue.map(fileRow).join('');
      }
    }
  } catch (error) {
    console.error('AUREX scan error:', error);
    notify('Не удалось завершить анализ. Подробности доступны в журнале устройства.');
  }
  state.scanning = false;
  state.progress.percent = 100;
  if (lastReport) {
    state.activeReportId = lastReport.id;
    state.page = 'report';
  } else {
    state.page = 'vault';
  }
  render();
  if (lastReport) notify(lastReport.cloudScan?.status === 'completed' ? 'Локальный и облачный анализ завершены' : 'Локальный анализ завершён');
}

function bindInspectorDetailEvents() {
  document.querySelectorAll('[data-app-detail]').forEach(button => button.addEventListener('click', () => {
    state.expandedInspectorPackage = state.expandedInspectorPackage === button.dataset.appDetail ? '' : button.dataset.appDetail;
    const results = $('#inspector-results');
    if (results) results.innerHTML = appInspectorList();
    bindInspectorDetailEvents();
  }));
}

function bindEvents() {
  document.querySelectorAll('[data-inspector-refresh]').forEach(button => button.addEventListener('click', () => refreshAppInspector()));
  document.querySelectorAll('[data-app-detail]').forEach(button => button.addEventListener('click', () => {
    state.expandedInspectorPackage = state.expandedInspectorPackage === button.dataset.appDetail ? '' : button.dataset.appDetail;
    const results = $('#inspector-results');
    if (results) results.innerHTML = appInspectorList();
    bindInspectorDetailEvents();
  }));
  const inspectorSearch = $('#inspector-search');
  if (inspectorSearch) inspectorSearch.addEventListener('input', () => {
    state.inspectorSearch = inspectorSearch.value;
    const results = $('#inspector-results');
    if (results) results.innerHTML = appInspectorList();
    bindInspectorDetailEvents();
  });
  document.querySelectorAll('[data-page]').forEach(button => button.addEventListener('click', () => go(button.dataset.page)));
  document.querySelectorAll('[data-intro-next]').forEach(button => button.addEventListener('click', () => {
    localStorage.setItem(FIRST_RUN_KEY, 'true');
    go(hasLegalConsent() ? 'auth' : 'legal');
  }));
  document.querySelectorAll('[data-legal-doc]').forEach(button => button.addEventListener('click', () => {
    state.legalDoc = button.dataset.legalDoc;
    state.legalReturnPage = state.page;
    go('legal-document');
  }));
  document.querySelectorAll('[data-consent]').forEach(input => input.addEventListener('change', () => {
    if (input.dataset.consent === 'terms') state.consentTerms = input.checked;
    if (input.dataset.consent === 'privacy') state.consentPrivacy = input.checked;
    if (input.dataset.consent === 'personalData') state.consentPersonalData = input.checked;
    if (input.dataset.consent === 'cloudScan') state.consentCloudScan = input.checked;
    const accept = $('[data-legal-accept]');
    if (accept) accept.disabled = !(state.consentTerms && state.consentPrivacy && state.consentPersonalData);
  }));
  document.querySelectorAll('[data-legal-accept]').forEach(button => button.addEventListener('click', () => {
    if (!state.consentTerms || !state.consentPrivacy || !state.consentPersonalData) return;
    localStorage.setItem(LEGAL_ACCEPT_KEY, JSON.stringify({ version: LEGAL_VERSION, acceptedAt: new Date().toISOString() }));
    state.settings.cloudScanConsent = state.consentCloudScan === true;
    state.settings.cloudScanEnabled = state.consentCloudScan === true;
    persistSettings();
    if (state.user) {
      void saveLegalConsents();
      state.page = 'home';
      if (state.settings.syncEnabled === true) window.setTimeout(() => syncCloudData(false), 0);
    } else state.page = 'auth';
    render();
  }));
  document.querySelectorAll('[data-google-login]').forEach(button => button.addEventListener('click', async () => {
    button.disabled = true;
    button.textContent = 'Подключение Google…';
    try { await signInWithGoogle(); }
    catch (error) {
      notify(error?.message || 'Не удалось начать вход через Google');
    } finally {
      if (button.isConnected && state.page === 'auth') {
        button.disabled = false;
        button.innerHTML = '<span class="google-g">G</span><b>Продолжить с Google</b><span>' + icon('arrow', 17) + '</span>';
      }
    }
  }));
  document.querySelectorAll('[data-guest-mode]').forEach(button => button.addEventListener('click', () => {
    localStorage.setItem(GUEST_MODE_KEY, 'true');
    state.authMode = 'guest';
    state.user = null;
    if (state.settings.cloudScanEnabled === true) { state.settings.cloudScanEnabled = false; persistSettings(); }
    go('home');
  }));
  document.querySelectorAll('[data-sign-out]').forEach(button => button.addEventListener('click', async () => {
    if (!window.confirm('Выйти из Google-аккаунта? Локальные данные останутся на устройстве.')) return;
    const { error } = await supabase.auth.signOut();
    if (error) { notify('Не удалось выйти: ' + error.message); return; }
    localStorage.setItem(GUEST_MODE_KEY, 'true');
    state.user = null;
    state.authMode = 'guest';
    if (state.settings.cloudScanEnabled === true) { state.settings.cloudScanEnabled = false; persistSettings(); }
    go('home');
  }));
  document.querySelectorAll('[data-sync-now]').forEach(button => button.addEventListener('click', () => syncCloudData(true)));
  document.querySelectorAll('[data-export-data]').forEach(button => button.addEventListener('click', () => {
    const payload = { exportedAt: new Date().toISOString(), reports: state.reports, settings: state.settings, aiMessages: state.aiMessages };
    const url = URL.createObjectURL(new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' }));
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = 'aurex-ai-data-' + new Date().toISOString().slice(0, 10) + '.json';
    anchor.click();
    URL.revokeObjectURL(url);
    notify('Экспорт подготовлен');
  }));
  document.querySelectorAll('[data-delete-cloud]').forEach(button => button.addEventListener('click', async () => {
    if (!state.user || !window.confirm('Удалить все синхронизированные данные AUREX AI из облака? Локальная копия останется.')) return;
    const { error } = await supabase.from(SYNC_TABLE).delete().eq('user_id', state.user.id);
    if (error) { notify('Не удалось удалить облачные данные: ' + error.message); return; }
    state.settings.syncEnabled = false;
    persistSettings();
    state.syncStatus = 'off';
    notify('Облачные данные удалены');
    render();
  }));
  document.querySelectorAll('[data-report]').forEach(button => button.addEventListener('click', () => {
    state.activeReportId = button.dataset.report;
    go('report');
  }));
  document.querySelectorAll('[data-finding]').forEach(button => button.addEventListener('click', () => {
    state.activeFindingIndex = Number(button.dataset.finding);
    go('finding');
  }));
  const filePicker = $('#file-picker');
  if (filePicker) filePicker.addEventListener('change', event => addFiles(event.target.files));
  const dropZone = $('#drop-zone');
  if (dropZone) {
    dropZone.addEventListener('dragover', event => { event.preventDefault(); dropZone.classList.add('drag'); });
    dropZone.addEventListener('dragleave', () => dropZone.classList.remove('drag'));
    dropZone.addEventListener('drop', event => { event.preventDefault(); dropZone.classList.remove('drag'); addFiles(event.dataTransfer.files); });
  }
  $('#start-scan')?.addEventListener('click', startScan);
  document.querySelectorAll('[data-move-file]').forEach(button => button.addEventListener('click', () => {
    if (state.scanning) return;
    const index = Number(button.dataset.moveFile);
    const next = index + (button.dataset.direction === 'up' ? -1 : 1);
    if (next < 0 || next >= state.queue.length) return;
    [state.queue[index], state.queue[next]] = [state.queue[next], state.queue[index]];
    render();
  }));
  document.querySelectorAll('[data-clear-queue]').forEach(button => button.addEventListener('click', () => {
    if (state.scanning) return;
    state.queue = [];
    render();
  }));
  $('#quick-search')?.addEventListener('input', event => {
    state.quickSearch = event.target.value;
    const results = $('#quick-search-results');
    if (!results) return;
    const matches = quickSearchResults(state.quickSearch);
    results.innerHTML = matches.length ? '<div class="quick-search-list">' + matches.map(report => '<button data-quick-report="' + escapeHtml(report.id) + '"><b>' + escapeHtml(report.name) + '</b><small>' + escapeHtml(report.type?.label || 'Файл') + ' · ' + formatDate(report.analyzedAt) + '</small></button>').join('') + '</div>' : (state.quickSearch.trim() ? '<div class="quick-search-empty">Совпадений в истории нет</div>' : '');
    results.querySelectorAll('[data-quick-report]').forEach(button => button.addEventListener('click', () => { state.activeReportId = button.dataset.quickReport; go('report'); }));
  });
  $('#quick-search')?.dispatchEvent(new Event('input'));

  document.querySelectorAll('[data-clear-ai-chat]').forEach(button => button.addEventListener('click', () => {
    if (state.aiSending) return;
    state.aiMessages = [];
    persistAiMessages();
    render();
  }));
  document.querySelectorAll('[data-remove-file]').forEach(button => button.addEventListener('click', () => {
    state.queue.splice(Number(button.dataset.removeFile), 1);
    render();
  }));
  $('#vault-search')?.addEventListener('input', event => {
    const cursor = event.target.selectionStart;
    state.search = event.target.value;
    const value = event.target.value;
    const list = $('.vault-list');
    const page = state.page;
    if (list) {
      state.search = value;
      const filtered = state.reports.filter(report => !value || report.name.toLowerCase().includes(value.toLowerCase()) || report.sha256.includes(value.toLowerCase()));
      list.innerHTML = filtered.map(report => '<button class="vault-card" data-report="' + escapeHtml(report.id) + '"><span class="vault-file-icon">' + icon('file', 19) + '</span><span class="vault-info"><b>' + escapeHtml(report.name) + '</b><small>' + escapeHtml(report.type?.label || 'Файл') + ' · ' + formatBytes(report.size) + '</small><small>' + formatDate(report.analyzedAt) + '</small></span><span class="status-pill ' + verdictClass(report) + '">' + (report.verdict === 'attention' ? 'Внимание' : report.verdict === 'review' ? 'Проверить' : 'Без явных') + '</span>' + icon('arrow', 16) + '</button>').join('') || '<div class="empty-card"><b>Ничего не найдено</b></div>';
      list.querySelectorAll('[data-report]').forEach(item => item.addEventListener('click', () => { state.activeReportId = item.dataset.report; go('report'); }));
    }
    const clear = $('.search-field');
    if (clear && value && !clear.querySelector('[data-clear-search]')) {
      const btn = document.createElement('button');
      btn.className = 'icon-button small';
      btn.dataset.clearSearch = '';
      btn.innerHTML = icon('close', 15);
      btn.addEventListener('click', () => { state.search = ''; render(); });
      clear.append(btn);
    }
    if (cursor === 0) event.target.setSelectionRange(0, 0);
  });
  document.querySelectorAll('[data-clear-search]').forEach(button => button.addEventListener('click', () => { state.search = ''; render(); }));
  document.querySelectorAll('[data-clear-history]').forEach(button => button.addEventListener('click', () => {
    if (!window.confirm('Удалить все сохранённые отчёты из локальной истории?')) return;
    state.reports = [];
    state.activeReportId = null;
    persistHistory();
    notify('История очищена');
    go(state.page === 'settings' ? 'settings' : 'vault');
  }));
  document.querySelectorAll('[data-copy-hash]').forEach(button => button.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(button.dataset.copyHash); notify('SHA-256 скопирован'); }
    catch { notify('Не удалось скопировать хеш'); }
  }));
  document.querySelectorAll('[data-print-report]').forEach(button => button.addEventListener('click', () => window.print()));
  document.querySelectorAll('[data-copy]').forEach(button => button.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(button.dataset.copy); notify('Смещение скопировано'); }
    catch { notify('Не удалось скопировать'); }
  }));
  document.querySelectorAll('[data-setting]').forEach(input => input.addEventListener('change', () => {
    if (input.dataset.setting === 'cloudScanEnabled' && input.checked && !state.user) {
      input.checked = false;
      notify('Для облачной проверки сначала войдите через Google');
      return;
    }
    if (input.dataset.setting === 'cloudScanEnabled' && input.checked && state.settings.cloudScanConsent !== true) {
      input.checked = false;
      notify('Сначала разрешите облачную проверку в документах конфиденциальности');
      go('legal');
      return;
    }
    if (input.dataset.setting === 'syncEnabled' && input.checked) {
      if (!state.user) {
        input.checked = false;
        notify('Для синхронизации сначала войдите через Google');
        return;
      }
      const accepted = window.confirm('Синхронизация отправляет технические отчёты (включая найденные фрагменты-улики), настройки и историю AI-чата в облачную базу AUREX AI. Серверный проект размещён в Ирландии (ЕС). Продолжить и включить синхронизацию?');
      if (!accepted) {
        input.checked = false;
        return;
      }
    }
    state.settings[input.dataset.setting] = input.checked;
    persistSettings();
    if (input.dataset.setting === 'syncEnabled' && input.checked && state.user) syncCloudData(false);
    if (input.dataset.setting === 'syncEnabled' && !input.checked) state.syncStatus = 'off';
    if (input.dataset.setting === 'saveAiHistory' && !input.checked) {
      state.aiMessages = [];
      persistAiMessages();
    }
    notify('Настройки сохранены');
    if (state.page === 'settings') render();
  }));
  $('[data-back]')?.addEventListener('click', () => go(state.page === 'legal-document' ? state.legalReturnPage : state.page === 'welcome' ? 'welcome' : state.page === 'legal' ? 'welcome' : state.page === 'auth' ? 'legal' : state.page === 'finding' ? 'report' : state.page === 'report' ? 'vault' : 'profile'));
}

function showSplash() {
  let splash = document.getElementById('aurex-splash');
  if (!splash) {
    splash = document.createElement('div');
    splash.className = 'splash-screen';
    splash.id = 'aurex-splash';
    splash.setAttribute('role', 'status');
    splash.setAttribute('aria-label', 'AUREX AI');
    splash.innerHTML = '<div class="splash-glow" aria-hidden="true"></div><div class="splash-emblem"><div class="splash-mark" aria-hidden="true">A</div><span class="splash-scanline" aria-hidden="true"></span></div><div class="splash-brand"><div class="splash-wordmark">AUREX <span>AI</span></div><div class="splash-tagline">INTELLIGENT FILE SECURITY</div></div><div class="splash-baseline" aria-hidden="true"><span></span></div>';
    document.body.append(splash);
  }
  const reducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
  const fadeAt = reducedMotion ? 760 : 2180;
  const removeAt = reducedMotion ? 1120 : 2630;
  window.setTimeout(() => splash.classList.add('hide'), fadeAt);
  window.setTimeout(() => splash.remove(), removeAt);
}

showSplash();
bootApp();
