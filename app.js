import {
  analyzeSmart,
  analyzeFileMeta,
  analyzeBatchUrls,
  compareUrls,
  scoreToLevel
} from './analyzer.js';
import { JUDGE_EXAMPLES, QUIZ_QUESTIONS } from './examples.js';

const STORAGE_KEYS = {
  history: 'dir_al_wai_history_v1',
  theme: 'dir_al_wai_theme_v1'
};

let currentMode = 'auto';
let lastResult = null;
let lastBatch = null;
let deferredInstallPrompt = null;
let quizState = { index: 0, score: 0, answered: false };

const $ = (id) => document.getElementById(id);

function showToast(message) {
  const toast = $('toast');
  if (!toast) return;
  toast.textContent = message;
  toast.classList.add('show');
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => toast.classList.remove('show'), 2600);
}

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/* ==================== Navigation ==================== */
function switchView(viewName) {
  document.querySelectorAll('.page-view').forEach((v) => v.classList.remove('active'));
  const target = $(`view-${viewName}`);
  if (target) target.classList.add('active');

  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.nav === viewName);
  });

  if (viewName === 'history') renderHistory();
  if (viewName === 'quiz') renderQuiz();
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

/* ==================== Theme ==================== */
function initTheme() {
  const saved = localStorage.getItem(STORAGE_KEYS.theme);
  const theme = saved || (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  document.documentElement.setAttribute('data-theme', theme);
  $('themeToggle').textContent = theme === 'dark' ? '☀️' : '🌙';
}

function toggleTheme() {
  const current = document.documentElement.getAttribute('data-theme') || 'light';
  const next = current === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  localStorage.setItem(STORAGE_KEYS.theme, next);
  $('themeToggle').textContent = next === 'dark' ? '☀️' : '🌙';
}

/* ==================== History Storage ==================== */
function loadHistory() {
  try {
    const raw = localStorage.getItem(STORAGE_KEYS.history);
    const list = raw ? JSON.parse(raw) : [];
    return Array.isArray(list) ? list : [];
  } catch {
    return [];
  }
}

function saveToHistory(result) {
  if (!result || !result.valid) return;
  const list = loadHistory();
  const entry = {
    id: Date.now().toString(36),
    type: result.type,
    input: result.target.slice(0, 300),
    score: result.level.score,
    levelKey: result.level.key,
    shortLabel: result.level.shortLabel,
    timestamp: new Date().toLocaleString('ar-EG', {
      hour: '2-digit',
      minute: '2-digit',
      day: 'numeric',
      month: 'short'
    })
  };
  const updated = [entry, ...list].slice(0, 30);
  try {
    localStorage.setItem(STORAGE_KEYS.history, JSON.stringify(updated));
  } catch {
    // Ignore storage quota errors
  }
}

function renderHistory() {
  const list = loadHistory();
  const total = list.length;
  const high = list.filter((i) => i.levelKey === 'high').length;
  const med = list.filter((i) => i.levelKey === 'medium').length;
  const low = list.filter((i) => i.levelKey === 'low').length;

  $('historyStats').innerHTML = `
    <div class="history-stat"><strong>${total}</strong><span>إجمالي الفحوصات</span></div>
    <div class="history-stat"><strong style="color:var(--danger)">${high}</strong><span>خطورة مرتفعة</span></div>
    <div class="history-stat"><strong style="color:var(--warning)">${med}</strong><span>مريب / يحتاج تحقق</span></div>
    <div class="history-stat"><strong style="color:var(--safe)">${low}</strong><span>آمن نسبياً</span></div>
  `;

  if (total === 0) {
    $('historyList').innerHTML = `
      <div class="card empty-state">
        <p style="font-size:1.1rem; font-weight:700; margin-bottom:0.4rem;">لا توجد فحوصات محفوظة بعد</p>
        <p style="margin-top:0;">جرّب فحص رابط أو رسالة من صفحة «الفاحص» لتظهر هنا تلقائياً.</p>
      </div>
    `;
    return;
  }

  $('historyList').innerHTML = list.map((item) => `
    <div class="history-item">
      <div style="min-width:0; flex:1;">
        <div style="display:flex; gap:0.5rem; align-items:center; margin-bottom:0.25rem; flex-wrap:wrap;">
          <span class="verdict-badge ${item.levelKey}" style="margin:0;">${escapeHtml(item.shortLabel)} (${item.score}/100)</span>
          <span class="meta-chip">${item.type === 'url' ? '🔗 رابط' : '💬 رسالة / خبر'}</span>
          <span style="font-size:0.78rem; color:var(--text-muted);">${escapeHtml(item.timestamp)}</span>
        </div>
        <div class="history-text" title="${escapeHtml(item.input)}">${escapeHtml(item.input)}</div>
      </div>
      <button class="btn btn-secondary btn-sm" type="button" data-rerun="${escapeHtml(item.input)}">إعادة الفحص</button>
    </div>
  `).join('');

  $('historyList').querySelectorAll('[data-rerun]').forEach((btn) => {
    btn.addEventListener('click', () => {
      switchView('scanner');
      $('scanInput').value = btn.dataset.rerun;
      setMode('auto');
      runAnalysis();
    });
  });
}

/* ==================== Scanner UI ==================== */
function setMode(mode) {
  currentMode = mode;
  document.querySelectorAll('.mode-tab').forEach((tab) => {
    const active = tab.dataset.mode === mode;
    tab.classList.toggle('active', active);
    tab.setAttribute('aria-selected', String(active));
  });

  $('panelStandard').classList.toggle('hidden', mode === 'file' || mode === 'batch' || mode === 'compare');
  $('panelFile').classList.toggle('hidden', mode !== 'file');
  $('panelBatch').classList.toggle('hidden', mode !== 'batch');
  $('panelCompare').classList.toggle('hidden', mode !== 'compare');

  // Hide irrelevant result panels when switching
  if (mode !== 'batch') $('batchResultPanel').classList.add('hidden');
  if (mode !== 'compare') $('compareResultPanel').classList.add('hidden');
  if (mode === 'batch' || mode === 'compare') $('resultPanel').classList.add('hidden');

  const label = $('inputLabel');
  const input = $('scanInput');
  if (mode === 'url') {
    label.textContent = 'الصق الرابط المراد فحصه كاملاً:';
    input.placeholder = 'مثال: http://egyptpost-verify-parcel.xyz/login';
  } else if (mode === 'text') {
    label.textContent = 'الصق نص الرسالة أو الخبر المتداول:';
    input.placeholder = 'مثال: عاجل جداً! مبروك فزت بمنحة مجانية، أرسل كود التحقق OTP الآن...';
  } else if (mode === 'auto') {
    label.textContent = 'الصق رابطاً مشبوهاً أو رسالة/خبراً متداولاً لفحصه فوراً:';
    input.placeholder = 'مثال: http://egyptpost-verify-parcel.xyz/login  أو  الصق نص رسالة واتساب مشبوهة...';
  }
}

function animateGauge(score, levelKey) {
  const fill = $('gaugeFill');
  const numEl = $('gaugeScore');
  const circumference = 2 * Math.PI * 65; // ~408.4
  const colorMap = {
    high: 'var(--danger)',
    medium: 'var(--warning)',
    low: 'var(--safe)'
  };
  fill.style.stroke = colorMap[levelKey] || colorMap.low;
  fill.style.strokeDasharray = String(circumference);
  fill.style.strokeDashoffset = String(circumference);

  requestAnimationFrame(() => {
    const offset = circumference - (circumference * Math.max(0, Math.min(100, score))) / 100;
    fill.style.strokeDashoffset = String(offset);
  });

  const start = performance.now();
  const duration = 650;
  function step(now) {
    const progress = Math.min(1, (now - start) / duration);
    const eased = 1 - Math.pow(1 - progress, 3);
    numEl.textContent = String(Math.round(score * eased));
    if (progress < 1) requestAnimationFrame(step);
  }
  requestAnimationFrame(step);
}

function renderResult(result) {
  lastResult = result;
  const panel = $('resultPanel');
  panel.classList.remove('hidden', 'tone-high', 'tone-medium', 'tone-low');
  panel.classList.add(`tone-${result.level.key}`);

  animateGauge(result.level.score, result.level.key);

  const badge = $('verdictBadge');
  badge.className = `verdict-badge ${result.level.key}`;
  badge.textContent = result.level.badge;

  $('verdictTitle').textContent = result.level.label;
  $('verdictSummary').textContent = result.level.summary;

  // Meta chips
  const chips = [];
  if (result.type === 'file') chips.push('📁 فحص ملف محلي');
  else chips.push(result.type === 'url' ? '🔗 فحص رابط' : '💬 فحص رسالة / خبر');
  if (result.type === 'url' && result.meta) {
    chips.push(`البروتوكول: ${result.meta.protocol}`);
    chips.push(`النطاق: ${result.meta.hostname}`);
    if (result.meta.isShortener) chips.push('⚠️ رابط مختصر');
    if (result.meta.isTrustedDomain) chips.push('✅ نطاق رسمي');
  } else if (result.type === 'file' && result.meta) {
    chips.push(`الامتداد: ${result.meta.extension}`);
    chips.push(`الحجم: ${formatBytes(result.meta.sizeBytes)}`);
    chips.push(`البصمة: ${result.meta.detectedSignature}`);
  } else if (result.stats) {
    chips.push(`عدد الكلمات: ${result.stats.words}`);
    if (result.stats.urlsFound > 0) chips.push(`روابط مكتشفة: ${result.stats.urlsFound}`);
  }
  $('metaChips').innerHTML = chips.map((c) => `<span class="meta-chip">${escapeHtml(c)}</span>`).join('');

  // SHA-256 Hash box for files
  const hashBox = $('hashBox');
  if (result.type === 'file' && result.meta && result.meta.sha256) {
    $('hashValue').textContent = result.meta.sha256;
    $('vtHashLink').href = `https://www.virustotal.com/gui/file/${result.meta.sha256}`;
    hashBox.classList.remove('hidden');
  } else {
    hashBox.classList.add('hidden');
  }

  // Findings
  $('findingsList').innerHTML = result.findings.map((f) => {
    const ptsLabel = f.points > 0 ? `+${f.points} خطورة` : (f.severity === 'safe' ? 'مؤشر أمان' : 'معلومة');
    return `
      <div class="finding-item ${f.severity}">
        <strong>
          <span>${escapeHtml(f.title)}</span>
          <span class="finding-points">${ptsLabel}</span>
        </strong>
        <p>${escapeHtml(f.explanation)}</p>
      </div>
    `;
  }).join('');

  // Tips
  $('tipsList').innerHTML = (result.tips || []).map((t) => `<li>${escapeHtml(t)}</li>`).join('');

  // Embedded URLs
  renderUrlXray(result);
  const embBox = $('embeddedUrlsBox');
  const embList = $('embeddedUrlsList');
  if (result.embeddedUrls && result.embeddedUrls.length > 0) {
    embBox.classList.remove('hidden');
    embList.innerHTML = result.embeddedUrls.map((u) => `
      <div class="embedded-url-card">
        <code>${escapeHtml(u.target)}</code>
        <div style="display:flex; gap:0.5rem; align-items:center;">
          <span class="verdict-badge ${u.level.key}" style="margin:0;">${escapeHtml(u.level.shortLabel)} (${u.level.score}/100)</span>
          <button class="btn btn-secondary btn-sm" type="button" data-inspect-url="${escapeHtml(u.target)}">فحص الرابط منفرداً</button>
        </div>
      </div>
    `).join('');
    embList.querySelectorAll('[data-inspect-url]').forEach((btn) => {
      btn.addEventListener('click', () => {
        setMode('url');
        $('scanInput').value = btn.dataset.inspectUrl;
        runAnalysis();
      });
    });
  } else {
    embBox.classList.add('hidden');
    embList.innerHTML = '';
  }

  panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function renderUrlXray(result) {
  const box = $('urlXrayBox');
  const track = $('urlXrayTrack');
  if (!box || !track) return;
  if (!result || result.type !== 'url' || !result.valid) {
    box.classList.add('hidden');
    track.innerHTML = '';
    return;
  }
  try {
    let raw = result.target.trim();
    if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(raw)) raw = 'http://' + raw;
    const u = new URL(raw);
    const parts = u.hostname.split('.').filter(Boolean);
    let subdomain = '';
    let realDomain = u.hostname;
    if (parts.length > 2) {
      const multiTld = parts.slice(-2).join('.');
      const keep = (multiTld === 'gov.eg' || multiTld === 'edu.eg' || multiTld === 'com.eg' || multiTld === 'org.eg') ? 3 : 2;
      if (parts.length > keep) {
        subdomain = parts.slice(0, parts.length - keep).join('.');
        realDomain = parts.slice(parts.length - keep).join('.');
      }
    }
    const items = [];
    const protoClass = u.protocol === 'https:' ? 'proto-ok' : 'proto-bad';
    items.push(`<div class="xray-part ${protoClass}"><small>البروتوكول</small>${escapeHtml(u.protocol + '//')}</div>`);
    if (u.username || u.password) {
      items.push(`<div class="xray-part proto-bad"><small>خدعة @ (يتجاهله المتصفح)</small>${escapeHtml((u.username || '') + (u.password ? ':' + u.password : '') + '@')}</div>`);
    }
    if (subdomain) {
      items.push(`<div class="xray-part"><small>نطاق فرعي (قد يكون مضللاً)</small>${escapeHtml(subdomain + '.')}</div>`);
    }
    items.push(`<div class="xray-part domain-real"><small>🎯 النطاق الحقيقي</small>${escapeHtml(realDomain)}</div>`);
    if (u.pathname && u.pathname !== '/') {
      items.push(`<div class="xray-part"><small>المسار (Path)</small>${escapeHtml(u.pathname.slice(0, 60))}</div>`);
    }
    if (u.search) {
      items.push(`<div class="xray-part"><small>معاملات (Query)</small>${escapeHtml(u.search.slice(0, 60))}</div>`);
    }
    track.innerHTML = items.join('');
    box.classList.remove('hidden');
  } catch {
    box.classList.add('hidden');
    track.innerHTML = '';
  }
}

async function tryOptionalAiEnhancement(mode, input) {
  const aiBox = $('aiBox');
  const aiBadge = $('aiBadge');
  const aiContent = $('aiContent');

  try {
    const res = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode, input })
    });
    if (!res.ok) {
      aiBox.classList.add('hidden');
      return;
    }
    const data = await res.json();
    if (data && data.enabled && data.mode === 'gemini-ai' && data.result) {
      aiBox.classList.remove('hidden');
      aiBadge.textContent = data.model || 'Gemini';
      const reasons = (data.result.reasons || []).map((r) => `<li>${escapeHtml(r)}</li>`).join('');
      aiContent.innerHTML = `
        <p style="margin:0.2rem 0 0.45rem;"><strong>التقييم:</strong> ${escapeHtml(data.result.verdict)} (${data.result.riskScore}/100) — ${escapeHtml(data.result.summary)}</p>
        ${reasons ? `<ul style="margin:0; padding-right:1.15rem;">${reasons}</ul>` : ''}
      `;
    } else {
      aiBox.classList.add('hidden');
    }
  } catch {
    aiBox.classList.add('hidden');
  }
}

function runAnalysis() {
  const input = $('scanInput').value.trim();
  const result = analyzeSmart(currentMode, input);
  renderResult(result);
  if (result.valid) {
    saveToHistory(result);
    tryOptionalAiEnhancement(result.type, input);
  }
}

function buildTextReport(result) {
  if (!result) return '';
  const lines = [
    'تقرير فحص — درع الوعي (كاشف الروابط والأخبار المضللة)',
    `النوع: ${result.type === 'url' ? 'رابط إلكتروني' : 'رسالة / خبر'}`,
    `درجة الخطورة: ${result.level.score}/100 (${result.level.shortLabel})`,
    `الخلاصة: ${result.level.summary}`,
    '',
    'المؤشرات المكتشفة:',
    ...result.findings.map((f) => `- ${f.title}: ${f.explanation}`),
    '',
    'نصائح التحقق:',
    ...(result.tips || []).map((t) => `- ${t}`)
  ];
  return lines.join('\n');
}

/* ==================== Examples Grid ==================== */
function renderExamples() {
  const grid = $('examplesGrid');
  grid.innerHTML = JUDGE_EXAMPLES.map((ex) => `
    <button type="button" class="example-card" data-example-id="${ex.id}">
      <span class="example-tag ${ex.tone}">${escapeHtml(ex.category)}</span>
      <h3>${escapeHtml(ex.title)}</h3>
      <p>${escapeHtml(ex.note)}</p>
    </button>
  `).join('');

  grid.querySelectorAll('[data-example-id]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const ex = JUDGE_EXAMPLES.find((e) => e.id === btn.dataset.exampleId);
      if (!ex) return;
      setMode(ex.mode);
      $('scanInput').value = ex.input;
      runAnalysis();
      showToast(`تم فحص مثال: ${ex.title}`);
    });
  });
}

/* ==================== Interactive Quiz ==================== */
function renderQuiz() {
  const body = $('quizBody');
  const total = QUIZ_QUESTIONS.length;
  $('quizScoreBadge').textContent = `النتيجة: ${quizState.score} / ${total}`;

  if (quizState.index >= total) {
    const pct = Math.round((quizState.score / total) * 100);
    const level = scoreToLevel(100 - pct);
    const msg = pct >= 80
      ? 'ممتاز! وعيك السيبراني مرتفع جداً وتستطيع حماية نفسك وأسرتك من أغلب محاولات التصيد والشائعات.'
      : pct >= 60
      ? 'جيد جداً! لديك أساس قوي، راجع الملاحظات التالية لتصبح أكثر يقظة ضد الحيل الخفية.'
      : 'بداية جيدة! جرّب إعادة الاختبار وتصفّح الأمثلة في الفاحص لتقوية مهارات التحقق الرقمي.';

    $('quizCounter').textContent = 'اكتمل الاختبار 🎉';
    $('quizProgressFill').style.width = '100%';
    body.innerHTML = `
      <div style="text-align:center; padding:1.5rem 0.5rem;">
        <div style="font-size:3rem; font-weight:900; color:var(--primary);">${quizState.score} / ${total}</div>
        <h3 style="margin:0.35rem 0 0.6rem;">نسبة الوعي الرقمي: ${pct}%</h3>
        <p style="color:var(--text-muted); max-width:52ch; margin:0 auto 1.25rem;">${msg}</p>
        ${pct >= 60 ? `
        <div style="margin:0 auto 1rem; max-width:620px;">
          <label for="certNameInput" style="display:block; font-weight:700; margin-bottom:0.4rem;">🏆 اكتب اسمك لإصدار شهادة «درع الوعي» القابلة للطباعة:</label>
          <input id="certNameInput" class="cert-input" type="text" placeholder="مثال: محمد مدحت محمود أبو العلا" value="">
          <div class="cert-box" id="certPreview">
            <div style="font-size:0.86rem; font-weight:800; color:#0f6285;">شهادة تقدير في المواطنة الرقمية والأمن السيبراني</div>
            <h4>منصة «درع الوعي»</h4>
            <p style="margin:0.25rem 0; font-size:0.92rem;">تشهد بأن الطالب / المستخدم:</p>
            <div class="cert-name" id="certNameDisplay">بطل الوعي الرقمي</div>
            <p style="margin:0.4rem 0 0; font-size:0.9rem;">قد أتم اختبار كشف الروابط والشائعات بنسبة نجاح <strong>${pct}%</strong> (${quizState.score} من ${total}).</p>
            <div style="margin-top:0.75rem; font-size:0.78rem; color:#475569;">مشروع مشارك في جائزة الدولة للمبدع الصغير — الدورة السابعة 2027</div>
          </div>
          <button class="btn btn-secondary btn-sm" type="button" id="printCertBtn" style="margin-top:0.65rem;">🖨️ طباعة / حفظ الشهادة PDF</button>
        </div>` : ''}
        <div style="display:flex; justify-content:center; gap:0.65rem; flex-wrap:wrap;">
          <button class="btn btn-primary" type="button" id="restartQuizBtn">🔄 إعادة الاختبار</button>
          <button class="btn btn-secondary" type="button" id="quizToScannerBtn">🛡️ العودة للفاحص</button>
        </div>
      </div>
    `;
    const certInput = $('certNameInput');
    if (certInput) {
      certInput.addEventListener('input', () => {
        $('certNameDisplay').textContent = certInput.value.trim() || 'بطل الوعي الرقمي';
      });
      $('printCertBtn').addEventListener('click', () => window.print());
    }
    $('restartQuizBtn').addEventListener('click', () => {
      quizState = { index: 0, score: 0, answered: false };
      renderQuiz();
    });
    $('quizToScannerBtn').addEventListener('click', () => switchView('scanner'));
    void level;
    return;
  }

  const q = QUIZ_QUESTIONS[quizState.index];
  $('quizCounter').textContent = `السؤال ${quizState.index + 1} من ${total}`;
  $('quizProgressFill').style.width = `${Math.round(((quizState.index + 1) / total) * 100)}%`;

  body.innerHTML = `
    <div class="quiz-question">${escapeHtml(q.question)}</div>
    <div class="quiz-options">
      ${q.options.map((opt, idx) => `
        <button type="button" class="quiz-option" data-opt="${idx}">${escapeHtml(opt)}</button>
      `).join('')}
    </div>
    <div id="quizFeedback" class="quiz-feedback hidden"></div>
    <div style="margin-top:1rem; display:flex; justify-content:flex-end;">
      <button id="nextQuizBtn" class="btn btn-primary hidden" type="button">
        ${quizState.index + 1 < total ? 'السؤال التالي ⬅️' : 'عرض النتيجة النهائية 🏆'}
      </button>
    </div>
  `;

  body.querySelectorAll('.quiz-option').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (quizState.answered) return;
      quizState.answered = true;
      const chosen = Number(btn.dataset.opt);
      const isCorrect = chosen === q.correct;
      if (isCorrect) quizState.score += 1;

      body.querySelectorAll('.quiz-option').forEach((b, idx) => {
        b.disabled = true;
        if (idx === q.correct) b.classList.add('correct');
        else if (idx === chosen && !isCorrect) b.classList.add('wrong');
      });

      const fb = $('quizFeedback');
      fb.classList.remove('hidden');
      fb.innerHTML = `<strong>${isCorrect ? '✅ إجابة صحيحة!' : '❌ إجابة غير دقيقة'}</strong> — ${escapeHtml(q.explanation)}`;
      $('quizScoreBadge').textContent = `النتيجة: ${quizState.score} / ${total}`;
      $('nextQuizBtn').classList.remove('hidden');
    });
  });

  $('nextQuizBtn').addEventListener('click', () => {
    quizState.index += 1;
    quizState.answered = false;
    renderQuiz();
  });
}

/* ==================== PWA Registration ==================== */
function initPWA() {
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('./sw.js').catch(() => {});
  }
  window.addEventListener('beforeinstallprompt', (e) => {
    e.preventDefault();
    deferredInstallPrompt = e;
    $('installBtn').classList.remove('hidden');
  });
  $('installBtn').addEventListener('click', async () => {
    if (!deferredInstallPrompt) return;
    deferredInstallPrompt.prompt();
    await deferredInstallPrompt.userChoice;
    deferredInstallPrompt = null;
    $('installBtn').classList.add('hidden');
  });
}

/* ==================== Init ==================== */
function init() {
  initTheme();
  renderExamples();
  initPWA();

  document.querySelectorAll('[data-nav]').forEach((el) => {
    el.addEventListener('click', (e) => {
      e.preventDefault();
      switchView(el.dataset.nav);
    });
  });

  document.querySelectorAll('.mode-tab').forEach((tab) => {
    tab.addEventListener('click', () => setMode(tab.dataset.mode));
  });

  $('themeToggle').addEventListener('click', toggleTheme);
  $('analyzeBtn').addEventListener('click', runAnalysis);
  $('scanInput').addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') runAnalysis();
  });

  $('pasteBtn').addEventListener('click', async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        $('scanInput').value = text;
        showToast('تم اللصق بنجاح');
      }
    } catch {
      showToast('استخدم Ctrl+V للصق داخل مربع النص');
    }
  });

  $('clearBtn').addEventListener('click', () => {
    $('scanInput').value = '';
    $('resultPanel').classList.add('hidden');
    $('aiBox').classList.add('hidden');
    $('scanInput').focus();
  });

  $('heroDemoBtn').addEventListener('click', () => {
    const sample = JUDGE_EXAMPLES[4]; // OTP bank scam with embedded fake link
    setMode(sample.mode);
    $('scanInput').value = sample.input;
    runAnalysis();
    showToast('تم تشغيل مثال تجريبي مباشر');
  });

  $('copyReportBtn').addEventListener('click', async () => {
    if (!lastResult) return;
    try {
      await navigator.clipboard.writeText(buildTextReport(lastResult));
      showToast('تم نسخ التقرير إلى الحافظة');
    } catch {
      showToast('تعذّر النسخ التلقائي');
    }
  });

  $('printReportBtn').addEventListener('click', () => window.print());

  $('copyHashBtn').addEventListener('click', async () => {
    const h = $('hashValue').textContent.trim();
    if (!h) return;
    try {
      await navigator.clipboard.writeText(h);
      showToast('تم نسخ بصمة SHA-256 بنجاح');
    } catch {
      showToast('تعذّر النسخ التلقائي');
    }
  });

  // File scanner (real drag & drop + browse + safe judge simulations)
  const dropzone = $('fileDropzone');
  const fileInput = $('fileInput');
  dropzone.addEventListener('click', () => fileInput.click());
  dropzone.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      fileInput.click();
    }
  });
  dropzone.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropzone.classList.add('dragover');
  });
  dropzone.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
  dropzone.addEventListener('drop', (e) => {
    e.preventDefault();
    dropzone.classList.remove('dragover');
    const file = e.dataTransfer?.files?.[0];
    if (file) inspectRealFile(file);
  });
  fileInput.addEventListener('change', () => {
    const file = fileInput.files?.[0];
    if (file) inspectRealFile(file);
    fileInput.value = '';
  });

  document.querySelectorAll('[data-sim-file]').forEach((btn) => {
    btn.addEventListener('click', () => runSimulatedFile(btn.dataset.simFile));
  });

  // Batch URL Scanner
  $('runBatchBtn').addEventListener('click', runBatchScan);
  $('loadBatchSampleBtn').addEventListener('click', () => {
    $('batchInput').value = [
      'https://www.ckp.eg/applications/submitForm',
      'http://egyptpost-verify-parcel.xyz/login?update=confirm',
      'https://bit.ly/3xFakePrize2026',
      'http://185.220.101.4/nbe-update/secure-app.apk',
      'https://www.google.com@evil-login.top/signin'
    ].join('\n');
    runBatchScan();
  });
  $('clearBatchBtn').addEventListener('click', () => {
    $('batchInput').value = '';
    $('batchResultPanel').classList.add('hidden');
  });
  $('exportBatchCsvBtn').addEventListener('click', exportBatchCsv);

  // Comparator
  $('runCompareBtn').addEventListener('click', runCompareScan);
  $('loadCompareSampleBtn').addEventListener('click', () => {
    $('compareOfficial').value = 'https://www.egyptpost.org';
    $('compareSuspect').value = 'http://egyptpost-verify-parcel.xyz/login?confirm=1';
    runCompareScan();
  });

  $('clearHistoryBtn').addEventListener('click', () => {
    localStorage.removeItem(STORAGE_KEYS.history);
    renderHistory();
    showToast('تم مسح السجل المحلي');
  });
}

function formatBytes(bytes) {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  return `${(bytes / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

async function computeSha256(buffer) {
  try {
    if (!crypto?.subtle) return '';
    const hashBuf = await crypto.subtle.digest('SHA-256', buffer);
    return Array.from(new Uint8Array(hashBuf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  } catch {
    return '';
  }
}

async function inspectRealFile(file) {
  try {
    const headerBuf = await file.slice(0, 16).arrayBuffer();
    const headerBytes = Array.from(new Uint8Array(headerBuf));

    // Only compute SHA-256 in browser for files up to 50 MB for snappy UX
    let sha256 = '';
    if (file.size <= 50 * 1024 * 1024) {
      const fullBuf = await file.arrayBuffer();
      sha256 = await computeSha256(fullBuf);
    }

    const isTextLike = /\.(txt|eml|html?|csv|json|xml|md|log)$/i.test(file.name) || file.type.startsWith('text/');
    let textPreview = '';
    if (isTextLike && file.size <= 2 * 1024 * 1024) {
      textPreview = await file.slice(0, 50000).text();
    }

    const result = analyzeFileMeta({
      name: file.name,
      size: file.size,
      type: file.type,
      headerBytes,
      textPreview,
      sha256
    });
    renderResult(result);
    saveToHistory(result);
    showToast(`تم فحص الملف محلياً: ${file.name}`);
  } catch {
    showToast('تعذّر قراءة الملف؛ جرّب ملفاً آخر.');
  }
}

function runSimulatedFile(kind) {
  const presets = {
    'spoofed-pdf': {
      name: 'نتيجة_الثانوية_2027.pdf',
      size: 245760,
      type: 'application/pdf',
      headerBytes: [0x4D, 0x5A, 0x90, 0x00], // Real EXE signature disguised as PDF!
      textPreview: '',
      sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    },
    'double-ext': {
      name: 'فاتورة_البريد_العاجلة.pdf.exe',
      size: 184320,
      type: 'application/octet-stream',
      headerBytes: [0x4D, 0x5A, 0x90, 0x00],
      textPreview: '',
      sha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08'
    },
    'eml-phish': {
      name: 'bank_alert.eml',
      size: 4210,
      type: 'message/rfc822',
      headerBytes: [0x46, 0x72, 0x6F, 0x6D],
      textPreview: 'عاجل جداً! سيتم إيقاف حسابك البنكي خلال 24 ساعة. أدخل رمز التحقق OTP عبر الرابط http://banquemisr-alert.top/login/verify',
      sha256: '2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae'
    },
    'safe-pdf': {
      name: 'دليل_الأمان_الرقمي.pdf',
      size: 512000,
      type: 'application/pdf',
      headerBytes: [0x25, 0x50, 0x44, 0x46], // Genuine %PDF header
      textPreview: '',
      sha256: '4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a'
    }
  };
  const sample = presets[kind];
  if (!sample) return;
  const result = analyzeFileMeta(sample);
  renderResult(result);
  saveToHistory(result);
  showToast(`تمت محاكاة فحص: ${sample.name}`);
}

function runBatchScan() {
  const raw = $('batchInput').value;
  const batch = analyzeBatchUrls(raw);
  if (batch.total === 0) {
    showToast('ألصق رابطاً واحداً على الأقل في المربع');
    return;
  }
  lastBatch = batch;
  $('batchSummaryBar').innerHTML = `
    <div class="history-stat"><strong>${batch.total}</strong><span>إجمالي الروابط</span></div>
    <div class="history-stat"><strong style="color:var(--danger)">${batch.high}</strong><span>خطر مرتفع</span></div>
    <div class="history-stat"><strong style="color:var(--warning)">${batch.medium}</strong><span>مريب</span></div>
    <div class="history-stat"><strong style="color:var(--safe)">${batch.low}</strong><span>آمن نسبياً</span></div>
  `;
  $('batchTable').innerHTML = `
    <thead>
      <tr><th>الرابط</th><th>التقييم</th><th>الدرجة</th><th>أهم سبب</th></tr>
    </thead>
    <tbody>
      ${batch.items.map((item) => `
        <tr>
          <td dir="ltr" style="text-align:left; font-family:Consolas,monospace; word-break:break-all; font-size:0.83rem;">${escapeHtml(item.target)}</td>
          <td><span class="verdict-badge ${item.level.key}" style="margin:0;">${escapeHtml(item.level.shortLabel)}</span></td>
          <td><strong>${item.level.score}/100</strong></td>
          <td style="font-size:0.85rem;">${escapeHtml(item.findings[0]?.title || '—')}</td>
        </tr>
      `).join('')}
    </tbody>
  `;
  $('batchResultPanel').classList.remove('hidden');
  $('batchResultPanel').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  showToast(`تم فحص ${batch.total} روابط بنجاح`);
}

function exportBatchCsv() {
  if (!lastBatch || !lastBatch.items.length) return;
  const header = '\uFEFFالرابط,التقييم,الدرجة,أهم سبب\n';
  const rows = lastBatch.items.map((i) =>
    `"${i.target.replace(/"/g, '""')}","${i.level.shortLabel}",${i.level.score},"${(i.findings[0]?.title || '').replace(/"/g, '""')}"`
  ).join('\n');
  const blob = new Blob([header + rows], { type: 'text/csv;charset=utf-8;' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'dir-al-wai-batch-report.csv';
  a.click();
  URL.revokeObjectURL(a.href);
  showToast('تم تحميل تقرير CSV');
}

function runCompareScan() {
  const off = $('compareOfficial').value.trim();
  const sus = $('compareSuspect').value.trim();
  if (!off || !sus) {
    showToast('أدخل الرابطين الرسمي والمشبوه للمقارنة');
    return;
  }
  const cmp = compareUrls(off, sus);
  $('compareDiffs').innerHTML = cmp.diffs.map((d) => `
    <div class="diff-pill ${d.same ? 'same' : 'diff'}">
      <strong>${d.same ? '✅' : '⚠️'} ${escapeHtml(d.label)}:</strong> ${escapeHtml(d.text)}
    </div>
  `).join('');

  $('compareCards').innerHTML = [
    { label: 'الرابط الرسمي المدخل', res: cmp.official },
    { label: 'الرابط المشبوه للمقارنة', res: cmp.suspect }
  ].map(({ label, res }) => `
    <div class="card" style="box-shadow:none; border-width:2px; border-color:${res.level.key === 'high' ? 'var(--danger)' : (res.level.key === 'medium' ? 'var(--warning)' : 'var(--safe)')};">
      <strong style="display:block; margin-bottom:0.35rem;">${label}</strong>
      <div dir="ltr" style="font-family:Consolas,monospace; font-size:0.84rem; word-break:break-all; margin-bottom:0.5rem;">${escapeHtml(res.target)}</div>
      <span class="verdict-badge ${res.level.key}">${escapeHtml(res.level.shortLabel)} (${res.level.score}/100)</span>
      <p style="font-size:0.85rem; color:var(--text-muted); margin-bottom:0;">${escapeHtml(res.findings[0]?.title || '')}</p>
    </div>
  `).join('');

  $('compareResultPanel').classList.remove('hidden');
  $('compareResultPanel').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  showToast('تمت مقارنة الرابطين بنجاح');
}

document.addEventListener('DOMContentLoaded', init);
