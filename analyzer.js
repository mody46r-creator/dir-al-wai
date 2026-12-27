/**
 * درع الوعي — محرك التحليل الذكي للروابط والرسائل والأخبار المضللة
 * يعمل محلياً بالكامل داخل المتصفح (خصوصية تامة 100%) مع إمكانية الدمج
 * مع تحليل الذكاء الاصطناعي عبر الخادم الوسيط (/api/analyze) عند تفعيله.
 */

const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'buff.ly', 'ow.ly',
  'cutt.ly', 'rb.gy', 'shorturl.at', 'rebrand.ly', 'tiny.cc', 't.ly',
  'v.gd', 's.id', 'bl.ink', 'lnkd.in', 'soo.gd', 'clicky.me', 'mcaf.ee',
  'shrtco.de', 'shorte.st', 'adf.ly', '2.gp', 'clck.ru', 'qrco.de'
]);

const SUSPICIOUS_TLDS = new Set([
  'xyz', 'top', 'click', 'gq', 'tk', 'ml', 'ga', 'cf', 'work', 'zip',
  'mov', 'support', 'monster', 'icu', 'buzz', 'rest', 'cam', 'lol', 'quest',
  'cfd', 'sbs', 'shop', 'live', 'online', 'site', 'club', 'loan', 'win',
  'bid', 'vip', 'pw', 'cc', 'info', 'stream', 'download', 'racing'
]);

const TRUSTED_SUFFIXES = [
  '.gov.eg', '.edu.eg', '.ac.eg', '.mil.eg', '.gov', '.edu', '.int'
];

const DANGEROUS_EXTENSIONS = [
  '.apk', '.exe', '.msi', '.bat', '.cmd', '.scr', '.vbs', '.js', '.ps1',
  '.hta', '.jar', '.zip', '.rar', '.7z', '.iso'
];

const BRAND_TARGETS = [
  { name: 'البريد المصري', keywords: ['egyptpost', 'egypt-post', 'barid', 'elbared', 'posta'], official: ['egyptpost.org', 'egyptpost.gov.eg'] },
  { name: 'فودافون مصر / كاش', keywords: ['vodafone', 'voda-cash', 'vodacash', 'vf-cash', 'myvodafone'], official: ['vodafone.com.eg', 'vodafone.com'] },
  { name: 'أورنج مصر', keywords: ['orange-eg', 'orangecash', 'orange-cash', 'myorange'], official: ['orange.eg', 'orange.com'] },
  { name: 'إي آند (اتصالات مصر)', keywords: ['etisalat', 'eand', 'etisalatcash'], official: ['eand.com.eg', 'etisalat.eg'] },
  { name: 'المصرية للاتصالات (WE)', keywords: ['te.eg', 'we-egypt', 'wepay', 'mywe', 'telecomegypt'], official: ['te.eg', 'my.te.eg'] },
  { name: 'بنك مصر', keywords: ['banquemisr', 'bankmisr', 'bnkmisr', 'bm-online'], official: ['banquemisr.com'] },
  { name: 'البنك الأهلي المصري', keywords: ['nbe-egypt', 'nbealahly', 'alahlybank', 'al-ahly-net'], official: ['nbe.com.eg'] },
  { name: 'البنك التجاري الدولي CIB', keywords: ['cibeg', 'cib-eg', 'cibbank', 'cibonline'], official: ['cibeg.com'] },
  { name: 'إنستا باي (InstaPay)', keywords: ['instapay', 'insta-pay', 'instpay', 'ipn-egypt'], official: ['instapay.eg'] },
  { name: 'فوري (Fawry)', keywords: ['fawry', 'fawrypay', 'myfawry'], official: ['fawry.com', 'myfawry.com'] },
  { name: 'وزارة التربية والتعليم', keywords: ['moe-eg', 'emoe', 'thanawya', 'natiga', 'thanaweya'], official: ['moe.gov.eg'] },
  { name: 'منحة / تكافل وكرامة / التموين', keywords: ['takaful', 'karama', 'tamwin', 'tamween', 'minha', 'menha', 'sarf-menha'], official: ['moss.gov.eg', 'digital.gov.eg', 'tamwin.com.eg'] },
  { name: 'واتساب (WhatsApp)', keywords: ['whatsapp', 'whatapp', 'whtsapp', 'wa-verify', 'chat-whatsapp'], official: ['whatsapp.com', 'wa.me'] },
  { name: 'فيسبوك (Facebook)', keywords: ['facebook', 'faceb00k', 'fb-verify', 'fb-login', 'meta-security'], official: ['facebook.com', 'fb.com'] },
  { name: 'جوجل (Google)', keywords: ['google', 'g00gle', 'gmail-verify', 'accounts-google'], official: ['google.com', 'accounts.google.com', 'gmail.com'] },
  { name: 'باي بال (PayPal)', keywords: ['paypal', 'paypa1', 'pay-pal', 'pp-verify'], official: ['paypal.com'] },
  { name: 'آبل (Apple)', keywords: ['apple', 'icloud', 'app1e', 'appleid'], official: ['apple.com', 'icloud.com'] },
  { name: 'مايكروسوفت (Microsoft)', keywords: ['microsoft', 'micros0ft', 'office365', 'outlook-login'], official: ['microsoft.com', 'outlook.com', 'live.com'] }
];

const URL_LURE_KEYWORDS = [
  'login', 'signin', 'sign-in', 'verify', 'verification', 'update', 'secure',
  'security', 'account', 'password', 'reset', 'unlock', 'suspend', 'blocked',
  'bonus', 'prize', 'winner', 'reward', 'gift', 'free', 'claim', 'grant',
  'subsidy', 'otp', 'pin', 'bank', 'wallet', 'cash', 'payment', 'refund',
  'confirm', 'urgent', 'alert', 'khadamat', 'menha', 'mabrouk', 'gaiza', 'taqdeem'
];

const HOMOGLYPH_PATTERN = /[\u0400-\u04FF\u0370-\u03FF]/; // Cyrillic or Greek mixed into Latin domains
const ARABIC_DIACRITICS = /[\u064B-\u065F\u0670\u0640]/g;

export function normalizeArabic(text) {
  return String(text || '')
    .toLowerCase()
    .replace(ARABIC_DIACRITICS, '')
    .replace(/[أإآٱ]/g, 'ا')
    .replace(/ة/g, 'ه')
    .replace(/ى/g, 'ي')
    .replace(/ؤ/g, 'و')
    .replace(/ئ/g, 'ي')
    .replace(/\s+/g, ' ')
    .trim();
}

export function extractUrls(text) {
  const raw = String(text || '');
  const regex = /(?:https?:\/\/|www\.)[^\s<>"{}|\\^`[\]]+/gi;
  const matches = raw.match(regex) || [];
  return [...new Set(matches.map((m) => m.replace(/[.,!?;:،؟»)]+$/g, '')))];
}

function isOfficialDomain(hostname, officialList) {
  return officialList.some((domain) => hostname === domain || hostname.endsWith('.' + domain));
}

function isIPv4(hostname) {
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) return false;
  return hostname.split('.').every((n) => Number(n) >= 0 && Number(n) <= 255);
}

function isIPv6(hostname) {
  return hostname.includes(':') && /^[0-9a-f:[\]]+$/i.test(hostname);
}

function parseUrlSafely(rawInput) {
  let candidate = String(rawInput || '').trim();
  if (!candidate) return null;
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
    candidate = 'http://' + candidate;
  }
  try {
    const parsed = new URL(candidate);
    if (!parsed.hostname || (!parsed.hostname.includes('.') && !isIPv4(parsed.hostname) && !isIPv6(parsed.hostname))) {
      return null;
    }
    return { url: parsed, hadScheme: /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(rawInput.trim()) };
  } catch {
    return null;
  }
}

export function scoreToLevel(score) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  if (clamped >= 60) {
    return {
      score: clamped,
      key: 'high',
      label: 'خطورة مرتفعة — لا تضغط ولا تشارك بياناتك',
      shortLabel: 'خطر مرتفع',
      badge: 'تحذير عالٍ',
      summary: 'ظهرت مؤشرات قوية على احتمالية التصيد أو الاحتيال الرقمي أو التضليل. تجنّب فتح الرابط أو إدخال أي بيانات شخصية أو بنكية.'
    };
  }
  if (clamped >= 30) {
    return {
      score: clamped,
      key: 'medium',
      label: 'مريب — تحقّق من المصدر الرسمي أولاً',
      shortLabel: 'مريب / يحتاج تحقق',
      badge: 'حذر متوسط',
      summary: 'يوجد مؤشر أو أكثر يثير الشك. لا تشارك الرسالة ولا تدخل بياناتك قبل التأكد من الموقع أو الصفحة الرسمية الموثقة.'
    };
  }
  return {
    score: clamped,
    key: 'low',
    label: 'لا توجد مؤشرات خطورة واضحة',
    shortLabel: 'آمن نسبياً',
    badge: 'مؤشر منخفض',
    summary: 'لم يرصد الفحص الأولي أنماط تصيد أو تلاعب شائعة. مع ذلك، تظل اليقظة والتحقق من المصدر الرسمي عادة رقمية ضرورية.'
  };
}

export function analyzeUrl(rawInput) {
  const findings = [];
  const tips = [];
  const trimmed = String(rawInput || '').trim();
  const parsedWrap = parseUrlSafely(trimmed);

  if (!parsedWrap) {
    return {
      type: 'url',
      target: trimmed,
      valid: false,
      level: scoreToLevel(0),
      findings: [{
        id: 'invalid_url',
        severity: 'medium',
        points: 0,
        title: 'صيغة الرابط غير مكتملة أو غير صالحة',
        explanation: 'تأكد من لصق الرابط كاملاً (مثال: https://example.com) أو استخدم تبويب «فحص رسالة / خبر» إذا كان النص بدون رابط.'
      }],
      tips: ['تأكد من نسخ الرابط كاملاً دون حذف حروف منه.'],
      meta: null
    };
  }

  const { url, hadScheme } = parsedWrap;
  const hostname = url.hostname.toLowerCase();
  const fullLower = (url.hostname + url.pathname + url.search).toLowerCase();
  const parts = hostname.split('.').filter(Boolean);
  const tld = parts[parts.length - 1] || '';
  const isTrusted = TRUSTED_SUFFIXES.some((suf) => hostname.endsWith(suf));

  let score = 0;
  const addFinding = (id, severity, points, title, explanation) => {
    score += points;
    findings.push({ id, severity, points, title, explanation });
  };

  // 1. Protocol check
  if (url.protocol === 'http:' && hadScheme) {
    addFinding(
      'insecure_http', 'high', 24,
      'الرابط غير مشفّر (HTTP وليس HTTPS)',
      'الاتصال غير المشفّر يسمح باعتراض البيانات التي تدخلها (مثل كلمات المرور أو الأرقام). المواقع الرسمية والبنوك تستخدم HTTPS دائماً.'
    );
  } else if (!hadScheme) {
    addFinding(
      'missing_scheme', 'low', 6,
      'الرابط مكتوب بدون تحديد البروتوكول (https://)',
      'يفضّل دائماً التأكد من وجود القفل الآمن وبداية https:// في شريط العنوان قبل إدخال أي بيانات.'
    );
  }

  // 2. IP address instead of domain
  if (isIPv4(hostname) || isIPv6(hostname)) {
    addFinding(
      'ip_host', 'high', 36,
      'يستخدم عنوان IP رقمياً بدلاً من اسم نطاق معروف',
      'الجهات الرسمية والخدمات الموثوقة تستخدم أسماء نطاقات واضحة (مثل .gov.eg أو .com)، بينما يلجأ المحتالون لعناوين الأرقام لإخفاء هويتهم.'
    );
  }

  // 3. @ userinfo trick
  if (url.username || url.password || trimmed.includes('@')) {
    addFinding(
      'at_trick', 'high', 32,
      'وجود الرمز (@) لإخفاء الوجهة الحقيقية',
      'في الروابط، يتجاهل المتصفح كل ما قبل الرمز (@) ويتجه للموقع الذي يليه فقط — وهي حيلة شهيرة لخداع المستخدمين بإظهار اسم موقع موثوق في البداية.'
    );
  }

  // 4. Punycode / Homoglyph spoofing
  if (hostname.includes('xn--') || HOMOGLYPH_PATTERN.test(hostname)) {
    addFinding(
      'homoglyph_idn', 'high', 36,
      'استخدام حروف مشبوهة أو ترميز دولي (Punycode / Homoglyph)',
      'قد يستبدل المهاجم حروفاً إنجليزية بحروف روسية أو يونانية متطابقة في الشكل لتقليد اسم موقع حقيقي وخداع العين المجردة.'
    );
  }

  // 5. URL Shortener
  if (URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(hostname.replace(/^www\./, ''))) {
    addFinding(
      'shortener', 'medium', 32,
      'رابط مختصر يخفي العنوان الحقيقي للموقع',
      'الروابط المختصرة تمنعك من معرفة الموقع الذي ستصل إليه قبل الضغط. يُنصح بعدم فتح روابط مختصرة من مرسلين مجهولين.'
    );
  }

  // 6. Brand impersonation
  let impersonated = null;
  for (const brand of BRAND_TARGETS) {
    const matchesKeyword = brand.keywords.some((kw) => hostname.includes(kw));
    if (matchesKeyword && !isOfficialDomain(hostname, brand.official)) {
      impersonated = brand;
      addFinding(
        'brand_impersonation', 'high', 38,
        `احتمال انتحال هوية «${brand.name}»`,
        `النطاق يحتوي على اسم قريب من «${brand.name}» لكنه ليس النطاق الرسمي (${brand.official[0]}). هذه من أكثر حيل التصيد انتشاراً لسرقة الحسابات والأموال.`
      );
      tips.push(`توجّه مباشرةً إلى النطاق الرسمي (${brand.official[0]}) بكتابته بنفسك بدلاً من الضغط على الرابط.`);
      break;
    }
  }

  // 7. Suspicious TLD
  if (SUSPICIOUS_TLDS.has(tld) && !isTrusted) {
    addFinding(
      'suspicious_tld', 'medium', 16,
      `امتداد نطاق غير معتاد أو شائع في حملات التصيد (.${tld})`,
      `الامتداد (.${tld}) يُستخدم بكثرة في مواقع مؤقتة ومجانية لإطلاق روابط احتيال، خاصةً إذا ادّعى الموقع أنه جهة حكومية أو بنكية.`
    );
  }

  // 8. Excessive subdomains
  if (parts.length >= 4 && !isTrusted) {
    addFinding(
      'excessive_subdomains', 'medium', 14,
      'عدد كبير من النطاقات الفرعية (تشتيت للانتباه)',
      'وضع أسماء طويلة قبل النطاق الأصلي يهدف لتضليل المستخدم على شاشة الهاتف وإخفاء النطاق الحقيقي الذي يظهر في النهاية.'
    );
  }

  // 9. Hyphen stuffing & digits in domain
  const hyphenCount = (hostname.match(/-/g) || []).length;
  if (hyphenCount >= 3) {
    addFinding(
      'hyphen_stuffing', 'medium', 12,
      'استخدام مفرط للشرطات (-) في اسم النطاق',
      'كثرة الشرطات في اسم الموقع غالباً ما تشير لمحاولة تقليد اسم جهة معروفة عبر إضافة كلمات مثل verify أو login أو egypt.'
    );
  }

  // 10. Dangerous file download extension
  const pathLower = url.pathname.toLowerCase();
  const matchedExt = DANGEROUS_EXTENSIONS.find((ext) => pathLower.endsWith(ext));
  if (matchedExt) {
    addFinding(
      'dangerous_extension', 'high', 30,
      `الرابط يؤدي مباشرةً لتحميل ملف قابل للتنفيذ أو مضغوط (${matchedExt})`,
      'تحميل تطبيقات أو ملفات من خارج المتاجر الرسمية (خصوصاً APK أو EXE) يعرّض هاتفك أو جهازك لبرمجيات خبيثة وسرقة البيانات.'
    );
  }

  // 11. Lure keywords inside URL
  const foundLures = URL_LURE_KEYWORDS.filter((kw) => fullLower.includes(kw));
  if (foundLures.length >= 2 && !isTrusted) {
    addFinding(
      'lure_keywords', 'medium', 16,
      'وجود كلمات إغراء أو استعجال داخل الرابط',
      `يحتوي الرابط على كلمات شائعة في روابط التصيد مثل: (${foundLures.slice(0, 4).join('، ')}).`
    );
  } else if (foundLures.length === 1 && !isTrusted && (SUSPICIOUS_TLDS.has(tld) || hyphenCount >= 2 || impersonated)) {
    addFinding(
      'lure_keyword_combo', 'low', 8,
      `وجود كلمة حساسة في نطاق غير رسمي (${foundLures[0]})`,
      'اقتران كلمات مثل تسجيل الدخول أو الجوائز أو التحقق بنطاق غير معروف يستدعي الحذر.'
    );
  }

  // 12. Percent-encoding / obfuscation
  const percentEncoded = (trimmed.match(/%[0-9a-fA-F]{2}/g) || []).length;
  if (percentEncoded >= 5) {
    addFinding(
      'obfuscation', 'medium', 14,
      'الرابط مليء برموز تشفير وتضليل (%xx)',
      'يستخدم بعض المهاجمين ترميز النسبة المئوية لإخفاء كلمات أو روابط داخلية عن عين المستخدم.'
    );
  }

  // 13. Redirect parameters
  const hasRedirectParam = /[?&](redirect|url|next|goto|return|target|continue|dest)=/i.test(url.search);
  if (hasRedirectParam && /https?%3a|https?:\/\//i.test(url.search)) {
    addFinding(
      'open_redirect', 'medium', 16,
      'الرابط يحتوي على تحويل لموقع آخر مخفي داخله',
      'معاملات التحويل قد تنقلك من موقع يبدو عادياً إلى صفحة تصيد مختلفة تماماً.'
    );
  }

  // 14. Unusual port
  if (url.port && url.port !== '80' && url.port !== '443') {
    addFinding(
      'unusual_port', 'medium', 14,
      `استخدام منفذ اتصال غير اعتيادي (:${url.port})`,
      'المواقع العادية والموثوقة تعمل على المنفذين القياسيين فقط ولا تطلب منافذ رقمية غريبة.'
    );
  }

  // 15. Very long URL
  if (trimmed.length > 110) {
    addFinding(
      'very_long_url', 'low', 8,
      'الرابط طويل بشكل مبالغ فيه',
      'الروابط الطويلة جداً تُستخدم أحياناً لإخفاء تفاصيل مضللة أو رموز تتبع حساسة عن شاشة المستخدم.'
    );
  }

  // Positive signal: Official trusted domain
  if (isTrusted && url.protocol === 'https:' && !hasRedirectParam && !matchedExt) {
    score = Math.max(0, score - 18);
    findings.push({
      id: 'trusted_suffix',
      severity: 'safe',
      points: 0,
      title: `نطاق رسمي أو تعليمي موثوق (${tld === 'eg' ? '.gov.eg / .edu.eg' : '.' + tld})`,
      explanation: 'ينتمي هذا الرابط لامتداد رسمي أو أكاديمي مشفّر بـ HTTPS، وهو مؤشر أمان قوي (مع التأكد دائماً من عدم وجود تحذيرات أخرى).'
    });
  }

  if (findings.length === 0) {
    findings.push({
      id: 'clean_url',
      severity: 'safe',
      points: 0,
      title: 'بنية الرابط تبدو طبيعية ومشفّرة (HTTPS)',
      explanation: 'لم نرصد انتحال هوية أو تشفيراً مفقوداً أو كلمات تصيد أو امتداداً خطيراً في هذا الرابط.'
    });
  }

  // Verification tips tailored to findings
  if (score >= 30) {
    tips.push('لا تدخل كلمة المرور أو رقم البطاقة البنكية أو رمز التحقق (OTP) في أي صفحة تفتح من رابط مشبوه.');
    tips.push('يمكنك التحقق عبر خدمة فحص الروابط في Google Safe Browsing أو VirusTotal قبل اتخاذ أي قرار.');
    tips.push('أبلغ عن الرسالة واحظر المرسل، وحذّر زملاءك وأسرتك إذا كانت متداولة في مجموعات الدراسة.');
  } else {
    tips.push('تحقق دائماً من اسم النطاق الرئيسي (الكلمتين الأخيرتين قبل علامة /).');
    tips.push('تأكد من ظهور علامة القفل الآمن بجانب العنوان في المتصفح.');
  }

  return {
    type: 'url',
    target: trimmed,
    valid: true,
    level: scoreToLevel(score),
    findings,
    tips: [...new Set(tips)],
    meta: {
      protocol: url.protocol.replace(':', '').toUpperCase(),
      hostname,
      tld: '.' + tld,
      pathLength: url.pathname.length,
      isHttps: url.protocol === 'https:',
      isTrustedDomain: isTrusted,
      isShortener: URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(hostname.replace(/^www\./, ''))
    }
  };
}

const TEXT_RULES = [
  {
    id: 'otp_password_request',
    severity: 'high',
    points: 38,
    title: 'طلب بيانات سرية أو رمز تحقق (OTP / كلمة مرور / بطاقة)',
    explanation: 'لا تطلب أي جهة رسمية أو بنك أو شركة اتصالات إرسال رمز التحقق (OTP) أو الرقم السري أو بيانات البطاقة عبر رسالة أو رابط.',
    patterns: [
      /otp|pin\s*code|cvv|كود\s*التحقق|رمز\s*التحقق|الرقم\s*السري|كلمه\s*المرور|كلمه\s*السر|باسورد|رقم\s*البطاقه|بيانات\s*البطاقه|رقم\s*الفيزا|بيانات\s*حسابك\s*البنكي|ارسل\s*الكود|ابعت\s*الكود|تحديث\s*بيانات\s*الفيزا/i
    ]
  },
  {
    id: 'urgency_threat',
    severity: 'high',
    points: 22,
    title: 'أسلوب استعجال أو تهديد مبالغ فيه لإجبارك على التصرف فوراً',
    explanation: 'يستغل المحتالون الخوف وضيق الوقت (سيتم إيقاف حسابك / خلال 24 ساعة / فوراً) لمنعك من التفكير والتحقق من الخبر.',
    patterns: [
      /عاجل\s*جدا|فورا|حالا|خلال\s*(?:24|12|ساعه|ساعات|دقائق)|قبل\s*فوات\s*الاوان|سيتم\s*(?:ايقاف|اغلاق|حظر|تجميد|تعليق)|تم\s*(?:ايقاف|تعليق|اختراق)\s*حسابك|انذار\s*اخير|اخر\s*فرصه|الكميه\s*محدوده|قبل\s*الانتهاء|urgent|immediately|suspended|account\s*locked|within\s*24\s*hours/i
    ]
  },
  {
    id: 'fake_prize_grant',
    severity: 'high',
    points: 26,
    title: 'وعود بجوائز مالية أو منح حكومية مجانية سهلة',
    explanation: 'الادعاء بالفوز بجائزة مفاجئة أو منحة حكومية عبر واتساب أو رابط غالباً ما يكون طعم احتيال لسرقة البيانات أو نشر الرابط.',
    patterns: [
      /مبروك\s*(?:فزت|ربحت|حصلت|تم\s*اختيارك)|جائزه\s*(?:ماليه|نقديه|كبرى)|منحه\s*(?:مجانية|حكوميه|رئاسيه|العماله|الطلاب|رمضان|العيد)|كسبت\s*(?:مبلغ|جائزه|ايفون|سياره)|اربح\s*(?:الان|معنا|\d+)|تم\s*ترشيحك|استلم\s*(?:جائزتك|هديتك|مكافاتك)|سحب\s*فوري|رصيد\s*مجاني|دقائق\s*مجانيه|جيجات\s*مجانيه|congratulations|you\s*won|free\s*gift|claim\s*your\s*prize/i
    ]
  },
  {
    id: 'viral_rumor_chain',
    severity: 'medium',
    points: 22,
    title: 'مؤشرات شائعة متداولة بدون مصدر رسمي موثوق',
    explanation: 'عبارات مثل «وصلني الآن» أو «انشرها قبل الحذف» أو «أرسلها لـ 10 أشخاص» تُستخدم لتسريع انتشار الشائعات والأخبار المفبركة.',
    patterns: [
      /انشر(?:ها|وه|وها)|وزع(?:ها|وه|وها)|ارسلها\s*(?:ل|الي|لـ)?\s*\d+|ابعتها\s*ل(?:كل|\d+)|قبل\s*(?:الحذف|ما\s*تتحذف|ما\s*يتحذف)|وصلني\s*(?:الان|من\s*مصدر|هذا\s*الخبر)|منقول\s*للاهميه|اخبر\s*الجميع|شاركها\s*مع\s*اصدقائك|لا\s*تقف\s*عندك|مصدر\s*(?:خاص|مقرب|سري)|سمعت\s*ان|forward\s*to\s*\d+|before\s*it\s*gets\s*deleted/i
    ]
  },
  {
    id: 'fee_or_transfer_bait',
    severity: 'high',
    points: 28,
    title: 'طلب تحويل مبلغ مالي أو رسوم بسيطة لاستلام خدمة أو جائزة',
    explanation: 'أي جهة تطلب تحويل رصيد أو فودافون كاش أو رسوم شحن/تسجيل لاستلام جائزة أو وظيفة غالباً ما تكون عملية نصب.',
    patterns: [
      /حول\s*(?:مبلغ|رصيد|فلوس|جنيه)|تحويل\s*(?:فودافون\s*كاش|انستاباي|مبلغ|رسوم)|رسوم\s*(?:التسجيل|الشحن|الاستلام|اداريه)|ادفع\s*(?:مبلغ|رسوم)|فودافون\s*كاش\s*علي\s*رقم|ارسل\s*(?:جنيه|مبلغ|رصيد)/i
    ]
  },
  {
    id: 'medical_miracle_claim',
    severity: 'medium',
    points: 18,
    title: 'ادعاء طبي أو علمي مبالغ فيه وغير موثق',
    explanation: 'الوعود بعلاج سحري أو نتائج فورية بدون ذكر جهة طبية رسمية أو وزارة الصحة تُعد من أخطر أنواع المعلومات المضللة.',
    patterns: [
      /علاج\s*(?:نهائي|سحري|فوري|مضمون)\s*(?:ل|لل)?|يقضي\s*علي\s*(?:السرطان|السكر|الفيروس)\s*في|وصفه\s*سحريه|بدون\s*طبيب|الحكومه\s*تخفي|الاطباء\s*يخفون|اكتشاف\s*سري/i
    ]
  },
  {
    id: 'emotional_fear_bait',
    severity: 'low',
    points: 12,
    title: 'لغة عاطفية حادة أو إثارة للذعر',
    explanation: 'الأخبار المضللة تلجأ غالباً لعبارات صادمة مثل «كارثة» أو «فضيحة» أو «خطير جداً» لدفعك للمشاركة قبل قراءة التفاصيل.',
    patterns: [
      /خطير\s*جدا|كارثه|صدمه|فضيحه|انهيار\s*تام|تحذير\s*شديد\s*اللهجه|شاهد\s*قبل|مصيبه|مرعب|لن\s*تصدق|احذر\s*بشده/i
    ]
  },
  {
    id: 'external_contact_bait',
    severity: 'low',
    points: 10,
    title: 'دعوة للتواصل عبر رقم خاص أو حساب واتساب غير رسمي',
    explanation: 'المؤسسات الرسمية تعتمد على أرقام ساخنة معلنة ومواقع رسمية، وليس أرقام هواتف شخصية عبر الرسائل.',
    patterns: [
      /تواصل\s*(?:معنا\s*)?(?:علي|عبر)?\s*(?:الواتساب|واتس|خاص|الرقم\s*التالي)|ارسل\s*علي\s*(?:الخاص|الواتس)|كلمني\s*خاص/i
    ]
  },
  {
    id: 'missing_official_source',
    severity: 'low',
    points: 10,
    title: 'ادعاء خبري بدون ذكر مصدر رسمي أو تاريخ محدد',
    explanation: 'يبدو النص بصيغة خبر أو قرار عام دون إسناده لجهة رسمية معروفة (مثل وزارة أو بيان رسمي أو وكالة أنباء) ودون تاريخ واضح.',
    customCheck: (norm, raw) => {
      const looksLikeNews = /(قرار|اعلن|عاجل|تعطيل|الغاء|تاجيل|زياده|توزيع|منحه|تحذير|خبر|قانون|الامتحانات|الدراسه|المدارس|التموين|البنك)/.test(norm);
      const hasOfficialRef = /(وفقا\s*ل|بحسب\s*بيان|الموقع\s*الرسمي|الصفحه\s*الرسميه|وزارة\s*ال|مجلس\s*الوزراء|رئاسه|المركز\s*الاعلامي|وكالة\s*انباء|gov\.eg|edu\.eg|who\.int|unicef\.org)/.test(norm);
      const hasDate = /(\b202[4-9]\b|\b\d{1,2}\/\d{1,2}\b|يناير|فبراير|مارس|ابريل|مايو|يونيو|يوليو|اغسطس|سبتمبر|اكتوبر|نوفمبر|ديسمبر)/.test(norm);
      return looksLikeNews && raw.length >= 25 && !hasOfficialRef && !hasDate;
    }
  }
];

export function analyzeText(rawText) {
  const original = String(rawText || '').trim();
  const normalized = normalizeArabic(original);
  const findings = [];
  const tips = [];
  let score = 0;

  if (!original) {
    return {
      type: 'text',
      target: '',
      valid: false,
      level: scoreToLevel(0),
      findings: [{
        id: 'empty_text',
        severity: 'medium',
        points: 0,
        title: 'لم يتم إدخال نص أو رسالة للفحص',
        explanation: 'الصق نص الرسالة أو الخبر أو اختر أحد الأمثلة الجاهزة بالأسفل لبدء التحليل.'
      }],
      tips: [],
      embeddedUrls: [],
      stats: { words: 0, exclamations: 0, urlsFound: 0 }
    };
  }

  for (const rule of TEXT_RULES) {
    let matched = false;
    if (rule.patterns) {
      matched = rule.patterns.some((rx) => rx.test(normalized));
    } else if (rule.customCheck) {
      matched = rule.customCheck(normalized, original);
    }
    if (matched) {
      score += rule.points;
      findings.push({
        id: rule.id,
        severity: rule.severity,
        points: rule.points,
        title: rule.title,
        explanation: rule.explanation
      });
    }
  }

  // Punctuation / shouty style
  const exclamations = (original.match(/[!؟?]/g) || []).length;
  if (exclamations >= 4) {
    score += 8;
    findings.push({
      id: 'excessive_punctuation',
      severity: 'low',
      points: 8,
      title: 'إفراط في علامات التعجب أو الاستفهام',
      explanation: `يحتوي النص على ${exclamations} علامة تعجب/استفهام، وهو أسلوب شائع لإثارة التوتر وجذب الانتباه في الأخبار المضللة.`
    });
  }

  // Extract & analyze embedded URLs automatically!
  const embeddedRaw = extractUrls(original);
  const embeddedUrls = embeddedRaw.map((u) => analyzeUrl(u));
  if (embeddedUrls.length > 0) {
    const worstUrlScore = Math.max(...embeddedUrls.map((u) => u.level.score));
    if (worstUrlScore >= 60) {
      score += 34;
      findings.push({
        id: 'embedded_danger_url',
        severity: 'high',
        points: 34,
        title: 'الرسالة تحتوي على رابط عالي الخطورة',
        explanation: `تم رصد ${embeddedUrls.length} رابط داخل الرسالة، وأحدها يحمل مؤشرات تصيد قوية (درجة خطورة الرابط: ${worstUrlScore}/100).`
      });
    } else if (worstUrlScore >= 30) {
      score += 20;
      findings.push({
        id: 'embedded_suspicious_url',
        severity: 'medium',
        points: 20,
        title: 'الرسالة تحتوي على رابط مريب أو مختصر',
        explanation: `تم رصد رابط مريب داخل النص (درجة خطورة الرابط: ${worstUrlScore}/100). راجع تفاصيل الرابط بالأسفل قبل الفتح.`
      });
    }
  }

  // Positive signal if cites an official Egyptian/global institution + date and has no high-risk hits
  const hasHighRisk = findings.some((f) => f.severity === 'high');
  const citesOfficial = /(وزارة\s*ال|مجلس\s*الوزراء|المركز\s*الاعلامي|بيان\s*رسمي|الموقع\s*الرسمي|gov\.eg|edu\.eg|who\.int)/.test(normalized);
  if (citesOfficial && !hasHighRisk) {
    score = Math.max(0, score - 12);
    findings.push({
      id: 'official_reference_present',
      severity: 'safe',
      points: 0,
      title: 'يشير النص إلى مصدر رسمي أو حكومي',
      explanation: 'ورود إشارة لجهة رسمية علامة جيدة، لكن يُفضّل التأكد من نفس الخبر على الصفحة الرسمية الموثقة أو عبر الموقع الرسمي مباشرةً.'
    });
  }

  if (findings.length === 0) {
    findings.push({
      id: 'clean_text',
      severity: 'safe',
      points: 0,
      title: 'النص يبدو متزناً وخالياً من مؤشرات التلاعب الشائعة',
      explanation: 'لم نرصد أسلوب استعجال مبالغاً فيه، أو طلب بيانات سرية، أو وعود جوائز وهمية، أو صيغ نشر شائعات متداولة.'
    });
  }

  // Build verification checklist tips
  if (score >= 30) {
    tips.push('توقّف ولا تُعد إرسال الرسالة قبل التحقق من الخبر عبر الموقع الرسمي للجهة المذكورة.');
    tips.push('ابحث في محرك البحث عن جملة من الخبر متبوعة بكلمة «حقيقة» أو «شائعة» أو راجع صفحة المركز الإعلامي لمجلس الوزراء.');
    tips.push('تواصل مع الجهة الرسمية عبر رقمها الساخن المعروف — وليس الرقم الموجود داخل الرسالة.');
    if (embeddedUrls.length > 0) {
      tips.push('لا تضغط على الرابط المرفق داخل الرسالة، واكتب عنوان الموقع الرسمي بنفسك في المتصفح.');
    }
  } else {
    tips.push('تأكد دائماً من تاريخ نشر الخبر؛ فأحياناً يُعاد تداول أخبار حقيقية قديمة لإثارة الجدل.');
    tips.push('قارن المعلومة مع مصدر رسمي أو موقعين موثوقين قبل مشاركتها.');
  }

  return {
    type: 'text',
    target: original,
    valid: true,
    level: scoreToLevel(score),
    findings,
    tips: [...new Set(tips)],
    embeddedUrls,
    stats: {
      words: original.split(/\s+/).filter(Boolean).length,
      exclamations,
      urlsFound: embeddedUrls.length
    }
  };
}

export function analyzeSmart(mode, input) {
  if (mode === 'url') return analyzeUrl(input);
  if (mode === 'text') return analyzeText(input);
  // Auto detect
  const trimmed = String(input || '').trim();
  const isSingleUrl = /^(?:https?:\/\/|www\.)\S+$/i.test(trimmed) ||
    (!/\s/.test(trimmed) && /^[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:\/.*)?$/i.test(trimmed));
  return isSingleUrl ? analyzeUrl(trimmed) : analyzeText(trimmed);
}

/**
 * فحص الملفات محلياً بالكامل (اسم الملف، الامتداد المزدوج، البصمة السحرية Magic Bytes،
 * والروابط أو النصوص المخفية داخل الملفات النصية/HTML/EML).
 */
const MAGIC_SIGNATURES = [
  { name: 'Windows Executable (EXE/DLL)', bytes: [0x4D, 0x5A], extGroup: ['.exe', '.dll', '.scr', '.msi'], risk: 'high' },
  { name: 'Linux Executable (ELF)', bytes: [0x7F, 0x45, 0x4C, 0x46], extGroup: [], risk: 'high' },
  { name: 'ZIP / APK / Office Archive', bytes: [0x50, 0x4B, 0x03, 0x04], extGroup: ['.zip', '.apk', '.docx', '.xlsx', '.pptx', '.jar'], risk: 'context' },
  { name: 'PDF Document', bytes: [0x25, 0x50, 0x44, 0x46], extGroup: ['.pdf'], risk: 'safe' },
  { name: 'PNG Image', bytes: [0x89, 0x50, 0x4E, 0x47], extGroup: ['.png'], risk: 'safe' },
  { name: 'JPEG Image', bytes: [0xFF, 0xD8, 0xFF], extGroup: ['.jpg', '.jpeg'], risk: 'safe' },
  { name: 'RAR Archive', bytes: [0x52, 0x61, 0x72, 0x21], extGroup: ['.rar'], risk: 'medium' }
];

const SCRIPT_EXTENSIONS = new Set(['.exe', '.msi', '.bat', '.cmd', '.scr', '.vbs', '.js', '.jse', '.ps1', '.hta', '.wsf', '.apk', '.jar', '.reg', '.lnk', '.iso', '.img']);
const ARCHIVE_EXTENSIONS = new Set(['.zip', '.rar', '.7z', '.tar', '.gz']);
const DOC_IMAGE_EXTENSIONS = new Set(['.pdf', '.jpg', '.jpeg', '.png', '.gif', '.webp', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.txt']);

function matchesBytes(headerBytes, sig) {
  if (!headerBytes || headerBytes.length < sig.length) return false;
  for (let i = 0; i < sig.length; i += 1) {
    if (headerBytes[i] !== sig[i]) return false;
  }
  return true;
}

export function analyzeFileMeta({ name, size = 0, type = '', headerBytes = [], textPreview = '', sha256 = '' }) {
  const fileName = String(name || '').trim();
  const lower = fileName.toLowerCase();
  const parts = lower.split('.');
  const lastExt = parts.length > 1 ? '.' + parts[parts.length - 1] : '';
  const prevExt = parts.length > 2 ? '.' + parts[parts.length - 2] : '';

  const findings = [];
  const tips = [];
  let score = 0;

  const addFinding = (id, severity, points, title, explanation) => {
    score += points;
    findings.push({ id, severity, points, title, explanation });
  };

  // 1. Double extension trick (e.g. report.pdf.exe)
  if (parts.length >= 3 && DOC_IMAGE_EXTENSIONS.has(prevExt) && (SCRIPT_EXTENSIONS.has(lastExt) || ARCHIVE_EXTENSIONS.has(lastExt))) {
    addFinding(
      'double_extension', 'high', 44,
      `حيلة امتداد مزدوج خطيرة (${prevExt}${lastExt})`,
      `الملف يظهر في اسمه وكأنه (${prevExt}) لكنه في الحقيقة ملف (${lastExt})! هذه من أشهر حيل التمويه لإخفاء البرمجيات الخبيثة.`
    );
  }

  // 2. Dangerous executable/script extension
  if (SCRIPT_EXTENSIONS.has(lastExt)) {
    addFinding(
      'exec_extension', 'high', 36,
      `نوع الملف قابل للتنفيذ أو التثبيت (${lastExt})`,
      lastExt === '.apk'
        ? 'ملفات APK خارج متجر Google Play قد تحتوي على تطبيقات تجسس أو سرقة رسائل OTP.'
        : `الملفات ذات الامتداد (${lastExt}) يمكنها تشغيل أوامر مباشرة على جهازك؛ لا تفتحها من مصدر غير موثوق.`
    );
  } else if (ARCHIVE_EXTENSIONS.has(lastExt)) {
    addFinding(
      'archive_extension', 'medium', 18,
      `ملف مضغوط (${lastExt}) قد يخفي بداخله ملفات خطيرة`,
      'تأكد من محتويات الملف المضغوط وعدم وجود ملفات تنفيذية (.exe / .apk / .bat) داخله قبل فتحه.'
    );
  }

  // 3. Magic-bytes signature inspection
  const matchedSig = MAGIC_SIGNATURES.find((s) => matchesBytes(headerBytes, s.bytes));
  if (matchedSig) {
    if (matchedSig.risk === 'high' && !matchedSig.extGroup.includes(lastExt)) {
      addFinding(
        'spoofed_magic_bytes', 'high', 52,
        `تمويه خطير! محتوى الملف الحقيقي هو «${matchedSig.name}» رغم أنه يحمل امتداد (${lastExt || 'غير معروف'})`,
        'تم فحص البصمة الرقمية لأول بايتات الملف (Magic Bytes)، وتبيّن أنه برنامج تنفيذي متخفٍّ في صورة ملف عادي. لا تفتحه إطلاقاً!'
      );
    } else if (matchedSig.risk === 'context' && lastExt === '.pdf') {
      addFinding(
        'spoofed_zip_as_pdf', 'high', 35,
        'امتداد الملف (.pdf) لا يطابق بصمته الداخلية (أرشيف ZIP/APK)',
        'ملفات PDF الحقيقية تبدأ بتوقيع %PDF، بينما هذا الملف يحمل توقيع أرشيف مضغوط.'
      );
    } else if (matchedSig.risk === 'safe' && !matchedSig.extGroup.includes(lastExt) && lastExt !== '') {
      addFinding(
        'extension_mismatch', 'low', 10,
        `عدم تطابق بسيط بين الامتداد (${lastExt}) والبصمة (${matchedSig.name})`,
        'قد يكون الملف أُعيدت تسميته بالخطأ؛ تأكد من مصدره قبل الفتح.'
      );
    } else {
      findings.push({
        id: 'magic_match',
        severity: 'safe',
        points: 0,
        title: `تطابق البصمة الداخلية للملف (${matchedSig.name})`,
        explanation: 'توقيع أول بايتات الملف يطابق الامتداد الظاهر في اسمه.'
      });
    }
  }

  // 4. Lure words in filename
  const normName = normalizeArabic(fileName);
  if (/(فوز|جائزه|منحه|نتيجه|تسريب|فضيحه|فاتوره\s*عاجله|تحديث|crack|keygen|patch|hack|bonus|urgent|invoice)/.test(normName)) {
    addFinding(
      'lure_filename', 'medium', 16,
      'اسم الملف يحتوي على كلمات إغراء أو استعجال شائعة في الملفات الخبيثة',
      'المحتالون يسمّون ملفاتهم بأسماء مغرية (مثل: منحة، نتيجة عاجلة، فاتورة، كراك) لدفع المستخدم للنقر بسرعة.'
    );
  }

  // 5. Inspect embedded text/links inside text-based files
  let textReport = null;
  let embeddedUrls = [];
  if (textPreview && textPreview.trim().length > 0) {
    textReport = analyzeText(textPreview);
    embeddedUrls = textReport.embeddedUrls || [];
    if (textReport.level.score >= 60) {
      addFinding(
        'dangerous_file_content', 'high', 30,
        `محتوى الملف النصي يحتوي على مؤشرات احتيال أو روابط خطيرة (${textReport.level.score}/100)`,
        'تم فحص النص الداخلي للملف ورصد عبارات تصيد أو روابط عالية الخطورة داخله.'
      );
    } else if (textReport.level.score >= 30) {
      addFinding(
        'suspicious_file_content', 'medium', 16,
        `محتوى الملف النصي يحتوي على مؤشرات مريبة (${textReport.level.score}/100)`,
        'راجع المؤشرات والروابط المستخرجة من داخل الملف قبل التفاعل معه.'
      );
    }
  }

  if (findings.every((f) => f.severity === 'safe')) {
    findings.push({
      id: 'clean_file',
      severity: 'safe',
      points: 0,
      title: 'لم تُرصد مؤشرات خطورة واضحة في بنية الملف',
      explanation: 'الامتداد والاسم والبصمة الداخلية تبدو طبيعية. مع ذلك، احرص دائماً على تحديث برنامج الحماية وعدم فتح ملفات من مجهولين.'
    });
  }

  if (score >= 30) {
    tips.push('لا تفتح هذا الملف ولا تقم بتثبيته على هاتفك أو حاسوبك.');
    tips.push('يمكنك التحقق من بصمة الملف (SHA-256) على VirusTotal دون الحاجة لرفع الملف نفسه إن كان حساساً.');
    tips.push('امسح الملف فوراً إذا وصلك من مرسل مجهول أو مجموعة غير موثوقة.');
  } else {
    tips.push('لا تفتح الملفات المضغوطة أو المحمية بكلمة مرور من مصادر مجهولة.');
    tips.push('يمكنك الاحتفاظ ببصمة SHA-256 لمراجعة سمعة الملف في أي وقت.');
  }

  return {
    type: 'file',
    target: fileName,
    valid: true,
    level: scoreToLevel(score),
    findings,
    tips,
    embeddedUrls,
    meta: {
      name: fileName,
      sizeBytes: size,
      extension: lastExt || 'بدون امتداد',
      mimeType: type || 'غير محدد',
      detectedSignature: matchedSig ? matchedSig.name : 'غير معروفة / نصية',
      sha256: sha256 || ''
    }
  };
}

/**
 * فحص دفعة روابط دفعة واحدة (Batch Scan)
 */
export function analyzeBatchUrls(rawInput) {
  const lines = String(rawInput || '')
    .split(/[\r\n]+/)
    .map((l) => l.trim())
    .filter(Boolean);
  const unique = [...new Set(lines)].slice(0, 30);
  const results = unique.map((u) => analyzeUrl(u));
  results.sort((a, b) => b.level.score - a.level.score);
  return {
    total: results.length,
    high: results.filter((r) => r.level.key === 'high').length,
    medium: results.filter((r) => r.level.key === 'medium').length,
    low: results.filter((r) => r.level.key === 'low').length,
    items: results
  };
}

/**
 * مقارنة رابط رسمي برابط مشبوه وإبراز الفروقات الجوهرية
 */
export function compareUrls(officialRaw, suspectRaw) {
  const official = analyzeUrl(officialRaw);
  const suspect = analyzeUrl(suspectRaw);
  const diffs = [];

  if (official.valid && suspect.valid && official.meta && suspect.meta) {
    if (official.meta.hostname === suspect.meta.hostname) {
      diffs.push({ same: true, label: 'اسم النطاق', text: `متطابقان تماماً (${official.meta.hostname}).` });
    } else {
      diffs.push({
        same: false,
        label: 'اسم النطاق',
        text: `مختلفان! الرسمي: (${official.meta.hostname}) مقابل المشبوه: (${suspect.meta.hostname}).`
      });
    }
    if (official.meta.protocol !== suspect.meta.protocol) {
      diffs.push({
        same: false,
        label: 'البروتوكول',
        text: `الرسمي يستخدم ${official.meta.protocol} بينما المشبوه يستخدم ${suspect.meta.protocol}!`
      });
    } else {
      diffs.push({ same: true, label: 'البروتوكول', text: `كلاهما يستخدم ${official.meta.protocol}.` });
    }
    if (official.meta.tld !== suspect.meta.tld) {
      diffs.push({
        same: false,
        label: 'الامتداد (TLD)',
        text: `مختلف! الرسمي ينتهي بـ (${official.meta.tld}) والمشبوه ينتهي بـ (${suspect.meta.tld}).`
      });
    }
    if (suspect.level.score > official.level.score + 15) {
      diffs.push({
        same: false,
        label: 'فارق الخطورة',
        text: `الرابط المشبوه أعلى خطورة بفارق ${suspect.level.score - official.level.score} نقطة!`
      });
    }
  }

  return { official, suspect, diffs };
}
