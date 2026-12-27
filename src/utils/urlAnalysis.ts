import type {
  DnsInfo,
  DomainInfo,
  Finding,
  MalwareIndicator,
  MalwareScanResult,
  PillarScore,
  RedirectHop,
  RiskCategoryBreakdown,
  SecurityHeaderCheck,
  SiteMetadata,
  SslInfo,
  VerdictLevel,
} from '../types/scan.ts';

const RISKY_TLDS = new Set([
  'tk', 'ml', 'ga', 'cf', 'gq', 'zip', 'mov', 'top', 'xyz', 'click',
  'loan', 'work', 'buzz', 'gq', 'rest', 'kim', 'country', 'stream',
  'download', 'xin', 'fit', 'cfd', 'sbs', 'quest', 'surf', 'icu',
]);

const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'adf.ly', 'rb.gy', 'shorturl.at', 'cutt.ly', 'tiny.cc', 'lnkd.in',
  'rebrand.ly', 'soo.gd', 's.id', 'short.io', 'clck.ru',
]);

const PHISHING_KEYWORDS = [
  'login', 'signin', 'sign-in', 'log-in', 'verify', 'verification', 'account',
  'update', 'confirm', 'secure', 'security', 'banking', 'wallet', 'password',
  'recover', 'suspend', 'suspended', 'locked', 'unlock', 'claim', 'bonus',
  'free-gift', 'prize', 'airdrop', 'seedphrase', 'billing', 'invoice', 'webscr',
  'kyc', 'support-desk', 'urgent', 'auth', 'otp',
];

const IMPERSONATED_BRANDS = [
  'paypal', 'apple', 'icloud', 'google', 'gmail', 'microsoft', 'office365',
  'amazon', 'netflix', 'facebook', 'instagram', 'whatsapp', 'telegram',
  'binance', 'coinbase', 'metamask', 'stripe', 'chase', 'hsbc', 'rajhi',
  'alrajhi', 'alinma', 'snb', 'stcpay', 'aramex', 'dhl', 'fedex', 'ups',
];

const DANGEROUS_EXTENSIONS = [
  '.exe', '.scr', '.bat', '.cmd', '.msi', '.ps1', '.vbs', '.hta',
  '.pif', '.com', '.jar', '.apk', '.dmg', '.pkg', '.iso', '.lnk',
];

const REDIRECT_PARAM_NAMES = new Set([
  'redirect', 'redirect_uri', 'redirect_url', 'url', 'next', 'goto',
  'return', 'return_to', 'returnurl', 'dest', 'destination', 'target', 'continue',
]);

const TRUSTED_APEX_DOMAINS = new Set([
  'google.com', 'apple.com', 'microsoft.com', 'github.com', 'gitlab.com',
  'wikipedia.org', 'cloudflare.com', 'mozilla.org', 'amazon.com',
  'openai.com', 'youtube.com', 'linkedin.com', 'twitter.com', 'x.com',
  'meta.com', 'facebook.com', 'instagram.com', 'netflix.com', 'paypal.com',
  'stripe.com', 'npmjs.com', 'nodejs.org', 'python.org', 'example.com',
  'w3.org', 'bbc.com', 'reuters.com', 'gov.sa', 'absher.sa',
]);

export interface NormalizedUrlResult {
  ok: true;
  url: URL;
  normalizedUrl: string;
  inputUrl: string;
}

export interface NormalizedUrlError {
  ok: false;
  error: string;
  code: 'empty' | 'dangerous_scheme' | 'invalid_scheme' | 'invalid_format' | 'too_long';
  dangerousScheme?: string;
}

export function normalizeInputUrl(raw: string): NormalizedUrlResult | NormalizedUrlError {
  const trimmed = raw.trim();
  if (!trimmed) {
    return {
      ok: false,
      code: 'empty',
      error: 'يرجى إدخال رابط الموقع أو اسم النطاق لبدء الفحص.',
    };
  }

  if (trimmed.length > 2048) {
    return {
      ok: false,
      code: 'too_long',
      error: 'الرابط طويل جداً ويتجاوز الحد المسموح للفحص الآمن (2048 حرفاً).',
    };
  }

  // Check for dangerous non-web schemes explicitly
  const schemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  if (schemeMatch) {
    const scheme = schemeMatch[1].toLowerCase();
    if (['javascript', 'data', 'vbscript', 'file', 'blob', 'jar'].includes(scheme)) {
      return {
        ok: false,
        code: 'dangerous_scheme',
        dangerousScheme: scheme,
        error: `تم رفض الرابط لأنه يستخدم مخططاً خطيراً غير مخصص للمواقع (${scheme}:). لا تقم بفتح هذا النوع من الروابط.`,
      };
    }
    if (scheme !== 'http' && scheme !== 'https') {
      return {
        ok: false,
        code: 'invalid_scheme',
        error: `البروتوكول "${scheme}:" غير مدعوم. يدعم مِرصاد روابط http و https فقط.`,
      };
    }
  }

  // Reject bare strings with spaces
  if (/\s/.test(trimmed)) {
    return {
      ok: false,
      code: 'invalid_format',
      error: 'الرابط يحتوي على مسافات غير صالحة. يرجى التحقق من كتابة العنوان بشكل صحيح.',
    };
  }

  const candidate = schemeMatch ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return {
      ok: false,
      code: 'invalid_format',
      error: 'تعذّر تحليل الرابط. تأكد من إدخال عنوان مثل example.com أو https://example.com.',
    };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      ok: false,
      code: 'invalid_scheme',
      error: 'يُسمح فقط بفحص الروابط التي تبدأ بـ http:// أو https://.',
    };
  }

  const host = parsed.hostname;
  if (!host || (!host.includes('.') && !isIpv4(host) && !isIpv6(host) && host !== 'localhost')) {
    return {
      ok: false,
      code: 'invalid_format',
      error: 'اسم النطاق غير مكتمل. مثال صحيح: https://example.com',
    };
  }

  return {
    ok: true,
    url: parsed,
    normalizedUrl: parsed.href,
    inputUrl: trimmed,
  };
}

export function sanitizeExternalUrl(raw: string | null | undefined): string | null {
  if (!raw || typeof raw !== 'string') return null;
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.href;
    }
    return null;
  } catch {
    return null;
  }
}

export function isIpv4(hostname: string): boolean {
  const parts = hostname.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    const n = Number(part);
    return n >= 0 && n <= 255;
  });
}

export function isIpv6(hostname: string): boolean {
  const clean = hostname.replace(/^\[|\]$/g, '');
  return clean.includes(':') && /^[0-9a-fA-F:.]+$/.test(clean);
}

export function isObfuscatedIp(hostname: string): boolean {
  // Pure decimal integer IP e.g. 2130706433
  if (/^\d+$/.test(hostname)) return true;
  // Hex IP e.g. 0x7f000001 or 0x7f.0x0.0x0.0x1
  if (/^0x[0-9a-f]+$/i.test(hostname)) return true;
  const parts = hostname.split('.');
  if (parts.length >= 2 && parts.length <= 4) {
    const allNumericLike = parts.every((p) => /^(0x[0-9a-f]+|\d+)$/i.test(p));
    if (allNumericLike && !isIpv4(hostname)) return true;
    // Leading zeros (octal IP obfuscation like 0177.0.0.1)
    if (parts.length === 4 && parts.every((p) => /^\d+$/.test(p)) && parts.some((p) => p.length > 1 && p.startsWith('0'))) {
      return true;
    }
  }
  return false;
}

export function isPrivateOrBlockedIp(ipRaw: string): boolean {
  const ip = ipRaw.trim().replace(/^\[|\]$/g, '').toLowerCase();

  // IPv4-mapped IPv6 e.g. ::ffff:127.0.0.1
  if (ip.startsWith('::ffff:')) {
    const mapped = ip.slice(7);
    if (isIpv4(mapped)) {
      return isPrivateOrBlockedIp(mapped);
    }
    const hexMatch = mapped.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (hexMatch) {
      const high = parseInt(hexMatch[1], 16);
      const low = parseInt(hexMatch[2], 16);
      const reconstructed = `${(high >> 8) & 0xff}.${high & 0xff}.${(low >> 8) & 0xff}.${low & 0xff}`;
      return isPrivateOrBlockedIp(reconstructed);
    }
  }

  if (isIpv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
    if (a === 127) return true; // Loopback 127.0.0.0/8
    if (a === 169 && b === 254) return true; // Link-local & cloud metadata 169.254.0.0/16
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 192 && b === 0 && Number(ip.split('.')[2]) === 0) return true; // IETF protocol
    if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking
    if (a >= 224) return true; // Multicast & reserved
    return false;
  }

  if (isIpv6(ip)) {
    if (ip === '::' || ip === '::1') return true;
    if (ip.startsWith('fe8') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb')) return true; // fe80::/10
    if (ip.startsWith('fc') || ip.startsWith('fd')) return true; // Unique local fc00::/7
    if (ip.startsWith('ff')) return true; // Multicast
    return false;
  }

  return false;
}

export function isBlockedHostname(hostnameRaw: string): boolean {
  const hostname = hostnameRaw.trim().replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
  if (!hostname) return true;
  if (
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.home.arpa') ||
    hostname === 'metadata.google.internal' ||
    hostname === 'metadata'
  ) {
    return true;
  }
  if (isObfuscatedIp(hostname)) return true;
  if (isIpv4(hostname) || isIpv6(hostname)) {
    return isPrivateOrBlockedIp(hostname);
  }
  return false;
}

export function getApexDomain(hostnameRaw: string): string {
  const host = hostnameRaw.toLowerCase().replace(/^www\./, '');
  const parts = host.split('.').filter(Boolean);
  if (parts.length <= 2) return host;
  // Handle common two-part public suffixes
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  const multiPartSuffixes = new Set([
    'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'com.sa', 'net.sa', 'org.sa',
    'gov.sa', 'com.eg', 'com.ae', 'com.tr', 'com.au', 'co.jp', 'com.br',
  ]);
  if (multiPartSuffixes.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

export function analyzeUrlHeuristics(url: URL): { findings: Finding[]; blockedTarget: boolean } {
  const findings: Finding[] = [];
  const hostname = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const fullHref = url.href.toLowerCase();
  const apex = getApexDomain(hostname);
  const tld = hostname.includes('.') ? hostname.split('.').pop() || '' : '';
  let blockedTarget = false;

  // 1. Protocol check
  if (url.protocol === 'https:') {
    findings.push({
      id: 'proto-https',
      category: 'protocol',
      severity: 'pass',
      title: 'اتصال مشفّر ببروتوكول HTTPS',
      description: 'يستخدم الرابط بروتوكول HTTPS الذي يشفر البيانات بين متصفحك والخادم.',
      scoreImpact: 0,
    });
  } else {
    findings.push({
      id: 'proto-http',
      category: 'protocol',
      severity: 'warning',
      title: 'اتصال غير مشفّر (HTTP)',
      description: 'لا يستخدم الرابط التشفير، مما يعرض البيانات المرسلة أو كلمات المرور لاحتمال الاعتراض.',
      scoreImpact: -22,
    });
  }

  // 2. Private / loopback / metadata address check
  if (isBlockedHostname(hostname)) {
    blockedTarget = true;
    findings.push({
      id: 'struct-private-host',
      category: 'structure',
      severity: 'danger',
      title: 'عنوان شبكة داخلية أو محلي محظور',
      description: 'يشير الرابط إلى عنوان داخلي أو محلي أو عنوان مشفّر رقمياً. تم إيقاف الاتصال المباشر لحماية الخادم والمستخدم.',
      scoreImpact: -40,
    });
  } else if (isIpv4(hostname) || isIpv6(hostname)) {
    findings.push({
      id: 'struct-raw-ip',
      category: 'structure',
      severity: 'danger',
      title: 'استخدام عنوان IP مباشر بدلاً من اسم نطاق',
      description: 'تتجنب المواقع الموثوقة غالباً استخدام عنوان IP مباشر، بينما تكثر هذه الطريقة في صفحات التصيد والخوادم المؤقتة.',
      scoreImpact: -28,
    });
  }

  // 3. @ symbol phishing trick
  if (url.username || url.password || fullHref.includes('@')) {
    const hasAtInAuthority = Boolean(url.username || url.password);
    findings.push({
      id: 'struct-at-trick',
      category: 'structure',
      severity: hasAtInAuthority ? 'danger' : 'warning',
      title: 'وجود الرمز @ داخل الرابط',
      description: hasAtInAuthority
        ? 'قد يُستخدم الرمز @ لتمويه النطاق الحقيقي وإيهام الزائر بأنه يزور موقعاً موثوقاً بينما يُوجَّه لموقع آخر.'
        : 'يحتوي مسار الرابط أو معامِلاته على الرمز @، يُنصح بالتأكد من هوية النطاق الرئيسي قبل المتابعة.',
      scoreImpact: hasAtInAuthority ? -32 : -8,
    });
  }

  // 4. Punycode / IDN Homograph
  if (hostname.includes('xn--')) {
    findings.push({
      id: 'struct-punycode',
      category: 'structure',
      severity: 'warning',
      title: 'نطاق مُرمّز بأحرف دولية (Punycode)',
      description: 'قد تستخدم هجمات انتحال الهوية أحرفاً متشابهة بصرياً لتقليد أسماء مواقع مشهورة. دقق في كل حرف من النطاق.',
      scoreImpact: -22,
    });
  }

  // 5. Risky TLD
  if (tld && RISKY_TLDS.has(tld) && !isIpv4(hostname)) {
    findings.push({
      id: 'struct-risky-tld',
      category: 'structure',
      severity: 'warning',
      title: `امتداد نطاق عالي المخاطر (.${tld})`,
      description: `يُسجّل الامتداد .${tld} بكثرة في حملات التصيد والروابط المؤقتة، لذا يُنصح بالحذر عند إدخال أي معلومات شخصية.`,
      scoreImpact: -18,
    });
  }

  // 6. URL Shortener
  if (URL_SHORTENERS.has(apex)) {
    findings.push({
      id: 'struct-shortener',
      category: 'structure',
      severity: 'info',
      title: 'رابط مختصر يُخفي الوجهة النهائية',
      description: 'يُستخدم اختصار الروابط غالباً للتواصل الاجتماعي، لكنه يخفي عنوان الموقع الحقيقي حتى يتم تتبع التوجيه.',
      scoreImpact: -8,
    });
  }

  // 7. Excessive subdomains
  const hostLabels = hostname.split('.').filter(Boolean);
  if (!isIpv4(hostname) && !isIpv6(hostname) && hostLabels.length >= 4) {
    findings.push({
      id: 'struct-subdomains',
      category: 'structure',
      severity: hostLabels.length >= 5 ? 'danger' : 'warning',
      title: 'عدد مفرط من النطاقات الفرعية',
      description: `يحتوي النطاق على ${hostLabels.length} مستويات متداخلة، وهو أسلوب شائع لإخفاء النطاق الأصلي في نهاية العنوان.`,
      scoreImpact: hostLabels.length >= 5 ? -20 : -10,
    });
  }

  // 8. Brand impersonation in subdomain or lookalike domain
  if (!TRUSTED_APEX_DOMAINS.has(apex) && !isIpv4(hostname)) {
    const subAndPath = `${hostname.replace(`.${apex}`, '')} ${apex.split('.')[0]}`.toLowerCase();
    const matchedBrand = IMPERSONATED_BRANDS.find((brand) => {
      if (apex.split('.')[0] === brand) return false;
      return subAndPath.includes(brand);
    });
    if (matchedBrand) {
      findings.push({
        id: 'struct-brand-impersonation',
        category: 'structure',
        severity: 'danger',
        title: `اشتباه بانتحال اسم علامة تجارية (${matchedBrand})`,
        description: `يظهر اسم "${matchedBrand}" داخل نطاق غير رسمي (${apex}). تحقق بعناية لأن هذا مؤشر قوي على محاولة تصيد.`,
        scoreImpact: -30,
      });
    }
  }

  // 9. Phishing keywords check
  const hostnameWithoutTld = hostname.slice(0, hostname.lastIndexOf('.') > 0 ? hostname.lastIndexOf('.') : hostname.length);
  const pathAndQuery = `${url.pathname}${url.search}`.toLowerCase();
  const hostKeywords = PHISHING_KEYWORDS.filter((kw) => hostnameWithoutTld.includes(kw));
  const pathKeywords = PHISHING_KEYWORDS.filter((kw) => pathAndQuery.includes(kw));
  const uniqueHits = Array.from(new Set([...hostKeywords, ...pathKeywords]));

  if (!TRUSTED_APEX_DOMAINS.has(apex) && (hostKeywords.length >= 2 || uniqueHits.length >= 3)) {
    findings.push({
      id: 'struct-phishing-keywords',
      category: 'structure',
      severity: hostKeywords.length >= 2 ? 'danger' : 'warning',
      title: 'كلمات مرتبطة بالتصيد أو طلب الحسابات',
      description: `تم رصد كلمات حساسة في الرابط (${uniqueHits.slice(0, 4).join('، ')}) قد تُستغل لإقناع الزائر بتسجيل الدخول أو تحديث بياناته.`,
      scoreImpact: hostKeywords.length >= 2 ? -24 : -12,
    });
  } else if (!TRUSTED_APEX_DOMAINS.has(apex) && hostKeywords.length === 1 && !blockedTarget) {
    findings.push({
      id: 'struct-sensitive-keyword',
      category: 'structure',
      severity: 'info',
      title: 'وجود كلمة حساسة في اسم النطاق',
      description: `يحتوي النطاق على كلمة "${hostKeywords[0]}". تأكد من أنك تتعامل مع الجهة الرسمية قبل إدخال أي بيانات.`,
      scoreImpact: -5,
    });
  }

  // 10. Non-standard port
  if (url.port && url.port !== '80' && url.port !== '443') {
    findings.push({
      id: 'struct-port',
      category: 'structure',
      severity: 'warning',
      title: `منفذ شبكة غير قياسي (:${url.port})`,
      description: 'تعمل المواقع العامة عادةً عبر المنفذين 80 أو 443. استخدام منافذ أخرى قد يشير إلى خادم اختبار أو خدمة مشبوهة.',
      scoreImpact: -14,
    });
  }

  // 11. Excessively long URL or heavy encoding
  if (url.href.length > 140) {
    findings.push({
      id: 'struct-long-url',
      category: 'structure',
      severity: 'warning',
      title: 'رابط طويل جداً بشكل لافت',
      description: `يبلغ طول الرابط ${url.href.length} حرفاً. قد تُستخدم الروابط الطويلة لإخفاء معامِلات تتبّع أو توجيه خفية.`,
      scoreImpact: -8,
    });
  }

  const encodedCount = (url.href.match(/%[0-9a-f]{2}/gi) || []).length;
  if (encodedCount >= 8) {
    findings.push({
      id: 'struct-encoding',
      category: 'structure',
      severity: 'warning',
      title: 'نسبة عالية من الترميز لإخفاء النص',
      description: `يحتوي الرابط على ${encodedCount} مقاطع مُرمّزة (%)، ما قد يخفي مساراً أو معامِلات ضارة.`,
      scoreImpact: -10,
    });
  }

  // 12. Open redirect query parameters
  let foundRedirectParam = false;
  url.searchParams.forEach((value, key) => {
    const k = key.toLowerCase();
    const v = value.toLowerCase();
    if (REDIRECT_PARAM_NAMES.has(k) && (v.startsWith('http://') || v.startsWith('https://') || v.startsWith('//'))) {
      foundRedirectParam = true;
    }
  });
  if (foundRedirectParam) {
    findings.push({
      id: 'struct-open-redirect',
      category: 'structure',
      severity: 'warning',
      title: 'معامِل توجيه خارجي داخل الرابط',
      description: 'يتضمن الرابط معامِلاً يعيد توجيه المتصفح إلى عنوان خارجي آخر، وهو أسلوب يُستغل أحياناً لإخفاء الوجهة الفعلية.',
      scoreImpact: -16,
    });
  }

  // 13. Dangerous file download extension
  const lowerPath = url.pathname.toLowerCase();
  const riskyExt = DANGEROUS_EXTENSIONS.find((ext) => lowerPath.endsWith(ext));
  if (riskyExt) {
    findings.push({
      id: 'struct-exec-download',
      category: 'structure',
      severity: 'danger',
      title: `رابط تحميل ملف قابل للتنفيذ (${riskyExt})`,
      description: 'يشير الرابط مباشرة إلى ملف تنفيذي أو حزمة تثبيت قد تحتوي على برمجيات ضارة. لا تقم بتحميله إلا من مصدر رسمي موثوق.',
      scoreImpact: -30,
    });
  }

  // 14. Too many hyphens in hostname
  const hyphenCount = (apex.match(/-/g) || []).length;
  if (hyphenCount >= 3) {
    findings.push({
      id: 'struct-hyphens',
      category: 'structure',
      severity: 'warning',
      title: 'كثرة الشرطات في اسم النطاق',
      description: 'تكثر الشرطات المتعددة في النطاقات المصطنعة التي تحاول تقليد مواقع رسمية.',
      scoreImpact: -10,
    });
  }

  // 15. Known reputable domain (informational only; doesn't erase dangerous path findings)
  if (TRUSTED_APEX_DOMAINS.has(apex) && !hasDangerousOnlyOnTrusted(findings)) {
    findings.push({
      id: 'rep-trusted-domain',
      category: 'domain',
      severity: 'pass',
      title: 'نطاق عالمي معروف وموثوق',
      description: `ينتمي الرابط إلى النطاق الرسمي (${apex}) المعروف بسجله التشغيلي المستقر.`,
      scoreImpact: 0,
    });
  }

  return { findings, blockedTarget };
}

function hasDangerousOnlyOnTrusted(findings: Finding[]): boolean {
  return findings.some((f) => f.severity === 'danger');
}

export function auditSecurityHeaders(rawHeaders: Record<string, string | undefined>): SecurityHeaderCheck[] {
  const get = (name: string): string | null => {
    const val = rawHeaders[name.toLowerCase()];
    return typeof val === 'string' && val.trim() ? val.trim() : null;
  };

  const hsts = get('strict-transport-security');
  const csp = get('content-security-policy');
  const xfo = get('x-frame-options');
  const xcto = get('x-content-type-options');
  const referrer = get('referrer-policy');
  const permissions = get('permissions-policy');
  const coop = get('cross-origin-opener-policy');

  return [
    {
      name: 'strict-transport-security',
      label: 'إلزام الاتصال المشفّر (HSTS)',
      present: Boolean(hsts),
      value: hsts,
      status: hsts ? 'pass' : 'missing',
      recommendation: 'يفرض استخدام HTTPS تلقائياً ويمنع هجمات خفض التشفير.',
    },
    {
      name: 'content-security-policy',
      label: 'سياسة أمان المحتوى (CSP)',
      present: Boolean(csp),
      value: csp,
      status: csp ? 'pass' : 'missing',
      recommendation: 'تحدّ من تنفيذ النصوص البرمجية غير الموثوقة وهجمات XSS.',
    },
    {
      name: 'x-frame-options',
      label: 'الحماية من التضمين المخادع (X-Frame-Options)',
      present: Boolean(xfo),
      value: xfo,
      status: xfo ? 'pass' : 'warning',
      recommendation: 'تمنع عرض الموقع داخل إطارات مخفية لسرقة النقرات.',
    },
    {
      name: 'x-content-type-options',
      label: 'منع تخمين نوع الملفات (X-Content-Type-Options)',
      present: Boolean(xcto),
      value: xcto,
      status: xcto?.toLowerCase().includes('nosniff') ? 'pass' : xcto ? 'warning' : 'missing',
      recommendation: 'تحمي المتصفح من تشغيل ملفات متنكرة بنوع محتوى خاطئ.',
    },
    {
      name: 'referrer-policy',
      label: 'سياسة المُحيل (Referrer-Policy)',
      present: Boolean(referrer),
      value: referrer,
      status: referrer ? 'pass' : 'warning',
      recommendation: 'تتحكم في حجم البيانات المرسلة عند الانتقال لمواقع خارجية.',
    },
    {
      name: 'permissions-policy',
      label: 'سياسة صلاحيات المتصفح (Permissions-Policy)',
      present: Boolean(permissions),
      value: permissions,
      status: permissions ? 'pass' : 'warning',
      recommendation: 'تقيد الوصول إلى الكاميرا والميكروفون والموقع الجغرافي.',
    },
    {
      name: 'cross-origin-opener-policy',
      label: 'عزل النوافذ المتقاطعة (COOP)',
      present: Boolean(coop),
      value: coop,
      status: coop ? 'pass' : 'warning',
      recommendation: 'تزيد العزل الأمني ضد هجمات التداخل بين النوافذ.',
    },
  ];
}

function decodeHtmlEntities(text: string): string {
  return text
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/&#x27;/gi, "'")
    .replace(/&nbsp;/gi, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function extractAttr(tag: string, attrName: string): string | null {
  const re = new RegExp(`${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i');
  const m = tag.match(re);
  if (!m) return null;
  return decodeHtmlEntities(m[1] ?? m[2] ?? m[3] ?? '');
}

function resolveRelativeUrl(candidate: string | null, baseUrl: string): string | null {
  if (!candidate) return null;
  try {
    const resolved = new URL(candidate, baseUrl);
    if (resolved.protocol === 'http:' || resolved.protocol === 'https:') {
      return resolved.href;
    }
    return null;
  } catch {
    return null;
  }
}

export interface ExtractedHtmlMetadata {
  title: string | null;
  description: string | null;
  siteName: string | null;
  faviconUrl: string | null;
  ogImageUrl: string | null;
  canonicalUrl: string | null;
  language: string | null;
  hasPasswordForm: boolean;
  hasExternalMetaRefresh: boolean;
  externalMetaRefreshTarget: string | null;
}

export function extractMetaFromHtml(html: string, baseUrl: string): ExtractedHtmlMetadata {
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  let title = titleMatch ? decodeHtmlEntities(titleMatch[1].replace(/<[^>]+>/g, '')) : null;
  if (title && title.length > 200) title = `${title.slice(0, 197)}...`;

  const htmlTagMatch = html.match(/<html\b[^>]*>/i);
  const language = htmlTagMatch ? extractAttr(htmlTagMatch[0], 'lang') : null;

  let description: string | null = null;
  let siteName: string | null = null;
  let ogImageUrl: string | null = null;
  let hasExternalMetaRefresh = false;
  let externalMetaRefreshTarget: string | null = null;

  const metaTags = html.match(/<meta\b[^>]*>/gi) || [];
  let baseHost = '';
  try {
    baseHost = new URL(baseUrl).hostname.toLowerCase();
  } catch {
    baseHost = '';
  }

  for (const tag of metaTags) {
    const name = (extractAttr(tag, 'name') || '').toLowerCase();
    const property = (extractAttr(tag, 'property') || '').toLowerCase();
    const httpEquiv = (extractAttr(tag, 'http-equiv') || '').toLowerCase();
    const content = extractAttr(tag, 'content');

    if (!content) continue;
    if (!title && (property === 'og:title' || name === 'twitter:title')) {
      title = content.slice(0, 200);
    }
    if (!description && (name === 'description' || property === 'og:description' || name === 'twitter:description')) {
      description = content.slice(0, 320);
    }
    if (!siteName && property === 'og:site_name') {
      siteName = content.slice(0, 120);
    }
    if (!ogImageUrl && (property === 'og:image' || name === 'twitter:image')) {
      ogImageUrl = resolveRelativeUrl(content, baseUrl);
    }
    if (httpEquiv === 'refresh') {
      const targetMatch = content.match(/url\s*=\s*['"]?([^'">\s]+)['"]?/i);
      if (targetMatch) {
        const target = resolveRelativeUrl(targetMatch[1], baseUrl);
        if (target) {
          try {
            const targetHost = new URL(target).hostname.toLowerCase();
            if (baseHost && targetHost !== baseHost) {
              hasExternalMetaRefresh = true;
              externalMetaRefreshTarget = target;
            }
          } catch {
            // ignore
          }
        }
      }
    }
  }

  let faviconUrl: string | null = null;
  let canonicalUrl: string | null = null;
  const linkTags = html.match(/<link\b[^>]*>/gi) || [];
  for (const tag of linkTags) {
    const rel = (extractAttr(tag, 'rel') || '').toLowerCase();
    const href = extractAttr(tag, 'href');
    if (!href) continue;
    if (!faviconUrl && (rel.includes('icon') || rel === 'apple-touch-icon')) {
      faviconUrl = resolveRelativeUrl(href, baseUrl);
    }
    if (!canonicalUrl && rel === 'canonical') {
      canonicalUrl = resolveRelativeUrl(href, baseUrl);
    }
  }

  const hasPasswordForm = /<input\b[^>]*type\s*=\s*["']?password["']?[^>]*>/i.test(html);

  return {
    title,
    description,
    siteName,
    faviconUrl,
    ogImageUrl,
    canonicalUrl,
    language,
    hasPasswordForm,
    hasExternalMetaRefresh,
    externalMetaRefreshTarget,
  };
}

export interface MalwareEvaluationInput {
  url: URL;
  html: string;
  headers: Record<string, string | undefined>;
  redirects: RedirectHop[];
  metadata: SiteMetadata;
  blockedForSafety: boolean;
  reachable: boolean;
}

const DOUBLE_EXT_PATTERN = /\.(pdf|doc|docx|xls|xlsx|jpg|jpeg|png|mp3|mp4|txt|zip)\.(exe|scr|bat|cmd|msi|ps1|vbs|hta|js|apk)$/i;
const OBFUSCATED_SCRIPT_PATTERNS = [
  /eval\s*\(\s*(atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\(/i,
  /document\.write\s*\(\s*unescape\s*\(/i,
  /new\s+Function\s*\(\s*atob\s*\(/i,
];
const CRYPTOMINER_PATTERNS = [/coinhive\.min\.js|cryptonight|coin-hive|minero\.cc|webminepool|jsecoin/i];

export function evaluateMalwareIndicators(input: MalwareEvaluationInput): MalwareScanResult {
  const indicators: MalwareIndicator[] = [];
  let riskPoints = 0;
  let threatsDetected = 0;
  const lowerPath = input.url.pathname.toLowerCase();
  const contentType = (input.headers['content-type'] || '').toLowerCase();
  const contentDisp = (input.headers['content-disposition'] || '').toLowerCase();

  // 1. Executable download extension
  const execExt = DANGEROUS_EXTENSIONS.find((ext) => lowerPath.endsWith(ext));
  if (execExt) {
    riskPoints += 52;
    threatsDetected += 1;
    indicators.push({
      id: 'mw-exec-ext',
      label: 'ملف تنفيذي أو حزمة تثبيت',
      severity: 'danger',
      detail: `ينتهي المسار بالامتداد (${execExt}) القادر على تشغيل تعليمات برمجية على الجهاز عند فتحه.`,
    });
  } else {
    indicators.push({
      id: 'mw-exec-ext',
      label: 'ملف تنفيذي أو حزمة تثبيت',
      severity: 'pass',
      detail: 'لا يشير مسار الرابط مباشرةً إلى ملف تنفيذي أو برنامج تثبيت عالي الخطورة.',
    });
  }

  // 2. Double extension disguise (e.g. invoice.pdf.exe)
  if (DOUBLE_EXT_PATTERN.test(lowerPath) || DOUBLE_EXT_PATTERN.test(contentDisp)) {
    riskPoints += 45;
    threatsDetected += 1;
    indicators.push({
      id: 'mw-double-ext',
      label: 'تمويه امتداد مزدوج',
      severity: 'danger',
      detail: 'تم اكتشاف امتداد مزدوج يُستخدم عادة لإخفاء ملفات برمجية خبيثة تحت مظهر مستند أو صورة.',
    });
  } else {
    indicators.push({
      id: 'mw-double-ext',
      label: 'تمويه امتداد مزدوج',
      severity: 'pass',
      detail: 'لم تُرصد حيل تمويه بامتداد مزدوج في الرابط أو ترويسة التحميل.',
    });
  }

  // 3. Forced binary download header
  const isRiskyBinary =
    contentType.includes('application/x-msdownload') ||
    contentType.includes('application/vnd.android.package-archive') ||
    contentType.includes('application/x-executable') ||
    contentType.includes('application/x-dosexec');
  if (isRiskyBinary) {
    riskPoints += 48;
    threatsDetected += 1;
    indicators.push({
      id: 'mw-binary-stream',
      label: 'نوع محتوى تنفيذي من الخادم',
      severity: 'danger',
      detail: `يرسل الخادم محتوى من النوع (${contentType.split(';')[0]}) المرتبط بملفات التشغيل.`,
    });
  } else {
    indicators.push({
      id: 'mw-binary-stream',
      label: 'نوع محتوى تنفيذي من الخادم',
      severity: 'pass',
      detail: input.reachable ? 'نوع المحتوى المُرسل طبيعي ولا يفرض تحميل ملف تنفيذي.' : 'لم يُحمَّل محتوى ثنائي أثناء الفحص.',
    });
  }

  // 4. Hidden malicious iframes in HTML
  const hasHiddenIframe =
    input.html.length > 0 &&
    /<iframe\b[^>]*(display\s*:\s*none|visibility\s*:\s*hidden|width\s*=\s*["']?0|height\s*=\s*["']?0)/i.test(input.html);
  if (hasHiddenIframe) {
    riskPoints += 28;
    threatsDetected += 1;
    indicators.push({
      id: 'mw-hidden-iframe',
      label: 'إطارات مخفية داخل الصفحة',
      severity: 'warning',
      detail: 'تم العثور على إطار iframe مخفي قد يُستخدم لحقن محتوى غير مرئي أو تتبع متطفل.',
    });
  } else {
    indicators.push({
      id: 'mw-hidden-iframe',
      label: 'إطارات مخفية داخل الصفحة',
      severity: 'pass',
      detail: input.html ? 'الصفحة خالية من إطارات العرض المخفية المشبوهة.' : 'لا توجد بيانات HTML محمّلة للفحص.',
    });
  }

  // 5. Obfuscated JavaScript patterns
  const hasObfuscatedJs = input.html.length > 0 && OBFUSCATED_SCRIPT_PATTERNS.some((re) => re.test(input.html));
  if (hasObfuscatedJs) {
    riskPoints += 30;
    threatsDetected += 1;
    indicators.push({
      id: 'mw-obfuscated-js',
      label: 'شيفرات JavaScript مموهة',
      severity: 'warning',
      detail: 'تم رصد أنماط فك تشفير وتنفيذ ديناميكي للشيفرات البرمجية داخل الصفحة.',
    });
  } else {
    indicators.push({
      id: 'mw-obfuscated-js',
      label: 'شيفرات JavaScript مموهة',
      severity: 'pass',
      detail: input.html ? 'لم تظهر أنماط تمويه ديناميكي عالية الخطورة في النصوص البرمجية.' : 'لم يتم تحليل نص برمجي لعدم توفر الصفحة.',
    });
  }

  // 6. Browser cryptominer signatures
  const hasMiner = input.html.length > 0 && CRYPTOMINER_PATTERNS.some((re) => re.test(input.html));
  if (hasMiner) {
    riskPoints += 35;
    threatsDetected += 1;
    indicators.push({
      id: 'mw-cryptominer',
      label: 'نصوص تعدين عملات مخفية',
      severity: 'danger',
      detail: 'عُثر على إشارة لمكتبات تعدين قد تستنزف معالج جهازك دون إذنك.',
    });
  } else {
    indicators.push({
      id: 'mw-cryptominer',
      label: 'نصوص تعدين عملات مخفية',
      severity: 'pass',
      detail: input.html ? 'لا توجد توقيعات معروفة لمكتبات التعدين الخفي في الصفحة.' : 'لم تُرصد توقيعات تعدين.',
    });
  }

  // 7. Suspicious external form submission / meta refresh / blocked host
  const externalRefreshOrBlock = input.metadata.hasExternalMetaRefresh || input.blockedForSafety;
  if (externalRefreshOrBlock) {
    riskPoints += input.blockedForSafety ? 36 : 18;
    threatsDetected += 1;
    indicators.push({
      id: 'mw-redirect-trap',
      label: 'فخ إعادة توجيه أو مضيف محظور',
      severity: input.blockedForSafety ? 'danger' : 'warning',
      detail: input.blockedForSafety
        ? 'تم إيقاف جلب محتوى الرابط لأنه يشير إلى شبكة داخلية أو عنوان محظور أمنياً.'
        : 'تحوّل الصفحة الزائر تلقائياً إلى نطاق خارجي دون تفاعل المستخدم.',
    });
  } else {
    indicators.push({
      id: 'mw-redirect-trap',
      label: 'فخ إعادة توجيه أو مضيف محظور',
      severity: 'pass',
      detail: 'لا توجد تحويلات تلقائية خفية إلى نطاقات خارجية غير متوقعة.',
    });
  }

  // Add slight baseline suspicion for excessive redirect hops
  if (input.redirects.length >= 4) {
    riskPoints += 12;
  }

  const riskPercent = Math.max(0, Math.min(100, Math.round(riskPoints)));
  let status: MalwareScanResult['status'] = 'clean';
  let statusLabel = 'سليم — لم تُرصد برمجيات خبيثة';
  let summary = 'اجتاز الرابط جميع فحوصات الأنماط الخبيثة والملفات التنفيذية والشيفرات المموهة دون مؤشرات تهديد.';

  if (riskPercent >= 45 || indicators.some((i) => i.severity === 'danger')) {
    status = 'malicious';
    statusLabel = 'خطر — مؤشرات برمجية خبيثة';
    summary = 'كشف الفحص عن مؤشرات خطيرة مرتبطة بملفات تنفيذية أو أنماط تمويه ضارة. لا تقم بالتحميل أو الفتح.';
  } else if (riskPercent >= 15) {
    status = 'suspicious';
    statusLabel = 'اشتباه — يُنصح بالحذر';
    summary = 'ظهرت بعض الأنماط التقنية التي تتطلب التحقق قبل التفاعل مع محتوى الصفحة أو ملفاتها.';
  }

  return {
    status,
    statusLabel,
    riskPercent,
    summary,
    checksPerformed: indicators.length,
    threatsDetected,
    indicators,
  };
}

export interface ScoreComputationInput {
  url: URL;
  heuristicFindings: Finding[];
  blockedForSafety: boolean;
  reachable: boolean;
  ssl: SslInfo;
  dns: DnsInfo;
  domain: DomainInfo;
  headers: SecurityHeaderCheck[];
  redirects: RedirectHop[];
  metadata: SiteMetadata;
  malware?: MalwareScanResult;
}

export interface ComputedAssessment {
  score: number;
  verdict: VerdictLevel;
  verdictLabel: string;
  verdictSummary: string;
  grade: string;
  findings: Finding[];
  pillars: PillarScore[];
  riskBreakdown: RiskCategoryBreakdown[];
}

export function computeFinalScoreAndVerdict(input: ScoreComputationInput): ComputedAssessment {
  const findings: Finding[] = [...input.heuristicFindings];
  let score = 100;

  for (const f of input.heuristicFindings) {
    score += f.scoreImpact;
  }

  // Malware evaluation integration
  const malwareRes =
    input.malware ||
    evaluateMalwareIndicators({
      url: input.url,
      html: '',
      headers: {},
      redirects: input.redirects,
      metadata: input.metadata,
      blockedForSafety: input.blockedForSafety,
      reachable: input.reachable,
    });

  if (malwareRes.status === 'malicious') {
    const alreadyExecFlagged = findings.some((f) => f.id === 'struct-exec-download' || f.id === 'struct-private-host');
    if (!alreadyExecFlagged) {
      score -= 32;
    } else {
      score -= 10;
    }
    findings.push({
      id: 'malware-detected',
      category: 'content',
      severity: 'danger',
      title: 'رصد مؤشرات برمجية أو تحميلات عالية الخطورة',
      description: malwareRes.summary,
      scoreImpact: alreadyExecFlagged ? -10 : -32,
    });
  } else if (malwareRes.status === 'suspicious') {
    score -= 14;
    findings.push({
      id: 'malware-suspicious',
      category: 'content',
      severity: 'warning',
      title: 'اشتباه في أنماط الصفحة أو التوجيه',
      description: malwareRes.summary,
      scoreImpact: -14,
    });
  } else {
    findings.push({
      id: 'malware-clean',
      category: 'content',
      severity: 'pass',
      title: 'خالٍ من مؤشرات البرمجيات الخبيثة المرصودة',
      description: `تم فحص ${malwareRes.checksPerformed} مؤشرات سلوكية وبنيوية دون اكتشاف تهديدات.`,
      scoreImpact: 0,
    });
  }

  // SSL checks
  let sslPillar = 20;
  let encryptionRisk = 0;
  if (input.url.protocol === 'https:') {
    if (input.ssl.available) {
      if (input.ssl.valid && input.ssl.authorized) {
        findings.push({
          id: 'ssl-valid',
          category: 'ssl',
          severity: 'pass',
          title: 'شهادة SSL/TLS صالحة وموثوقة',
          description: `صادرة عن ${input.ssl.issuer || 'جهة إصدار معتمدة'}${input.ssl.daysRemaining !== null ? ` ومتبقٍ على انتهائها ${input.ssl.daysRemaining} يوماً` : ''}.`,
          scoreImpact: 0,
        });
        if (input.ssl.daysRemaining !== null && input.ssl.daysRemaining <= 14) {
          score -= 8;
          sslPillar -= 8;
          encryptionRisk = 35;
          findings.push({
            id: 'ssl-expiring-soon',
            category: 'ssl',
            severity: 'warning',
            title: 'شهادة الأمان قريبة من الانتهاء',
            description: `تنتهي صلاحية شهادة الموقع خلال ${input.ssl.daysRemaining} يوماً فقط.`,
            scoreImpact: -8,
          });
        } else {
          encryptionRisk = 4;
        }
      } else {
        score -= 35;
        sslPillar = 0;
        encryptionRisk = 92;
        findings.push({
          id: 'ssl-invalid',
          category: 'ssl',
          severity: 'danger',
          title: 'شهادة الأمان SSL غير موثوقة أو منتهية الصلاحية',
          description: input.ssl.authorizationError
            ? `تعذّر التحقق من الشهادة الرقمية (${input.ssl.authorizationError}). قد يكون الاتصال معرضاً للاعتراض أو الانتحال.`
            : 'شهادة التشفير غير صالحة أو ذاتية التوقيع. لا يُنصح بإدخال أي بيانات حساسة في هذا الموقع.',
          scoreImpact: -35,
        });
      }
    } else if (!input.blockedForSafety && input.reachable) {
      sslPillar = 14;
      encryptionRisk = 18;
    } else {
      sslPillar = 10;
      encryptionRisk = input.blockedForSafety ? 40 : 22;
    }
  } else {
    sslPillar = 0;
    encryptionRisk = 85;
  }

  // Redirect chain checks
  if (input.redirects.length > 0) {
    const startIsHttps = input.url.protocol === 'https:';
    const lastHop = input.redirects[input.redirects.length - 1];
    const finalIsHttp = lastHop.url.startsWith('http://');
    if (startIsHttps && finalIsHttp) {
      score -= 22;
      encryptionRisk = Math.min(100, encryptionRisk + 50);
      findings.push({
        id: 'net-downgrade-redirect',
        category: 'network',
        severity: 'danger',
        title: 'خفض الأمان عبر إعادة التوجيه إلى HTTP',
        description: 'بدأ الرابط باتصال مشفر ثم أُعيد توجيهه إلى اتصال غير مشفر.',
        scoreImpact: -22,
      });
    } else if (input.redirects.length >= 4) {
      score -= 10;
      findings.push({
        id: 'net-many-redirects',
        category: 'network',
        severity: 'warning',
        title: 'سلسلة إعادة توجيه طويلة',
        description: `تم رصد ${input.redirects.length} تحويلات قبل الوصول للصفحة النهائية، ما قد يخفي مسار التتبع.`,
        scoreImpact: -10,
      });
    }
  }

  // Security headers evaluation
  const passedHeaders = input.headers.filter((h) => h.status === 'pass').length;
  const headerPillar = input.reachable ? Math.round((passedHeaders / Math.max(input.headers.length, 1)) * 15) : 8;
  const headersRisk = input.reachable
    ? Math.max(0, Math.min(100, Math.round(((input.headers.length - passedHeaders) / Math.max(input.headers.length, 1)) * 100)))
    : 30;

  if (input.reachable) {
    if (passedHeaders >= 4) {
      findings.push({
        id: 'headers-strong',
        category: 'headers',
        severity: 'pass',
        title: 'ترويسات حماية HTTP قوية',
        description: `فعّل الموقع ${passedHeaders} من أصل ${input.headers.length} من ترويسات الأمان الموصى بها.`,
        scoreImpact: 0,
      });
    } else if (passedHeaders <= 1) {
      score -= 10;
      findings.push({
        id: 'headers-weak',
        category: 'headers',
        severity: 'warning',
        title: 'نقص في ترويسات الحماية الأساسية',
        description: `فعّل الموقع ${passedHeaders} فقط من أصل ${input.headers.length} من ترويسات الأمان المعتادة، ما يضعف الحماية الإضافية للمتصفح.`,
        scoreImpact: -10,
      });
    } else {
      score -= 4;
      findings.push({
        id: 'headers-moderate',
        category: 'headers',
        severity: 'info',
        title: 'حماية ترويسات HTTP متوسطة',
        description: `يطبّق الموقع ${passedHeaders} من أصل ${input.headers.length} من ترويسات الحماية الموصى بها.`,
        scoreImpact: -4,
      });
    }
  }

  // HTML content risks
  if (input.metadata.hasPasswordForm && input.url.protocol !== 'https:') {
    score -= 28;
    findings.push({
      id: 'content-password-http',
      category: 'content',
      severity: 'danger',
      title: 'حقل كلمة مرور عبر اتصال غير مشفّر',
      description: 'تطلب الصفحة إدخال كلمة مرور عبر بروتوكول HTTP المكشوف، ما يشكّل خطراً مباشراً على حسابك.',
      scoreImpact: -28,
    });
  }

  if (input.metadata.hasExternalMetaRefresh) {
    score -= 16;
    findings.push({
      id: 'content-meta-refresh',
      category: 'content',
      severity: 'warning',
      title: 'تحويل تلقائي إلى موقع خارجي داخل الصفحة',
      description: `تحتوي الصفحة على وسم تحويل تلقائي يوجّه الزائر إلى ${input.metadata.externalMetaRefreshTarget || 'نطاق آخر'}.`,
      scoreImpact: -16,
    });
  }

  // DNS & reachability
  if (!input.blockedForSafety) {
    if (input.dns.resolved) {
      findings.push({
        id: 'dns-resolved',
        category: 'network',
        severity: 'pass',
        title: 'سجلات DNS نشطة ومتوفرة',
        description: `تم ربط النطاق بنجاح بـ ${input.dns.ipv4.length + input.dns.ipv6.length} عنوان شبكة.`,
        scoreImpact: 0,
      });
    } else if (!input.reachable) {
      score -= 12;
      findings.push({
        id: 'dns-unresolved',
        category: 'network',
        severity: 'warning',
        title: 'تعذّر الوصول إلى سجلات النطاق (DNS)',
        description: 'لم يُجب النطاق حالياً على استعلامات الشبكة؛ قد يكون الموقع متوقفاً أو محذوفاً أو محمياً.',
        scoreImpact: -12,
      });
    }
  }

  // Domain age (RDAP)
  let repPillar = 20;
  let domainRisk = 8;
  if (input.domain.available && input.domain.ageDays !== null) {
    if (input.domain.ageDays < 30) {
      score -= 22;
      repPillar = 4;
      domainRisk = 88;
      findings.push({
        id: 'domain-very-new',
        category: 'domain',
        severity: 'danger',
        title: 'نطاق حديث التسجيل جداً',
        description: `تم تسجيل هذا النطاق قبل ${input.domain.ageDays} يوماً فقط. غالباً ما تُنشأ مواقع التصيد بنطاقات جديدة.`,
        scoreImpact: -22,
      });
    } else if (input.domain.ageDays < 180) {
      score -= 8;
      repPillar = 12;
      domainRisk = 46;
      findings.push({
        id: 'domain-new',
        category: 'domain',
        severity: 'warning',
        title: 'نطاق جديد نسبياً',
        description: `عمر النطاق ${input.domain.ageDays} يوماً. يُفضّل التحقق الإضافي عند التعامل مع مواقع حديثة.`,
        scoreImpact: -8,
      });
    } else {
      domainRisk = 5;
      findings.push({
        id: 'domain-established',
        category: 'domain',
        severity: 'pass',
        title: 'نطاق مستقر وذو سجل زمني جيد',
        description: `مسجّل منذ ${Math.floor(input.domain.ageDays / 365) >= 1 ? `أكثر من ${Math.floor(input.domain.ageDays / 365)} سنوات` : `${input.domain.ageDays} يوماً`}.`,
        scoreImpact: 0,
      });
    }
  } else if (!input.dns.resolved && !input.reachable) {
    domainRisk = 52;
    repPillar = 10;
  } else if (input.blockedForSafety) {
    domainRisk = 75;
    repPillar = 4;
  }

  // Phishing risk % from structural heuristics
  const phishingDeduction = input.heuristicFindings
    .filter((f) => f.category === 'structure' && f.id !== 'struct-exec-download')
    .reduce((acc, f) => acc + Math.abs(f.scoreImpact), 0);
  const passwordPenalty = input.metadata.hasPasswordForm && input.url.protocol !== 'https:' ? 25 : 0;
  const phishingRisk = Math.max(0, Math.min(100, Math.round(phishingDeduction * 1.15 + passwordPenalty)));

  // Also factor risky TLD / brand impersonation into domain risk
  const hasRiskyTld = input.heuristicFindings.some((f) => f.id === 'struct-risky-tld');
  if (hasRiskyTld) {
    domainRisk = Math.min(100, Math.max(domainRisk, 58));
  }

  const statusFromPct = (pct: number): 'safe' | 'warning' | 'danger' =>
    pct >= 55 ? 'danger' : pct >= 25 ? 'warning' : 'safe';

  const riskBreakdown: RiskCategoryBreakdown[] = [
    {
      id: 'phishing',
      label: 'مخاطر التصيد وانتحال الهوية',
      riskPercent: phishingRisk,
      status: statusFromPct(phishingRisk),
      reason:
        phishingRisk >= 55
          ? 'تطابق مرتفع مع أنماط التصيد مثل انتحال علامة تجارية أو رموز تمويه أو كلمات حساسة.'
          : phishingRisk >= 25
            ? 'وُجدت بعض المؤشرات البنيوية مثل نطاقات فرعية كثيرة أو توجيهات خارجية.'
            : 'بنية الرابط واضحة ولا تحمل علامات انتحال أو تمويه.',
    },
    {
      id: 'malware',
      label: 'مخاطر البرمجيات الخبيثة',
      riskPercent: malwareRes.riskPercent,
      status: statusFromPct(malwareRes.riskPercent),
      reason:
        malwareRes.riskPercent >= 55
          ? 'رُصدت إشارات قوية لملفات تنفيذية أو شيفرات تمويه ضارة.'
          : malwareRes.riskPercent >= 25
            ? 'تتطلب بعض الأنماط المرصودة في الصفحة أو التحويلات الحذر قبل التفاعل.'
            : 'لم تُكتشف امتدادات تنفيذية أو أنماط تعدين أو شيفرات خبيثة.',
    },
    {
      id: 'encryption',
      label: 'مخاطر التشفير وشهادة SSL',
      riskPercent: encryptionRisk,
      status: statusFromPct(encryptionRisk),
      reason:
        encryptionRisk >= 55
          ? 'الاتصال غير مشفر أو أن شهادة SSL منتهية/غير موثوقة.'
          : encryptionRisk >= 25
            ? 'توجد ملاحظات حول قرب انتهاء الشهادة أو تعذر التحقق الكامل منها.'
            : 'يستخدم الموقع تشفيراً حديثاً وشهادة رقمية موثوقة.',
    },
    {
      id: 'headers',
      label: 'ضعف ترويسات الحماية',
      riskPercent: headersRisk,
      status: statusFromPct(headersRisk),
      reason: input.reachable
        ? passedHeaders >= 4
          ? `فعّل الموقع ${passedHeaders} من أصل ${input.headers.length} من ترويسات الأمان القياسية.`
          : `يفتقر الموقع إلى ${input.headers.length - passedHeaders} من ترويسات الحماية الإضافية للمتصفح.`
        : 'لم تتوفر ترويسات استجابة كاملة لعدم إمكانية جلب الصفحة.',
    },
    {
      id: 'domain',
      label: 'مخاطر النطاق وحداثته',
      riskPercent: domainRisk,
      status: statusFromPct(domainRisk),
      reason:
        domainRisk >= 55
          ? 'النطاق حديث جداً أو يستخدم امتداداً عالي المخاطر أو عنواناً محظوراً.'
          : domainRisk >= 25
            ? 'معلومات النطاق غير مكتملة أو أن عمره الزمني قصير نسبياً.'
            : 'سجل النطاق مستقر ونشط دون مؤشرات خطر واضحة.',
    },
  ];

  const clampedScore = Math.max(0, Math.min(100, Math.round(score)));
  const hasDangerFinding = findings.some((f) => f.severity === 'danger');

  let verdict: VerdictLevel = 'safe';
  let verdictLabel = 'آمن للاستخدام';
  let verdictSummary = 'لم يرصد مِرصاد مؤشرات خطر جوهرية على هذا الرابط، والاتصال يبدو سليماً وفق الفحص الفني.';

  if (clampedScore < 50 || (hasDangerFinding && clampedScore < 72)) {
    verdict = 'danger';
    verdictLabel = 'خطر — يُنصح بعدم الفتح';
    verdictSummary = 'أظهر الفحص مؤشرات خطورة مرتفعة قد ترتبط بالتصيد أو البرمجيات الخبيثة أو اتصال غير آمن. تجنّب إدخال أي بيانات.';
  } else if (clampedScore < 78 || hasDangerFinding) {
    verdict = 'warning';
    verdictLabel = 'تحذير — توخّ الحذر';
    verdictSummary = 'رُصدت بعض الملاحظات الفنية أو النقص في معايير الحماية. تحقّق من مصدر الرابط قبل التفاعل معه.';
  }

  const grade =
    clampedScore >= 92 ? 'A+' :
    clampedScore >= 85 ? 'A' :
    clampedScore >= 78 ? 'B+' :
    clampedScore >= 70 ? 'B' :
    clampedScore >= 58 ? 'C' :
    clampedScore >= 45 ? 'D' : 'F';

  const protocolPillar = input.url.protocol === 'https:' ? 20 : 4;
  const structDeduction = input.heuristicFindings
    .filter((f) => f.category === 'structure')
    .reduce((acc, f) => acc + Math.abs(f.scoreImpact), 0);
  const structurePillar = Math.max(0, 25 - Math.round(structDeduction * 0.6));

  const pillars: PillarScore[] = [
    { id: 'protocol', label: 'التشفير والبروتوكول', score: protocolPillar, maxScore: 20 },
    { id: 'structure', label: 'سلامة بنية الرابط', score: structurePillar, maxScore: 25 },
    { id: 'ssl', label: 'شهادة الأمان SSL', score: Math.max(0, Math.min(20, sslPillar)), maxScore: 20 },
    { id: 'headers', label: 'ترويسات الحماية', score: Math.max(0, Math.min(15, headerPillar)), maxScore: 15 },
    { id: 'reputation', label: 'موثوقية النطاق', score: Math.max(0, Math.min(20, repPillar)), maxScore: 20 },
  ];

  const order: Record<Finding['severity'], number> = { danger: 0, warning: 1, info: 2, pass: 3 };
  findings.sort((a, b) => order[a.severity] - order[b.severity]);

  return {
    score: clampedScore,
    verdict,
    verdictLabel,
    verdictSummary,
    grade,
    findings,
    pillars,
    riskBreakdown,
  };
}
