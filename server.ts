import express from 'express';
import dns from 'node:dns/promises';
import tls from 'node:tls';
import crypto from 'node:crypto';
import path from 'node:path';
import fs from 'node:fs';
import { createServer as createViteServer } from 'vite';
import {
  analyzeUrlHeuristics,
  auditSecurityHeaders,
  computeFinalScoreAndVerdict,
  evaluateMalwareIndicators,
  extractMetaFromHtml,
  getApexDomain,
  isBlockedHostname,
  isIpv4,
  isIpv6,
  isPrivateOrBlockedIp,
  normalizeInputUrl,
} from './src/utils/urlAnalysis.ts';
import type {
  DnsInfo,
  DomainInfo,
  RedirectHop,
  ScanResult,
  SiteMetadata,
  SslInfo,
} from './src/types/scan.ts';

const PORT = Number(process.env.PORT || 3000);
const FETCH_TIMEOUT_MS = 7500;
const MAX_REDIRECTS = 5;
const MAX_HTML_BYTES = 262_144; // 256 KB cap

const EMPTY_SSL: SslInfo = {
  available: false,
  valid: false,
  issuer: null,
  subject: null,
  protocol: null,
  cipher: null,
  validFrom: null,
  validTo: null,
  daysRemaining: null,
  subjectAltNames: [],
  authorized: false,
  authorizationError: null,
};

const EMPTY_DNS: DnsInfo = {
  resolved: false,
  ipv4: [],
  ipv6: [],
  mx: [],
  ns: [],
  cname: [],
  txtCount: 0,
};

const EMPTY_DOMAIN: DomainInfo = {
  available: false,
  domain: '',
  registrar: null,
  createdAt: null,
  expiresAt: null,
  updatedAt: null,
  ageDays: null,
  status: [],
  country: null,
};

function createEmptyMetadata(): SiteMetadata {
  return {
    title: null,
    description: null,
    siteName: null,
    faviconUrl: null,
    ogImageUrl: null,
    canonicalUrl: null,
    language: null,
    hasPasswordForm: false,
    hasExternalMetaRefresh: false,
    externalMetaRefreshTarget: null,
    contentType: null,
    server: null,
    poweredBy: null,
    statusCode: null,
    statusText: null,
    responseTimeMs: null,
    contentLengthBytes: null,
  };
}

async function resolveSafeHost(hostname: string): Promise<{ safe: boolean; addresses: string[]; reason?: string }> {
  const cleanHost = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (isBlockedHostname(cleanHost)) {
    return { safe: false, addresses: [], reason: 'تم حظر العنوان لأنه يشير إلى شبكة محلية أو داخلية.' };
  }
  if (isIpv4(cleanHost) || isIpv6(cleanHost)) {
    if (isPrivateOrBlockedIp(cleanHost)) {
      return { safe: false, addresses: [], reason: 'تم حظر عنوان IP الخاص أو المحجوز.' };
    }
    return { safe: true, addresses: [cleanHost] };
  }

  try {
    const records = await dns.lookup(cleanHost, { all: true, verbatim: true });
    if (!records.length) {
      return { safe: true, addresses: [] };
    }
    for (const rec of records) {
      if (isPrivateOrBlockedIp(rec.address)) {
        return {
          safe: false,
          addresses: records.map((r) => r.address),
          reason: 'يشير النطاق إلى عنوان شبكة داخلية غير مسموح بفحصه مباشرة.',
        };
      }
    }
    return { safe: true, addresses: records.map((r) => r.address) };
  } catch {
    return { safe: true, addresses: [] };
  }
}

async function inspectDns(hostname: string): Promise<DnsInfo> {
  const cleanHost = hostname.replace(/^\[|\]$/g, '');
  if (isIpv4(cleanHost)) {
    return { ...EMPTY_DNS, resolved: true, ipv4: [cleanHost] };
  }
  if (isIpv6(cleanHost)) {
    return { ...EMPTY_DNS, resolved: true, ipv6: [cleanHost] };
  }

  const withTimeout = <T,>(promise: Promise<T>, fallback: T): Promise<T> =>
    Promise.race([
      promise.catch(() => fallback),
      new Promise<T>((resolve) => setTimeout(() => resolve(fallback), 3500)),
    ]);

  const [ipv4, ipv6, mx, ns, cname, txt] = await Promise.all([
    withTimeout(dns.resolve4(cleanHost), [] as string[]),
    withTimeout(dns.resolve6(cleanHost), [] as string[]),
    withTimeout(
      dns.resolveMx(cleanHost).then((list) => list.sort((a, b) => a.priority - b.priority).map((m) => m.exchange)),
      [] as string[]
    ),
    withTimeout(dns.resolveNs(cleanHost), [] as string[]),
    withTimeout(dns.resolveCname(cleanHost), [] as string[]),
    withTimeout(dns.resolveTxt(cleanHost).then((list) => list.length), 0),
  ]);

  let finalV4 = ipv4;
  if (finalV4.length === 0 && ipv6.length === 0) {
    try {
      const lookedUp = await dns.lookup(cleanHost, { all: true });
      finalV4 = lookedUp.filter((r) => r.family === 4).map((r) => r.address);
    } catch {
      // ignore
    }
  }

  return {
    resolved: finalV4.length > 0 || ipv6.length > 0 || cname.length > 0,
    ipv4: Array.from(new Set(finalV4)).slice(0, 6),
    ipv6: Array.from(new Set(ipv6)).slice(0, 4),
    mx: mx.slice(0, 5),
    ns: ns.slice(0, 6),
    cname: cname.slice(0, 4),
    txtCount: txt,
  };
}

function inspectTlsCertificate(hostname: string, port: number): Promise<SslInfo> {
  return new Promise((resolve) => {
    const cleanHost = hostname.replace(/^\[|\]$/g, '');
    let settled = false;
    const finish = (info: SslInfo) => {
      if (settled) return;
      settled = true;
      resolve(info);
    };

    const socket = tls.connect(
      {
        host: cleanHost,
        port,
        servername: isIpv4(cleanHost) || isIpv6(cleanHost) ? undefined : cleanHost,
        rejectUnauthorized: false,
        timeout: 4500,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(true);
          if (!cert || Object.keys(cert).length === 0) {
            socket.end();
            finish({ ...EMPTY_SSL });
            return;
          }

          const issuerOrg = Array.isArray(cert.issuer?.O) ? cert.issuer.O[0] : cert.issuer?.O;
          const issuerCn = Array.isArray(cert.issuer?.CN) ? cert.issuer.CN[0] : cert.issuer?.CN;
          const subjectCn = Array.isArray(cert.subject?.CN) ? cert.subject.CN[0] : cert.subject?.CN;

          const validFrom = cert.valid_from ? new Date(cert.valid_from).toISOString() : null;
          const validTo = cert.valid_to ? new Date(cert.valid_to).toISOString() : null;
          const now = Date.now();
          const daysRemaining = validTo ? Math.ceil((new Date(validTo).getTime() - now) / (1000 * 60 * 60 * 24)) : null;
          const inDateRange =
            validFrom && validTo
              ? now >= new Date(validFrom).getTime() && now <= new Date(validTo).getTime()
              : false;

          const sans = cert.subjectaltname
            ? cert.subjectaltname
                .split(',')
                .map((s) => s.trim().replace(/^DNS:/i, '').replace(/^IP Address:/i, ''))
                .slice(0, 12)
            : [];

          const cipherInfo = socket.getCipher();
          const authorized = socket.authorized;
          const authErr = socket.authorizationError ? String(socket.authorizationError) : null;

          socket.end();
          finish({
            available: true,
            valid: Boolean(authorized && inDateRange),
            authorized: Boolean(authorized),
            authorizationError: authErr,
            issuer: issuerOrg || issuerCn || null,
            subject: subjectCn || null,
            protocol: socket.getProtocol() || null,
            cipher: cipherInfo?.name || null,
            validFrom,
            validTo,
            daysRemaining,
            subjectAltNames: sans,
          });
        } catch {
          socket.end();
          finish({ ...EMPTY_SSL });
        }
      }
    );

    socket.on('timeout', () => {
      socket.destroy();
      finish({ ...EMPTY_SSL });
    });

    socket.on('error', () => {
      socket.destroy();
      finish({ ...EMPTY_SSL });
    });
  });
}

async function inspectRdapDomain(hostname: string): Promise<DomainInfo> {
  const cleanHost = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (isIpv4(cleanHost) || isIpv6(cleanHost)) {
    return { ...EMPTY_DOMAIN, domain: cleanHost };
  }
  const apex = getApexDomain(cleanHost);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3500);

  try {
    const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(apex)}`, {
      signal: controller.signal,
      headers: { Accept: 'application/rdap+json, application/json' },
    });
    if (!res.ok) {
      return { ...EMPTY_DOMAIN, domain: apex };
    }
    const data = (await res.json()) as {
      events?: Array<{ eventAction?: string; eventDate?: string }>;
      entities?: Array<{
        roles?: string[];
        vcardArray?: [string, Array<[string, Record<string, unknown>, string, string]>];
      }>;
      status?: string[];
      country?: string;
    };

    let createdAt: string | null = null;
    let expiresAt: string | null = null;
    let updatedAt: string | null = null;
    for (const ev of data.events || []) {
      const action = (ev.eventAction || '').toLowerCase();
      if (action === 'registration' && ev.eventDate) createdAt = ev.eventDate;
      if (action === 'expiration' && ev.eventDate) expiresAt = ev.eventDate;
      if (action === 'last changed' && ev.eventDate) updatedAt = ev.eventDate;
    }

    let registrar: string | null = null;
    for (const entity of data.entities || []) {
      if (entity.roles?.includes('registrar') && Array.isArray(entity.vcardArray?.[1])) {
        const fn = entity.vcardArray[1].find((item) => item[0] === 'fn');
        if (fn && typeof fn[3] === 'string') {
          registrar = fn[3].trim();
          break;
        }
      }
    }

    const ageDays = createdAt
      ? Math.max(0, Math.floor((Date.now() - new Date(createdAt).getTime()) / (1000 * 60 * 60 * 24)))
      : null;

    return {
      available: Boolean(createdAt || registrar || expiresAt),
      domain: apex,
      registrar,
      createdAt,
      expiresAt,
      updatedAt,
      ageDays,
      status: Array.isArray(data.status) ? data.status.slice(0, 6) : [],
      country: typeof data.country === 'string' ? data.country : null,
    };
  } catch {
    return { ...EMPTY_DOMAIN, domain: apex };
  } finally {
    clearTimeout(timer);
  }
}

async function readLimitedText(response: Response, limitBytes: number): Promise<{ text: string; bytes: number }> {
  const reader = response.body?.getReader();
  if (!reader) {
    const raw = await response.text();
    const sliced = raw.slice(0, limitBytes);
    return { text: sliced, bytes: Buffer.byteLength(raw, 'utf8') };
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total <= limitBytes) {
          chunks.push(value);
        } else {
          const remaining = limitBytes - (total - value.byteLength);
          if (remaining > 0) chunks.push(value.subarray(0, remaining));
          await reader.cancel().catch(() => {});
          break;
        }
      }
    }
  } catch {
    // ignore partial stream read failure
  }
  const decoder = new TextDecoder('utf-8', { fatal: false });
  return { text: decoder.decode(Buffer.concat(chunks)), bytes: total };
}

interface SafeFetchResult {
  reachable: boolean;
  finalUrl: string;
  redirects: RedirectHop[];
  headers: Record<string, string | undefined>;
  html: string;
  bytes: number;
  statusCode: number | null;
  statusText: string | null;
  responseTimeMs: number | null;
  blockedDuringRedirect: boolean;
  note: string | null;
}

async function safeFetchWithRedirects(startUrl: URL): Promise<SafeFetchResult> {
  let currentUrl = startUrl;
  const redirects: RedirectHop[] = [];
  const startTime = Date.now();

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const safety = await resolveSafeHost(currentUrl.hostname);
    if (!safety.safe) {
      return {
        reachable: false,
        finalUrl: currentUrl.href,
        redirects,
        headers: {},
        html: '',
        bytes: 0,
        statusCode: null,
        statusText: null,
        responseTimeMs: Date.now() - startTime,
        blockedDuringRedirect: true,
        note: safety.reason || 'تم إيقاف إعادة التوجيه لأنها تشير إلى شبكة داخلية غير آمنة.',
      };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);

    try {
      const res = await fetch(currentUrl.href, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'Mozilla/5.0 (compatible; MirsadLinkInspector/1.0)',
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'Accept-Language': 'ar,en;q=0.8',
        },
      });
      clearTimeout(timer);

      const isRedirect = [301, 302, 303, 307, 308].includes(res.status);
      const location = res.headers.get('location');

      if (isRedirect && location && hop < MAX_REDIRECTS) {
        let nextUrl: URL;
        try {
          nextUrl = new URL(location, currentUrl.href);
        } catch {
          return {
            reachable: true,
            finalUrl: currentUrl.href,
            redirects,
            headers: headersToObject(res.headers),
            html: '',
            bytes: 0,
            statusCode: res.status,
            statusText: res.statusText || null,
            responseTimeMs: Date.now() - startTime,
            blockedDuringRedirect: false,
            note: 'أرجع الموقع ترويسة إعادة توجيه غير صالحة.',
          };
        }

        if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') {
          return {
            reachable: true,
            finalUrl: currentUrl.href,
            redirects: [...redirects, { url: currentUrl.href, status: res.status, location: nextUrl.href }],
            headers: headersToObject(res.headers),
            html: '',
            bytes: 0,
            statusCode: res.status,
            statusText: res.statusText || null,
            responseTimeMs: Date.now() - startTime,
            blockedDuringRedirect: true,
            note: `تم إيقاف إعادة التوجيه إلى بروتوكول غير مسموح (${nextUrl.protocol}).`,
          };
        }

        redirects.push({ url: currentUrl.href, status: res.status, location: nextUrl.href });
        currentUrl = nextUrl;
        continue;
      }

      const headersObj = headersToObject(res.headers);
      const contentType = headersObj['content-type'] || '';
      const isHtml = contentType.includes('text/html') || contentType.includes('application/xhtml+xml') || contentType === '';
      let html = '';
      let bytes = 0;

      if (isHtml) {
        const read = await readLimitedText(res, MAX_HTML_BYTES);
        html = read.text;
        bytes = read.bytes;
      } else {
        await res.body?.cancel().catch(() => {});
        const cl = headersObj['content-length'];
        bytes = cl ? Number(cl) || 0 : 0;
      }

      if (redirects.length > 0) {
        redirects.push({ url: currentUrl.href, status: res.status, location: null });
      }

      return {
        reachable: true,
        finalUrl: currentUrl.href,
        redirects,
        headers: headersObj,
        html,
        bytes,
        statusCode: res.status,
        statusText: res.statusText || null,
        responseTimeMs: Date.now() - startTime,
        blockedDuringRedirect: false,
        note: null,
      };
    } catch (err) {
      clearTimeout(timer);
      const message = err instanceof Error ? err.name === 'AbortError' ? 'انتهت مهلة الاتصال بالموقع المستهدف.' : 'تعذّر إنشاء اتصال HTTP مباشر بالموقع (قد يكون متوقفاً أو يحجب الفحص الآلي).' : 'تعذّر الاتصال بالموقع.';
      return {
        reachable: false,
        finalUrl: currentUrl.href,
        redirects,
        headers: {},
        html: '',
        bytes: 0,
        statusCode: null,
        statusText: null,
        responseTimeMs: Date.now() - startTime,
        blockedDuringRedirect: false,
        note: message,
      };
    }
  }

  return {
    reachable: false,
    finalUrl: currentUrl.href,
    redirects,
    headers: {},
    html: '',
    bytes: 0,
    statusCode: null,
    statusText: null,
    responseTimeMs: Date.now() - startTime,
    blockedDuringRedirect: false,
    note: 'تجاوز الموقع الحد الأقصى لإعادة التوجيه.',
  };
}

function headersToObject(headers: Headers): Record<string, string | undefined> {
  const out: Record<string, string | undefined> = {};
  headers.forEach((value, key) => {
    out[key.toLowerCase()] = value;
  });
  return out;
}

// Lightweight in-memory rate limit to protect outbound scanning resources
const rateBucket = new Map<string, { count: number; resetAt: number }>();
function checkRateLimit(clientKey: string): boolean {
  const now = Date.now();
  const entry = rateBucket.get(clientKey);
  if (!entry || now > entry.resetAt) {
    rateBucket.set(clientKey, { count: 1, resetAt: now + 60_000 });
    return true;
  }
  if (entry.count >= 30) {
    return false;
  }
  entry.count += 1;
  return true;
}

async function startServer() {
  const app = express();
  app.set('trust proxy', true);
  app.use(express.json({ limit: '16kb' }));

  app.post('/api/scan', async (req, res) => {
    const clientIp = req.ip || 'anonymous';
    if (!checkRateLimit(clientIp)) {
      res.status(429).json({ error: 'تم تجاوز حد الفحص المؤقت. يرجى الانتظار دقيقة ثم المحاولة مرة أخرى.' });
      return;
    }

    const rawUrl = typeof req.body?.url === 'string' ? req.body.url : '';
    const normalized = normalizeInputUrl(rawUrl);

    if (!normalized.ok) {
      res.status(400).json({ error: normalized.error, code: normalized.code });
      return;
    }

    const startedAt = Date.now();
    const targetUrl = normalized.url;
    const { findings: heuristicFindings, blockedTarget } = analyzeUrlHeuristics(targetUrl);

    const safeCheck = blockedTarget
      ? { safe: false, addresses: [] as string[], reason: 'تم حظر الفحص الشبكي المباشر لعنوان محلي أو داخلي لحماية الأمان.' }
      : await resolveSafeHost(targetUrl.hostname);

    const blockedForSafety = blockedTarget || !safeCheck.safe;

    let dnsInfo: DnsInfo = { ...EMPTY_DNS };
    let sslInfo: SslInfo = { ...EMPTY_SSL };
    let domainInfo: DomainInfo = { ...EMPTY_DOMAIN, domain: getApexDomain(targetUrl.hostname) };
    let fetchResult: SafeFetchResult = {
      reachable: false,
      finalUrl: targetUrl.href,
      redirects: [],
      headers: {},
      html: '',
      bytes: 0,
      statusCode: null,
      statusText: null,
      responseTimeMs: null,
      blockedDuringRedirect: blockedForSafety,
      note: blockedForSafety ? safeCheck.reason || 'تم منع الاتصال الشبكي المباشر لأسباب أمنية.' : null,
    };

    if (!blockedForSafety) {
      const tlsPort = targetUrl.port ? Number(targetUrl.port) || 443 : 443;
      const [dnsRes, domainRes, httpRes, tlsRes] = await Promise.all([
        inspectDns(targetUrl.hostname),
        inspectRdapDomain(targetUrl.hostname),
        safeFetchWithRedirects(targetUrl),
        targetUrl.protocol === 'https:' ? inspectTlsCertificate(targetUrl.hostname, tlsPort) : Promise.resolve({ ...EMPTY_SSL }),
      ]);
      dnsInfo = dnsRes;
      domainInfo = domainRes;
      fetchResult = httpRes;
      sslInfo = tlsRes;

      // If HTTPS redirect ended on a different host, inspect final host TLS too if current missing
      if (!sslInfo.available && fetchResult.finalUrl.startsWith('https://')) {
        try {
          const finalParsed = new URL(fetchResult.finalUrl);
          const finalPort = finalParsed.port ? Number(finalParsed.port) || 443 : 443;
          sslInfo = await inspectTlsCertificate(finalParsed.hostname, finalPort);
        } catch {
          // ignore
        }
      }
    }

    const htmlMeta = fetchResult.html ? extractMetaFromHtml(fetchResult.html, fetchResult.finalUrl) : null;
    const metadata: SiteMetadata = {
      ...createEmptyMetadata(),
      ...(htmlMeta || {}),
      contentType: fetchResult.headers['content-type'] || null,
      server: fetchResult.headers['server'] || null,
      poweredBy: fetchResult.headers['x-powered-by'] || null,
      statusCode: fetchResult.statusCode,
      statusText: fetchResult.statusText,
      responseTimeMs: fetchResult.responseTimeMs,
      contentLengthBytes: fetchResult.bytes || null,
    };

    const headerChecks = auditSecurityHeaders(fetchResult.headers);

    const malware = evaluateMalwareIndicators({
      url: targetUrl,
      html: fetchResult.html,
      headers: fetchResult.headers,
      redirects: fetchResult.redirects,
      metadata,
      blockedForSafety: blockedForSafety || fetchResult.blockedDuringRedirect,
      reachable: fetchResult.reachable,
    });

    const assessment = computeFinalScoreAndVerdict({
      url: targetUrl,
      heuristicFindings,
      blockedForSafety: blockedForSafety || fetchResult.blockedDuringRedirect,
      reachable: fetchResult.reachable,
      ssl: sslInfo,
      dns: dnsInfo,
      domain: domainInfo,
      headers: headerChecks,
      redirects: fetchResult.redirects,
      metadata,
      malware,
    });

    const result: ScanResult = {
      id: crypto.randomUUID(),
      inputUrl: normalized.inputUrl,
      normalizedUrl: normalized.normalizedUrl,
      finalUrl: fetchResult.finalUrl,
      hostname: targetUrl.hostname,
      protocol: targetUrl.protocol.replace(':', '').toUpperCase(),
      port: targetUrl.port || null,
      pathname: targetUrl.pathname || '/',
      scannedAt: new Date().toISOString(),
      durationMs: Date.now() - startedAt,
      verdict: assessment.verdict,
      verdictLabel: assessment.verdictLabel,
      verdictSummary: assessment.verdictSummary,
      score: assessment.score,
      grade: assessment.grade,
      reachable: fetchResult.reachable,
      reachabilityNote: fetchResult.note,
      blockedForSafety: blockedForSafety || fetchResult.blockedDuringRedirect,
      findings: assessment.findings,
      pillars: assessment.pillars,
      riskBreakdown: assessment.riskBreakdown,
      malware,
      headers: headerChecks,
      redirects: fetchResult.redirects,
      ssl: sslInfo,
      dns: dnsInfo,
      domain: domainInfo,
      metadata,
    };

    res.json(result);
  });

  const distPath = path.resolve(process.cwd(), 'dist');
  const isProd = process.env.NODE_ENV === 'production' && fs.existsSync(distPath);

  if (isProd) {
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Mirsad server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
