import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeInputUrl,
  isPrivateOrBlockedIp,
  isBlockedHostname,
  analyzeUrlHeuristics,
  auditSecurityHeaders,
  extractMetaFromHtml,
  computeFinalScoreAndVerdict,
  evaluateMalwareIndicators,
  sanitizeExternalUrl,
} from './urlAnalysis';

test('normalizeInputUrl handles bare domain and rejects dangerous schemes', () => {
  const ok = normalizeInputUrl('example.com');
  assert.equal(ok.ok, true);
  if (ok.ok) {
    assert.equal(ok.normalizedUrl, 'https://example.com/');
  }

  const empty = normalizeInputUrl('   ');
  assert.equal(empty.ok, false);
  if (!empty.ok) assert.equal(empty.code, 'empty');

  const jsScheme = normalizeInputUrl('javascript:alert(1)');
  assert.equal(jsScheme.ok, false);
  if (!jsScheme.ok) assert.equal(jsScheme.code, 'dangerous_scheme');

  const dataScheme = normalizeInputUrl('data:text/html,<script>alert(1)</script>');
  assert.equal(dataScheme.ok, false);
  if (!dataScheme.ok) assert.equal(dataScheme.code, 'dangerous_scheme');
});

test('SSRF IP and hostname guards block loopback, private, metadata, and obfuscated IPs', () => {
  assert.equal(isPrivateOrBlockedIp('127.0.0.1'), true);
  assert.equal(isPrivateOrBlockedIp('10.20.30.40'), true);
  assert.equal(isPrivateOrBlockedIp('172.16.0.1'), true);
  assert.equal(isPrivateOrBlockedIp('192.168.1.10'), true);
  assert.equal(isPrivateOrBlockedIp('169.254.169.254'), true);
  assert.equal(isPrivateOrBlockedIp('::1'), true);
  assert.equal(isPrivateOrBlockedIp('::ffff:127.0.0.1'), true);
  assert.equal(isPrivateOrBlockedIp('93.184.216.34'), false);
  assert.equal(isPrivateOrBlockedIp('8.8.8.8'), false);

  assert.equal(isBlockedHostname('localhost'), true);
  assert.equal(isBlockedHostname('metadata.google.internal'), true);
  assert.equal(isBlockedHostname('2130706433'), true);
  assert.equal(isBlockedHostname('0177.0.0.1'), true);
  assert.equal(isBlockedHostname('example.com'), false);
});

test('analyzeUrlHeuristics detects phishing and risky URL patterns', () => {
  const safe = analyzeUrlHeuristics(new URL('https://example.com/'));
  assert.equal(safe.blockedTarget, false);
  assert.equal(safe.findings.some((f) => f.severity === 'danger'), false);

  const phishing = analyzeUrlHeuristics(
    new URL('http://paypal-login-verify-secure.tk/account@evil.example/update.exe')
  );
  assert.equal(phishing.findings.filter((f) => f.severity === 'danger').length >= 2, true);
  assert.equal(phishing.findings.some((f) => f.id === 'struct-brand-impersonation'), true);
  assert.equal(phishing.findings.some((f) => f.id === 'struct-exec-download'), true);
  assert.equal(phishing.findings.some((f) => f.id === 'struct-risky-tld'), true);
});

test('extractMetaFromHtml safely extracts title, description, icons, and risks', () => {
  const html = `
    <html lang="en">
      <head>
        <title>Example Portal &amp; Docs</title>
        <meta name="description" content="Official documentation site." />
        <meta property="og:image" content="/assets/preview.png" />
        <meta http-equiv="refresh" content="0;url=https://other-domain.example/go" />
        <link rel="icon" href="/favicon.ico" />
      </head>
      <body><form><input type="password" name="pw" /></form></body>
    </html>
  `;
  const meta = extractMetaFromHtml(html, 'https://example.com/page');
  assert.equal(meta.title, 'Example Portal & Docs');
  assert.equal(meta.description, 'Official documentation site.');
  assert.equal(meta.ogImageUrl, 'https://example.com/assets/preview.png');
  assert.equal(meta.faviconUrl, 'https://example.com/favicon.ico');
  assert.equal(meta.language, 'en');
  assert.equal(meta.hasPasswordForm, true);
  assert.equal(meta.hasExternalMetaRefresh, true);
});

test('computeFinalScoreAndVerdict returns safe for clean HTTPS site and danger for malicious profile', () => {
  const safeUrl = new URL('https://example.com/');
  const safeHeur = analyzeUrlHeuristics(safeUrl);
  const safeHeaders = auditSecurityHeaders({
    'strict-transport-security': 'max-age=31536000',
    'content-security-policy': "default-src 'self'",
    'x-frame-options': 'DENY',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'strict-origin',
  });
  const safeResult = computeFinalScoreAndVerdict({
    url: safeUrl,
    heuristicFindings: safeHeur.findings,
    blockedForSafety: false,
    reachable: true,
    ssl: {
      available: true,
      valid: true,
      authorized: true,
      issuer: "Let's Encrypt",
      subject: 'example.com',
      protocol: 'TLSv1.3',
      cipher: 'TLS_AES_256_GCM_SHA384',
      validFrom: '2026-01-01',
      validTo: '2027-01-01',
      daysRemaining: 200,
      subjectAltNames: ['example.com'],
      authorizationError: null,
    },
    dns: { resolved: true, ipv4: ['93.184.216.34'], ipv6: [], mx: [], ns: [], cname: [], txtCount: 1 },
    domain: {
      available: true,
      domain: 'example.com',
      registrar: 'IANA',
      createdAt: '1995-08-14',
      expiresAt: '2028-08-13',
      updatedAt: null,
      ageDays: 10000,
      status: ['active'],
      country: null,
    },
    headers: safeHeaders,
    redirects: [],
    metadata: {
      title: 'Example Domain',
      description: 'Official example',
      siteName: null,
      faviconUrl: null,
      ogImageUrl: null,
      canonicalUrl: null,
      language: 'en',
      hasPasswordForm: false,
      hasExternalMetaRefresh: false,
      externalMetaRefreshTarget: null,
      contentType: 'text/html',
      server: null,
      poweredBy: null,
      statusCode: 200,
      statusText: 'OK',
      responseTimeMs: 120,
      contentLengthBytes: 1256,
    },
  });
  assert.equal(safeResult.verdict, 'safe');
  assert.equal(safeResult.score >= 85, true);

  const badUrl = new URL('http://secure-apple-login-verify.tk/signin');
  const badHeur = analyzeUrlHeuristics(badUrl);
  const badResult = computeFinalScoreAndVerdict({
    url: badUrl,
    heuristicFindings: badHeur.findings,
    blockedForSafety: false,
    reachable: true,
    ssl: {
      available: false, valid: false, authorized: false, issuer: null, subject: null,
      protocol: null, cipher: null, validFrom: null, validTo: null, daysRemaining: null,
      subjectAltNames: [], authorizationError: null,
    },
    dns: { resolved: true, ipv4: ['203.0.113.5'], ipv6: [], mx: [], ns: [], cname: [], txtCount: 0 },
    domain: {
      available: true, domain: 'secure-apple-login-verify.tk', registrar: null,
      createdAt: '2026-12-20', expiresAt: null, updatedAt: null, ageDays: 6, status: [], country: null,
    },
    headers: auditSecurityHeaders({}),
    redirects: [],
    metadata: {
      title: 'Sign in', description: null, siteName: null, faviconUrl: null, ogImageUrl: null,
      canonicalUrl: null, language: 'en', hasPasswordForm: true, hasExternalMetaRefresh: true,
      externalMetaRefreshTarget: 'https://evil.example', contentType: 'text/html', server: null,
      poweredBy: null, statusCode: 200, statusText: 'OK', responseTimeMs: 300, contentLengthBytes: 4000,
    },
  });
  assert.equal(badResult.verdict, 'danger');
  assert.equal(badResult.score < 50, true);
});

test('sanitizeExternalUrl rejects javascript and malformed URLs', () => {
  assert.equal(sanitizeExternalUrl('javascript:alert(1)'), null);
  assert.equal(sanitizeExternalUrl('data:image/svg+xml,<svg/>'), null);
  assert.equal(sanitizeExternalUrl('https://example.com/ok'), 'https://example.com/ok');
});

test('evaluateMalwareIndicators detects executables, hidden iframes, obfuscation, and clean pages', () => {
  const cleanUrl = new URL('https://example.com/docs');
  const cleanRes = evaluateMalwareIndicators({
    url: cleanUrl,
    html: '<html><head><title>Safe</title></head><body><p>Hello world</p></body></html>',
    headers: { 'content-type': 'text/html; charset=utf-8' },
    redirects: [],
    metadata: {
      title: 'Safe', description: null, siteName: null, faviconUrl: null, ogImageUrl: null,
      canonicalUrl: null, language: 'en', hasPasswordForm: false, hasExternalMetaRefresh: false,
      externalMetaRefreshTarget: null, contentType: 'text/html', server: null, poweredBy: null,
      statusCode: 200, statusText: 'OK', responseTimeMs: 100, contentLengthBytes: 80,
    },
    blockedForSafety: false,
    reachable: true,
  });
  assert.equal(cleanRes.status, 'clean');
  assert.equal(cleanRes.threatsDetected, 0);
  assert.equal(cleanRes.riskPercent, 0);

  const malUrl = new URL('https://bad.example/invoice.pdf.exe');
  const malRes = evaluateMalwareIndicators({
    url: malUrl,
    html: '<iframe style="display:none" src="x"></iframe><script>eval(atob("abc"))</script><script src="coinhive.min.js"></script>',
    headers: { 'content-type': 'application/x-msdownload' },
    redirects: [],
    metadata: {
      title: null, description: null, siteName: null, faviconUrl: null, ogImageUrl: null,
      canonicalUrl: null, language: null, hasPasswordForm: false, hasExternalMetaRefresh: false,
      externalMetaRefreshTarget: null, contentType: 'application/x-msdownload', server: null,
      poweredBy: null, statusCode: 200, statusText: 'OK', responseTimeMs: 90, contentLengthBytes: 5000,
    },
    blockedForSafety: false,
    reachable: true,
  });
  assert.equal(malRes.status, 'malicious');
  assert.equal(malRes.riskPercent >= 80, true);
  assert.equal(malRes.threatsDetected >= 4, true);
});
