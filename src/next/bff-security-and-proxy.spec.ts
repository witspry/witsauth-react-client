// @vitest-environment node
import { describe, it, expect, beforeEach, vi } from 'vitest';
import {
  assertBrowserNavigationFetchMetadata,
  assertSameOriginMutation,
  clearRefreshGraceCacheForTesting,
  createBffProxy,
  createWitsAuthBffApiProxy,
  createWitsAuthNextHandler,
  createWitsAuthNextProxy,
  readCookieFromStore,
  readRequestCookie,
  serializeBffDeleteCookie,
  serializeBffSetCookieChunked,
  signGuestSessionId,
  signPkceCookiePayload,
  splitBffCookieValue,
  verifySignedGuestSessionId,
  verifySignedPkceCookiePayload,
} from './index.js';

const SECRET = 'super_secret_hmac_key_at_least_32_bytes_long!';
const PUBLIC_ORIGIN = 'https://admin.satvikease.example';

function makeRequest(
  url: string,
  options?: {
    readonly method?: string;
    readonly headers?: Readonly<Record<string, string>>;
    readonly cookies?: Readonly<Record<string, string>>;
    readonly body?: BodyInit | null;
  },
) {
  const headers = new Headers(options?.headers);
  if (options?.cookies && !headers.has('cookie')) {
    const cookieStr = Object.entries(options.cookies)
      .map(([k, v]) => `${k}=${encodeURIComponent(v)}`)
      .join('; ');
    if (cookieStr) {
      headers.set('cookie', cookieStr);
    }
  }
  const req = new Request(url, {
    method: options?.method ?? 'GET',
    headers,
    ...(options?.body !== undefined ? { body: options.body } : {}),
  });
  return req;
}

describe('@witsauth/react-client/next BFF kernel, handlers & proxies', () => {
  beforeEach(() => {
    clearRefreshGraceCacheForTesting();
    vi.restoreAllMocks();
  });

  it('signs and verifies PKCE cookies bound to exp and app scope, plus guest SIDs', async () => {
    const nowMs = 1_700_000_000_000;
    const token = await signPkceCookiePayload(
      {
        state: 'st_1',
        codeVerifier: 'cv_1',
        nonce: 'nc_1',
        returnTo: '/orders',
        app: 'storefront',
        ttlSeconds: 300,
        nowMs,
      },
      SECRET,
    );

    const verified = await verifySignedPkceCookiePayload(token, SECRET, 'storefront', nowMs + 60_000);
    expect(verified?.state).toBe('st_1');
    expect(verified?.returnTo).toBe('/orders');

    // Tampered payload rejected
    const tampered = `x${token.slice(1)}`;
    expect(await verifySignedPkceCookiePayload(tampered, SECRET, 'storefront', nowMs)).toBeNull();
    // Expired token rejected
    expect(
      await verifySignedPkceCookiePayload(token, SECRET, 'storefront', nowMs + 400_000),
    ).toBeNull();
    // Wrong app scope rejected
    expect(await verifySignedPkceCookiePayload(token, SECRET, 'admin', nowMs)).toBeNull();

    const guestCookie = await signGuestSessionId('se_guest_abcdefgh12345678', SECRET);
    expect(await verifySignedGuestSessionId(guestCookie, SECRET)).toBe('se_guest_abcdefgh12345678');
    expect(await verifySignedGuestSessionId(`${guestCookie}tamper`, SECRET)).toBeNull();
  });

  it('rejects cross-site Fetch Metadata when Sec-Fetch-Mode or Sec-Fetch-Dest is omitted (R6-M3)', () => {
    const missingMode = makeRequest(`${PUBLIC_ORIGIN}/api/auth/refresh-session`, {
      headers: {
        'sec-fetch-site': 'cross-site',
        'sec-fetch-dest': 'document',
      },
    });
    expect(
      assertBrowserNavigationFetchMetadata(missingMode, {
        allowCrossSiteDocumentNavigation: true,
      }).ok,
    ).toBe(false);

    const missingDest = makeRequest(`${PUBLIC_ORIGIN}/api/auth/refresh-session`, {
      headers: {
        'sec-fetch-site': 'cross-site',
        'sec-fetch-mode': 'navigate',
      },
    });
    expect(
      assertBrowserNavigationFetchMetadata(missingDest, {
        allowCrossSiteDocumentNavigation: true,
      }).ok,
    ).toBe(false);

    const validCrossSiteDoc = makeRequest(`${PUBLIC_ORIGIN}/api/auth/refresh-session`, {
      headers: {
        'sec-fetch-site': 'cross-site',
        'sec-fetch-mode': 'navigate',
        'sec-fetch-dest': 'document',
      },
    });
    expect(
      assertBrowserNavigationFetchMetadata(validCrossSiteDoc, {
        allowCrossSiteDocumentNavigation: true,
      }).ok,
    ).toBe(true);
  });

  it('enforces Origin / Sec-Fetch-Site and JSON Content-Type on mutations', () => {
    const crossOriginPost = makeRequest(`${PUBLIC_ORIGIN}/api/auth/logout`, {
      method: 'POST',
      headers: { origin: 'https://evil.example' },
    });
    expect(assertSameOriginMutation(crossOriginPost, PUBLIC_ORIGIN)).toMatchObject({
      ok: false,
      status: 403,
      code: 'CSRF_ORIGIN_REJECTED',
    });

    const badContentTypePost = makeRequest(`${PUBLIC_ORIGIN}/api/auth/impersonate/consume`, {
      method: 'POST',
      headers: { origin: PUBLIC_ORIGIN, 'content-type': 'text/plain' },
    });
    expect(
      assertSameOriginMutation(badContentTypePost, PUBLIC_ORIGIN, { hasBody: true }),
    ).toMatchObject({
      ok: false,
      status: 415,
      code: 'UNSUPPORTED_MEDIA_TYPE',
    });
  });

  it('handles login, callback, side-effect-free clear-session, live-session-safe clear-stale-session (R6-H1), and R6-M3 refresh-session bounce', async () => {
    const revokeSpy = vi.fn(async () => ({ upstreamRevoked: true, locallyRevoked: true }));
    const refreshSpy = vi.fn(async () => ({
      accessToken: 'rotated_access',
      refreshToken: 'rotated_refresh',
      expiresInSeconds: 900,
    }));

    const handler = createWitsAuthNextHandler({
      appScope: 'admin',
      cookies: {
        accessCookieName: 'adm_acc',
        refreshCookieName: 'adm_ref',
        pkceCookieName: 'adm_pkce',
      },
      getPublicOrigin: () => PUBLIC_ORIGIN,
      getCookieSecret: () => SECRET,
      getClientId: () => 'satvikease-admin',
      getAuthorizeUrl: () => 'https://auth.example/oauth/authorize',
      isSecureCookie: () => true,
      enableRefreshSessionGet: true,
      enableClearSessionGet: true,
      exchangeCode: async () => ({
        accessToken: 'acc_new',
        refreshToken: 'ref_new',
        expiresInSeconds: 900,
      }),
      refreshTokens: refreshSpy,
      revokeSession: revokeSpy,
      fetchSession: async ({ accessToken }) => {
        if (accessToken === 'valid_2fa_access') {
          return { ok: true, data: { isAuthenticated: true, user: { userId: 'u_admin' } } };
        }
        return { ok: false, errorCode: 'FORBIDDEN_STAFF_ROLE' };
      },
    });

    // 1. GET /clear-session is side-effect-free
    const clearGetRes = await handler.GET(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/clear-session?returnTo=%2Faudit&authError=two_factor_required`, {
        headers: {
          'sec-fetch-site': 'cross-site',
          'sec-fetch-mode': 'navigate',
          'sec-fetch-dest': 'document',
        },
        cookies: { adm_acc: 'valid_2fa_access' },
      }),
      { params: Promise.resolve({ action: ['clear-session'] }) },
    );
    expect(clearGetRes.status).toBe(302);
    expect(clearGetRes.headers.getSetCookie()).toEqual([]);
    expect(clearGetRes.headers.get('location')).toBe(
      `${PUBLIC_ORIGIN}/login?clearSession=1&returnTo=%2Faudit&authError=two_factor_required`,
    );

    // 2. POST /clear-stale-session preserves valid 2FA session (R6-H1)
    const liveClearRes = await handler.POST(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/clear-stale-session`, {
        method: 'POST',
        headers: { origin: PUBLIC_ORIGIN },
        cookies: { adm_acc: 'valid_2fa_access', adm_ref: 'ref_1' },
      }),
      { params: Promise.resolve({ action: ['clear-stale-session'] }) },
    );
    expect(liveClearRes.status).toBe(200);
    expect(await liveClearRes.json()).toEqual({ data: { cleared: false, activeSession: true } });
    expect(revokeSpy).not.toHaveBeenCalled();
    expect(liveClearRes.headers.getSetCookie()).toEqual([]);

    // 3. POST /clear-stale-session revokes & wipes genuinely invalid/403 session
    const staleClearRes = await handler.POST(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/clear-stale-session`, {
        method: 'POST',
        headers: { origin: PUBLIC_ORIGIN },
        cookies: { adm_acc: 'revoked_acc', adm_ref: 'stale_ref' },
      }),
      { params: Promise.resolve({ action: ['clear-stale-session'] }) },
    );
    expect(staleClearRes.status).toBe(200);
    expect(await staleClearRes.json()).toEqual({
      data: {
        cleared: true,
        activeSession: false,
        upstreamRevoked: true,
        locallyRevoked: true,
      },
    });
    expect(revokeSpy).toHaveBeenCalledTimes(1);
    expect(staleClearRes.headers.getSetCookie().some((c) => c.startsWith('adm_acc=;'))).toBe(true);

    // 4. GET /refresh-session bounces same-site / cross-site / missing Sec-Fetch-Site via 303 without rotating
    for (const headers of [
      { 'sec-fetch-site': 'same-site', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document' },
      { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document' },
      {},
    ]) {
      const bounceRes = await handler.GET(
        makeRequest(`${PUBLIC_ORIGIN}/api/auth/refresh-session?returnTo=%2Forders`, {
          headers,
          cookies: { adm_ref: 'ref_should_not_rotate' },
        }),
        { params: Promise.resolve({ action: ['refresh-session'] }) },
      );
      expect(bounceRes.status).toBe(303);
      expect(bounceRes.headers.get('location')).toBe(
        `${PUBLIC_ORIGIN}/login?refresh=1&returnTo=%2Forders`,
      );
    }
    expect(refreshSpy).not.toHaveBeenCalled();
  });

  it('runs GET /login -> GET /callback full PKCE round-trip, forbidden role revocation, GET /session refresh, GET /impersonate/consume 405, and POST /logout', async () => {
    const revokeSpy = vi.fn(async () => ({ upstreamRevoked: true, locallyRevoked: true }));
    let allowLogin = true;

    const handler = createWitsAuthNextHandler({
      appScope: 'admin',
      cookies: {
        accessCookieName: 'adm_acc',
        refreshCookieName: 'adm_ref',
        pkceCookieName: 'adm_pkce',
        impersonationCookieName: 'adm_imp',
      },
      getPublicOrigin: () => PUBLIC_ORIGIN,
      getCookieSecret: () => SECRET,
      getClientId: () => 'satvikease-admin',
      getAuthorizeUrl: () => 'https://auth.example/oauth/authorize',
      isSecureCookie: () => true,
      enableImpersonation: true,
      exchangeCode: async () => ({
        accessToken: 'exchanged_access',
        refreshToken: 'exchanged_refresh',
        expiresInSeconds: 600,
      }),
      refreshTokens: async () => ({
        accessToken: 'refreshed_access',
        refreshToken: 'refreshed_refresh',
        expiresInSeconds: 600,
      }),
      revokeSession: revokeSpy,
      validateEstablishedSession: async () =>
        allowLogin ? { ok: true } : { ok: false, errorCode: 'two_factor_required' },
      fetchSession: async ({ accessToken }) => ({
        ok: true,
        data: { isAuthenticated: true, user: { token: accessToken } },
      }),
    });

    // 1. GET /login mints signed PKCE cookie and redirects to IdP
    const loginRes = await handler.GET(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/login?returnTo=%2Fusers&loginHint=staff%40test.com`),
      { params: Promise.resolve({ action: ['login'] }) },
    );
    expect(loginRes.status).toBe(302);
    const authorizeLoc = new URL(loginRes.headers.get('location') ?? '');
    const state = authorizeLoc.searchParams.get('state') ?? '';
    expect(authorizeLoc.searchParams.get('login_hint')).toBe('staff@test.com');
    const pkceSetCookie = loginRes.headers.getSetCookie().find((c) => c.startsWith('adm_pkce='));
    const pkceVal = decodeURIComponent((pkceSetCookie ?? '').split(';')[0]?.split('=')[1] ?? '');

    // 2. GET /callback rejects invalid 2FA/staff role and revokes upstream tokens
    allowLogin = false;
    const deniedCb = await handler.GET(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/callback?code=auth_code_1&state=${encodeURIComponent(state)}`, {
        cookies: { adm_pkce: pkceVal },
      }),
      { params: Promise.resolve({ action: ['callback'] }) },
    );
    expect(deniedCb.status).toBe(302);
    expect(deniedCb.headers.get('location')).toBe(
      `${PUBLIC_ORIGIN}/login?authError=two_factor_required`,
    );
    expect(revokeSpy).toHaveBeenCalledTimes(1);

    // 3. GET /callback succeeds for valid 2FA staff and sets httpOnly cookies
    allowLogin = true;
    const okCb = await handler.GET(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/callback?code=auth_code_2&state=${encodeURIComponent(state)}`, {
        cookies: { adm_pkce: pkceVal },
      }),
      { params: Promise.resolve({ action: ['callback'] }) },
    );
    expect(okCb.status).toBe(302);
    expect(okCb.headers.get('location')).toBe(`${PUBLIC_ORIGIN}/users`);
    expect(okCb.headers.getSetCookie().some((c) => c.includes('adm_acc=exchanged_access'))).toBe(true);

    // 4. GET /impersonate/consume returns 405 Allow: POST
    const method405 = await handler.GET(makeRequest(`${PUBLIC_ORIGIN}/api/auth/impersonate/consume`), {
      params: Promise.resolve({ action: ['impersonate', 'consume'] }),
    });
    expect(method405.status).toBe(405);
    expect(method405.headers.get('allow')).toBe('POST');

    // 5. POST /logout revokes both normal + impersonation tokens and emits Clear-Site-Data
    const logoutRes = await handler.POST(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/logout`, {
        method: 'POST',
        headers: { origin: PUBLIC_ORIGIN },
        cookies: { adm_acc: 'a1', adm_ref: 'r1', adm_imp: 'imp1' },
      }),
      { params: Promise.resolve({ action: ['logout'] }) },
    );
    expect(logoutRes.status).toBe(200);
    expect(logoutRes.headers.get('clear-site-data')).toBe('"cookies", "storage", "cache"');
    expect(revokeSpy).toHaveBeenCalledTimes(3);
  });

  it('returns 500 BFF_CONFIG_ERROR when config fails (R6-L2) and maps POST /impersonate/consume outages to 502 (R6-M6)', async () => {
    const brokenHandler = createWitsAuthNextHandler({
      appScope: 'admin',
      cookies: {
        accessCookieName: 'adm_acc',
        refreshCookieName: 'adm_ref',
        pkceCookieName: 'adm_pkce',
      },
      getPublicOrigin: () => PUBLIC_ORIGIN,
      getCookieSecret: () => {
        throw new Error('BFF_COOKIE_SECRET missing');
      },
      getClientId: () => 'cid',
      getAuthorizeUrl: () => 'https://auth.example/authorize',
      isSecureCookie: () => true,
    });

    const cfgErrRes = await brokenHandler.GET(makeRequest(`${PUBLIC_ORIGIN}/api/auth/login`), {
      params: Promise.resolve({ action: ['login'] }),
    });
    expect(cfgErrRes.status).toBe(500);
    expect(await cfgErrRes.json()).toMatchObject({ error: { code: 'BFF_CONFIG_ERROR' } });

    let mode: 'network0' | 'typeerror' | 'timeout' | 'badcode' = 'network0';
    const impHandler = createWitsAuthNextHandler({
      appScope: 'storefront',
      cookies: {
        accessCookieName: 'sf_acc',
        refreshCookieName: 'sf_ref',
        pkceCookieName: 'sf_pkce',
        impersonationCookieName: 'sf_imp',
      },
      getPublicOrigin: () => PUBLIC_ORIGIN,
      getCookieSecret: () => SECRET,
      getClientId: () => 'sf',
      getAuthorizeUrl: () => 'https://auth.example/authorize',
      isSecureCookie: () => true,
      enableImpersonation: true,
      consumeImpersonationHandoff: async () => {
        if (mode === 'network0') {
          throw Object.assign(new Error('network'), { statusCode: 0 });
        }
        if (mode === 'typeerror') {
          throw new TypeError('fetch failed');
        }
        if (mode === 'timeout') {
          const e = new Error('timed out');
          e.name = 'TimeoutError';
          throw e;
        }
        throw Object.assign(new Error('expired'), { statusCode: 401 });
      },
    });

    for (const currentMode of ['network0', 'typeerror', 'timeout'] as const) {
      mode = currentMode;
      const outageRes = await impHandler.POST(
        makeRequest(`${PUBLIC_ORIGIN}/api/auth/impersonate/consume`, {
          method: 'POST',
          headers: { origin: PUBLIC_ORIGIN, 'content-type': 'application/json' },
          body: JSON.stringify({ code: 'valid_length_handoff_code_123456' }),
        }),
        { params: Promise.resolve({ action: ['impersonate', 'consume'] }) },
      );
      expect(outageRes.status).toBe(502);
      expect(await outageRes.json()).toMatchObject({ error: { code: 'UPSTREAM_AUTH_UNAVAILABLE' } });
    }

    mode = 'badcode';
    const invalidRes = await impHandler.POST(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/impersonate/consume`, {
        method: 'POST',
        headers: { origin: PUBLIC_ORIGIN, 'content-type': 'application/json' },
        body: JSON.stringify({ code: 'valid_length_handoff_code_123456' }),
      }),
      { params: Promise.resolve({ action: ['impersonate', 'consume'] }) },
    );
    expect(invalidRes.status).toBe(401);
  });

  it('guards createWitsAuthNextProxy inline refresh strictly to same-origin/none navigation (R6-M3)', async () => {
    const refreshMock = vi.fn(async () => ({
      accessToken: 'new_access_tok',
      refreshToken: 'new_refresh_tok',
      expiresInSeconds: 900,
    }));

    const proxy = createWitsAuthNextProxy({
      appScope: 'admin',
      loginPath: '/login',
      defaultReturnTo: '/dashboard',
      accessCookieName: 'adm_acc',
      refreshCookieName: 'adm_ref',
      isSecureCookie: () => true,
      refreshTokens: refreshMock,
      next: (headers) => {
        const res = new Response('ok', { status: 200 });
        if (headers) {
          res.headers.set('x-forwarded-cookie', headers.get('cookie') ?? '');
        }
        return res;
      },
      redirect: (url, status) => new Response(null, { status, headers: { location: url.toString() } }),
    });

    // Cross-site request with missing access cookie must NOT rotate refresh token
    const crossSiteRes = await proxy(
      makeRequest(`${PUBLIC_ORIGIN}/dashboard`, {
        headers: { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document' },
        cookies: { adm_ref: 'ref_only' },
      }),
    );
    expect(crossSiteRes.status).toBe(200);
    expect(refreshMock).not.toHaveBeenCalled();

    // Same-origin document navigation DOES rotate once cleanly
    const sameOriginRes = await proxy(
      makeRequest(`${PUBLIC_ORIGIN}/dashboard`, {
        headers: { 'sec-fetch-site': 'same-origin', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document' },
        cookies: { adm_ref: 'ref_only' },
      }),
    );
    expect(refreshMock).toHaveBeenCalledTimes(1);
    expect(sameOriginRes.headers.get('x-forwarded-cookie')).toContain('adm_acc=new_access_tok');
    expect(sameOriginRes.headers.getSetCookie().some((c) => c.includes('adm_ref=new_refresh_tok'))).toBe(
      true,
    );
  });

  it('enforces BFF API proxy path checks, guardRoute, 401 refresh retry, and R6-L3.5 upstream.body.cancel on oversized content-length', async () => {
    expect(createWitsAuthBffApiProxy).toBe(createBffProxy);

    const cancelSpy = vi.fn(async () => undefined);
    let callCount = 0;

    const proxy = createBffProxy({
      appLabel: 'Storefront',
      getApiOrigin: () => 'https://api.internal.example',
      getPublicOrigin: () => PUBLIC_ORIGIN,
      isSecureCookie: () => true,
      getCookieSecret: () => SECRET,
      accessCookieName: 'sf_acc',
      refreshCookieName: 'sf_ref',
      allowedFirstSegments: new Set(['bookings', 'oversized']),
      guardRoute: ({ joined }) =>
        joined.endsWith('confirm-payment')
          ? new Response(JSON.stringify({ error: { code: 'MOCK_PAYMENT_DISABLED' } }), {
              status: 403,
            })
          : null,
      refreshSession: async () => ({
        accessToken: 'fresh_acc',
        refreshToken: 'fresh_ref',
        expiresInSeconds: 600,
      }),
      fetchImpl: async (input) => {
        callCount += 1;
        const url = String(input);
        if (url.includes('/oversized/')) {
          const fakeStream = {
            getReader: () => {
              throw new Error('should not read body past content-length fast-path');
            },
            cancel: cancelSpy,
          } as unknown as ReadableStream<Uint8Array>;
          return {
            status: 200,
            headers: new Headers({ 'content-length': String(20 * 1024 * 1024) }),
            body: fakeStream,
            arrayBuffer: async () => new ArrayBuffer(0),
          } as unknown as Response;
        }
        if (callCount === 1) {
          return new Response(JSON.stringify({ error: 'expired' }), { status: 401 });
        }
        return new Response(JSON.stringify({ data: { ok: true } }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      },
    });

    // Traversal blocked
    const badPath = await proxy(makeRequest(`${PUBLIC_ORIGIN}/api/v1/%2e%2e/secret`), {
      params: Promise.resolve({ path: ['..', 'secret'] }),
    });
    expect(badPath.status).toBe(400);

    // Custom guardRoute enforced
    const blockedGuard = await proxy(
      makeRequest(`${PUBLIC_ORIGIN}/api/v1/bookings/b1/confirm-payment`, {
        method: 'POST',
        headers: { origin: PUBLIC_ORIGIN },
      }),
      { params: Promise.resolve({ path: ['bookings', 'b1', 'confirm-payment'] }) },
    );
    expect(blockedGuard.status).toBe(403);

    // 401 auto-refresh + retry works cleanly
    const retryOk = await proxy(
      makeRequest(`${PUBLIC_ORIGIN}/api/v1/bookings/b1`, {
        cookies: { sf_acc: 'stale_acc', sf_ref: 'good_ref' },
      }),
      { params: Promise.resolve({ path: ['bookings', 'b1'] }) },
    );
    expect(retryOk.status).toBe(200);
    expect(await retryOk.json()).toEqual({ data: { ok: true } });

    // Oversized Content-Length cancels upstream body before returning 502 (R6-L3.5)
    const oversizedRes = await proxy(makeRequest(`${PUBLIC_ORIGIN}/api/v1/oversized/export`), {
      params: Promise.resolve({ path: ['oversized', 'export'] }),
    });
    expect(oversizedRes.status).toBe(502);
    expect(await oversizedRes.json()).toMatchObject({
      error: { code: 'UPSTREAM_RESPONSE_TOO_LARGE' },
    });
    expect(cancelSpy).toHaveBeenCalledTimes(1);
  });

  it('sets private no-store + Vary on returning signed guest sessions (R7-M4) and evaluates lazy trustedClientIpHeader per request (R7-L2)', async () => {
    let dynamicIpHeader: string | undefined = 'x-real-ip';
    let shouldThrowIpHeader = false;
    const forwardedIpValues: Array<string | null> = [];

    const proxy = createBffProxy({
      appLabel: 'Storefront',
      getApiOrigin: () => 'https://api.internal.example',
      getPublicOrigin: () => PUBLIC_ORIGIN,
      isSecureCookie: () => true,
      getCookieSecret: () => SECRET,
      trustedClientIpHeader: () => {
        if (shouldThrowIpHeader) {
          throw new Error('Missing IP header config');
        }
        return dynamicIpHeader;
      },
      accessCookieName: 'sf_acc',
      refreshCookieName: 'sf_ref',
      guestSessionCookieName: 'se_guest_sid',
      allowedFirstSegments: new Set(['bookings']),
      fetchImpl: async (_input, init) => {
        const hdrs = new Headers(init?.headers);
        forwardedIpValues.push(hdrs.get('x-forwarded-for'));
        return new Response(JSON.stringify({ data: { guestOk: true } }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      },
    });

    const signedGuestCookie = await signGuestSessionId('se_guest_abcdefgh12345678', SECRET);

    const returningGuestRes = await proxy(
      makeRequest(`${PUBLIC_ORIGIN}/api/v1/bookings/hold`, {
        cookies: { se_guest_sid: signedGuestCookie },
        headers: {
          'x-real-ip': '203.0.113.10',
          'cf-connecting-ip': '198.51.100.25',
        },
      }),
      { params: Promise.resolve({ path: ['bookings', 'hold'] }) },
    );
    expect(returningGuestRes.status).toBe(200);
    expect(returningGuestRes.headers.getSetCookie()).toHaveLength(0);
    expect(returningGuestRes.headers.get('cache-control')).toBe('private, no-store');
    expect(returningGuestRes.headers.get('vary')).toBe('Cookie, Origin, Sec-Fetch-Site');
    expect(forwardedIpValues[0]).toBe('203.0.113.10');

    // Lazy header change applies on subsequent request without recreating proxy
    dynamicIpHeader = 'cf-connecting-ip';
    const rotatedHeaderRes = await proxy(
      makeRequest(`${PUBLIC_ORIGIN}/api/v1/bookings/hold`, {
        cookies: { se_guest_sid: signedGuestCookie },
        headers: {
          'x-real-ip': '203.0.113.10',
          'cf-connecting-ip': '198.51.100.25',
        },
      }),
      { params: Promise.resolve({ path: ['bookings', 'hold'] }) },
    );
    expect(rotatedHeaderRes.status).toBe(200);
    expect(forwardedIpValues[1]).toBe('198.51.100.25');

    // Throwing lazy getter fails closed with 500 BFF_CONFIG_ERROR
    shouldThrowIpHeader = true;
    const configErrRes = await proxy(makeRequest(`${PUBLIC_ORIGIN}/api/v1/bookings/hold`), {
      params: Promise.resolve({ path: ['bookings', 'hold'] }),
    });
    expect(configErrRes.status).toBe(500);
    expect(await configErrRes.json()).toMatchObject({
      error: { code: 'BFF_CONFIG_ERROR' },
    });
  });

  it('revokes upstream tokens on rejected GET /session & unrotated refresh (R7-M5) and guards customPostActions statusCode=0 -> 502 (R7-L2)', async () => {
    const revokeCalls: Array<{
      readonly accessToken?: string | undefined;
      readonly refreshToken?: string | undefined;
    }> = [];

    const handler = createWitsAuthNextHandler({
      appScope: 'admin',
      cookies: {
        accessCookieName: 'adm_acc',
        refreshCookieName: 'adm_ref',
        pkceCookieName: 'adm_pkce',
      },
      getPublicOrigin: () => PUBLIC_ORIGIN,
      getCookieSecret: () => SECRET,
      getClientId: () => 'satvikease-admin',
      getAuthorizeUrl: () => 'https://auth.example/oauth/authorize',
      isSecureCookie: () => true,
      enableRefreshSessionGet: true,
      refreshTokens: async () => ({
        accessToken: 'new_acc_unrotated',
        expiresInSeconds: 600,
      }),
      validateEstablishedSession: async () => ({
        ok: false,
        errorCode: 'two_factor_required',
      }),
      fetchSession: async () => ({
        ok: false,
        errorCode: 'TWO_FACTOR_REQUIRED',
        errorMessage: '2FA required.',
      }),
      revokeSession: async ({ accessToken, refreshToken }) => {
        revokeCalls.push({ accessToken, refreshToken });
        return { upstreamRevoked: true, locallyRevoked: true };
      },
      customPostActions: {
        'dev-switch': {
          hasBody: true,
          requireJsonContentType: true,
          handler: async () => {
            throw Object.assign(new Error('Upstream reset'), {
              statusCode: 0,
              errorCode: 'UPSTREAM_DOWN',
            });
          },
        },
      },
    });

    // 1. Active token rejected by fetchSession triggers best-effort revokeSession before clearing cookies
    const activeRejected = await handler.GET(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/session`, {
        cookies: { adm_acc: 'bad_acc', adm_ref: 'cur_ref_1' },
      }),
      { params: Promise.resolve({ action: ['session'] }) },
    );
    expect(activeRejected.status).toBe(200);
    expect(await activeRejected.json()).toEqual({ data: { isAuthenticated: false, user: null } });
    expect(revokeCalls[0]).toEqual({ accessToken: 'bad_acc', refreshToken: 'cur_ref_1' });

    // 2. Inline refresh on GET /session rejected by fetchSession falls back to incoming refreshToken
    const inlineRejected = await handler.GET(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/session`, {
        cookies: { adm_ref: 'cur_ref_2' },
      }),
      { params: Promise.resolve({ action: ['session'] }) },
    );
    expect(inlineRejected.status).toBe(200);
    expect(revokeCalls[1]).toEqual({
      accessToken: 'new_acc_unrotated',
      refreshToken: 'cur_ref_2',
    });

    // 3. GET /refresh-session rejected falls back to incoming refreshToken when refreshed.refreshToken omitted
    const refreshGetRejected = await handler.GET(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/refresh-session?returnTo=%2Fusers`, {
        headers: {
          'sec-fetch-site': 'same-origin',
          'sec-fetch-mode': 'navigate',
          'sec-fetch-dest': 'document',
        },
        cookies: { adm_ref: 'cur_ref_3' },
      }),
      { params: Promise.resolve({ action: ['refresh-session'] }) },
    );
    expect(refreshGetRejected.status).toBe(302);
    expect(revokeCalls[2]).toEqual({
      accessToken: 'new_acc_unrotated',
      refreshToken: 'cur_ref_3',
    });

    // 4. POST /refresh rejected falls back to incoming refreshToken when refreshed.refreshToken omitted
    const postRefreshRejected = await handler.POST(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/refresh`, {
        method: 'POST',
        headers: { origin: PUBLIC_ORIGIN },
        cookies: { adm_ref: 'cur_ref_4' },
      }),
      { params: Promise.resolve({ action: ['refresh'] }) },
    );
    expect(postRefreshRejected.status).toBe(403);
    expect(revokeCalls[3]).toEqual({
      accessToken: 'new_acc_unrotated',
      refreshToken: 'cur_ref_4',
    });

    // 5. customPostActions throwing statusCode=0 maps cleanly to HTTP 502 instead of RangeError
    const customErrRes = await handler.POST(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/dev-switch`, {
        method: 'POST',
        headers: { origin: PUBLIC_ORIGIN, 'content-type': 'application/json' },
        body: JSON.stringify({ role: 'ops_admin' }),
      }),
      { params: Promise.resolve({ action: ['dev-switch'] }) },
    );
    expect(customErrRes.status).toBe(502);
    expect(await customErrRes.json()).toEqual({
      error: { code: 'UPSTREAM_DOWN', message: 'Upstream reset' },
    });
  });

  it('preserves ValidateEstablishedSessionResult errorCode and invokes revokeSession in createWitsAuthNextProxy (R7-M5)', async () => {
    const revokeSpy = vi.fn(async () => ({ upstreamRevoked: true, locallyRevoked: true }));
    let returnBooleanFalse = false;

    const proxy = createWitsAuthNextProxy({
      appScope: 'admin',
      loginPath: '/login',
      defaultReturnTo: '/dashboard',
      accessCookieName: 'adm_acc',
      refreshCookieName: 'adm_ref',
      isSecureCookie: () => true,
      refreshTokens: async () => ({
        accessToken: 'proxy_acc_1',
        expiresInSeconds: 600,
      }),
      validateRefreshedSession: async (_tokens, _req, meta) => {
        expect(meta.incomingRefreshToken).toBe(returnBooleanFalse ? 'proxy_ref_2' : 'proxy_ref_1');
        if (returnBooleanFalse) {
          return false;
        }
        return { ok: false, errorCode: 'two_factor_required' };
      },
      revokeSession: revokeSpy,
      next: (forwardedHeaders) =>
        new Response('next', {
          status: 200,
          headers: forwardedHeaders
            ? { 'x-forwarded-cookie': forwardedHeaders.get('cookie') ?? '' }
            : {},
        }),
      redirect: (url, status) =>
        new Response(null, { status, headers: { location: url.toString() } }),
    });

    const mfaRes = await proxy(
      makeRequest(`${PUBLIC_ORIGIN}/dashboard`, {
        headers: {
          'sec-fetch-site': 'same-origin',
          'sec-fetch-mode': 'navigate',
          'sec-fetch-dest': 'document',
        },
        cookies: { adm_ref: 'proxy_ref_1' },
      }),
    );
    expect(mfaRes.status).toBe(307);
    expect(mfaRes.headers.get('location')).toBe(
      `${PUBLIC_ORIGIN}/login?returnTo=%2Fdashboard&authError=two_factor_required`,
    );
    expect(revokeSpy).toHaveBeenCalledTimes(1);
    expect(revokeSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        accessToken: 'proxy_acc_1',
        refreshToken: 'proxy_ref_1',
      }),
    );
    expect(
      mfaRes.headers.getSetCookie().some((c) => c.startsWith('adm_acc=;') && c.includes('Max-Age=0')),
    ).toBe(true);
    expect(
      mfaRes.headers.getSetCookie().some((c) => c.startsWith('adm_ref=;') && c.includes('Max-Age=0')),
    ).toBe(true);

    returnBooleanFalse = true;
    const roleRes = await proxy(
      makeRequest(`${PUBLIC_ORIGIN}/dashboard`, {
        headers: {
          'sec-fetch-site': 'same-origin',
          'sec-fetch-mode': 'navigate',
          'sec-fetch-dest': 'document',
        },
        cookies: { adm_ref: 'proxy_ref_2' },
      }),
    );
    expect(roleRes.status).toBe(307);
    expect(roleRes.headers.get('location')).toBe(
      `${PUBLIC_ORIGIN}/login?returnTo=%2Fdashboard&authError=forbidden_staff_role`,
    );
  });

  it('preserves rotated Set-Cookie and forwarded cookies on post-refresh 5xx errors in createWitsAuthNextProxy and createWitsAuthNextHandler (1.4.2)', async () => {
    let validationMode: '503' | 'network' | '401' = '503';
    const proxy = createWitsAuthNextProxy({
      appScope: 'admin',
      loginPath: '/login',
      defaultReturnTo: '/dashboard',
      accessCookieName: 'adm_acc',
      refreshCookieName: 'adm_ref',
      isSecureCookie: () => true,
      refreshTokens: async () => ({
        accessToken: 'proxy_acc_rot',
        refreshToken: 'proxy_ref_rot',
        expiresInSeconds: 600,
      }),
      validateRefreshedSession: async () => {
        if (validationMode === '401') {
          throw Object.assign(new Error('Invalid token'), { statusCode: 401 });
        }
        if (validationMode === 'network') {
          throw new TypeError('fetch failed');
        }
        throw Object.assign(new Error('Upstream unavailable'), { statusCode: 503 });
      },
      next: (forwardedHeaders) =>
        new Response('next', {
          status: 200,
          headers: forwardedHeaders
            ? { 'x-forwarded-cookie': forwardedHeaders.get('cookie') ?? '' }
            : {},
        }),
      redirect: (url, status) =>
        new Response(null, { status, headers: { location: url.toString() } }),
    });

    const res503 = await proxy(
      makeRequest(`${PUBLIC_ORIGIN}/dashboard`, {
        headers: {
          'sec-fetch-site': 'same-origin',
          'sec-fetch-mode': 'navigate',
          'sec-fetch-dest': 'document',
        },
        cookies: { adm_ref: 'proxy_rt_in_503' },
      }),
    );
    expect(res503.status).toBe(200);
    expect(res503.headers.get('x-forwarded-cookie')).toContain('adm_acc=proxy_acc_rot');
    expect(res503.headers.get('x-forwarded-cookie')).toContain('adm_ref=proxy_ref_rot');
    expect(res503.headers.getSetCookie().some((c) => c.startsWith('adm_acc=proxy_acc_rot;'))).toBe(
      true,
    );
    expect(res503.headers.getSetCookie().some((c) => c.startsWith('adm_ref=proxy_ref_rot;'))).toBe(
      true,
    );

    validationMode = 'network';
    const resNetwork = await proxy(
      makeRequest(`${PUBLIC_ORIGIN}/dashboard`, {
        headers: {
          'sec-fetch-site': 'same-origin',
          'sec-fetch-mode': 'navigate',
          'sec-fetch-dest': 'document',
        },
        cookies: { adm_ref: 'proxy_rt_in_net' },
      }),
    );
    expect(resNetwork.status).toBe(200);
    expect(
      resNetwork.headers.getSetCookie().some((c) => c.startsWith('adm_acc=proxy_acc_rot;')),
    ).toBe(true);
    expect(
      resNetwork.headers.getSetCookie().some((c) => c.startsWith('adm_ref=proxy_ref_rot;')),
    ).toBe(true);

    validationMode = '401';
    const res401 = await proxy(
      makeRequest(`${PUBLIC_ORIGIN}/dashboard`, {
        headers: {
          'sec-fetch-site': 'same-origin',
          'sec-fetch-mode': 'navigate',
          'sec-fetch-dest': 'document',
        },
        cookies: { adm_ref: 'proxy_rt_in_401' },
      }),
    );
    expect(res401.status).toBe(307);
    expect(
      res401.headers.getSetCookie().some((c) => c.startsWith('adm_acc=;') && c.includes('Max-Age=0')),
    ).toBe(true);
    expect(
      res401.headers.getSetCookie().some((c) => c.startsWith('adm_ref=;') && c.includes('Max-Age=0')),
    ).toBe(true);

    let rotCounter = 0;
    const handler = createWitsAuthNextHandler({
      appScope: 'admin',
      cookies: {
        accessCookieName: 'adm_acc',
        refreshCookieName: 'adm_ref',
        pkceCookieName: 'adm_pkce',
      },
      getPublicOrigin: () => PUBLIC_ORIGIN,
      getCookieSecret: () => SECRET,
      getClientId: () => 'satvikease-admin',
      getAuthorizeUrl: () => 'https://auth.example/oauth/authorize',
      isSecureCookie: () => true,
      enableRefreshSessionGet: true,
      enablePostRefresh: true,
      enablePostClearStaleSession: true,
      refreshTokens: async () => {
        rotCounter += 1;
        return {
          accessToken: `rot_acc_${rotCounter}`,
          refreshToken: `rot_ref_${rotCounter}`,
          expiresInSeconds: 600,
        };
      },
      validateEstablishedSession: async () => {
        throw Object.assign(new Error('Upstream me unavailable'), { statusCode: 503 });
      },
      fetchSession: async ({ accessToken }) => {
        if (accessToken === 'expired_acc') {
          throw Object.assign(new Error('Expired'), { statusCode: 401 });
        }
        throw Object.assign(new Error('Upstream me unavailable'), { statusCode: 503 });
      },
    });

    const expectRotatedCookies = (res: Response, idx: number): void => {
      const cookies = res.headers.getSetCookie();
      expect(cookies.some((c) => c.startsWith(`adm_acc=rot_acc_${idx};`))).toBe(true);
      expect(cookies.some((c) => c.startsWith(`adm_ref=rot_ref_${idx};`))).toBe(true);
    };

    const sessRes = await handler.GET(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/session`, {
        cookies: { adm_ref: 'handler_rt_1' },
      }),
      { params: Promise.resolve({ action: ['session'] }) },
    );
    expect(sessRes.status).toBe(200);
    expectRotatedCookies(sessRes, 1);

    const refreshGetRes = await handler.GET(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/refresh-session?returnTo=%2Fusers`, {
        headers: {
          'sec-fetch-site': 'same-origin',
          'sec-fetch-mode': 'navigate',
          'sec-fetch-dest': 'document',
        },
        cookies: { adm_ref: 'handler_rt_2' },
      }),
      { params: Promise.resolve({ action: ['refresh-session'] }) },
    );
    expect(refreshGetRes.status).toBe(503);
    expectRotatedCookies(refreshGetRes, 2);

    const postRefreshRes = await handler.POST(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/refresh`, {
        method: 'POST',
        headers: { origin: PUBLIC_ORIGIN },
        cookies: { adm_ref: 'handler_rt_3' },
      }),
      { params: Promise.resolve({ action: ['refresh'] }) },
    );
    expect(postRefreshRes.status).toBe(503);
    expectRotatedCookies(postRefreshRes, 3);

    const clearStale401Res = await handler.POST(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/clear-stale-session`, {
        method: 'POST',
        headers: { origin: PUBLIC_ORIGIN },
        cookies: { adm_acc: 'expired_acc', adm_ref: 'handler_rt_4' },
      }),
      { params: Promise.resolve({ action: ['clear-stale-session'] }) },
    );
    expect(clearStale401Res.status).toBe(503);
    expectRotatedCookies(clearStale401Res, 4);

    const clearStaleRefreshOnlyRes = await handler.POST(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/clear-stale-session`, {
        method: 'POST',
        headers: { origin: PUBLIC_ORIGIN },
        cookies: { adm_ref: 'handler_rt_5' },
      }),
      { params: Promise.resolve({ action: ['clear-stale-session'] }) },
    );
    expect(clearStaleRefreshOnlyRes.status).toBe(503);
    expectRotatedCookies(clearStaleRefreshOnlyRes, 5);
  });

  it('splits oversized >4KB ML-DSA-65 cookies into <4KB chunks, clears stale chunks, and reassembles across header and store', () => {
    // Realistic ~5.4 KB ML-DSA-65 JWT (header.payload.signature)
    const headerSeg = 'eyJhbGciOiJNTC1EU0EtNjUiLCJ0eXAiOiJhdCtqd3QiLCJraWQiOiJraWRfcHFjXzEifQ';
    const payloadSeg = 'eyJzdWIiOiJ1c3JfcHFjXzEiLCJzY29wZSI6Im9wZW5pZCBwcm9maWxlIHJvbGU6c3VwZXJfYWRtaW4ifQ';
    const sigSeg = 'S'.repeat(5100);
    const largeJwt = `${headerSeg}.${payloadSeg}.${sigSeg}`;
    expect(largeJwt.length).toBeGreaterThan(5200);

    // 1. Short values stay unchunked and expire stale chunks when transitioning chunked -> unchunked
    const shortEntries = splitBffCookieValue('adm_acc', 'short_token');
    expect(shortEntries).toEqual([{ name: 'adm_acc', value: 'short_token' }]);

    const staleReq = makeRequest(PUBLIC_ORIGIN, {
      cookies: { 'adm_acc.0': 'old0', 'adm_acc.1': 'old1' },
    });
    const transitionHeaders = serializeBffSetCookieChunked('adm_acc', 'short_token', {
      maxAgeSeconds: 900,
      secure: true,
      existingRequest: staleReq,
    });
    expect(transitionHeaders.some((h) => h.startsWith('adm_acc=short_token;'))).toBe(true);
    expect(transitionHeaders.some((h) => h.startsWith('adm_acc.0=;') && h.includes('Max-Age=0'))).toBe(
      true,
    );
    expect(transitionHeaders.some((h) => h.startsWith('adm_acc.1=;') && h.includes('Max-Age=0'))).toBe(
      true,
    );

    // 2. Large ML-DSA-65 token splits cleanly, keeps every Set-Cookie < 4096 bytes, and expires unchunked cookie
    const chunkedHeaders = serializeBffSetCookieChunked('adm_acc', largeJwt, {
      maxAgeSeconds: 900,
      secure: true,
    });
    expect(chunkedHeaders.some((h) => h.startsWith('adm_acc=;') && h.includes('Max-Age=0'))).toBe(
      true,
    );
    expect(chunkedHeaders.some((h) => h.startsWith('adm_acc.0='))).toBe(true);
    expect(chunkedHeaders.some((h) => h.startsWith('adm_acc.1='))).toBe(true);
    for (const h of chunkedHeaders) {
      expect(h.length).toBeLessThan(4096);
    }

    // Parse emitted chunk cookies and reassemble via Cookie header AND NextRequest-like store
    const jar: Record<string, string> = {};
    for (const h of chunkedHeaders) {
      const nv = h.split(';')[0] ?? '';
      const eq = nv.indexOf('=');
      const cname = nv.slice(0, eq);
      const cval = decodeURIComponent(nv.slice(eq + 1));
      if (h.includes('Max-Age=0')) {
        delete jar[cname];
      } else {
        jar[cname] = cval;
      }
    }
    expect(readRequestCookie(makeRequest(PUBLIC_ORIGIN, { cookies: jar }), 'adm_acc')).toBe(
      largeJwt,
    );

    const nextStyleStore = {
      get: (n: string) => (jar[n] !== undefined ? { value: jar[n] } : undefined),
      getAll: () => Object.entries(jar).map(([name, value]) => ({ name, value })),
    };
    expect(readCookieFromStore(nextStyleStore, 'adm_acc')).toBe(largeJwt);
    expect(
      readRequestCookie(
        { url: PUBLIC_ORIGIN, headers: new Headers(), cookies: nextStyleStore },
        'adm_acc',
      ),
    ).toBe(largeJwt);

    // 3. UTF-8 surrogate pair & percent-encoded boundary safety
    const utf8Value = '😀🚀€'.repeat(600);
    const utf8Entries = splitBffCookieValue('utf8_ck', utf8Value, 100);
    for (const entry of utf8Entries) {
      expect(encodeURIComponent(entry.value).length).toBeLessThanOrEqual(100);
      expect(decodeURIComponent(encodeURIComponent(entry.value))).toBe(entry.value);
    }
    expect(utf8Entries.map((e) => e.value).join('')).toBe(utf8Value);

    // 4. Shrinking from 3 chunks -> 2 chunks expires .2, and serializeBffDeleteCookie expires all
    const threeChunkReq = makeRequest(PUBLIC_ORIGIN, {
      cookies: { 'shrink.0': 'a', 'shrink.1': 'b', 'shrink.2': 'c' },
    });
    const shrinkHeaders = serializeBffSetCookieChunked('shrink', 'x'.repeat(150), {
      maxAgeSeconds: 300,
      secure: true,
      maxChunkBytes: 100,
      existingRequest: threeChunkReq,
    });
    expect(shrinkHeaders.some((h) => h.startsWith('shrink.2=;') && h.includes('Max-Age=0'))).toBe(
      true,
    );
    const deleteHeaders = serializeBffDeleteCookie('shrink', {
      secure: true,
      existingRequest: threeChunkReq,
    });
    for (const cname of ['shrink', 'shrink.0', 'shrink.1', 'shrink.2']) {
      expect(deleteHeaders.some((h) => h.startsWith(`${cname}=;`) && h.includes('Max-Age=0'))).toBe(
        true,
      );
    }
  });

  it('handles ~5.4 KB ML-DSA-65 access & impersonation tokens end-to-end across NextHandler, NextProxy & BffProxy', async () => {
    const mlDsaAccess = `eyJhbGciOiJNTC1EU0EtNjUiLCJ0eXAiOiJhdCtqd3QifQ.${'A'.repeat(300)}.${'B'.repeat(5000)}`;
    const mlDsaRotatedAccess = `eyJhbGciOiJNTC1EU0EtNjUiLCJ0eXAiOiJhdCtqd3QifQ.${'C'.repeat(300)}.${'D'.repeat(5000)}`;
    const mlDsaImpersonation = `eyJhbGciOiJNTC1EU0EtNjUiLCJ0eXAiOiJhdCtqd3QifQ.${'I'.repeat(300)}.${'J'.repeat(5000)}`;
    const extractJar = (setCookies: readonly string[]): Record<string, string> => {
      const jar: Record<string, string> = {};
      for (const line of setCookies) {
        expect(line.length).toBeLessThan(4096);
        const nv = line.split(';')[0] ?? '';
        const eq = nv.indexOf('=');
        const k = nv.slice(0, eq);
        const v = decodeURIComponent(nv.slice(eq + 1));
        if (line.includes('Max-Age=0')) {
          delete jar[k];
        } else {
          jar[k] = v;
        }
      }
      return jar;
    };

    const refreshHandlerSpy = vi.fn(async () => ({
      accessToken: mlDsaRotatedAccess,
      refreshToken: 'opaque_ref_2',
      expiresInSeconds: 900,
    }));

    const handler = createWitsAuthNextHandler({
      appScope: 'admin',
      cookies: {
        accessCookieName: 'adm_acc',
        refreshCookieName: 'adm_ref',
        pkceCookieName: 'adm_pkce',
        impersonationCookieName: 'sf_imp',
      },
      getPublicOrigin: () => PUBLIC_ORIGIN,
      getCookieSecret: () => SECRET,
      getClientId: () => 'satvikease-admin',
      getAuthorizeUrl: () => 'https://auth.example/oauth/authorize',
      isSecureCookie: () => true,
      enableImpersonation: true,
      exchangeCode: async () => ({
        accessToken: mlDsaAccess,
        refreshToken: 'opaque_ref_1',
        expiresInSeconds: 900,
      }),
      validateEstablishedSession: async () => ({ ok: true }),
      fetchSession: async ({ accessToken, isImpersonation }) => ({
        ok: true,
        data: { isAuthenticated: true, isImpersonation, seenTokenLen: accessToken.length },
      }),
      refreshTokens: refreshHandlerSpy,
      consumeImpersonationHandoff: async () => ({
        accessToken: mlDsaImpersonation,
        expiresInSeconds: 600,
        sessionId: 'imp_1',
        targetUserId: 'cust_1',
        ticketRef: 'TKT-1',
        expiresAtEpochSec: 9_999_999_999,
      }),
    });

    // 1. Login -> Callback chunks ML-DSA-65 access token under < 4096 bytes
    const loginRes = await handler.GET(makeRequest(`${PUBLIC_ORIGIN}/api/auth/login`), {
      params: Promise.resolve({ action: ['login'] }),
    });
    const pkceJar = extractJar(loginRes.headers.getSetCookie());
    const authUrl = new URL(loginRes.headers.get('location')!);
    const state = authUrl.searchParams.get('state')!;
    const cbRes = await handler.GET(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/callback?code=c_pqc&state=${state}`, {
        cookies: { adm_pkce: pkceJar['adm_pkce']! },
      }),
      { params: Promise.resolve({ action: ['callback'] }) },
    );
    expect(cbRes.status).toBe(302);
    const sessionJar = extractJar(cbRes.headers.getSetCookie());
    expect(sessionJar['adm_acc']).toBeUndefined();
    expect(sessionJar['adm_acc.0']).toBeDefined();
    expect(sessionJar['adm_acc.1']).toBeDefined();
    expect(sessionJar['adm_ref']).toBe('opaque_ref_1');

    // 2. Session endpoint reassembles chunked access cookie without refreshing
    const sessRes = await handler.GET(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/session`, { cookies: sessionJar }),
      { params: Promise.resolve({ action: ['session'] }) },
    );
    expect(sessRes.status).toBe(200);
    expect((await sessRes.json()).data).toEqual({
      isAuthenticated: true,
      isImpersonation: false,
      seenTokenLen: mlDsaAccess.length,
    });
    expect(refreshHandlerSpy).not.toHaveBeenCalled();

    // 3. Impersonation consume chunks ~5.4 KB impersonation cookie, and logout clears all chunks
    const impRes = await handler.POST(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/impersonate/consume`, {
        method: 'POST',
        headers: { origin: PUBLIC_ORIGIN, 'content-type': 'application/json' },
        body: JSON.stringify({ code: 'handoff_code_at_least_20_chars' }),
      }),
      { params: Promise.resolve({ action: ['impersonate', 'consume'] }) },
    );
    expect(impRes.status).toBe(200);
    const impJar = extractJar(impRes.headers.getSetCookie());
    expect(impJar['sf_imp.0']).toBeDefined();
    expect(impJar['sf_imp.1']).toBeDefined();

    const logoutRes = await handler.POST(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/logout`, {
        method: 'POST',
        headers: { origin: PUBLIC_ORIGIN },
        cookies: { ...sessionJar, ...impJar },
      }),
      { params: Promise.resolve({ action: ['logout'] }) },
    );
    const logoutSetCookies = logoutRes.headers.getSetCookie();
    for (const expectedCleared of ['adm_acc', 'adm_acc.0', 'adm_acc.1', 'adm_ref', 'sf_imp', 'sf_imp.0', 'sf_imp.1']) {
      expect(
        logoutSetCookies.some((c) => c.startsWith(`${expectedCleared}=;`) && c.includes('Max-Age=0')),
      ).toBe(true);
    }

    // 4. NextProxy: reads chunked access cookie without refreshing, and on refresh forwards chunked cookies
    const proxyRefreshSpy = vi.fn(async () => ({
      accessToken: mlDsaRotatedAccess,
      refreshToken: 'opaque_ref_3',
      expiresInSeconds: 900,
    }));
    let capturedProxyHeaders: Headers | undefined;
    const nextProxy = createWitsAuthNextProxy<Response>({
      appScope: 'admin',
      loginPath: '/login',
      defaultReturnTo: '/dashboard',
      accessCookieName: 'adm_acc',
      refreshCookieName: 'adm_ref',
      isSecureCookie: () => true,
      refreshTokens: proxyRefreshSpy,
      next: (forwarded) => {
        capturedProxyHeaders = forwarded;
        return new Response(null, { status: 200 });
      },
      redirect: (url, status) => new Response(null, { status, headers: { location: url.toString() } }),
    });

    const passRes = await nextProxy(makeRequest(`${PUBLIC_ORIGIN}/dashboard`, { cookies: sessionJar }));
    expect(passRes.status).toBe(200);
    expect(proxyRefreshSpy).not.toHaveBeenCalled();

    const rotatedProxyRes = await nextProxy(
      makeRequest(`${PUBLIC_ORIGIN}/dashboard`, {
        headers: {
          'sec-fetch-site': 'same-origin',
          'sec-fetch-mode': 'navigate',
          'sec-fetch-dest': 'document',
        },
        cookies: { adm_ref: 'opaque_ref_2' },
      }),
    );
    expect(rotatedProxyRes.status).toBe(200);
    expect(proxyRefreshSpy).toHaveBeenCalledTimes(1);
    const forwardedCookieHdr = capturedProxyHeaders?.get('cookie') ?? '';
    expect(
      readRequestCookie(makeRequest(`${PUBLIC_ORIGIN}/dashboard`, { headers: { cookie: forwardedCookieHdr } }), 'adm_acc'),
    ).toBe(mlDsaRotatedAccess);
    const proxySetJar = extractJar(rotatedProxyRes.headers.getSetCookie());
    expect(proxySetJar['adm_acc.0']).toBeDefined();
    expect(proxySetJar['adm_acc.1']).toBeDefined();

    // 5. BffProxy: forwards full ~5.4 KB Bearer token from chunked cookie, refreshes into chunks, clears chunks on 401
    let upstreamAuthSeen: string | null = null;
    let bffRefreshCalls = 0;
    let forceUpstream401 = false;
    const bffFetch: typeof globalThis.fetch = async (_input, init) => {
      const h = new Headers(init?.headers);
      upstreamAuthSeen = h.get('authorization');
      if (forceUpstream401 || upstreamAuthSeen === 'Bearer expired_trigger') {
        return new Response(JSON.stringify({ error: { code: 'EXPIRED' } }), { status: 401 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };
    const bffProxy = createBffProxy({
      appLabel: 'Admin',
      getApiOrigin: () => 'https://api.example',
      getPublicOrigin: () => PUBLIC_ORIGIN,
      isSecureCookie: () => true,
      accessCookieName: 'adm_acc',
      refreshCookieName: 'adm_ref',
      allowedFirstSegments: new Set(['admin']),
      refreshSession: async () => {
        bffRefreshCalls += 1;
        if (bffRefreshCalls === 2) {
          throw Object.assign(new Error('Invalid refresh'), { statusCode: 401 });
        }
        return {
          accessToken: mlDsaRotatedAccess,
          refreshToken: 'opaque_ref_4',
          expiresInSeconds: 900,
        };
      },
      fetchImpl: bffFetch,
    });

    const bffOk = await bffProxy(
      makeRequest(`${PUBLIC_ORIGIN}/api/v1/admin/overview`, { cookies: sessionJar }),
      { params: Promise.resolve({ path: ['admin', 'overview'] }) },
    );
    expect(bffOk.status).toBe(200);
    expect(upstreamAuthSeen).toBe(`Bearer ${mlDsaAccess}`);
    expect(bffRefreshCalls).toBe(0);

    const bffRefreshed = await bffProxy(
      makeRequest(`${PUBLIC_ORIGIN}/api/v1/admin/overview`, {
        cookies: { adm_acc: 'expired_trigger', adm_ref: 'opaque_ref_3' },
      }),
      { params: Promise.resolve({ path: ['admin', 'overview'] }) },
    );
    expect(bffRefreshed.status).toBe(200);
    expect(upstreamAuthSeen).toBe(`Bearer ${mlDsaRotatedAccess}`);
    const bffJar = extractJar(bffRefreshed.headers.getSetCookie());
    expect(bffJar['adm_acc.0']).toBeDefined();
    expect(bffJar['adm_acc.1']).toBeDefined();

    forceUpstream401 = true;
    const bffCleared = await bffProxy(
      makeRequest(`${PUBLIC_ORIGIN}/api/v1/admin/overview`, {
        cookies: { ...sessionJar, adm_ref: 'bad_refresh' },
      }),
      { params: Promise.resolve({ path: ['admin', 'overview'] }) },
    );
    expect(bffCleared.status).toBe(401);
    const clearedBffCookies = bffCleared.headers.getSetCookie();
    expect(clearedBffCookies.some((c) => c.startsWith('adm_acc.0=;') && c.includes('Max-Age=0'))).toBe(
      true,
    );
    expect(clearedBffCookies.some((c) => c.startsWith('adm_acc.1=;') && c.includes('Max-Age=0'))).toBe(
      true,
    );
  });

  it('emits validated RP-Initiated logoutRedirectUrl on POST /api/auth/logout and enforces safe OIDC prompt precedence on GET /api/auth/login', async () => {
    const handler = createWitsAuthNextHandler({
      appScope: 'admin',
      cookies: {
        accessCookieName: 'adm_acc',
        refreshCookieName: 'adm_ref',
        pkceCookieName: 'adm_pkce',
      },
      getPublicOrigin: () => PUBLIC_ORIGIN,
      getCookieSecret: () => SECRET,
      getClientId: () => 'satvikease-admin-portal',
      getAuthorizeUrl: () => 'https://idp.example/auth/authorize',
      getLogoutEndpoint: () => 'https://idp.example/auth/logout',
      isSecureCookie: () => true,
      loginPagePath: '/login',
      postLogoutRedirectPath: '/login',
      authorizeStaticParams: { prompt: 'login' },
      revokeSession: async () => ({ upstreamRevoked: true, locallyRevoked: true }),
    });

    // Server-enforced authorizeStaticParams.prompt='login' overrides client query ?prompt=none
    const loginRes = await handler.GET(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/login?returnTo=/dashboard&prompt=none`),
      { params: Promise.resolve({ action: ['login'] }) },
    );
    expect(loginRes.status).toBe(302);
    const authUrl = new URL(loginRes.headers.get('location')!);
    expect(authUrl.searchParams.get('prompt')).toBe('login');

    // POST /api/auth/logout returns clean RP-Initiated logoutRedirectUrl
    const logoutRes = await handler.POST(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/logout`, {
        method: 'POST',
        headers: { origin: PUBLIC_ORIGIN },
        cookies: { adm_acc: 'at_1', adm_ref: 'rt_1' },
      }),
      { params: Promise.resolve({ action: ['logout'] }) },
    );
    expect(logoutRes.status).toBe(200);
    const logoutJson = (await logoutRes.json()) as {
      readonly data: {
        readonly loggedOut: boolean;
        readonly upstreamRevoked: boolean;
        readonly locallyRevoked: boolean;
        readonly logoutRedirectUrl?: string;
      };
    };
    expect(logoutJson.data.loggedOut).toBe(true);
    expect(logoutJson.data.logoutRedirectUrl).toBe(
      `https://idp.example/auth/logout?client_id=satvikease-admin-portal&post_logout_redirect_uri=${encodeURIComponent(`${PUBLIC_ORIGIN}/login`)}`,
    );

    // Without static prompt override, valid OIDC prompt values forward and invalid combinations are dropped
    const storefrontHandler = createWitsAuthNextHandler({
      appScope: 'storefront',
      cookies: {
        accessCookieName: 'sf_acc',
        refreshCookieName: 'sf_ref',
        pkceCookieName: 'sf_pkce',
      },
      getPublicOrigin: () => PUBLIC_ORIGIN,
      getCookieSecret: () => SECRET,
      getClientId: () => 'satvikease-storefront',
      getAuthorizeUrl: () => 'https://idp.example/auth/authorize',
      getLogoutEndpoint: () => 'javascript:alert(1)',
      isSecureCookie: () => true,
      loginPagePath: '/',
    });

    const validPromptRes = await storefrontHandler.GET(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/login?prompt=select_account`),
      { params: Promise.resolve({ action: ['login'] }) },
    );
    expect(new URL(validPromptRes.headers.get('location')!).searchParams.get('prompt')).toBe(
      'select_account',
    );

    const invalidPromptRes = await storefrontHandler.GET(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/login?prompt=none%20login`),
      { params: Promise.resolve({ action: ['login'] }) },
    );
    expect(new URL(invalidPromptRes.headers.get('location')!).searchParams.get('prompt')).toBeNull();

    // Unsafe non-http(s) getLogoutEndpoint is omitted instead of emitted
    const unsafeLogoutRes = await storefrontHandler.POST(
      makeRequest(`${PUBLIC_ORIGIN}/api/auth/logout`, {
        method: 'POST',
        headers: { origin: PUBLIC_ORIGIN },
      }),
      { params: Promise.resolve({ action: ['logout'] }) },
    );
    const unsafeLogoutJson = (await unsafeLogoutRes.json()) as {
      readonly data: { readonly logoutRedirectUrl?: string };
    };
    expect(unsafeLogoutJson.data.logoutRedirectUrl).toBeUndefined();
  });
});
