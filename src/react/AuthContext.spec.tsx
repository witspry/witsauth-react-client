import React, { useState } from 'react';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { AuthCallback } from './AuthCallback.js';
import { AuthProvider, useAuth, WitsAuthTestProvider } from './AuthContext.js';
import { type ClearStaleSessionResult, OAuthCallbackError } from '../models/types.js';

function encodeBase64Url(obj: Record<string, unknown>): string {
  return btoa(JSON.stringify(obj)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function makeJwt(payload: Record<string, unknown>): string {
  return `${encodeBase64Url({ alg: 'RS256', typ: 'JWT' })}.${encodeBase64Url(payload)}.sig`;
}

function SessionInspector(): React.JSX.Element {
  const {
    mode,
    isAuthenticated,
    isLoading,
    accessToken,
    user,
    impersonationActor,
    isImpersonated,
    logout,
    exitImpersonation,
    refreshSession,
    clearStaleSession,
  } = useAuth<{ readonly userId?: string; readonly name?: string }>();

  return (
    <div>
      <span data-testid="mode">{mode}</span>
      <span data-testid="auth">{String(isAuthenticated)}</span>
      <span data-testid="loading">{String(isLoading)}</span>
      <span data-testid="token">{String(accessToken)}</span>
      <span data-testid="user">{user?.userId ?? user?.name ?? 'none'}</span>
      <span data-testid="imp">{isImpersonated ? impersonationActor?.sub ?? 'yes' : 'no'}</span>
      <button onClick={() => void logout()}>Logout</button>
      <button onClick={() => void exitImpersonation()}>ExitImp</button>
      <button onClick={() => void refreshSession()}>Refresh</button>
      <button onClick={() => void clearStaleSession()}>ClearStale</button>
    </div>
  );
}

describe('AuthProvider, useAuth, AuthCallback & WitsAuthTestProvider', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    window.localStorage.clear();
    window.history.replaceState(null, '', '/');
  });

  it('hydrates BFF session in React 19 StrictMode with zero browser tokens and supports actions', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/auth/session') {
        return new Response(
          JSON.stringify({
            data: {
              isAuthenticated: true,
              user: { userId: 'usr_cust_1' },
              profile: { fullName: 'Meera' },
              impersonation: {
                active: true,
                impersonatedByUserId: 'usr_support_7',
                ticketRef: 'TKT-101',
                expiresAtEpochSec: 9999999999,
              },
            },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url === '/api/auth/clear-stale-session') {
        return new Response(
          JSON.stringify({ data: { cleared: false, activeSession: true } }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url === '/api/auth/impersonate/exit') {
        return new Response(
          JSON.stringify({ data: { exitedImpersonation: true, upstreamExited: true } }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url === '/api/auth/logout') {
        return new Response(
          JSON.stringify({ data: { loggedOut: true, upstreamRevoked: true, locallyRevoked: true } }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 404 });
    });

    render(
      <React.StrictMode>
        <AuthProvider config={{ mode: 'bff', fetchImpl: fetchMock }}>
          <SessionInspector />
        </AuthProvider>
      </React.StrictMode>,
    );

    await waitFor(() => {
      expect(screen.getByTestId('auth').textContent).toBe('true');
    });

    expect(screen.getByTestId('mode').textContent).toBe('bff');
    expect(screen.getByTestId('token').textContent).toBe('null');
    expect(screen.getByTestId('user').textContent).toBe('usr_cust_1');
    expect(screen.getByTestId('imp').textContent).toBe('usr_support_7');

    // clear-stale-session preserving live session keeps authenticated state intact
    fireEvent.click(screen.getByText('ClearStale'));
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        '/api/auth/clear-stale-session',
        expect.objectContaining({ method: 'POST', credentials: 'same-origin' }),
      );
    });
    expect(screen.getByTestId('auth').textContent).toBe('true');

    fireEvent.click(screen.getByText('Logout'));
    await waitFor(() => {
      expect(screen.getByTestId('auth').textContent).toBe('false');
    });
    expect(screen.getByTestId('user').textContent).toBe('none');
  });

  it('supports SPA mode and surfaces OAuthCallbackError on AuthCallback error query params', async () => {
    window.history.replaceState(
      null,
      '',
      '/callback?error=access_denied&error_description=User%20cancelled',
    );
    const onCallbackError = vi.fn();
    const onError = vi.fn();

    render(
      <React.StrictMode>
        <AuthProvider
          config={{
            clientId: 'spa-1',
            authorizationEndpoint: 'https://auth.example.com/authorize',
            tokenEndpoint: 'https://auth.example.com/token',
            redirectUri: 'https://app.example.com/callback',
            onCallbackError,
          }}
        >
          <AuthCallback onError={onError} />
        </AuthProvider>
      </React.StrictMode>,
    );

    await waitFor(() => {
      expect(onError).toHaveBeenCalledTimes(1);
    });

    const err = onError.mock.calls[0]?.[0];
    expect(err).toBeInstanceOf(OAuthCallbackError);
    expect((err as OAuthCallbackError).code).toBe('access_denied');
    expect((err as OAuthCallbackError).description).toBe('User cancelled');
    expect(onCallbackError).toHaveBeenCalledWith(err);
  });

  it('renders SPA authenticated impersonated user state', async () => {
    window.localStorage.setItem(
      'witsauth_access_token',
      makeJwt({ sub: 'cust_2', act: { sub: 'staff_9' } }),
    );
    window.localStorage.setItem('witsauth_expires_at', String(Date.now() + 120_000));

    render(
      <AuthProvider
        config={{
          mode: 'spa',
          clientId: 'spa-1',
          authorizationEndpoint: 'https://auth.example.com/authorize',
          tokenEndpoint: 'https://auth.example.com/token',
          redirectUri: 'https://app.example.com/callback',
          autoRefresh: false,
        }}
      >
        <SessionInspector />
      </AuthProvider>,
    );

    await waitFor(() => {
      expect(screen.getByTestId('auth').textContent).toBe('true');
    });
    expect(screen.getByTestId('mode').textContent).toBe('spa');
    expect(screen.getByTestId('imp').textContent).toBe('staff_9');
  });

  it('supports WitsAuthTestProvider for deterministic component testing', () => {
    render(
      <WitsAuthTestProvider
        value={{
          isAuthenticated: true,
          user: { sub: 'test_u', name: 'Test User' },
          isImpersonated: true,
          impersonationActor: { sub: 'admin_1', ticket_ref: 'SUP-1' },
        }}
      >
        <SessionInspector />
      </WitsAuthTestProvider>,
    );

    expect(screen.getByTestId('auth').textContent).toBe('true');
    expect(screen.getByTestId('user').textContent).toBe('Test User');
    expect(screen.getByTestId('imp').textContent).toBe('admin_1');
  });

  it('surfaces HTTP 503/502/504 and network transientOutage flags from BFF clearStaleSession without wiping active session (R7-L1)', async () => {
    let staleScenario: 'outage503' | 'networkError' | 'okCleared' = 'outage503';

    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/auth/session') {
        return new Response(
          JSON.stringify({
            data: { isAuthenticated: true, user: { userId: 'adm_1' } },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url === '/api/auth/clear-stale-session') {
        if (staleScenario === 'outage503') {
          return new Response(
            JSON.stringify({
              error: {
                code: 'AUTH_UNAVAILABLE',
                message: 'Upstream identity provider timed out.',
              },
            }),
            { status: 503, headers: { 'content-type': 'application/json' } },
          );
        }
        if (staleScenario === 'networkError') {
          throw new TypeError('Failed to fetch');
        }
        return new Response(
          JSON.stringify({
            data: {
              cleared: true,
              activeSession: false,
              upstreamRevoked: true,
              locallyRevoked: true,
            },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 404 });
    });

    function ClearStaleHarness(): React.JSX.Element {
      const { isAuthenticated, clearStaleSession } = useAuth<{ readonly userId?: string }>();
      const [result, setResult] = useState<ClearStaleSessionResult | null>(null);
      return (
        <div>
          <span data-testid="stale-auth">{String(isAuthenticated)}</span>
          <span data-testid="stale-result">{result ? JSON.stringify(result) : 'none'}</span>
          <button
            onClick={() => {
              void clearStaleSession().then(setResult);
            }}
          >
            TriggerClearStale
          </button>
        </div>
      );
    }

    render(
      <AuthProvider config={{ mode: 'bff', fetchImpl: fetchMock }}>
        <ClearStaleHarness />
      </AuthProvider>,
    );

    await waitFor(() => {
      expect(screen.getByTestId('stale-auth').textContent).toBe('true');
    });

    // 1. 503 upstream outage preserves authenticated state and reports transientOutage: true
    fireEvent.click(screen.getByText('TriggerClearStale'));
    await waitFor(() => {
      expect(screen.getByTestId('stale-result').textContent).toContain('"status":503');
    });
    expect(JSON.parse(screen.getByTestId('stale-result').textContent ?? '{}')).toEqual({
      cleared: false,
      activeSession: false,
      status: 503,
      transientOutage: true,
      errorCode: 'AUTH_UNAVAILABLE',
      errorMessage: 'Upstream identity provider timed out.',
    });
    expect(screen.getByTestId('stale-auth').textContent).toBe('true');

    // 2. Network throw preserves authenticated state and returns status: 0 + transientOutage: true
    staleScenario = 'networkError';
    fireEvent.click(screen.getByText('TriggerClearStale'));
    await waitFor(() => {
      expect(screen.getByTestId('stale-result').textContent).toContain('"status":0');
    });
    expect(JSON.parse(screen.getByTestId('stale-result').textContent ?? '{}')).toEqual({
      cleared: false,
      activeSession: false,
      status: 0,
      transientOutage: true,
      errorCode: 'NETWORK_ERROR',
      errorMessage: 'Failed to fetch',
    });
    expect(screen.getByTestId('stale-auth').textContent).toBe('true');

    // 3. 200 cleared resets authenticated state and reports status: 200 + transientOutage: false
    staleScenario = 'okCleared';
    fireEvent.click(screen.getByText('TriggerClearStale'));
    await waitFor(() => {
      expect(screen.getByTestId('stale-auth').textContent).toBe('false');
    });
    expect(JSON.parse(screen.getByTestId('stale-result').textContent ?? '{}')).toEqual({
      cleared: true,
      activeSession: false,
      status: 200,
      transientOutage: false,
      upstreamRevoked: true,
      locallyRevoked: true,
    });
  });

  it('lets AuthCallback onSuccess take precedence over config.redirectRoute and uses redirectRoute when code is absent', async () => {
    window.localStorage.setItem('witsauth_state', 'state-cb-1');
    window.localStorage.setItem('witsauth_code_verifier', 'verifier-cb-1');
    window.localStorage.setItem('witsauth_return_to', '/console/applications');
    window.history.replaceState(null, '', '/auth/callback?code=code-cb-1&state=state-cb-1');

    const assignMock = vi.fn();
    const originalLocation = window.location;
    Object.defineProperty(window, 'location', {
      configurable: true,
      value: {
        ...originalLocation,
        get search() {
          return originalLocation.search;
        },
        get hash() {
          return originalLocation.hash;
        },
        assign: assignMock,
      },
    });

    try {
      vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            access_token: makeJwt({ sub: 'u1' }),
            refresh_token: 'refresh-cb-1',
            token_type: 'Bearer',
            expires_in: 3600,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      );

      const onSuccess = vi.fn();
      render(
        <AuthProvider
          config={{
            clientId: 'spa-client',
            authorizationEndpoint: 'https://auth.example.com/auth/authorize',
            tokenEndpoint: 'https://auth.example.com/auth/oauth/token',
            redirectUri: 'https://app.example.com/auth/callback',
            redirectRoute: '/console/dashboard',
          }}
        >
          <AuthCallback onSuccess={onSuccess} />
        </AuthProvider>,
      );

      await waitFor(() => {
        expect(onSuccess).toHaveBeenCalledTimes(1);
      });
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(assignMock).not.toHaveBeenCalled();
      expect(window.localStorage.getItem('witsauth_return_to')).toBe('/console/applications');

      cleanup();
      window.localStorage.clear();
      window.history.replaceState(null, '', '/auth/callback');

      render(
        <AuthProvider
          config={{
            clientId: 'spa-client',
            authorizationEndpoint: 'https://auth.example.com/auth/authorize',
            tokenEndpoint: 'https://auth.example.com/auth/oauth/token',
            redirectUri: 'https://app.example.com/auth/callback',
            redirectRoute: '/console/dashboard',
          }}
        >
          <AuthCallback />
        </AuthProvider>,
      );

      await waitFor(() => {
        expect(assignMock).toHaveBeenCalledWith('/console/dashboard');
      });
    } finally {
      Object.defineProperty(window, 'location', {
        configurable: true,
        value: originalLocation,
      });
    }
  });

  it('redirects to server-provided logoutRedirectUrl in BFF mode, respects skipRedirect, and rejects unsafe schemes', async () => {
    const assignMock = vi.fn();
    const originalLocation = window.location;
    Object.defineProperty(window, 'location', {
      configurable: true,
      value: {
        ...originalLocation,
        origin: 'https://admin.example.com',
        href: 'https://admin.example.com/dashboard',
        pathname: '/dashboard',
        search: '',
        assign: assignMock,
      },
    });

    const results: Array<{ readonly logoutRedirectUrl?: string | undefined }> = [];
    const BffLogoutProbe = ({ skipRedirect }: { readonly skipRedirect?: boolean }) => {
      const { logout } = useAuth();
      return (
        <button
          onClick={() => {
            void logout(skipRedirect ? { skipRedirect: true } : undefined).then((res) => {
              results.push(res);
            });
          }}
        >
          TriggerLogout
        </button>
      );
    };

    try {
      const validLogoutUrl =
        'https://idp.example.com/auth/logout?client_id=admin-app&post_logout_redirect_uri=https%3A%2F%2Fadmin.example.com%2Flogin';
      const fetchMock = vi.fn(async () =>
        new Response(
          JSON.stringify({
            data: {
              loggedOut: true,
              upstreamRevoked: true,
              locallyRevoked: true,
              logoutRedirectUrl: validLogoutUrl,
            },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        ),
      );

      // 1. Default BFF logout redirects automatically to valid logoutRedirectUrl
      render(
        <AuthProvider config={{ mode: 'bff', skipInitialFetch: true, fetchImpl: fetchMock }}>
          <BffLogoutProbe />
        </AuthProvider>,
      );
      fireEvent.click(screen.getByText('TriggerLogout'));
      await waitFor(() => {
        expect(assignMock).toHaveBeenCalledWith(validLogoutUrl);
      });
      expect(results[0]?.logoutRedirectUrl).toBe(validLogoutUrl);

      // 2. skipRedirect returns logoutRedirectUrl without navigating
      cleanup();
      assignMock.mockClear();
      render(
        <AuthProvider config={{ mode: 'bff', skipInitialFetch: true, fetchImpl: fetchMock }}>
          <BffLogoutProbe skipRedirect />
        </AuthProvider>,
      );
      fireEvent.click(screen.getByText('TriggerLogout'));
      await waitFor(() => {
        expect(results).toHaveLength(2);
      });
      expect(assignMock).not.toHaveBeenCalled();
      expect(results[1]?.logoutRedirectUrl).toBe(validLogoutUrl);

      // 3. Unsafe javascript: scheme from server is rejected and not navigated to
      cleanup();
      assignMock.mockClear();
      const unsafeFetchMock = vi.fn(async () =>
        new Response(
          JSON.stringify({
            data: {
              loggedOut: true,
              upstreamRevoked: true,
              locallyRevoked: true,
              logoutRedirectUrl: 'javascript:alert(1)',
            },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        ),
      );
      render(
        <AuthProvider config={{ mode: 'bff', skipInitialFetch: true, fetchImpl: unsafeFetchMock }}>
          <BffLogoutProbe />
        </AuthProvider>,
      );
      fireEvent.click(screen.getByText('TriggerLogout'));
      await waitFor(() => {
        expect(results).toHaveLength(3);
      });
      expect(assignMock).not.toHaveBeenCalled();
      expect(results[2]?.logoutRedirectUrl).toBeUndefined();
    } finally {
      Object.defineProperty(window, 'location', {
        configurable: true,
        value: originalLocation,
      });
    }
  });
});
