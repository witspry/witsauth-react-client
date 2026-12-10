import {
  getRequestUrlParts,
  readRequestCookie,
  sanitizeRelativeReturnTo,
  splitBffCookieValue,
  type BffAppScope,
  type CookieReadableRequest,
} from './bff-security.js';
import {
  applyRefreshedAuthCookies,
  isTerminalRefreshAuthError,
  serializeBffDeleteCookie,
  singleFlightRefreshOidcTokens,
} from './refresh-grace.js';
import type { ValidateEstablishedSessionResult } from './create-next-auth-handler.js';

export interface NextProxyRefreshedTokens {
  readonly accessToken: string;
  readonly expiresInSeconds: number;
  readonly refreshToken?: string | undefined;
  readonly refreshExpiresInSeconds?: number | undefined;
}

export interface WitsAuthNextProxyConfig<
  TResponse extends { readonly headers: Headers } = Response,
> {
  readonly appScope: BffAppScope;
  readonly loginPath: string;
  readonly defaultReturnTo: string;
  readonly accessCookieName: string;
  readonly refreshCookieName: string;
  readonly impersonationCookieName?: string | undefined;
  readonly isSecureCookie: () => boolean;
  readonly refreshTokens: (
    refreshToken: string,
    request: CookieReadableRequest,
  ) => Promise<NextProxyRefreshedTokens>;
  readonly validateRefreshedSession?:
    | ((
        tokens: NextProxyRefreshedTokens,
        request: CookieReadableRequest,
        meta: { readonly incomingRefreshToken: string },
      ) => Promise<boolean | ValidateEstablishedSessionResult>)
    | undefined;
  readonly revokeSession?:
    | ((input: {
        readonly accessToken?: string | undefined;
        readonly refreshToken?: string | undefined;
        readonly request: CookieReadableRequest;
      }) => Promise<unknown>)
    | undefined;
  readonly next: (forwardedHeaders?: Headers) => TResponse;
  readonly redirect: (url: URL, status: 302 | 303 | 307) => TResponse;
  readonly defaultRefreshMaxAgeSeconds?: number | undefined;
  readonly cookiePath?: string | undefined;
  readonly sameSite?: 'Lax' | 'Strict' | undefined;
  readonly publicPathPrefixes?: readonly string[] | undefined;
}

const STATIC_PUBLIC_ASSET_RE =
  /\.(?:ico|svg|png|jpg|jpeg|gif|webp|avif|txt|xml|webmanifest|woff2?)$/i;

function isMatchingCookieOrChunk(trimmedPart: string, name: string): boolean {
  const eqIdx = trimmedPart.indexOf('=');
  if (eqIdx <= 0) {
    return false;
  }
  const partName = trimmedPart.slice(0, eqIdx).trim();
  if (partName === name) {
    return true;
  }
  if (!partName.startsWith(`${name}.`)) {
    return false;
  }
  const suffix = partName.slice(name.length + 1);
  return /^(?:0|[1-9]\d*)$/.test(suffix);
}

function injectCookieHeader(
  existingCookieHeader: string | null,
  name: string,
  value: string,
): string {
  const filtered = (existingCookieHeader ?? '')
    .split(';')
    .map((part) => part.trim())
    .filter((part) => part.length > 0 && !isMatchingCookieOrChunk(part, name));
  for (const entry of splitBffCookieValue(name, value)) {
    filtered.push(`${entry.name}=${encodeURIComponent(entry.value)}`);
  }
  return filtered.join('; ');
}

function isSafeInlineNavigationRequest(request: CookieReadableRequest): boolean {
  const secFetchSite = request.headers.get('sec-fetch-site')?.trim().toLowerCase();
  const secFetchMode = request.headers.get('sec-fetch-mode')?.trim().toLowerCase();
  const secFetchDest = request.headers.get('sec-fetch-dest')?.trim().toLowerCase();
  return (
    (secFetchSite === 'same-origin' || secFetchSite === 'none') &&
    (!secFetchMode || secFetchMode === 'navigate') &&
    (!secFetchDest || secFetchDest === 'document')
  );
}

/**
 * Middleware / Next.js 16 `proxy.ts` factory guarding SSR routes with fail-closed auth checks
 * and inline single-use OIDC token rotation gated on safe direct Fetch Metadata (`same-origin` / `none`).
 */
export function createWitsAuthNextProxy<TResponse extends { readonly headers: Headers }>(
  config: WitsAuthNextProxyConfig<TResponse>,
): (request: CookieReadableRequest) => Promise<TResponse> {
  const normalizedLoginPath = config.loginPath.replace(/\/+$/, '') || '/login';
  const defaultRefreshMaxAgeSeconds = config.defaultRefreshMaxAgeSeconds ?? 12 * 60 * 60;

  return async function handleWitsAuthProxy(request: CookieReadableRequest): Promise<TResponse> {
    const urlParts = getRequestUrlParts(request);
    const { pathname, search } = urlParts;

    if (
      pathname === normalizedLoginPath ||
      pathname.startsWith(`${normalizedLoginPath}/`) ||
      pathname.startsWith('/api/') ||
      pathname.startsWith('/_next/') ||
      pathname === '/favicon.ico' ||
      pathname === '/robots.txt' ||
      pathname === '/sitemap.xml' ||
      STATIC_PUBLIC_ASSET_RE.test(pathname) ||
      config.publicPathPrefixes?.some((prefix) => pathname.startsWith(prefix))
    ) {
      return config.next();
    }

    const impToken = config.impersonationCookieName
      ? readRequestCookie(request, config.impersonationCookieName)
      : undefined;
    const accessToken = readRequestCookie(request, config.accessCookieName);
    const refreshToken = readRequestCookie(request, config.refreshCookieName);

    const buildLoginRedirect = (authError?: string): TResponse => {
      const loginUrl = new URL(normalizedLoginPath, request.url);
      const returnTo = sanitizeRelativeReturnTo(`${pathname}${search}`, config.defaultReturnTo);
      loginUrl.searchParams.set('returnTo', returnTo);
      if (authError) {
        loginUrl.searchParams.set('authError', authError);
      }
      return config.redirect(loginUrl, 307);
    };

    if (!impToken && !accessToken && !refreshToken) {
      return buildLoginRedirect();
    }

    if (!impToken && !accessToken && refreshToken) {
      // R6-M3: Never rotate a single-use refresh token inline on cross-site, same-site,
      // or prefetch/non-document requests; let the guarded route bounce to /login cleanly.
      if (!isSafeInlineNavigationRequest(request)) {
        return config.next();
      }

      let secureCookie = true;
      try {
        secureCookie = config.isSecureCookie();
      } catch {
        return config.next();
      }

      const appendClearedCookies = (headers: Headers): void => {
        const cookieOpts = {
          secure: secureCookie,
          ...(config.cookiePath !== undefined ? { path: config.cookiePath } : {}),
          ...(config.sameSite !== undefined ? { sameSite: config.sameSite } : {}),
          existingRequest: request,
        };
        for (const cookie of serializeBffDeleteCookie(config.accessCookieName, cookieOpts)) {
          headers.append('set-cookie', cookie);
        }
        for (const cookie of serializeBffDeleteCookie(config.refreshCookieName, cookieOpts)) {
          headers.append('set-cookie', cookie);
        }
      };

      const forwardNextWithRotatedCookies = (tokens: NextProxyRefreshedTokens): TResponse => {
        // Preserve original request headers without mutating request.headers directly.
        const combinedHeaders = new Headers();
        const headerSource = request.headers as unknown as {
          forEach?: (cb: (val: string, key: string) => void) => void;
        };
        if (typeof headerSource.forEach === 'function') {
          headerSource.forEach((val, key) => {
            combinedHeaders.set(key, val);
          });
        }
        let cookieHeader = injectCookieHeader(
          request.headers.get('cookie'),
          config.accessCookieName,
          tokens.accessToken,
        );
        if (tokens.refreshToken) {
          cookieHeader = injectCookieHeader(
            cookieHeader,
            config.refreshCookieName,
            tokens.refreshToken,
          );
        }
        combinedHeaders.set('cookie', cookieHeader);

        const response = config.next(combinedHeaders);
        applyRefreshedAuthCookies(response.headers, tokens, {
          accessCookieName: config.accessCookieName,
          refreshCookieName: config.refreshCookieName,
          secure: secureCookie,
          defaultRefreshMaxAgeSeconds,
          ...(config.cookiePath !== undefined ? { cookiePath: config.cookiePath } : {}),
          ...(config.sameSite !== undefined ? { sameSite: config.sameSite } : {}),
          existingRequest: request,
        });
        return response;
      };

      let refreshed: NextProxyRefreshedTokens | undefined;
      try {
        refreshed = await singleFlightRefreshOidcTokens(
          refreshToken,
          () => config.refreshTokens(refreshToken, request),
          { appScope: config.appScope },
        );

        if (config.validateRefreshedSession) {
          const validation = await config.validateRefreshedSession(refreshed, request, {
            incomingRefreshToken: refreshToken,
          });
          const allowed = typeof validation === 'boolean' ? validation : validation.ok;
          if (!allowed) {
            if (config.revokeSession) {
              try {
                await config.revokeSession({
                  accessToken: refreshed.accessToken,
                  refreshToken: refreshed.refreshToken ?? refreshToken,
                  request,
                });
              } catch {
                // Best-effort revocation before clearing cookies and redirecting to login.
              }
            }
            const deniedErrorCode =
              typeof validation === 'object' && !validation.ok && validation.errorCode
                ? validation.errorCode
                : 'forbidden_staff_role';
            const deniedRes = buildLoginRedirect(deniedErrorCode);
            appendClearedCookies(deniedRes.headers);
            return deniedRes;
          }
        }

        return forwardNextWithRotatedCookies(refreshed);
      } catch (err) {
        if (isTerminalRefreshAuthError(err)) {
          const redirectRes = buildLoginRedirect();
          appendClearedCookies(redirectRes.headers);
          return redirectRes;
        }
        // R8-M2: If single-use refresh succeeded before validateRefreshedSession threw a
        // transient 5xx/network error, still emit Set-Cookie + forwarded rotated cookies so
        // the browser never stays stuck on the spent refresh token while SSR guards still run.
        if (refreshed) {
          return forwardNextWithRotatedCookies(refreshed);
        }
        // Transient 5xx / network error: preserve cookies and allow protected route recovery UI.
        return config.next();
      }
    }

    return config.next();
  };
}
