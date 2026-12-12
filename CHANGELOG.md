# Changelog

All notable changes to this project will be documented in this file.

## [1.7.0] - 2026-12-12

### Added
- **BFF RP-Initiated Front-Channel Logout (`@witsauth/react-client/next` & `AuthProvider`):** Added optional `getLogoutEndpoint` and `postLogoutRedirectPath` configuration on `createWitsAuthNextHandler` so `POST /api/auth/logout` returns a validated `logoutRedirectUrl` (`client_id` + `post_logout_redirect_uri`) after revoking tokens and expiring BFF cookies, and updated `BffAuthProvider.logout(options?)` to return `logoutRedirectUrl` on `LogoutResult` and automatically redirect unless `{ skipRedirect: true }` is passed.
- **`LogoutOptions` (`skipRedirect`) Across SPA & BFF Modes:** Added `LogoutOptions` to `useAuth().logout(options?)` and exposed `logoutRedirectUrl?: string` on `LogoutResult` for callers that need custom post-logout error handling before browser navigation.
- **Safe OIDC `prompt` Forwarding in BFF `GET /api/auth/login`:** Added OIDC Core §3.1.2.1 validation and forwarding of incoming `prompt` query parameters (`none`, `login`, `consent`, `select_account`; rejecting invalid combinations like `none login`) controllable via `allowPromptParam`, while preserving `authorizeStaticParams` precedence so server-enforced policies (e.g. `prompt: 'login'`) cannot be downgraded by query params.

## [1.6.0] - 2026-12-10

### Added
- **Transparent BFF Cookie Chunking for Post-Quantum (`ML-DSA-65`) JWTs (`@witsauth/react-client/next`):** Added automatic RFC 6265 cookie splitting and reassembly across `<name>.0`, `<name>.1`, … whenever encoded cookie values exceed `3,500` bytes (`DEFAULT_MAX_COOKIE_CHUNK_BYTES`), preventing silent browser drops of ~5.2 KB `ML-DSA-65` access and impersonation tokens while keeping shorter/opaque cookies unchunked.
- **Chunked Cookie Utilities Exported from `@witsauth/react-client/next`:** Exported `DEFAULT_MAX_COOKIE_CHUNK_BYTES`, `splitBffCookieValue`, `readCookieFromStore`, `getExistingCookieChunkIndices`, `serializeBffSetCookieChunked`, and `serializeBffDeleteCookie` (including `CookieStoreReadable` support for Next.js App Router SSR `cookies()` stores).

### Fixed
- **Stale Chunk Cleanup & Proxy Forwarding:** Updated `createWitsAuthNextHandler`, `createWitsAuthNextProxy`, `createBffProxy`, and `applyRefreshedAuthCookies` to clear obsolete unchunked or trailing chunk cookies across transitions, forward chunked cookies cleanly in Next.js middleware/proxy headers, and expire all chunks on logout or terminal auth errors.
- **Node 26 Vitest WebStorage Compatibility:** Conditionally passed `--no-experimental-webstorage` in `vitest.config.ts` so `pnpm test` and `prepublishOnly` run cleanly on Node 26+.

## [1.5.0] - 2026-12-06

### Added
- **Account Management `returnTo` Support (`navigateToAccountManagement(returnTo?)`):** Added an optional `returnTo?: string` parameter to `AuthClient.navigateToAccountManagement(returnTo?)` and `useAuth().navigateToAccountManagement(returnTo?)` (across both SPA and BFF modes), defaulting to `window.location.href` and resolving relative paths cleanly against `window.location.origin`.

### Fixed
- **Callback `onSuccess` Precedence Over `redirectRoute`:** Updated `<AuthCallback onSuccess={...} />` to pass `{ skipRedirect: Boolean(onSuccess) }` into `handleCallback()`, preventing `config.redirectRoute` from firing a full-page `window.location.assign()` that would override custom `onSuccess` deep-link routing while preserving `config.redirectRoute` as the fallback when returning to the callback route without an authorization `code`.

## [1.4.2] - 2026-11-16

### Fixed
- **Post-Refresh Transient `5xx` Cookie Preservation (`createWitsAuthNextProxy` & `createWitsAuthNextHandler`):** Preserved newly rotated `Set-Cookie` headers (and forwarded rotated `cookie` headers in `createWitsAuthNextProxy`) whenever single-use OIDC refresh succeeds before a downstream `validateRefreshedSession` or `fetchSession` / `validateEstablishedSession` call throws a transient `5xx` or network error across `createWitsAuthNextProxy`, `GET /api/auth/session`, `GET /api/auth/refresh-session`, `POST /api/auth/refresh`, and `POST /api/auth/clear-stale-session`, while still clearing cookies on terminal `401` errors.

### Chore
- Added `"prepublishOnly": "pnpm test && pnpm build"` to `package.json` scripts so releases always run tests and rebuild `dist/` before packing.

## [1.4.1] - 2026-11-15

### Fixed
- Added `Cache-Control: private, no-store` and `Vary: Cookie, Origin, Sec-Fetch-Site` on returning `guestSessionCookieName` BFF proxy responses and lazy `trustedClientIpHeader` getter support in `createBffProxy`.
- Added best-effort `revokeSession` calls on rejected `GET /api/auth/session` tokens, `refreshed.refreshToken ?? refreshToken` fallbacks, `ValidateEstablishedSessionResult` / `revokeSession` support in `createWitsAuthNextProxy`, guarded `customPostActions` errors (`statusCode === 0` -> `502`), and `transientOutage` reporting in `AuthProvider.clearStaleSession()`.

## [1.4.0] - 2026-11-15

### Added
- **Next.js App Router BFF Entry (`@witsauth/react-client/next`):** Added Web-Standards server handlers (`createWitsAuthNextHandler`), Next.js `proxy.ts` / middleware helper (`createWitsAuthNextProxy`), and hardened `/api/v1/[...path]` API proxy (`createBffProxy` / `createWitsAuthBffApiProxy`) using exclusively Web Crypto (`crypto.subtle`) and standard `Request`/`Response` APIs.
- **BFF & CSRF Security Kernel:** Added HMAC-SHA256 signed PKCE & guest session cookies, exact tuple-origin validation (`isSameTupleOrigin` with `Origin` API + `URL` fallback), strict open-redirect sanitizer (`sanitizeRelativeReturnTo`), same-origin CSRF checks (`assertSameOriginMutation`), Fetch Metadata navigation guards (`assertBrowserNavigationFetchMetadata` requiring explicit `Sec-Fetch-Mode: navigate` & `Sec-Fetch-Dest: document` on `cross-site` navigations), and single-flight refresh deduplication (`singleFlightRefreshOidcTokens` with 15s settled grace cache).
- **Safe Session Recovery & Clearing:** Added live-session-safe `POST /clear-stale-session`, side-effect-free `GET /clear-session`, strict `GET /refresh-session` bounce for cross-site/same-site requests, `500 BFF_CONFIG_ERROR` config error guards, `502 UPSTREAM_AUTH_UNAVAILABLE` network/timeout mapping on impersonation consumption, and `Clear-Site-Data: "cookies", "storage", "cache"` on logout.
- **Unified `<AuthProvider mode="bff" | "spa">` & `<ImpersonationCallback />`:** Added BFF session mode in `AuthProvider` / `useAuth()` (`profile`, `impersonation`, `exitImpersonation()`, `refreshSession()`, `clearStaleSession()`), `<WitsAuthTestProvider />` for downstream testing, and StrictMode-safe `<ImpersonationCallback />` for URL fragment `#code=` capture and redemption.

### Fixed
- Implemented missing `getImpersonationActor()` (preferring `access_token` `act` claims before falling back to `id_token`), `isImpersonatedSession()`, and `OAuthCallbackError` / `onCallbackError` propagation in `AuthClient` and `<AuthCallback />`.
- Enforced OIDC ID token `nonce` verification in `AuthClient.exchangeCodeForTokens()`.
- Guarded `AuthClient.getToken()` and `<AuthProvider>` auto-refresh against non-refreshable tokens (e.g., short-lived impersonation sessions).

### Changed
- Enabled dual ESM (`.js`) + CommonJS (`.cjs`) exports for both `.` and `./next`, injected `'use client';` strictly on root client entry bundles, enabled `exactOptionalPropertyTypes` and `noUncheckedIndexedAccess` in TypeScript, marked `axios` and `next` as optional peer dependencies, and upgraded React 19 dev/test dependencies to `19.3.x`.

## [1.3.9] - 2026-10-27

### Added
- Added RFC 8693 Impersonation Actor (`act`) claim inspection via `getImpersonationActor()` and `isImpersonatedSession()` on `AuthClient` and the `useAuth()` hook (`impersonationActor` and `isImpersonated`).
- Added `OAuthCallbackError` and `onCallbackError` callback in `OAuth2Config` to surface OAuth callback errors (`error` and `error_description`) directly to the application and `<AuthCallback />`.
- Added SSR-safe fallback in `WebStorage` and `AuthClient` so server-side rendering in Next.js/Remix does not throw `ReferenceError: window is not defined`.

### Fixed
- Replaced `atob` base64url JWT decoding with a UTF-8 safe `decodeBase64UrlUtf8` decoder (`TextDecoder`) so international/UTF-8 names and claims decode without corruption.
- Stopped overwriting `refresh_token` with the string `"undefined"` when the token endpoint returns a non-refreshable token (such as an impersonation token) and skipped background auto-refresh when no refresh token exists.
- Updated `AuthProvider` to re-synchronize React state (`isAuthenticated`, `user`, `impersonationActor`, `isImpersonated`) whenever token changes occur outside the initial mount lifecycle.

## [1.3.8] - 2026-10-26

### Fixed
- Fixed token revocation in `AuthClient.logout()` to include `client_id` and `token_type_hint`, and revoke both `refresh_token` and `access_token` at `revokeEndpoint`.

### Changed
- Migrated declaration (`.d.ts`) generation to pure TypeScript 7 (`tsc -p tsconfig.build.json`), removing `vite-plugin-dts` and `@typescript/typescript6`.

## [1.3.7] - 2026-09-23

### Fixed
- Fixed concurrent token refresh race conditions by adding in-flight request deduplication in `AuthClient.refreshAccessToken()`.
- Improved error resilience in `refreshAccessToken()`: tokens are now only cleared on client auth errors (HTTP 400/401), preserving session state during transient network issues or 5xx server errors.
- Added fallback to retain existing refresh token if server token response does not return a new rotated refresh token.
- Enhanced token refresh error logging with parsed error descriptions from response payload.

## [1.3.6] - 2026-08-07
- Corrected logout behavior

## [1.3.3] - 2026-08-07
- Kept post logout redirection clean

## [1.3.3] - 2026-08-07

### Fixed
- Fixed missing global names warning in vite build for `react/jsx-runtime` and `react/jsx-dev-runtime`.
- Appended `client_id` and `redirect_url` as query string parameters when redirecting to `logoutRedirectRoute` during logout.

## [1.3.2] - 2026-07-29
- Added theme support

## [1.3.1] - 2026-07-29
- Minor fix - Added csr to account management request

## [1.3.0] - 2026-07-29

### Added
- Added `navigateToAccountManagement()` method to the `useAuth()` hook and `AuthClient` to securely redirect the user to the IAM Account Management console while preserving context.

### Fixed
- Updated `AuthCallback` to gracefully route to `redirectRoute` when no OAuth code is present (e.g., when returning from the Account Management console).

## [1.1.0] - 2026-07-24

### Fixed
- Fixed token expiry parsing to handle corrupted/NaN values properly.
- Fixed auto-refresh race conditions by adding an in-flight guard.
- Fixed `refreshThreshold` fallback to correctly respect explicit `0` values.

## [1.2.0] - 2026-07-25

### Added
- Added feature parity with the Angular client by introducing new `OAuth2Config` properties.
- Added configurable `storage` option to support `sessionStorage` or a `custom` storage provider (via `customStorage`).
- Added support for automatic redirection via `redirectRoute` (after login) and `logoutRedirectRoute` (after logout).
- Added token revocation during logout via the new `revokeEndpoint` configuration.
- Added a `logLevel` property to control the verbosity of internal logging.
- Added support for custom `nonce` generation.
- Added strongly-typed `codeChallengeMethod` to the configuration.
