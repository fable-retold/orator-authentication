# Session Management

## How Sessions Work

When a user authenticates (via username/password or OAuth), the module creates a server-side session object and stores it in an in-memory `Map`. The session ID is sent to the client as an `HttpOnly`, `SameSite=Lax` cookie. On subsequent requests, the cookie is parsed and the session is looked up.

### Session Object Structure

```javascript
{
	SessionID: 'f47ac10b-58cc-4372-a567-0e02b2c3d479',
	UserRecord:
	{
		LoginID: 'alice',
		IDUser: 42,
		NameFirst: 'Alice',
		NameLast: 'Smith',
		Email: 'alice@example.com'
	},
	CreatedAt: 1709856000000,
	LastAccess: 1709856300000,

	// Only present for OAuth sessions:
	OAuthTokens:
	{
		AccessToken: 'eyJ...',
		RefreshToken: 'eyJ...',
		ExpiresAt: 1709859600000,
		Provider: 'microsoft'
	}
}
```

### What Gets Returned to the Client

The `CheckSession` endpoint returns only `LoggedIn`, `SessionID`, `UserID`, and `UserRecord`. **OAuth tokens are never exposed** through the `CheckSession` response. If your server-side code needs the tokens (e.g., to call Microsoft Graph), access them directly from the session store.

## Session TTL

Sessions expire after a configurable time-to-live. When a session is older than the TTL, `getSessionForRequest()` automatically destroys it and returns `null`.

```javascript
// Default: 24 hours (86400000 ms)
tmpFable.serviceManager.instantiateServiceProvider('OratorAuthentication',
	{
		SessionTTL: 3600000 // 1 hour
	});
```

The TTL is checked against `CreatedAt`, not `LastAccess`. This means a session will expire at a fixed time after creation regardless of activity.

## Cookie Configuration

| Option | Default | Description |
|--------|---------|-------------|
| `CookieName` | `'SessionID'` | Name of the session cookie |
| `CookiePath` | `'/'` | Path scope for the cookie |
| `CookieHttpOnly` | `true` | Prevent JavaScript access to the cookie |
| `CookieSecure` | `false` | Only send cookie over HTTPS |
| `CookieMaxAge` | `false` | How long the browser keeps the cookie, in milliseconds. By default until it is closed |
| `CookieSameSite` | `'Lax'` | SameSite attribute: `'Lax'`, `'Strict'`, `'None'` (needs `CookieSecure: true`), or `false` to leave it off |

```javascript
tmpFable.serviceManager.instantiateServiceProvider('OratorAuthentication',
	{
		CookieName: 'AppSession',
		CookiePath: '/api/',
		CookieHttpOnly: true,
		CookieSecure: true,  // Enable for production HTTPS deployments
		CookieSameSite: 'Lax' // The default; shown for clarity
	});
```

With the defaults, a sign-in sets:

```
SessionID=f47ac10b-58cc-4372-a567-0e02b2c3d479; Path=/; HttpOnly; SameSite=Lax
```

and `Deauthenticate` clears it with the same attributes:

```
SessionID=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Lax
```

`SameSite=Lax` keeps a cross-site form POST from carrying the session in any browser. It does not protect state-changing `GET` routes, and it does not prevent login CSRF. On its own it would not stop another site from signing the user out through `/1.0/Deauthenticate` either (a cross-site `GET` carries the cookie, and the clearing cookie needs no incoming cookie), so `Deauthenticate` refuses a request the browser marks as cross-site with a `403`, without destroying the session or clearing the cookie. That check covers `Deauthenticate` only: another site can still replace the session cookie through login CSRF, which also signs the user out of their own account. See [Configuration: SameSite](configuration.md#samesite) for what each value does and [Configuration: Cross-site sign-out](configuration.md#cross-site-sign-out) for how a request is judged and how to turn the check off.

## Staying Signed In

By default a sign-in ends 24 hours after it was made, when the server restarts, and when the browser is closed. For people who should stay signed in, change all three:

```javascript
tmpFable.serviceManager.instantiateServiceProvider('OratorAuthentication',
	{
		SessionTTL: 30 * 24 * 60 * 60 * 1000,   // 30 days ...
		SlidingSession: true,                    // ... from the last visit, and not from the sign-in
		CookieMaxAge: 400 * 24 * 60 * 60 * 1000  // the browser keeps the cookie for 400 days, also when it is closed
	});
```

For the restart, give the module a session store that keeps the sessions (see [Session Store Notes](#session-store-notes)).

`CookieMaxAge` adds `Max-Age` to the session cookie:

```
SessionID=f47ac10b-58cc-4372-a567-0e02b2c3d479; Path=/; Max-Age=34560000; HttpOnly; SameSite=Lax
```

- The option is in milliseconds, like `SessionTTL`. The attribute is in seconds.
- The browser counts from the sign-in, and a later visit does not send the cookie again. So with a sliding session, make it much longer than `SessionTTL`. Browsers keep a cookie for 400 days at most.
- It does not make a session last longer. When the session has ended, the cookie is worth nothing.
- On a computer that several people use, closing the browser no longer signs anybody out. They have to sign out themselves.
- Less than 1000, or something that is no number, logs a warning, and the cookie lasts until the browser is closed.

## Accessing Sessions Programmatically

Use `getSessionForRequest()` in your own route handlers to check authentication:

```javascript
tmpFable.Orator.serviceServer.get('/api/protected-resource',
	(pRequest, pResponse, fNext) =>
	{
		let tmpSession = tmpFable.OratorAuthentication.getSessionForRequest(pRequest);

		if (!tmpSession)
		{
			pResponse.send(401, { Error: 'Not authenticated' });
			return fNext();
		}

		// Session is valid -- use the user record
		pResponse.send(
			{
				Message: `Hello, ${tmpSession.UserRecord.LoginID}!`,
				UserID: tmpSession.UserRecord.IDUser
			});
		return fNext();
	});
```

## Accessing OAuth Tokens Server-Side

For OAuth sessions, the tokens are stored on the session object. Access them in your server-side code for API calls to the provider:

```javascript
tmpFable.Orator.serviceServer.get('/api/my-emails',
	(pRequest, pResponse, fNext) =>
	{
		let tmpSession = tmpFable.OratorAuthentication.getSessionForRequest(pRequest);

		if (!tmpSession || !tmpSession.OAuthTokens)
		{
			pResponse.send(401, { Error: 'OAuth session required' });
			return fNext();
		}

		// Use the access token to call Microsoft Graph
		let tmpAccessToken = tmpSession.OAuthTokens.AccessToken;

		fetch('https://graph.microsoft.com/v1.0/me/messages',
			{
				headers: { Authorization: `Bearer ${tmpAccessToken}` }
			})
			.then((pGraphResponse) => pGraphResponse.json())
			.then((pData) => { pResponse.send(pData); return fNext(); })
			.catch((pError) => { pResponse.send(500, { Error: pError.message }); return fNext(); });
	});
```

## Session Store Notes

By default the session store is an in-memory `Map`. This means:

- **Fast** - No external dependencies, O(1) lookups
- **Simple** - No configuration, no connection strings
- **Ephemeral** - Sessions are lost when the process restarts
- **Single-Process** - Sessions are not shared across cluster workers or multiple instances

To keep sessions through a restart, give it another store with [`setSessionStore()`](api-setSessionStore.md). [orator-session-store](https://github.com/fable-retold/orator-session-store) keeps them in PostgreSQL and still reads from memory. It is for one process: sharing sessions between several needs a store of your own, or `getSessionForRequest()` as middleware in front of your own storage.

## What Gets Logged

Sign-in, OAuth sign-in, context switches and sign-out each log one line at info level, with the session ID. The two sign-in lines also hold the username (and the provider, for OAuth):

```
User [alice] authenticated, session [f47ac10b-58cc-4372-a567-0e02b2c3d479].
OratorAuthentication: session [f47ac10b-58cc-4372-a567-0e02b2c3d479] switched context to [3].
Session [f47ac10b-58cc-4372-a567-0e02b2c3d479] deauthenticated.
```

A session ID is a credential. Whoever reads one in the log can send it back as the session cookie and act as that user until the session ends, which with a persistent session store can be weeks later. The module does not log passwords or OAuth tokens itself. What an OAuth provider writes into an error is logged as it came.

Set `MaskSessionIDs` to log a label instead:

```javascript
tmpFable.serviceManager.instantiateServiceProvider('OratorAuthentication', { MaskSessionIDs: true });

// Or in the fable settings
let tmpFable = new libFable({ OratorAuthenticationMaskSessionIDs: true });
```

```
User [alice] authenticated, session [session#8f400c25].
OratorAuthentication: session [session#8f400c25] switched context to [3].
Session [session#8f400c25] deauthenticated.
```

The label is `session#` plus the first 8 hex characters of the SHA-256 of the session ID. It is the same on every line about one session, so you can follow a session through the log, and you can work it out from an ID you hold to find that session's lines. It cannot be turned back into the ID.

Only `true`, `'true'` or `'1'` turn it on. Any other value but `false`, `'false'`, `'0'` or nothing logs a warning and leaves the IDs in.

The option covers the lines this module writes. `meadow-endpoints` puts the session ID into the data of each request it logs, and `meadow` into the data of a query that fails, and this option does not change that. To keep it out of those lines too, set a function on the log, which gets the data of every line: `tmpFable.log.setDatumDecorator((pDatum) => ...)`.

It is off by default, so that a log you already search by session ID stays as it is. Turn it on wherever others can read the log, or where it is kept longer than a session lives.
