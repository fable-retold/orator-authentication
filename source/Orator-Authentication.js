/**
* Orator Authentication
*
* Server-side cookie-based session authentication service with a pluggable
* authenticator function. Registers Authenticate, CheckSession, and
* Deauthenticate routes on the Orator service server.
*
* The default authenticator accepts any username/password (for development).
* Use setAuthenticator() to plug in real credential verification.
*
* OAuth/OIDC support is available via optional provider backends:
*   - openid-client v6 (any OIDC provider: Google, Okta, Azure AD, etc.)
*   - @azure/msal-node (advanced Microsoft/Exchange scenarios)
*   - Built-in plain OAuth 2.0 provider (GitHub, GitLab, Discord, etc. —
*     no extra dependency, configure with Type: 'oauth2')
* Install these as needed; if absent, OAuth routes are simply not registered.
*
* @author Steven Velozo <steven@velozo.com>
* @license MIT
*/
const libFableServiceProviderBase = require('fable-serviceproviderbase');
const libCrypto = require('crypto');

class OratorAuthentication extends libFableServiceProviderBase
{
	constructor(pFable, pOptions, pServiceHash)
	{
		super(pFable, pOptions, pServiceHash);

		this.serviceType = 'OratorAuthentication';

		// --- Configuration: options → fable settings → defaults ---
		this.routePrefix = (`RoutePrefix` in this.options) ? this.options.RoutePrefix
			: `OratorAuthenticationRoutePrefix` in this.fable.settings ? this.fable.settings.OratorAuthenticationRoutePrefix
			: '/1.0/';

		this.cookieName = (`CookieName` in this.options) ? this.options.CookieName
			: `OratorAuthenticationCookieName` in this.fable.settings ? this.fable.settings.OratorAuthenticationCookieName
			: 'SessionID';

		this.sessionTTL = (`SessionTTL` in this.options) ? this.options.SessionTTL
			: `OratorAuthenticationSessionTTL` in this.fable.settings ? this.fable.settings.OratorAuthenticationSessionTTL
			: 86400000; // 24 hours

		// Sliding session (opt-in, default false). When off, the TTL window is
		// fixed from CreatedAt with no renewal (the historical behavior). When on,
		// the window is measured from the last authenticated access, so ongoing
		// activity keeps the session alive and only genuine inactivity longer than
		// sessionTTL expires it. Kept default-false so every existing consumer is
		// unaffected.
		this.slidingSession = (`SlidingSession` in this.options) ? !!this.options.SlidingSession
			: `OratorAuthenticationSlidingSession` in this.fable.settings ? !!this.fable.settings.OratorAuthenticationSlidingSession
			: false;

		this.cookiePath = (`CookiePath` in this.options) ? this.options.CookiePath
			: '/';

		this.cookieHttpOnly = (`CookieHttpOnly` in this.options) ? this.options.CookieHttpOnly
			: true;

		this.cookieSecure = (`CookieSecure` in this.options) ? this.options.CookieSecure
			: false;

		// How long the browser keeps the session cookie, in milliseconds like
		// SessionTTL (default false = until the browser is closed, as always).
		// With it, somebody who closes the browser is still signed in when they
		// open it again. It is the browser's side only: when the session ends is
		// still up to SessionTTL.
		let tmpCookieMaxAge = (`CookieMaxAge` in this.options) ? this.options.CookieMaxAge
			: `OratorAuthenticationCookieMaxAge` in this.fable.settings ? this.fable.settings.OratorAuthenticationCookieMaxAge
			: false;
		let tmpCookieMaxAgeResult = this._normalizeCookieMaxAge(tmpCookieMaxAge);
		if (tmpCookieMaxAgeResult.Warning)
		{
			this.log.warn(`OratorAuthentication: ${tmpCookieMaxAgeResult.Warning}`);
		}
		this.cookieMaxAge = tmpCookieMaxAgeResult.Value;

		// SameSite attribute on the session cookie (default 'Lax'). Lax keeps a
		// cross-site form POST from carrying the session in every browser. Accepts
		// 'Strict' | 'Lax' | 'None' (any case), or false to omit the attribute
		// (the legacy header). Normalized once here; must come after cookieSecure
		// because 'None' is only valid on a Secure cookie.
		let tmpCookieSameSite = (`CookieSameSite` in this.options) ? this.options.CookieSameSite
			: `OratorAuthenticationCookieSameSite` in this.fable.settings ? this.fable.settings.OratorAuthenticationCookieSameSite
			: 'Lax';
		let tmpCookieSameSiteResult = this._normalizeCookieSameSite(tmpCookieSameSite, this.cookieSecure);
		if (tmpCookieSameSiteResult.Warning)
		{
			this.log.warn(`OratorAuthentication: ${tmpCookieSameSiteResult.Warning}`);
		}
		this.cookieSameSite = tmpCookieSameSiteResult.Value;

		// Cross-site sign-out (default false = refused). Deauthenticate answers 403
		// and leaves the session and cookie alone when the browser marks the
		// request as cross-site (see _isCrossSiteRequest). Set true only when a
		// page on another site has to be able to sign users out. Not normalized
		// with !! (as SlidingSession is): fable's ${ENV|default} templating hands
		// over strings, and !!'false' is true, which would silently turn this
		// security check off. Only true, 'true' or '1' turn it off.
		let tmpAllowCrossSiteDeauthenticate = (`AllowCrossSiteDeauthenticate` in this.options) ? this.options.AllowCrossSiteDeauthenticate
			: `OratorAuthenticationAllowCrossSiteDeauthenticate` in this.fable.settings ? this.fable.settings.OratorAuthenticationAllowCrossSiteDeauthenticate
			: false;
		let tmpAllowCrossSiteDeauthenticateResult = this._normalizeAllowCrossSiteDeauthenticate(tmpAllowCrossSiteDeauthenticate);
		if (tmpAllowCrossSiteDeauthenticateResult.Warning)
		{
			this.log.warn(`OratorAuthentication: ${tmpAllowCrossSiteDeauthenticateResult.Warning}`);
		}
		this.allowCrossSiteDeauthenticate = tmpAllowCrossSiteDeauthenticateResult.Value;

		// Session IDs in the log (default false = written out, as always). A
		// session ID is a bearer credential, so a log others can read should not
		// hold it; set true to log a label in its place (see _sessionLogText).
		// Settings can arrive as text, so 'true' and '1' count as true.
		let tmpMaskSessionIDs = (`MaskSessionIDs` in this.options) ? this.options.MaskSessionIDs
			: `OratorAuthenticationMaskSessionIDs` in this.fable.settings ? this.fable.settings.OratorAuthenticationMaskSessionIDs
			: false;
		let tmpMaskSessionIDsResult = this._normalizeSwitch(tmpMaskSessionIDs, 'MaskSessionIDs', 'session IDs stay in the log');
		if (tmpMaskSessionIDsResult.Warning)
		{
			this.log.warn(`OratorAuthentication: ${tmpMaskSessionIDsResult.Warning}`);
		}
		this.maskSessionIDs = tmpMaskSessionIDsResult.Value;

		this.deniedPasswords = (`DeniedPasswords` in this.options) ? this.options.DeniedPasswords
			: `OratorAuthenticationDeniedPasswords` in this.fable.settings ? this.fable.settings.OratorAuthenticationDeniedPasswords
			: [];

		// --- Bearer-token auth (opt-in; the consumer supplies the token lookup) ---
		this.enableBearerTokens = (`EnableBearerTokens` in this.options) ? this.options.EnableBearerTokens
			: `OratorAuthenticationEnableBearerTokens` in this.fable.settings ? this.fable.settings.OratorAuthenticationEnableBearerTokens
			: false;
		this.bearerTokenHeaderName = (`BearerTokenHeaderName` in this.options) ? String(this.options.BearerTokenHeaderName).toLowerCase()
			: 'authorization';
		// Consumer-supplied: (pToken, fCallback) => fCallback(pError, pUserRecord|null).
		this._tokenAuthenticator = null;

		// --- Pluggable session context resolver (opt-in) ---
		// Lets a consumer re-point an already-authenticated session at a different
		// "context" (e.g. a tenant persona) WITHOUT a fresh login. The provider
		// stays schema-agnostic: it knows only an opaque context key and whatever
		// user record the resolver hands back. Signature:
		//   (pCurrentUserRecord, pContextKey, fCallback) => fCallback(pError, pUserRecord|null)
		// A null record means "not permitted" and the session is left unchanged.
		this._sessionContextResolver = null;

		// --- Session store: in memory unless setSessionStore() replaces it ---
		this.sessionStore = new Map();

		// --- OAuth Configuration ---
		this.oauthProviders = {};           // Provider name → config
		this.oauthProviderInstances = {};   // Provider name → initialized provider instance
		this._oauthStateStore = new Map();  // State string → { CodeVerifier, Nonce, Provider, CreatedAt }

		this.oauthStateTTL = (`OAuthStateTTL` in this.options) ? this.options.OAuthStateTTL
			: `OratorAuthenticationOAuthStateTTL` in this.fable.settings ? this.fable.settings.OratorAuthenticationOAuthStateTTL
			: 300000; // 5 minutes

		this.oauthPostLoginRedirectURL = (`OAuthPostLoginRedirectURL` in this.options) ? this.options.OAuthPostLoginRedirectURL
			: `OratorAuthenticationOAuthPostLoginRedirectURL` in this.fable.settings ? this.fable.settings.OratorAuthenticationOAuthPostLoginRedirectURL
			: '/';

		// --- Pluggable OAuth user mapper (default: pass claims through) ---
		this._oauthUserMapper = (pProviderName, pClaims, pTokens, fCallback) =>
		{
			return fCallback(null,
			{
				LoginID: pClaims.preferred_username || pClaims.email || pClaims.sub,
				IDUser: 0,
				NameFirst: pClaims.given_name || '',
				NameLast: pClaims.family_name || '',
				FullName: pClaims.name || '',
				Email: pClaims.email || ''
			});
		};

		// Load OAuth providers from options
		if (this.options.OAuthProviders && typeof this.options.OAuthProviders === 'object')
		{
			let tmpProviderNames = Object.keys(this.options.OAuthProviders);
			for (let i = 0; i < tmpProviderNames.length; i++)
			{
				this.oauthProviders[tmpProviderNames[i]] = this.options.OAuthProviders[tmpProviderNames[i]];
			}
		}

		this._oauthStateCleanupInterval = null;

		// --- Pluggable authenticator (default: allow-all) ---
		this._authenticator = (pUsername, pPassword, fCallback) =>
		{
			return fCallback(null, { LoginID: pUsername, IDUser: 0 });
		};

		// --- Optional beacon-mesh authenticator ---
		// Pass options.BeaconAuthenticator (or fable.settings.OratorAuthenticationBeaconAuthenticator)
		// to delegate /Authenticate credential checking to a beacon mesh.
		// The provider knows the AUTH_Login dispatch shape; the consumer
		// supplies a Dispatcher callable. This keeps orator-authentication
		// decoupled from any specific mesh implementation (ultravisor,
		// other), and shifts the "swap in a beacon for credentials"
		// glue from per-consumer code into one named option.
		let tmpBeaconCfg = (`BeaconAuthenticator` in this.options) ? this.options.BeaconAuthenticator
			: (`OratorAuthenticationBeaconAuthenticator` in this.fable.settings)
				? this.fable.settings.OratorAuthenticationBeaconAuthenticator
				: null;
		if (tmpBeaconCfg && typeof tmpBeaconCfg === 'object')
		{
			try
			{
				let libBeaconProvider = require('./Orator-Authentication-Provider-Beacon.js');
				let tmpProvider = new libBeaconProvider(this.fable, tmpBeaconCfg);
				this._authenticator = tmpProvider.authenticator;
				this.log.info('OratorAuthentication: BeaconAuthenticator provider installed.');
			}
			catch (pErr)
			{
				this.log.warn('OratorAuthentication: BeaconAuthenticator init failed: '
					+ (pErr && pErr.message) + ' — falling back to default authenticator.');
			}
		}
	}

	/**
	 * Replace the authenticator function.
	 *
	 * @param {Function} fAuthenticatorFunction - (pUsername, pPassword, fCallback)
	 *        fCallback signature: (pError, pUserRecord|null)
	 *        Return null pUserRecord to indicate authentication failure.
	 */
	setAuthenticator(fAuthenticatorFunction)
	{
		if (typeof fAuthenticatorFunction !== 'function')
		{
			this.log.error('OratorAuthentication.setAuthenticator(): argument must be a function.');
			return false;
		}
		this._authenticator = fAuthenticatorFunction;
		return true;
	}

	/**
	 * Replace the bearer-token authenticator. The consumer supplies the token
	 * lookup (typically a hashed-token DB read returning the user record).
	 *
	 * @param {Function} fTokenAuthenticatorFunction - (pToken, fCallback)
	 *        fCallback signature: (pError, pUserRecord|null)
	 *        Return null pUserRecord to indicate the token is invalid.
	 */
	setTokenAuthenticator(fTokenAuthenticatorFunction)
	{
		if (typeof fTokenAuthenticatorFunction !== 'function')
		{
			this.log.error('OratorAuthentication.setTokenAuthenticator(): argument must be a function.');
			return false;
		}
		this._tokenAuthenticator = fTokenAuthenticatorFunction;
		return true;
	}

	/**
	 * Replace the session context resolver. When set, the
	 * `{prefix}Session/Context/:ContextKey` route can re-point an authenticated
	 * cookie session at a different context (e.g. a tenant persona) without a
	 * fresh login. The resolver owns all validation; returning a null record
	 * rejects the switch and leaves the session untouched.
	 *
	 * @param {Function} fResolverFunction - (pCurrentUserRecord, pContextKey, fCallback)
	 *        fCallback signature: (pError, pUserRecord|null)
	 */
	setSessionContextResolver(fResolverFunction)
	{
		if (typeof fResolverFunction !== 'function')
		{
			this.log.error('OratorAuthentication.setSessionContextResolver(): argument must be a function.');
			return false;
		}
		this._sessionContextResolver = fResolverFunction;
		return true;
	}

	/**
	 * Keep sessions somewhere other than the in-memory Map, such as
	 * orator-session-store. Call it before the server listens: sessions already
	 * in the Map are not moved.
	 *
	 * The store answers like a Map, synchronously and from memory:
	 * get(pSessionID), set(pSessionID, pSession) and delete(pSessionID). get()
	 * returns the session itself, not a copy, because LastAccess and a context
	 * switch change it in place. A store that saves sessions elsewhere can also
	 * have confirmDelete(pSessionID, fCallback), called right after delete().
	 * Deauthenticate then waits for its callback, (pError), before it answers,
	 * so the store has to call it in every case. Such a store is told about every
	 * sign-out that has a session cookie, also when get() did not find it: the
	 * session may be saved and not loaded yet.
	 *
	 * @param {object} pSessionStore - The store
	 * @returns {boolean} Whether the store was taken
	 */
	setSessionStore(pSessionStore)
	{
		if (!pSessionStore || ['get', 'set', 'delete'].some((pMethod) => typeof pSessionStore[pMethod] !== 'function'))
		{
			this.log.error('OratorAuthentication.setSessionStore(): the store must have get, set and delete.');
			return false;
		}
		this.sessionStore = pSessionStore;
		return true;
	}

	/**
	 * Parse an `Authorization: Bearer <token>` header. Returns the token or null.
	 *
	 * @param {object} pRequest - The HTTP request object
	 * @returns {string|null}
	 */
	_parseBearerToken(pRequest)
	{
		if (!pRequest || !pRequest.headers)
		{
			return null;
		}
		let tmpHeader = pRequest.headers[this.bearerTokenHeaderName] || pRequest.headers.authorization || pRequest.headers.Authorization;
		if (!tmpHeader || typeof tmpHeader !== 'string')
		{
			return null;
		}
		let tmpMatch = tmpHeader.match(/^Bearer\s+(\S+)$/i);
		return tmpMatch ? tmpMatch[1] : null;
	}

	/**
	 * Parse a Cookie header string into a { name: value } object.
	 *
	 * @param {string} pCookieHeader - Raw Cookie header value
	 * @returns {object} Parsed cookies
	 */
	_parseCookies(pCookieHeader)
	{
		let tmpResult = {};

		if (!pCookieHeader || typeof pCookieHeader !== 'string')
		{
			return tmpResult;
		}

		let tmpPairs = pCookieHeader.split(';');

		for (let i = 0; i < tmpPairs.length; i++)
		{
			let tmpPair = tmpPairs[i].trim();
			let tmpEqIndex = tmpPair.indexOf('=');

			if (tmpEqIndex > 0)
			{
				let tmpName = tmpPair.substring(0, tmpEqIndex).trim();
				let tmpValue = tmpPair.substring(tmpEqIndex + 1).trim();
				tmpResult[tmpName] = tmpValue;
			}
		}

		return tmpResult;
	}

	/**
	 * Create a new session for the given user record.
	 *
	 * @param {object} pUserRecord - The authenticated user record
	 * @returns {object} The session object
	 */
	_createSession(pUserRecord)
	{
		let tmpSessionID = this.fable.getUUID();
		let tmpNow = Date.now();

		let tmpSession =
		{
			SessionID: tmpSessionID,
			UserRecord: pUserRecord,
			CreatedAt: tmpNow,
			LastAccess: tmpNow
		};

		this.sessionStore.set(tmpSessionID, tmpSession);

		return tmpSession;
	}

	/**
	 * Destroy a session by its ID.
	 *
	 * @param {string} pSessionID - The session ID to destroy
	 */
	_destroySession(pSessionID)
	{
		this.sessionStore.delete(pSessionID);
	}

	/**
	 * The text to log for a session ID: the ID itself or, with MaskSessionIDs
	 * on, a label that cannot be sent back as a cookie. The label is 'session#'
	 * plus the first 8 hex characters of the SHA-256 of the ID, so it is the
	 * same on every line about one session and an operator can still follow it.
	 *
	 * @param {string} pSessionID - The session ID
	 * @returns {string} The ID, or a label such as 'session#3f9a0c1e'
	 */
	_sessionLogText(pSessionID)
	{
		if (!this.maskSessionIDs)
		{
			return pSessionID;
		}
		return `session#${libCrypto.createHash('sha256').update(String(pSessionID)).digest('hex').substring(0, 8)}`;
	}

	/**
	 * Normalize a CookieMaxAge setting. Settings can arrive as text, so a number
	 * in a string counts. Less than a second would delete the cookie at once,
	 * and nobody could sign in, so it is not taken. Pure (no logging, no
	 * instance state) so it can be unit tested; the constructor logs any
	 * Warning it returns.
	 *
	 *   a number of milliseconds, 1000 or more             -> that number
	 *   false | 0 | undefined | null | 'false' | '0' | ''  -> false (until the browser is closed)
	 *   anything else                                     -> false plus a Warning
	 *
	 * @param {any} pValue - The configured CookieMaxAge value
	 * @returns {{ Value: (number|false), Warning: (string|null) }}
	 */
	_normalizeCookieMaxAge(pValue)
	{
		let tmpText = (typeof pValue === 'string') ? pValue.trim() : pValue;
		if (!tmpText || (tmpText === '0') || (String(tmpText).toLowerCase() === 'false'))
		{
			return { Value: false, Warning: null };
		}

		let tmpNumber = ((typeof tmpText === 'number') || (typeof tmpText === 'string')) ? Number(tmpText) : NaN;
		if (Number.isFinite(tmpNumber) && (tmpNumber >= 1000))
		{
			return { Value: tmpNumber, Warning: null };
		}
		return (
			{
				Value: false,
				Warning: 'CookieMaxAge has to be a number of milliseconds, 1000 or more; the cookie lasts until the browser is closed.'
			});
	}

	/**
	 * Normalize a CookieSameSite setting into the attribute value to emit.
	 * Pure (no logging, no instance state) so it can be unit tested; the
	 * constructor logs any Warning it returns.
	 *
	 *   'strict' | 'lax' | 'none' (any case, trimmed) -> 'Strict' | 'Lax' | 'None'
	 *   false                                         -> false (omit the attribute; legacy)
	 *   undefined | null                              -> 'Lax' (an unset pass-through keeps the default)
	 *   anything else                                 -> 'Lax' plus a Warning
	 *   'None' without pSecure                        -> 'Lax' plus a Warning (browsers reject
	 *                                                    SameSite=None without Secure)
	 *
	 * @param {any} pValue - The configured CookieSameSite value
	 * @param {boolean} pSecure - Whether the cookie is issued with the Secure attribute
	 * @returns {{ Value: (string|false), Warning: (string|null) }}
	 */
	_normalizeCookieSameSite(pValue, pSecure)
	{
		if (pValue === false)
		{
			return { Value: false, Warning: null };
		}
		if ((pValue === undefined) || (pValue === null))
		{
			return { Value: 'Lax', Warning: null };
		}

		let tmpCanonical = null;
		if (typeof pValue === 'string')
		{
			let tmpLower = pValue.trim().toLowerCase();
			if (tmpLower === 'strict')
			{
				tmpCanonical = 'Strict';
			}
			else if (tmpLower === 'lax')
			{
				tmpCanonical = 'Lax';
			}
			else if (tmpLower === 'none')
			{
				tmpCanonical = 'None';
			}
		}

		if (!tmpCanonical)
		{
			let tmpShownValue;
			try
			{
				tmpShownValue = (typeof pValue === 'string') ? `"${pValue}"` : String(pValue);
			}
			catch (pError)
			{
				tmpShownValue = `[${typeof pValue}]`;
			}
			return (
				{
					Value: 'Lax',
					Warning: `CookieSameSite value ${tmpShownValue} is not one of Strict, Lax, None or false; using Lax.`
				});
		}

		if ((tmpCanonical === 'None') && !pSecure)
		{
			return (
				{
					Value: 'Lax',
					Warning: 'CookieSameSite None requires CookieSecure: true (browsers reject SameSite=None without Secure, which would drop the session cookie); using Lax.'
				});
		}

		return { Value: tmpCanonical, Warning: null };
	}

	/**
	 * Normalize an AllowCrossSiteDeauthenticate setting. It fails closed: only
	 * an unmistakable "on" turns the cross-site sign-out check off.
	 *
	 * @param {any} pValue - The configured AllowCrossSiteDeauthenticate value
	 * @returns {{ Value: boolean, Warning: (string|null) }}
	 */
	_normalizeAllowCrossSiteDeauthenticate(pValue)
	{
		return this._normalizeSwitch(pValue, 'AllowCrossSiteDeauthenticate', 'cross-site sign-out stays refused');
	}

	/**
	 * Normalize a setting that is off unless its value is an unmistakable "on".
	 * The value often arrives as text (fable's ${ENV|default} settings
	 * templating always produces a string, and !!'false' is true). Pure (no
	 * logging, no instance state) so it can be unit tested; the constructor
	 * logs any Warning it returns.
	 *
	 *   true | 1 | 'true' | '1' (any case, trimmed)        -> true
	 *   false | 0 | undefined | null | 'false' | '0' | ''  -> false
	 *   anything else                                     -> false plus a Warning
	 *
	 * @param {any} pValue - The configured value
	 * @param {string} pOptionName - The option, for the Warning
	 * @param {string} pConsequence - What off means, for the Warning
	 * @returns {{ Value: boolean, Warning: (string|null) }}
	 */
	_normalizeSwitch(pValue, pOptionName, pConsequence)
	{
		if ((pValue === true) || (pValue === 1))
		{
			return { Value: true, Warning: null };
		}
		if ((pValue === false) || (pValue === 0) || (pValue === undefined) || (pValue === null))
		{
			return { Value: false, Warning: null };
		}

		if (typeof pValue === 'string')
		{
			let tmpLower = pValue.trim().toLowerCase();
			if ((tmpLower === 'true') || (tmpLower === '1'))
			{
				return { Value: true, Warning: null };
			}
			if ((tmpLower === 'false') || (tmpLower === '0') || (tmpLower === ''))
			{
				return { Value: false, Warning: null };
			}
		}

		let tmpShownValue;
		try
		{
			tmpShownValue = (typeof pValue === 'string') ? `"${pValue}"` : String(pValue);
		}
		catch (pError)
		{
			tmpShownValue = `[${typeof pValue}]`;
		}
		return (
			{
				Value: false,
				Warning: `${pOptionName} value ${tmpShownValue} is not true or false; ${pConsequence}.`
			});
	}

	/**
	 * Build the attribute tail shared by the session cookie and its clearing
	 * cookie, so the two can never drift apart. Order: Path, Expires (clear
	 * only) or Max-Age (set only, with CookieMaxAge), HttpOnly, Secure, SameSite.
	 *
	 * @param {boolean} pExpire - True to add the epoch Expires (clears the cookie)
	 * @returns {string} e.g. '; Path=/; HttpOnly; SameSite=Lax'
	 */
	_sessionCookieAttributes(pExpire)
	{
		let tmpAttributes = `; Path=${this.cookiePath}`;

		if (pExpire)
		{
			tmpAttributes += '; Expires=Thu, 01 Jan 1970 00:00:00 GMT';
		}
		else if (this.cookieMaxAge)
		{
			// The attribute counts in seconds.
			tmpAttributes += `; Max-Age=${Math.floor(this.cookieMaxAge / 1000)}`;
		}
		if (this.cookieHttpOnly)
		{
			tmpAttributes += '; HttpOnly';
		}
		if (this.cookieSecure)
		{
			tmpAttributes += '; Secure';
		}
		if (this.cookieSameSite)
		{
			tmpAttributes += `; SameSite=${this.cookieSameSite}`;
		}

		return tmpAttributes;
	}

	/**
	 * Set the session cookie on the response.
	 *
	 * @param {object} pResponse - The HTTP response object
	 * @param {string} pSessionID - The session ID value
	 */
	_setSessionCookie(pResponse, pSessionID)
	{
		let tmpCookie = `${this.cookieName}=${pSessionID}${this._sessionCookieAttributes(false)}`;

		if (typeof pResponse.setHeader === 'function')
		{
			pResponse.setHeader('Set-Cookie', tmpCookie);
		}
		else if (typeof pResponse.header === 'function')
		{
			pResponse.header('Set-Cookie', tmpCookie);
		}
	}

	/**
	 * Clear the session cookie on the response by expiring it.
	 *
	 * @param {object} pResponse - The HTTP response object
	 */
	_clearSessionCookie(pResponse)
	{
		let tmpCookie = `${this.cookieName}=${this._sessionCookieAttributes(true)}`;

		if (typeof pResponse.setHeader === 'function')
		{
			pResponse.setHeader('Set-Cookie', tmpCookie);
		}
		else if (typeof pResponse.header === 'function')
		{
			pResponse.header('Set-Cookie', tmpCookie);
		}
	}

	/**
	 * The synchronous cookie-session lookup: parse the Cookie header, find the
	 * session in the in-memory store, and enforce the TTL.
	 *
	 * @param {object} pRequest - The HTTP request object
	 * @returns {object|null} The session object or null
	 */
	_cookieSession(pRequest)
	{
		if (!pRequest || !pRequest.headers)
		{
			return null;
		}

		let tmpCookies = this._parseCookies(pRequest.headers.cookie);
		let tmpSessionID = tmpCookies[this.cookieName];

		if (!tmpSessionID)
		{
			return null;
		}

		let tmpSession = this.sessionStore.get(tmpSessionID);

		if (!tmpSession)
		{
			return null;
		}

		// Check TTL. Fixed (default): measured from CreatedAt, no renewal.
		// Sliding (opt-in): measured from the last access, so activity within the
		// window pushes expiry forward and only real inactivity lapses it.
		let tmpNow = Date.now();
		let tmpExpiryReference = this.slidingSession ? tmpSession.LastAccess : tmpSession.CreatedAt;
		if ((tmpNow - tmpExpiryReference) > this.sessionTTL)
		{
			this._destroySession(tmpSessionID);
			return null;
		}

		// Update last access time (also the point the sliding window advances from).
		tmpSession.LastAccess = tmpNow;

		return tmpSession;
	}

	/**
	 * Synchronous session lookup for a request. If a middleware already resolved
	 * the session onto pRequest.UserSession (e.g. via resolveSessionForRequest,
	 * which also handles bearer tokens), that result is returned; otherwise the
	 * cookie session is used. Backward compatible with cookie-only consumers.
	 *
	 * @param {object} pRequest - The HTTP request object
	 * @returns {object|null} The session object or null
	 */
	getSessionForRequest(pRequest)
	{
		if (pRequest && (`UserSession` in pRequest))
		{
			// A middleware may set an empty anonymous session object ({}) rather
			// than null, so downstream session marshalers that call Object.keys()
			// on it do not choke. A real session always carries a UserRecord, so
			// treat one without it as "not authenticated" and hand callers a clean
			// null instead of a half-populated object they would dereference.
			let tmpSession = pRequest.UserSession;
			return (tmpSession && tmpSession.UserRecord) ? tmpSession : null;
		}
		return this._cookieSession(pRequest);
	}

	/**
	 * Resolve the session for a request, supporting both the cookie session and
	 * (when EnableBearerTokens is set and a token authenticator is configured) an
	 * `Authorization: Bearer <token>` header. Async because the token lookup is a
	 * consumer-supplied DB hit. A bearer session is ephemeral - it is NOT written
	 * to the in-memory session store, so token requests do not accumulate sessions.
	 * Install this in a per-request middleware that sets pRequest.UserSession.
	 *
	 * @param {object} pRequest - The HTTP request object
	 * @param {Function} fCallback - (pError, pSession|null)
	 */
	resolveSessionForRequest(pRequest, fCallback)
	{
		let tmpCookieSession = this._cookieSession(pRequest);
		if (tmpCookieSession)
		{
			return fCallback(null, tmpCookieSession);
		}

		if (this.enableBearerTokens && (typeof this._tokenAuthenticator === 'function'))
		{
			let tmpToken = this._parseBearerToken(pRequest);
			if (tmpToken)
			{
				return this._tokenAuthenticator(tmpToken, (pError, pUserRecord) =>
				{
					if (pError || !pUserRecord)
					{
						return fCallback(null, null);
					}
					let tmpNow = Date.now();
					return fCallback(null,
						{
							SessionID: 'token',
							UserRecord: pUserRecord,
							ViaToken: true,
							CreatedAt: tmpNow,
							LastAccess: tmpNow
						});
				});
			}
		}

		return fCallback(null, null);
	}

	/**
	 * Internal: perform authentication logic shared by GET and POST routes.
	 *
	 * @param {string} pUsername - The username
	 * @param {string} pPassword - The password
	 * @param {object} pResponse - The HTTP response object
	 * @param {Function} fNext - The next middleware function
	 */
	_handleAuthentication(pUsername, pPassword, pResponse, fNext, pExtras)
	{
		// Check denied passwords first
		if (this.deniedPasswords.indexOf(pPassword) >= 0)
		{
			this.log.info(`Authentication denied for user [${pUsername}]: password is in denied list.`);
			pResponse.send({ LoggedIn: false, Error: 'Authentication failed.' });
			return fNext();
		}

		// Authenticators that opt in can accept a 4th arg containing
		// optional context fields lifted off the HTTP request body
		// (currently used by the beacon WebAuth flow to thread
		// `RequestingBeacon` through to the auth beacon's audit log).
		// Legacy authenticators with only the 3-arg signature ignore
		// the extra argument harmlessly — JS treats extra args as
		// silently discarded.
		this._authenticator(pUsername, pPassword,
			(pError, pUserRecord) =>
			{
				if (pError || !pUserRecord)
				{
					this.log.info(`Authentication failed for user [${pUsername}].`);
					pResponse.send({ LoggedIn: false, Error: 'Authentication failed.' });
					return fNext();
				}

				let tmpSession = this._createSession(pUserRecord);
				this._setSessionCookie(pResponse, tmpSession.SessionID);

				this.log.info(`User [${pUsername}] authenticated, session [${this._sessionLogText(tmpSession.SessionID)}].`);
				pResponse.send(
				{
					LoggedIn: true,
					SessionID: tmpSession.SessionID,
					UserID: pUserRecord.IDUser || 0,
					UserRecord: pUserRecord
				});
				return fNext();
			},
			pExtras || null);
	}

	/**
	 * Read one request header as trimmed text. Returns '' when the request, its
	 * headers object or the header is missing, or when the value cannot be
	 * turned into a string. Never throws. Node lowercases incoming header names,
	 * so pName is expected in lowercase.
	 *
	 * @param {object} pRequest - The HTTP request object
	 * @param {string} pName - Lowercase header name (e.g. 'sec-fetch-site')
	 * @returns {string} The trimmed header value, or ''
	 */
	_requestHeaderText(pRequest, pName)
	{
		try
		{
			if (!pRequest || !pRequest.headers || (typeof pRequest.headers !== 'object'))
			{
				return '';
			}
			let tmpValue = pRequest.headers[pName];
			if ((tmpValue === undefined) || (tmpValue === null))
			{
				return '';
			}
			return String(tmpValue).trim();
		}
		catch (pError)
		{
			return '';
		}
	}

	/**
	 * Whether a Host or X-Forwarded-Host value names the same server as a
	 * parsed Origin. Pure; never throws.
	 *
	 *   - Host names are compared lowercase, with one trailing dot dropped on
	 *     each side ('app.example.com.' is the same host).
	 *   - A header with a port must match the Origin's port. A port equal to the
	 *     Origin scheme's default (':80' for http, ':443' for https) matches an
	 *     Origin with no port.
	 *   - A header with no port matches on the host name alone (a reverse proxy
	 *     may have dropped the port).
	 *
	 * @param {string} pHeaderText - The header value, e.g. 'app.example.com:8080'
	 * @param {URL} pOriginURL - The parsed http(s) Origin
	 * @returns {boolean} True when the header names the Origin's server
	 */
	_hostHeaderMatchesOrigin(pHeaderText, pOriginURL)
	{
		try
		{
			// hostname, or [ipv6], then an optional :port at the very end.
			let tmpMatch = /^(.+?)(?::(\d+))?$/.exec(String(pHeaderText).trim().toLowerCase());
			if (!tmpMatch)
			{
				return false;
			}
			let tmpHeaderHostname = tmpMatch[1].replace(/\.$/, '');
			let tmpOriginHostname = String(pOriginURL.hostname).toLowerCase().replace(/\.$/, '');
			if (!tmpHeaderHostname || (tmpHeaderHostname !== tmpOriginHostname))
			{
				return false;
			}

			if (tmpMatch[2] === undefined)
			{
				return true;
			}

			// URL.port is '' when the Origin uses (or spells out) its scheme's default port.
			let tmpHeaderPort = String(parseInt(tmpMatch[2], 10));
			let tmpDefaultPort = (pOriginURL.protocol === 'https:') ? '443' : '80';
			if (tmpHeaderPort === tmpDefaultPort)
			{
				tmpHeaderPort = '';
			}
			return (tmpHeaderPort === String(pOriginURL.port));
		}
		catch (pError)
		{
			return false;
		}
	}

	/**
	 * Decide whether the browser marked a request as coming from another site.
	 * Pure (no logging, no instance state) so it can be unit tested.
	 *
	 *   - Sec-Fetch-Site, when present, decides alone: 'cross-site' (any case)
	 *     is cross-site; 'same-origin', 'same-site' and 'none' are not.
	 *   - Without it, a request with no Origin is not cross-site (the CLI, curl,
	 *     server-to-server calls, and browsers that send neither header on a
	 *     same-origin GET).
	 *   - Otherwise the Origin must be an absolute http(s) URL whose host
	 *     matches the Host header or the first X-Forwarded-Host value (see
	 *     _hostHeaderMatchesOrigin): the host names must be equal, and when the
	 *     header carries a port, the ports too. A default port on the header
	 *     (':80' for http, ':443' for https) equals an Origin with no port.
	 *     'null', anything unparseable, or no match is cross-site.
	 *
	 * A header with no port matches on the host name alone because reverse
	 * proxies often drop the port (nginx's `proxy_set_header Host $host`), and
	 * a page on another port of the same host is same-site anyway, which the
	 * Sec-Fetch-Site rule already allows.
	 *
	 * Never throws: if a header cannot be read, the request is cross-site only
	 * when it carried an Origin.
	 *
	 * @param {object} pRequest - The HTTP request object
	 * @returns {boolean} True when the request is cross-site
	 */
	_isCrossSiteRequest(pRequest)
	{
		// An Origin header counts as present unless it is missing, null or ''.
		let tmpHasOrigin = false;
		try
		{
			let tmpRawOrigin = (pRequest && pRequest.headers && (typeof pRequest.headers === 'object')) ? pRequest.headers.origin : undefined;
			tmpHasOrigin = (tmpRawOrigin !== undefined) && (tmpRawOrigin !== null) && (tmpRawOrigin !== '');
		}
		catch (pError)
		{
			tmpHasOrigin = false;
		}

		try
		{
			let tmpFetchSite = this._requestHeaderText(pRequest, 'sec-fetch-site').toLowerCase();
			if (tmpFetchSite)
			{
				return (tmpFetchSite === 'cross-site');
			}

			if (!tmpHasOrigin)
			{
				return false;
			}

			let tmpOriginURL;
			try
			{
				tmpOriginURL = new URL(this._requestHeaderText(pRequest, 'origin'));
			}
			catch (pParseError)
			{
				return true;
			}
			if (((tmpOriginURL.protocol !== 'http:') && (tmpOriginURL.protocol !== 'https:')) || !tmpOriginURL.host)
			{
				return true;
			}

			let tmpCandidates =
			[
				this._requestHeaderText(pRequest, 'host'),
				this._requestHeaderText(pRequest, 'x-forwarded-host').split(',')[0]
			];
			for (let i = 0; i < tmpCandidates.length; i++)
			{
				if (this._hostHeaderMatchesOrigin(tmpCandidates[i], tmpOriginURL))
				{
					return false;
				}
			}

			return true;
		}
		catch (pError)
		{
			return tmpHasOrigin;
		}
	}

	/**
	 * Internal: perform deauthentication logic shared by GET and POST routes.
	 *
	 * A request the browser marks as cross-site (see _isCrossSiteRequest) is
	 * refused with a 403 unless allowCrossSiteDeauthenticate is set: no session
	 * is destroyed and no clearing cookie is sent.
	 *
	 * With a session store that has confirmDelete (see setSessionStore), the answer
	 * waits for it, also when the store does not hold the session: it may be saved
	 * and not loaded yet, or be on its way out from a click just before. If the
	 * store reports an error the user is still signed out here, so the answer is the
	 * same and the error is logged.
	 *
	 * @param {object} pRequest - The HTTP request object
	 * @param {object} pResponse - The HTTP response object
	 * @param {Function} fNext - The next middleware function
	 */
	_handleDeauthentication(pRequest, pResponse, fNext)
	{
		// SameSite=Lax keeps the session cookie off a cross-site POST, but a
		// cross-site top-level GET (a link or redirect) still carries it, and the
		// clearing cookie below needs no incoming cookie at all. Without this
		// check any site could sign users out.
		if (!this.allowCrossSiteDeauthenticate && this._isCrossSiteRequest(pRequest))
		{
			let tmpSignal = this._requestHeaderText(pRequest, 'sec-fetch-site') ? 'Sec-Fetch-Site' : 'Origin';
			this.log.info(`OratorAuthentication: refused a cross-site Deauthenticate request (decided by ${tmpSignal}).`);
			// Status via statusCode rather than send(403, body): restify's send()
			// picks it up, and service servers whose send() takes only a body
			// (the IPC server) still receive the body.
			pResponse.statusCode = 403;
			pResponse.send({ LoggedIn: !!this.getSessionForRequest(pRequest), Error: 'Cross-site sign-out refused.' });
			return fNext();
		}

		let tmpAnswered = false;
		let fAnswer = (pError) =>
		{
			// A store that gives up waiting can still call back when its write lands.
			if (tmpAnswered)
			{
				return;
			}
			tmpAnswered = true;
			if (pError)
			{
				this.log.warn(`OratorAuthentication: a sign-out was answered before the session store confirmed it (${pError.message || pError}).`);
			}
			this._clearSessionCookie(pResponse);
			pResponse.send({ LoggedIn: false });
			return fNext();
		};

		let tmpConfirms = (typeof this.sessionStore.confirmDelete === 'function');
		let tmpSession = this.getSessionForRequest(pRequest);
		let tmpCookieID = (tmpConfirms && pRequest && pRequest.headers) ? this._parseCookies(pRequest.headers.cookie)[this.cookieName] : null;
		// A bearer token's session is not in the store. With a cookie as well, the cookie's session is the one to end.
		let tmpSessionID = (tmpSession && !(tmpSession.ViaToken && tmpCookieID)) ? tmpSession.SessionID : tmpCookieID;

		if (tmpSessionID)
		{
			this._destroySession(tmpSessionID);
		}
		if (tmpSession)
		{
			this.log.info(`Session [${this._sessionLogText(tmpSession.SessionID)}] deauthenticated.`);
		}
		if (tmpSessionID && tmpConfirms)
		{
			return this.sessionStore.confirmDelete(tmpSessionID, fAnswer);
		}
		return fAnswer();
	}

	/**
	 * Internal: re-point the current authenticated session at a different context
	 * through the consumer-supplied resolver. Backs the Session/Context route.
	 * Cookie sessions live in the in-memory store by reference, so replacing
	 * UserRecord here persists for subsequent requests. Token (bearer) sessions
	 * are ephemeral and cannot be switched.
	 *
	 * @param {object} pRequest - The HTTP request object
	 * @param {object} pResponse - The HTTP response object
	 * @param {Function} fNext - The next middleware function
	 */
	_handleSessionContextSwitch(pRequest, pResponse, fNext)
	{
		if (typeof this._sessionContextResolver !== 'function')
		{
			pResponse.send({ Switched: false, Error: 'Session context switching is not enabled.' });
			return fNext();
		}

		let tmpSession = this.getSessionForRequest(pRequest);
		if (!tmpSession || !tmpSession.UserRecord)
		{
			pResponse.send({ Switched: false, Error: 'Not authenticated.' });
			return fNext();
		}
		// Bearer-token sessions are ephemeral (never written to the store), so there
		// is nothing to re-point; a token is scoped to its own context by design.
		if (tmpSession.ViaToken)
		{
			pResponse.send({ Switched: false, Error: 'Context switching is not supported for token sessions.' });
			return fNext();
		}

		let tmpContextKey = (pRequest.params && (`ContextKey` in pRequest.params)) ? pRequest.params.ContextKey : null;

		this._sessionContextResolver(tmpSession.UserRecord, tmpContextKey,
			(pError, pNewUserRecord) =>
			{
				if (pError)
				{
					this.log.warn(`OratorAuthentication: session context switch error: ${(pError && pError.message) || pError}`);
					pResponse.send({ Switched: false, Error: 'Context switch failed.' });
					return fNext();
				}
				if (!pNewUserRecord)
				{
					pResponse.send({ Switched: false, Error: 'Context not permitted.' });
					return fNext();
				}

				// Re-point the stored session at the resolved record. Mutating this
				// object updates what every later request sees (cookie sessions are
				// held in sessionStore by reference).
				tmpSession.UserRecord = pNewUserRecord;
				tmpSession.LastAccess = Date.now();

				this.log.info(`OratorAuthentication: session [${this._sessionLogText(tmpSession.SessionID)}] switched context to [${tmpContextKey}].`);
				pResponse.send(
				{
					Switched: true,
					SessionID: tmpSession.SessionID,
					UserID: pNewUserRecord.IDUser || 0,
					UserRecord: pNewUserRecord
				});
				return fNext();
			});
	}

	/**
	 * Register authentication routes on the Orator service server.
	 *
	 * @returns {boolean} True if routes were registered successfully
	 */
	connectRoutes()
	{
		if (!this.fable.Orator)
		{
			this.log.error('OratorAuthentication: Orator must be initialized before connecting routes.');
			return false;
		}

		let tmpServiceServer = this.fable.Orator.serviceServer;
		let tmpPrefix = this.routePrefix;

		// Ensure prefix ends with /
		if (tmpPrefix.charAt(tmpPrefix.length - 1) !== '/')
		{
			tmpPrefix += '/';
		}

		// --- GET /1.0/Authenticate/:username/:password ---
		tmpServiceServer.get(`${tmpPrefix}Authenticate/:username/:password`,
			(pRequest, pResponse, fNext) =>
			{
				let tmpUsername = pRequest.params.username;
				let tmpPassword = pRequest.params.password;

				return this._handleAuthentication(tmpUsername, tmpPassword, pResponse, fNext);
			});

		// --- POST /1.0/Authenticate ---
		// Use the bodyParser-enabled variant when available so `pRequest.body`
		// is the parsed JSON object; fall back to bare .post() for service
		// servers that don't expose the convenience method.
		let tmpAuthPostMethod = (typeof tmpServiceServer.postWithBodyParser === 'function')
			? 'postWithBodyParser'
			: 'post';
		tmpServiceServer[tmpAuthPostMethod](`${tmpPrefix}Authenticate`,
			(pRequest, pResponse, fNext) =>
			{
				let tmpBody = pRequest.body || {};
				let tmpUsername = tmpBody.UserName || tmpBody.username || '';
				let tmpPassword = tmpBody.Password || tmpBody.password || '';

				if (!tmpUsername)
				{
					pResponse.send({ LoggedIn: false, Error: 'UserName is required.' });
					return fNext();
				}

				// Forward optional extras (RequestingBeacon, future fields)
				// from the body so authenticators that opt in can use them.
				// Beacon-WebAuth proxies set RequestingBeacon to identify
				// which beacon's web app initiated the login.
				let tmpExtras = null;
				if (tmpBody.RequestingBeacon && typeof tmpBody.RequestingBeacon === 'object')
				{
					tmpExtras = { RequestingBeacon: tmpBody.RequestingBeacon };
				}

				return this._handleAuthentication(tmpUsername, tmpPassword, pResponse, fNext, tmpExtras);
			});

		// --- GET /1.0/CheckSession ---
		tmpServiceServer.get(`${tmpPrefix}CheckSession`,
			(pRequest, pResponse, fNext) =>
			{
				let tmpSession = this.getSessionForRequest(pRequest);

				if (!tmpSession || !tmpSession.UserRecord)
				{
					pResponse.send({ LoggedIn: false });
					return fNext();
				}

				pResponse.send(
				{
					LoggedIn: true,
					SessionID: tmpSession.SessionID,
					UserID: tmpSession.UserRecord.IDUser || 0,
					UserRecord: tmpSession.UserRecord
				});
				return fNext();
			});

		// --- GET /1.0/Deauthenticate ---
		tmpServiceServer.get(`${tmpPrefix}Deauthenticate`,
			(pRequest, pResponse, fNext) =>
			{
				return this._handleDeauthentication(pRequest, pResponse, fNext);
			});

		// --- POST /1.0/Deauthenticate ---
		tmpServiceServer.post(`${tmpPrefix}Deauthenticate`,
			(pRequest, pResponse, fNext) =>
			{
				return this._handleDeauthentication(pRequest, pResponse, fNext);
			});

		// --- POST {prefix}Session/Context/:ContextKey ---
		// Re-point the current authenticated session at a different context (e.g. a
		// tenant persona) without re-authenticating. Inert until a resolver is
		// installed via setSessionContextResolver(); the handler 200s with
		// Switched:false in that case.
		let tmpContextPostMethod = (typeof tmpServiceServer.postWithBodyParser === 'function')
			? 'postWithBodyParser'
			: 'post';
		tmpServiceServer[tmpContextPostMethod](`${tmpPrefix}Session/Context/:ContextKey`,
			(pRequest, pResponse, fNext) =>
			{
				return this._handleSessionContextSwitch(pRequest, pResponse, fNext);
			});

		this.log.info(`OratorAuthentication: Routes registered at ${tmpPrefix}Authenticate, ${tmpPrefix}CheckSession, ${tmpPrefix}Deauthenticate, ${tmpPrefix}Session/Context`);

		// --- OAuth Routes (if providers are configured) ---
		if (Object.keys(this.oauthProviders).length > 0)
		{
			this.connectOAuthRoutes();
		}

		return true;
	}

	// ======================================================================
	// OAuth / OIDC Support
	// ======================================================================

	/**
	 * Replace the OAuth user mapper function.
	 * The mapper converts OIDC claims and tokens into a user record.
	 *
	 * @param {Function} fMapperFunction - (pProviderName, pClaims, pTokens, fCallback)
	 *        fCallback signature: (pError, pUserRecord|null)
	 * @returns {boolean} True if the mapper was replaced
	 */
	setOAuthUserMapper(fMapperFunction)
	{
		if (typeof fMapperFunction !== 'function')
		{
			this.log.error('OratorAuthentication.setOAuthUserMapper(): argument must be a function.');
			return false;
		}
		this._oauthUserMapper = fMapperFunction;
		return true;
	}

	/**
	 * Programmatically add an OAuth provider configuration.
	 *
	 * @param {string} pName - Provider name (e.g., 'microsoft', 'google')
	 * @param {object} pConfig - Provider configuration object
	 * @returns {boolean} True if the provider was added
	 */
	addOAuthProvider(pName, pConfig)
	{
		if (!pName || typeof pName !== 'string')
		{
			this.log.error('OratorAuthentication.addOAuthProvider(): name must be a non-empty string.');
			return false;
		}
		if (!pConfig || typeof pConfig !== 'object')
		{
			this.log.error('OratorAuthentication.addOAuthProvider(): config must be an object.');
			return false;
		}
		this.oauthProviders[pName] = pConfig;
		// Clear any cached instance so it re-initializes with new config
		delete this.oauthProviderInstances[pName];
		return true;
	}

	/**
	 * Get or create an initialized OAuth provider instance.
	 * Lazy-initializes on first use and caches the result.
	 *
	 * @param {string} pName - Provider name
	 * @returns {Promise<object|null>} The provider instance or null
	 */
	async _getOAuthProvider(pName)
	{
		// Return cached instance if already initialized
		if (this.oauthProviderInstances[pName])
		{
			return this.oauthProviderInstances[pName];
		}

		let tmpConfig = this.oauthProviders[pName];
		if (!tmpConfig)
		{
			return null;
		}

		let tmpProviderType = (tmpConfig.Type || 'openid-connect').toLowerCase();
		let tmpProvider = null;

		try
		{
			if (tmpProviderType === 'msal')
			{
				let OAuthProviderMSAL = require('./Orator-Authentication-Provider-MSAL.js');
				tmpProvider = new OAuthProviderMSAL(this.fable, tmpConfig);
			}
			else if (tmpProviderType === 'oauth2' || tmpProviderType === 'github')
			{
				let OAuthProviderOAuth2 = require('./Orator-Authentication-Provider-OAuth2.js');
				tmpProvider = new OAuthProviderOAuth2(this.fable, tmpConfig);
			}
			else
			{
				// Default: openid-connect
				let OAuthProviderOIDC = require('./Orator-Authentication-Provider-OIDC.js');
				tmpProvider = new OAuthProviderOIDC(this.fable, tmpConfig);
			}

			await tmpProvider.initialize();
			this.oauthProviderInstances[pName] = tmpProvider;
			return tmpProvider;
		}
		catch (pError)
		{
			this.log.error(`OratorAuthentication: Failed to initialize OAuth provider [${pName}]: ${pError.message}`);
			return null;
		}
	}

	/**
	 * Store OAuth state for the authorization flow.
	 *
	 * @param {string} pState - The state parameter
	 * @param {object} pData - { CodeVerifier, Nonce, Provider }
	 */
	_storeOAuthState(pState, pData)
	{
		pData.CreatedAt = Date.now();
		this._oauthStateStore.set(pState, pData);
	}

	/**
	 * Retrieve and consume OAuth state (one-time use).
	 * Returns null if the state is not found or has expired.
	 *
	 * @param {string} pState - The state parameter
	 * @returns {object|null} The stored data or null
	 */
	_consumeOAuthState(pState)
	{
		let tmpData = this._oauthStateStore.get(pState);
		if (!tmpData)
		{
			return null;
		}

		// Remove immediately (one-time use)
		this._oauthStateStore.delete(pState);

		// Check TTL
		if ((Date.now() - tmpData.CreatedAt) > this.oauthStateTTL)
		{
			return null;
		}

		return tmpData;
	}

	/**
	 * Clean up expired OAuth state entries.
	 */
	_cleanupOAuthState()
	{
		let tmpNow = Date.now();

		for (let [tmpKey, tmpValue] of this._oauthStateStore)
		{
			if ((tmpNow - tmpValue.CreatedAt) > this.oauthStateTTL)
			{
				this._oauthStateStore.delete(tmpKey);
			}
		}
	}

	/**
	 * Start periodic cleanup of expired OAuth state entries.
	 */
	_startOAuthStateCleanup()
	{
		if (this._oauthStateCleanupInterval)
		{
			return;
		}
		// Clean up every 60 seconds
		this._oauthStateCleanupInterval = setInterval(() => this._cleanupOAuthState(), 60000);
		// Allow the process to exit even if the interval is still running
		if (this._oauthStateCleanupInterval.unref)
		{
			this._oauthStateCleanupInterval.unref();
		}
	}

	/**
	 * Validate an optional post-login returnTo. Only a SAME-ORIGIN relative path is honored (starts with a
	 * single '/', not '//' or '/\' which are protocol-relative). Anything with a scheme or host is rejected,
	 * so returnTo can never become an open redirect to another site. Returns '' when not acceptable.
	 *
	 * @param {string} pValue - The candidate returnTo
	 * @returns {string} the safe relative path, or ''
	 */
	_safeReturnTo(pValue)
	{
		let tmpStr = String(pValue == null ? '' : pValue);
		if (!tmpStr || tmpStr.charAt(0) !== '/') { return ''; }
		if (tmpStr.charAt(1) === '/' || tmpStr.charAt(1) === '\\') { return ''; }
		return tmpStr;
	}

	/**
	 * Perform a redirect response, with fallback for IPC testing.
	 *
	 * @param {object} pResponse - The HTTP response object
	 * @param {string} pURL - The URL to redirect to
	 * @param {Function} fNext - The next middleware function
	 */
	_doRedirect(pResponse, pURL, fNext)
	{
		if (typeof pResponse.redirect === 'function')
		{
			// Restify: res.redirect(statusCode, url, next)
			pResponse.redirect(302, pURL, fNext);
		}
		else
		{
			// IPC or other service servers without redirect support
			if (typeof pResponse.setHeader === 'function')
			{
				pResponse.setHeader('Location', pURL);
			}
			else if (typeof pResponse.header === 'function')
			{
				pResponse.header('Location', pURL);
			}
			pResponse.send({ RedirectURL: pURL });
			return fNext();
		}
	}

	/**
	 * Register OAuth routes on the Orator service server.
	 * Called from connectRoutes() when OAuth providers are configured.
	 *
	 * @returns {boolean} True if routes were registered
	 */
	connectOAuthRoutes()
	{
		if (!this.fable.Orator)
		{
			this.log.error('OratorAuthentication: Orator must be initialized before connecting OAuth routes.');
			return false;
		}

		let tmpProviderNames = Object.keys(this.oauthProviders);
		if (tmpProviderNames.length === 0)
		{
			return false;
		}

		let tmpServiceServer = this.fable.Orator.serviceServer;
		let tmpPrefix = this.routePrefix;

		if (tmpPrefix.charAt(tmpPrefix.length - 1) !== '/')
		{
			tmpPrefix += '/';
		}

		this._startOAuthStateCleanup();

		// --- GET {prefix}OAuth/Providers ---
		tmpServiceServer.get(`${tmpPrefix}OAuth/Providers`,
			(pRequest, pResponse, fNext) =>
			{
				let tmpProviders = [];
				let tmpNames = Object.keys(this.oauthProviders);

				for (let i = 0; i < tmpNames.length; i++)
				{
					let tmpConfig = this.oauthProviders[tmpNames[i]];
					tmpProviders.push(
					{
						Name: tmpNames[i],
						Type: tmpConfig.Type || 'openid-connect',
						BeginURL: `${tmpPrefix}OAuth/Begin/${tmpNames[i]}`
					});
				}

				pResponse.send({ Providers: tmpProviders });
				return fNext();
			});

		// --- GET {prefix}OAuth/Begin/:provider ---
		tmpServiceServer.get(`${tmpPrefix}OAuth/Begin/:provider`,
			(pRequest, pResponse, fNext) =>
			{
				let tmpProviderName = pRequest.params.provider;
				this._handleOAuthBegin(tmpProviderName, pRequest, pResponse, fNext);
			});

		// --- GET {prefix}OAuth/Callback/:provider ---
		tmpServiceServer.get(`${tmpPrefix}OAuth/Callback/:provider`,
			(pRequest, pResponse, fNext) =>
			{
				let tmpProviderName = pRequest.params.provider;
				this._handleOAuthCallback(tmpProviderName, pRequest, pResponse, fNext);
			});

		this.log.info(`OratorAuthentication: OAuth routes registered for providers: ${tmpProviderNames.join(', ')}`);

		return true;
	}

	/**
	 * Handle the OAuth Begin flow: generate state, nonce, PKCE, redirect to provider.
	 *
	 * @param {string} pProviderName - The provider name
	 * @param {object} pRequest - The HTTP request object
	 * @param {object} pResponse - The HTTP response object
	 * @param {Function} fNext - The next middleware function
	 */
	_handleOAuthBegin(pProviderName, pRequest, pResponse, fNext)
	{
		let tmpConfig = this.oauthProviders[pProviderName];

		if (!tmpConfig)
		{
			pResponse.send({ Error: 'Unknown OAuth provider.' });
			return fNext();
		}

		// Generate state, nonce, and PKCE code verifier
		let tmpState = this.fable.getUUID();
		let tmpNonce = this.fable.getUUID();
		let tmpCodeVerifier;

		try
		{
			tmpCodeVerifier = libCrypto.randomBytes(32).toString('base64url');
		}
		catch (pError)
		{
			// Fallback to UUID-based verifier
			tmpCodeVerifier = this.fable.getUUID() + this.fable.getUUID();
		}

		// Optional post-login returnTo (a same-origin relative path), carried through the state so the
		// callback can send the user back where they started (e.g. an in-progress OAuth authorize page).
		let tmpReturnTo = this._safeReturnTo((pRequest.query && pRequest.query.returnTo) || (pRequest.searchParams && pRequest.searchParams.returnTo));

		// Store state for callback validation
		this._storeOAuthState(tmpState,
		{
			CodeVerifier: tmpCodeVerifier,
			Nonce: tmpNonce,
			Provider: pProviderName,
			ReturnTo: tmpReturnTo
		});

		// Get or initialize the provider, then build the authorization URL
		this._getOAuthProvider(pProviderName)
			.then(
				(pProvider) =>
				{
					if (!pProvider)
					{
						pResponse.send({ Error: 'OAuth provider could not be initialized. Check server logs.' });
						return fNext();
					}

					return pProvider.buildAuthorizationURL(tmpState, tmpNonce, tmpCodeVerifier);
				})
			.then(
				(pAuthorizationURL) =>
				{
					if (pAuthorizationURL)
					{
						this.log.info(`OratorAuthentication: Redirecting to [${pProviderName}] authorization URL.`);
						return this._doRedirect(pResponse, pAuthorizationURL, fNext);
					}
				})
			.catch(
				(pError) =>
				{
					this.log.error(`OratorAuthentication: OAuth Begin error for [${pProviderName}]: ${pError.message}`);
					pResponse.send({ Error: 'OAuth initialization failed.' });
					return fNext();
				});
	}

	/**
	 * Handle the OAuth Callback flow: validate state, exchange code, create session.
	 *
	 * @param {string} pProviderName - The provider name
	 * @param {object} pRequest - The HTTP request object
	 * @param {object} pResponse - The HTTP response object
	 * @param {Function} fNext - The next middleware function
	 */
	_handleOAuthCallback(pProviderName, pRequest, pResponse, fNext)
	{
		// Extract state and error from query parameters
		// Restify uses pRequest.query, IPC uses pRequest.searchParams
		let tmpQueryParams = pRequest.query || pRequest.searchParams || {};
		let tmpState = tmpQueryParams.state;
		let tmpError = tmpQueryParams.error;

		// Check for error from the provider
		if (tmpError)
		{
			this.log.warn(`OratorAuthentication: OAuth provider [${pProviderName}] returned error: ${tmpError}`);
			pResponse.send({ LoggedIn: false, Error: 'Authentication was denied by the provider.' });
			return fNext();
		}

		if (!tmpState)
		{
			pResponse.send({ LoggedIn: false, Error: 'Missing state parameter.' });
			return fNext();
		}

		// Retrieve and validate the stored state
		let tmpStoredState = this._consumeOAuthState(tmpState);

		if (!tmpStoredState)
		{
			pResponse.send({ LoggedIn: false, Error: 'Invalid or expired state. Please try again.' });
			return fNext();
		}

		if (tmpStoredState.Provider !== pProviderName)
		{
			pResponse.send({ LoggedIn: false, Error: 'Provider mismatch.' });
			return fNext();
		}

		// Reconstruct the full callback URL for the provider library
		let tmpCallbackURL;
		if (pRequest.isSecure && typeof pRequest.isSecure === 'function')
		{
			let tmpProtocol = pRequest.isSecure() ? 'https' : 'http';
			let tmpHost = pRequest.headers.host || 'localhost';
			tmpCallbackURL = `${tmpProtocol}://${tmpHost}${pRequest.url}`;
		}
		else
		{
			// For IPC testing, use the configured CallbackURL base
			let tmpConfig = this.oauthProviders[pProviderName];
			if (tmpConfig && tmpConfig.CallbackURL)
			{
				let tmpBaseURL = new URL(tmpConfig.CallbackURL);
				tmpCallbackURL = `${tmpBaseURL.origin}${pRequest.url}`;
			}
			else
			{
				tmpCallbackURL = `http://localhost${pRequest.url}`;
			}
		}

		this._getOAuthProvider(pProviderName)
			.then(
				(pProvider) =>
				{
					if (!pProvider)
					{
						pResponse.send({ LoggedIn: false, Error: 'OAuth provider unavailable.' });
						return fNext();
					}

					return pProvider.handleCallback(
						tmpCallbackURL,
						tmpState,
						tmpStoredState.Nonce,
						tmpStoredState.CodeVerifier
					);
				})
			.then(
				(pResult) =>
				{
					if (!pResult)
					{
						return; // Already responded via error handler above
					}

					// Map claims to user record via pluggable mapper
					this._oauthUserMapper(pProviderName, pResult.Claims, pResult.Tokens,
						(pMapperError, pUserRecord) =>
						{
							if (pMapperError || !pUserRecord)
							{
								this.log.warn(`OratorAuthentication: OAuth user mapping failed for [${pProviderName}]: ${pMapperError ? pMapperError.message : 'null user record'}`);
								pResponse.send({ LoggedIn: false, Error: 'User mapping failed.' });
								return fNext();
							}

							// Create session using existing infrastructure
							let tmpSession = this._createSession(pUserRecord);

							// Store OAuth tokens on the session for downstream use
							tmpSession.OAuthTokens =
							{
								AccessToken: pResult.Tokens.AccessToken,
								RefreshToken: pResult.Tokens.RefreshToken,
								ExpiresAt: pResult.Tokens.ExpiresAt,
								Provider: pProviderName
							};

							// Set the session cookie
							this._setSessionCookie(pResponse, tmpSession.SessionID);

							this.log.info(`OratorAuthentication: OAuth user [${pUserRecord.LoginID}] authenticated via [${pProviderName}], session [${this._sessionLogText(tmpSession.SessionID)}].`);

							// Redirect to the stored returnTo (re-validated) if present, else the default post-login URL.
							let tmpRedirectTo = this._safeReturnTo(tmpStoredState.ReturnTo) || this.oauthPostLoginRedirectURL;
							return this._doRedirect(pResponse, tmpRedirectTo, fNext);
						});
				})
			.catch(
				(pError) =>
				{
					this.log.error(`OratorAuthentication: OAuth Callback error for [${pProviderName}]: ${pError.message}`);
					pResponse.send({ LoggedIn: false, Error: 'Authentication failed.' });
					return fNext();
				});
	}
}

module.exports = OratorAuthentication;
