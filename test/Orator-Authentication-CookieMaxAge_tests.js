/**
* Unit tests for how long the browser keeps the Orator Authentication session cookie.
*
* By default the cookie has no Max-Age, so it lasts until the browser is closed.
* CookieMaxAge (or the OratorAuthenticationCookieMaxAge fable setting) gives it one.
*
* The route-level test runs a real Restify server on an ephemeral port, because
* the IPC service server has no response headers to inspect.
*
* @license     MIT
*
* @author      Steven Velozo <steven@velozo.com>
*/

const Chai = require("chai");
const Expect = Chai.expect;

const libFable = require('fable');
const libOrator = require('orator');
const libOratorServiceServerRestify = require('orator-serviceserver-restify');
const libOratorAuthentication = require('../source/Orator-Authentication.js');

const THIRTY_DAYS = 30 * 24 * 60 * 60 * 1000;

/**
 * Build an OratorAuthentication instance. The text of every log.warn call goes onto pWarnings when given.
 *
 * @param {object} pFableSettings - Fable settings to merge with defaults.
 * @param {object} pAuthOptions - Options for the OratorAuthentication instance.
 * @param {Array} [pWarnings] - Collects the text of every log.warn call.
 * @returns {any} The OratorAuthentication instance.
 */
function makeAuth(pFableSettings, pAuthOptions, pWarnings)
{
	let tmpFable = new libFable(Object.assign({ Product: 'OratorAuthentication-CookieMaxAge-Tests', ProductVersion: '0.0.0', APIServerPort: 0, LogStreams: [] }, pFableSettings));
	if (Array.isArray(pWarnings))
	{
		tmpFable.Logging.warn = (pMessage) => { pWarnings.push(String(pMessage)); };
	}
	tmpFable.serviceManager.addServiceType('OratorServiceServer', libOratorServiceServerRestify);
	tmpFable.serviceManager.addServiceType('Orator', libOrator);
	tmpFable.serviceManager.addServiceType('OratorAuthentication', libOratorAuthentication);
	tmpFable.serviceManager.instantiateServiceProvider('OratorServiceServer', {});
	tmpFable.serviceManager.instantiateServiceProvider('Orator', {});
	return tmpFable.serviceManager.instantiateServiceProvider('OratorAuthentication', pAuthOptions || {});
}

/**
 * The Set-Cookie header of a sign-in and of a sign-out.
 *
 * @param {any} pAuth - The OratorAuthentication instance.
 * @returns {{ SignIn: string, SignOut: string }} Both headers.
 */
function cookiesOf(pAuth)
{
	let tmpHeaders = [];
	let tmpResponse = { setHeader: (pName, pValue) => tmpHeaders.push(pValue) };
	pAuth._setSessionCookie(tmpResponse, 'an-id');
	pAuth._clearSessionCookie(tmpResponse);
	return { SignIn: tmpHeaders[0], SignOut: tmpHeaders[1] };
}

suite
(
	'Orator Authentication Cookie Max-Age',
	() =>
	{
		test
		(
			'without the option the cookie lasts until the browser is closed, and the header is what it was',
			() =>
			{
				let tmpAuth = makeAuth({}, {});
				Expect(tmpAuth.cookieMaxAge).to.equal(false);
				Expect(cookiesOf(tmpAuth)).to.deep.equal(
					{
						SignIn: 'SessionID=an-id; Path=/; HttpOnly; SameSite=Lax',
						SignOut: 'SessionID=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Lax'
					});
			}
		);

		test
		(
			'with the option the cookie has a Max-Age in seconds, and the clearing cookie stays as it is',
			() =>
			{
				Expect(cookiesOf(makeAuth({}, { CookieMaxAge: THIRTY_DAYS, CookieSecure: true }))).to.deep.equal(
					{
						SignIn: 'SessionID=an-id; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax',
						SignOut: 'SessionID=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; Secure; SameSite=Lax'
					});
				Expect(cookiesOf(makeAuth({}, { CookieMaxAge: 1999 })).SignIn, 'whole seconds').to.contain('; Max-Age=1;');
			}
		);

		test
		(
			'the fable setting works too, also as text, and the option comes first',
			() =>
			{
				Expect(makeAuth({ OratorAuthenticationCookieMaxAge: THIRTY_DAYS }, {}).cookieMaxAge).to.equal(THIRTY_DAYS);
				Expect(makeAuth({ OratorAuthenticationCookieMaxAge: ' 2592000000 ' }, {}).cookieMaxAge).to.equal(THIRTY_DAYS);
				Expect(makeAuth({ OratorAuthenticationCookieMaxAge: THIRTY_DAYS }, { CookieMaxAge: 5000 }).cookieMaxAge).to.equal(5000);
				Expect(makeAuth({ OratorAuthenticationCookieMaxAge: THIRTY_DAYS }, { CookieMaxAge: false }).cookieMaxAge).to.equal(false);
			}
		);

		test
		(
			'what means "off" is taken without a word, and what makes no sense with a warning',
			() =>
			{
				[ undefined, null, false, 0, '', ' ', '0', 'false', 'FALSE' ].forEach((pValue) =>
				{
					let tmpWarnings = [];
					Expect(makeAuth({}, { CookieMaxAge: pValue }, tmpWarnings).cookieMaxAge, `value ${JSON.stringify(pValue)}`).to.equal(false);
					Expect(tmpWarnings, `value ${JSON.stringify(pValue)}`).to.deep.equal([]);
				});
				[ true, 1, 999, -THIRTY_DAYS, Infinity, NaN + '', '30 days', {}, [ THIRTY_DAYS ], () => THIRTY_DAYS ].forEach((pValue) =>
				{
					let tmpWarnings = [];
					let tmpAuth = makeAuth({}, { CookieMaxAge: pValue }, tmpWarnings);
					Expect(tmpAuth.cookieMaxAge, `value ${String(pValue)}`).to.equal(false);
					Expect(tmpWarnings.filter((pText) => pText.includes('CookieMaxAge')), `value ${String(pValue)}`).to.have.length(1);
					Expect(cookiesOf(tmpAuth).SignIn, 'and somebody can still sign in').to.equal('SessionID=an-id; Path=/; HttpOnly; SameSite=Lax');
				});
			}
		);

		test
		(
			'over HTTP a sign-in sends it, and the session still ends by its own time',
			async () =>
			{
				let tmpAuth = makeAuth({}, { CookieMaxAge: THIRTY_DAYS, SessionTTL: 60000 });
				await new Promise((fResolve, fReject) => tmpAuth.fable.Orator.initialize((pError) =>
				{
					if (pError) { return fReject(pError); }
					tmpAuth.connectRoutes();
					return tmpAuth.fable.Orator.startService((pStartError) => (pStartError ? fReject(pStartError) : fResolve()));
				}));
				try
				{
					let tmpAddress = `http://127.0.0.1:${tmpAuth.fable.OratorServiceServer.server.address().port}/1.0/`;
					let tmpAnswer = await fetch(tmpAddress + 'Authenticate',
						{ method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ UserName: 'alice', Password: 'a-word' }) });
					let tmpCookie = tmpAnswer.headers.get('set-cookie');
					Expect(tmpCookie).to.match(/^SessionID=[0-9a-f-]+; Path=\/; Max-Age=2592000; HttpOnly; SameSite=Lax$/);

					let isIn = async () => (await (await fetch(tmpAddress + 'CheckSession', { headers: { Cookie: tmpCookie.split(';')[0] } })).json()).LoggedIn;
					Expect(await isIn()).to.equal(true);
					tmpAuth.sessionStore.get(tmpCookie.split(';')[0].split('=')[1]).CreatedAt -= 61000;
					Expect(await isIn(), 'the browser has the cookie for a month, and it is worth nothing after a minute').to.equal(false);
				}
				finally
				{
					await new Promise((fResolve) => tmpAuth.fable.Orator.stopService(() => fResolve()));
				}
			}
		);
	}
);
