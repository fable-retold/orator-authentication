/**
* Unit tests for setSessionStore(), and for a sign-out that waits for the store
* to confirm it.
*
* @license     MIT
*
* @author      Steven Velozo <steven@velozo.com>
*/

const Chai = require("chai");
const Expect = Chai.expect;

const libFable = require('fable');
const libOrator = require('orator');
const libOratorAuthentication = require('../source/Orator-Authentication.js');

function makeAuth(pAuthOptions)
{
	let tmpFable = new libFable({ Product: 'OratorAuthentication-SessionStore-Tests', ProductVersion: '0.0.0', APIServerPort: 0 });
	tmpFable.serviceManager.addServiceType('Orator', libOrator);
	tmpFable.serviceManager.addServiceType('OratorAuthentication', libOratorAuthentication);
	tmpFable.serviceManager.instantiateServiceProvider('Orator', {});
	return tmpFable.serviceManager.instantiateServiceProvider('OratorAuthentication', pAuthOptions || {});
}

function requestForSession(pAuth, pSession, pHeaders)
{
	return { headers: Object.assign({ cookie: pAuth.cookieName + '=' + pSession.SessionID }, pHeaders || {}) };
}

// A response that notes what it is told, in order.
function makeResponse(pSteps)
{
	return {
		setHeader: (pName, pValue) => { pSteps.push(`${pName}: ${pValue}`); },
		send: (pBody) => { pSteps.push(JSON.stringify(pBody)); }
	};
}

const _CLEARED = 'Set-Cookie: SessionID=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Lax';

suite
	(
		'Orator Authentication Session Store',
		function ()
		{
			suite
				(
					'setSessionStore()',
					function ()
					{
						test
							(
								'sessions are created, found and destroyed in the store it is given',
								() =>
								{
									let tmpAuth = makeAuth();
									let tmpStore = new Map();
									Expect(tmpAuth.setSessionStore(tmpStore)).to.equal(true);
									let tmpSession = tmpAuth._createSession({ IDUser: 1 });
									Expect(tmpStore.get(tmpSession.SessionID)).to.equal(tmpSession);
									Expect(tmpAuth.getSessionForRequest(requestForSession(tmpAuth, tmpSession))).to.equal(tmpSession);
									tmpAuth._destroySession(tmpSession.SessionID);
									Expect(tmpStore.size).to.equal(0);
								}
							);

						test
							(
								'refuses something that is not a store and keeps the one it has',
								() =>
								{
									let tmpAuth = makeAuth();
									let tmpBefore = tmpAuth.sessionStore;
									[undefined, null, {}, 'Map', { get: () => {}, set: () => {} }].forEach((pStore) =>
									{
										Expect(tmpAuth.setSessionStore(pStore)).to.equal(false);
									});
									Expect(tmpAuth.sessionStore).to.equal(tmpBefore);
								}
							);
					}
				);

			suite
				(
					'Deauthenticate',
					function ()
					{
						test
							(
								'answers at once with a store that has no confirmDelete, as the in-memory Map',
								() =>
								{
									let tmpAuth = makeAuth();
									let tmpSession = tmpAuth._createSession({ IDUser: 1 });
									let tmpSteps = [];
									tmpAuth._handleDeauthentication(requestForSession(tmpAuth, tmpSession), makeResponse(tmpSteps), () => { tmpSteps.push('next'); });
									Expect(tmpSteps).to.deep.equal([_CLEARED, '{"LoggedIn":false}', 'next']);
									Expect(tmpAuth.sessionStore.size).to.equal(0);
								}
							);

						test
							(
								'waits for confirmDelete, called after delete with the same session ID',
								() =>
								{
									let tmpAuth = makeAuth();
									let tmpSteps = [];
									let fConfirm = null;
									let tmpStore = new Map();
									tmpStore.delete = function (pSessionID) { tmpSteps.push(`delete ${pSessionID}`); return Map.prototype.delete.call(this, pSessionID); };
									tmpStore.confirmDelete = (pSessionID, fCallback) => { tmpSteps.push(`confirm ${pSessionID}`); fConfirm = fCallback; };
									tmpAuth.setSessionStore(tmpStore);
									let tmpSession = tmpAuth._createSession({ IDUser: 1 });
									tmpAuth._handleDeauthentication(requestForSession(tmpAuth, tmpSession), makeResponse(tmpSteps), () => { tmpSteps.push('next'); });
									Expect(tmpSteps).to.deep.equal([`delete ${tmpSession.SessionID}`, `confirm ${tmpSession.SessionID}`]);
									fConfirm(null);
									Expect(tmpSteps.slice(2)).to.deep.equal([_CLEARED, '{"LoggedIn":false}', 'next']);
								}
							);

						test
							(
								'signs the user out all the same when the store reports an error, and logs it without the session ID',
								() =>
								{
									let tmpAuth = makeAuth();
									let tmpSteps = [];
									let tmpWarnings = [];
									tmpAuth.log = Object.assign(Object.create(tmpAuth.log), { warn: (pLine) => { tmpWarnings.push(pLine); } });
									let tmpStore = new Map();
									tmpStore.confirmDelete = (pSessionID, fCallback) => fCallback(new Error('the database is down'));
									tmpAuth.setSessionStore(tmpStore);
									let tmpSession = tmpAuth._createSession({ IDUser: 1 });
									tmpAuth._handleDeauthentication(requestForSession(tmpAuth, tmpSession), makeResponse(tmpSteps), () => { tmpSteps.push('next'); });
									Expect(tmpSteps).to.deep.equal([_CLEARED, '{"LoggedIn":false}', 'next']);
									Expect(tmpWarnings.length).to.equal(1);
									Expect(tmpWarnings[0]).to.contain('the database is down');
									Expect(tmpWarnings[0]).to.not.contain(tmpSession.SessionID);
								}
							);

						test
							(
								'answers once when the store calls back again after it gave up',
								() =>
								{
									let tmpAuth = makeAuth();
									let tmpSteps = [];
									let tmpStore = new Map();
									tmpStore.confirmDelete = (pSessionID, fCallback) => { fCallback(new Error('too slow')); fCallback(null); };
									tmpAuth.setSessionStore(tmpStore);
									let tmpSession = tmpAuth._createSession({ IDUser: 1 });
									tmpAuth._handleDeauthentication(requestForSession(tmpAuth, tmpSession), makeResponse(tmpSteps), () => { tmpSteps.push('next'); });
									Expect(tmpSteps).to.deep.equal([_CLEARED, '{"LoggedIn":false}', 'next']);
								}
							);

						test
							(
								'tells a store that confirms about a cookie whose session it does not hold, and waits',
								() =>
								{
									let tmpAuth = makeAuth();
									let tmpSteps = [];
									let fConfirm = null;
									let tmpStore = new Map();
									tmpStore.delete = (pSessionID) => { tmpSteps.push(`delete ${pSessionID}`); return false; };
									tmpStore.confirmDelete = (pSessionID, fCallback) => { tmpSteps.push(`confirm ${pSessionID}`); fConfirm = fCallback; };
									tmpAuth.setSessionStore(tmpStore);
									tmpAuth._handleDeauthentication(requestForSession(tmpAuth, { SessionID: 'not-loaded-yet' }), makeResponse(tmpSteps), () => { tmpSteps.push('next'); });
									Expect(tmpSteps).to.deep.equal(['delete not-loaded-yet', 'confirm not-loaded-yet']);
									fConfirm(null);
									Expect(tmpSteps.slice(2)).to.deep.equal([_CLEARED, '{"LoggedIn":false}', 'next']);
								}
							);

						test
							(
								'ends the cookie\'s session, not the token\'s, when a request has both and the cookie is not loaded yet',
								() =>
								{
									let tmpAuth = makeAuth();
									let tmpSteps = [];
									let tmpStore = new Map();
									tmpStore.confirmDelete = (pSessionID, fCallback) => { tmpSteps.push(`confirm ${pSessionID}`); fCallback(null); };
									tmpAuth.setSessionStore(tmpStore);
									let tmpRequest = requestForSession(tmpAuth, { SessionID: 'not-loaded-yet' });
									tmpRequest.UserSession = { SessionID: 'token', ViaToken: true, UserRecord: { IDUser: 1 } };
									tmpAuth._handleDeauthentication(tmpRequest, makeResponse(tmpSteps), () => { tmpSteps.push('next'); });
									Expect(tmpSteps).to.deep.equal(['confirm not-loaded-yet', _CLEARED, '{"LoggedIn":false}', 'next']);
								}
							);

						test
							(
								'does not ask the store when there is no session cookie, or the request is cross-site',
								() =>
								{
									let tmpAuth = makeAuth();
									let tmpAsked = 0;
									let tmpStore = new Map();
									tmpStore.confirmDelete = (pSessionID, fCallback) => { tmpAsked++; fCallback(null); };
									tmpAuth.setSessionStore(tmpStore);
									let tmpSteps = [];
									tmpAuth._handleDeauthentication({ headers: {} }, makeResponse(tmpSteps), () => { tmpSteps.push('next'); });
									Expect(tmpSteps).to.deep.equal([_CLEARED, '{"LoggedIn":false}', 'next']);
									let tmpSession = tmpAuth._createSession({ IDUser: 1 });
									tmpAuth._handleDeauthentication(requestForSession(tmpAuth, tmpSession, { 'sec-fetch-site': 'cross-site' }), makeResponse([]), () => {});
									Expect(tmpAsked).to.equal(0);
									Expect(tmpStore.size).to.equal(1);
								}
							);
					}
				);
		}
	);
