/**
* Unit tests for what the module writes to the log about a session.
*
* A session ID is a bearer credential: anyone who reads it can send it back as
* the session cookie and act as that user. By default the module logs it, as it
* always has. With the MaskSessionIDs option it logs a label instead: `session#`
* plus the first 8 hex characters of the SHA-256 of the ID. The label is the
* same for every line about one session but cannot be sent back as a cookie.
* The module logs no passwords or OAuth tokens, with or without the option.
*
* Each flow runs over real HTTP against a Restify server on an ephemeral port,
* so the session ID checked is the one the browser would really hold. A capture
* logger is added to the Fable log at trace level, so every line the module (or
* anything else in the process) writes through Fable is checked.
*
* @license     MIT
*
* @author      Steven Velozo <steven@velozo.com>
*/

const Chai = require("chai");
const Expect = Chai.expect;

const libHTTP = require('http');
const libCrypto = require('crypto');

const libFable = require('fable');
const libOrator = require('orator');
const libOratorServiceServerRestify = require('orator-serviceserver-restify');
const libOratorAuthentication = require('../source/Orator-Authentication.js');

const defaultFableSettings = (
	{
		Product: 'OratorAuthentication-LogRedaction-Tests',
		ProductVersion: '0.0.0',
		APIServerPort: 0,
		LogStreams: [{ level: 'error', streamtype: 'process.stdout' }]
	});

const TEST_USERNAME = 'redaction-user';
const TEST_PASSWORD = 'Distinct-Password-7f3e1c';

const MOCK_ACCESS_TOKEN = 'mock-access-token-5d2a9b';
const MOCK_REFRESH_TOKEN = 'mock-refresh-token-8c4e71';
const MOCK_ID_TOKEN = 'mock-id-token-1b6f03';

/**
 * The label the module logs in place of a session ID, computed here on its own
 * so the test pins the format operators correlate on.
 *
 * @param {string} pSessionID - The session ID
 * @returns {string} 'session#' plus the first 8 hex characters of its SHA-256
 */
function expectedSessionLabel(pSessionID)
{
	return 'session#' + libCrypto.createHash('sha256').update(String(pSessionID)).digest('hex').substring(0, 8);
}

/**
 * A Fable log stream that keeps every line (message plus serialized datum) in
 * memory, at every level.
 *
 * @returns {object} The logger; Lines holds the captured text
 */
function createLogCapture()
{
	let tmpCapture = (
		{
			loggerUUID: 'OratorAuthentication-LogRedaction-Capture',
			Lines: [],
			initialize: () => {}
		});

	let tmpLevels = ['trace', 'debug', 'info', 'warn', 'error', 'fatal'];
	for (let i = 0; i < tmpLevels.length; i++)
	{
		let tmpLevel = tmpLevels[i];
		tmpCapture[tmpLevel] = (pMessage, pDatum) =>
		{
			let tmpDatumText = '';
			if ((pDatum !== undefined) && (pDatum !== null))
			{
				try
				{
					tmpDatumText = ' ' + JSON.stringify(pDatum);
				}
				catch (pError)
				{
					tmpDatumText = ' ' + String(pDatum);
				}
			}
			tmpCapture.Lines.push(`[${tmpLevel}] ${pMessage}${tmpDatumText}`);
		};
	}

	return tmpCapture;
}

/**
 * Start a Fable + Orator (Restify) + OratorAuthentication harness on an
 * ephemeral port, with a capture logger installed before the authentication
 * service is built (so its constructor lines are captured too). A tiny
 * query-string middleware stands in for restify's queryParser plugin so the
 * OAuth callback can read ?state=.
 *
 * @param {object} pAuthOptions - Options for the OratorAuthentication instance
 * @param {Function} fCallback - (pHarness)
 * @param {object} [pFableSettings] - Settings for the Fable instance
 */
function createRestifyHarness(pAuthOptions, fCallback, pFableSettings)
{
	let tmpFable = new libFable(Object.assign({}, defaultFableSettings, pFableSettings || {}));
	let tmpLogCapture = createLogCapture();
	tmpFable.log.addLogger(tmpLogCapture, 'trace');

	tmpFable.serviceManager.addServiceType('OratorServiceServer', libOratorServiceServerRestify);
	tmpFable.serviceManager.instantiateServiceProvider('OratorServiceServer', {});
	tmpFable.serviceManager.addServiceType('Orator', libOrator);
	tmpFable.serviceManager.addServiceType('OratorAuthentication', libOratorAuthentication);

	let tmpOrator = tmpFable.serviceManager.instantiateServiceProvider('Orator', {});
	let tmpAuth = tmpFable.serviceManager.instantiateServiceProvider('OratorAuthentication', pAuthOptions || {});

	tmpOrator.startService(
		() =>
		{
			tmpOrator.serviceServer.use(
				(pRequest, pResponse, fNext) =>
				{
					pRequest.query = Object.fromEntries(new URL(pRequest.url, 'http://localhost').searchParams);
					return fNext();
				});

			return fCallback(
				{
					fable: tmpFable,
					orator: tmpOrator,
					auth: tmpAuth,
					logCapture: tmpLogCapture,
					port: tmpOrator.serviceServer.server.address().port
				});
		});
}

/**
 * Make a real HTTP request against the harness.
 *
 * @param {object} pHarness - From createRestifyHarness
 * @param {string} pMethod - GET / POST
 * @param {string} pPath - Request path
 * @param {object} pOptions - { Body: object, Cookie: string, Headers: object }
 * @param {Function} fCallback - (pError, { Status, Headers, SetCookie: [], Text, JSON })
 */
function httpRequest(pHarness, pMethod, pPath, pOptions, fCallback)
{
	let tmpOptions = pOptions || {};
	let tmpPayload = (`Body` in tmpOptions) ? JSON.stringify(tmpOptions.Body) : null;
	let tmpHeaders = Object.assign({}, tmpOptions.Headers || {});
	if (tmpPayload !== null)
	{
		tmpHeaders['Content-Type'] = 'application/json';
		tmpHeaders['Content-Length'] = Buffer.byteLength(tmpPayload);
	}
	if (tmpOptions.Cookie)
	{
		tmpHeaders['Cookie'] = tmpOptions.Cookie;
	}

	let tmpRequest = libHTTP.request(
		{
			host: '127.0.0.1',
			port: pHarness.port,
			method: pMethod,
			path: pPath,
			headers: tmpHeaders
		},
		(pResponse) =>
		{
			let tmpChunks = [];
			pResponse.on('data', (pChunk) => tmpChunks.push(pChunk));
			pResponse.on('end',
				() =>
				{
					let tmpText = Buffer.concat(tmpChunks).toString('utf8');
					let tmpJSON = null;
					try { tmpJSON = tmpText.length ? JSON.parse(tmpText) : null; }
					catch (pParseError) { tmpJSON = null; }
					return fCallback(null,
						{
							Status: pResponse.statusCode,
							Headers: pResponse.headers,
							SetCookie: [].concat(pResponse.headers['set-cookie'] || []),
							Text: tmpText,
							JSON: tmpJSON
						});
				});
		});
	tmpRequest.on('error', (pError) => fCallback(pError));
	if (tmpPayload !== null)
	{
		tmpRequest.write(tmpPayload);
	}
	tmpRequest.end();
}

/**
 * Run assertions, always stop the server, then report to mocha. Keeps a failed
 * assertion from leaving a listening socket behind.
 */
function finish(pHarness, fDone, fAssertions)
{
	let tmpAssertionError = null;
	try
	{
		fAssertions();
	}
	catch (pError)
	{
		tmpAssertionError = pError;
	}
	pHarness.orator.stopService(
		() =>
		{
			return fDone(tmpAssertionError);
		});
}

/**
 * Whether any captured line contains every one of the given fragments.
 *
 * @param {object} pLogCapture - From createLogCapture
 * @param {Array<string>} pFragments - Text that must all appear on one line
 * @returns {boolean}
 */
function hasLineWith(pLogCapture, pFragments)
{
	return pLogCapture.Lines.some((pLine) => pFragments.every((pFragment) => pLine.indexOf(pFragment) >= 0));
}

/**
 * A mock OAuth provider with distinctive token values, so the test can check
 * none of them reach the log.
 */
function createMockOAuthProvider()
{
	return (
		{
			initialize: () => Promise.resolve(),
			buildAuthorizationURL: (pState) => Promise.resolve(`https://mock-provider.example.com/authorize?state=${pState}`),
			handleCallback: () => Promise.resolve(
				{
					Claims: { sub: 'mock-user-123', preferred_username: 'mockuser', email: 'mock@example.com' },
					Tokens: { AccessToken: MOCK_ACCESS_TOKEN, RefreshToken: MOCK_REFRESH_TOKEN, IDToken: MOCK_ID_TOKEN, ExpiresAt: Date.now() + 3600000 }
				})
		});
}

suite
(
	'Orator Authentication Log Redaction',
	() =>
	{
		suite
		(
			'The option',
			() =>
			{
				/**
				 * What the module logs for a session ID, given options and settings.
				 *
				 * @param {object} pAuthOptions - Options for the OratorAuthentication instance
				 * @param {object} [pFableSettings] - Settings for the Fable instance
				 * @returns {string} The text
				 */
				function textFor(pAuthOptions, pFableSettings)
				{
					let tmpFable = new libFable(Object.assign({}, defaultFableSettings, pFableSettings || {}));
					tmpFable.serviceManager.addServiceType('OratorAuthentication', libOratorAuthentication);
					return tmpFable.serviceManager.instantiateServiceProvider('OratorAuthentication', pAuthOptions)._sessionLogText('0x1234-abcd');
				}

				test
				(
					'is off unless it is unmistakably on, in the options or in the settings',
					() =>
					{
						for (let tmpValue of [ undefined, null, false, 0, '', 'false', '0', 'no', 'yes', {} ])
						{
							Expect(textFor({ MaskSessionIDs: tmpValue }), `option ${tmpValue}`).to.equal('0x1234-abcd');
							Expect(textFor({}, { OratorAuthenticationMaskSessionIDs: tmpValue }), `setting ${tmpValue}`).to.equal('0x1234-abcd');
						}
						Expect(textFor({})).to.equal('0x1234-abcd');

						for (let tmpValue of [ true, 1, 'true', ' True ', '1' ])
						{
							Expect(textFor({ MaskSessionIDs: tmpValue }), `option ${tmpValue}`).to.equal(expectedSessionLabel('0x1234-abcd'));
							Expect(textFor({}, { OratorAuthenticationMaskSessionIDs: tmpValue }), `setting ${tmpValue}`).to.equal(expectedSessionLabel('0x1234-abcd'));
						}

						// An option wins over a setting.
						Expect(textFor({ MaskSessionIDs: false }, { OratorAuthenticationMaskSessionIDs: true })).to.equal('0x1234-abcd');
					}
				);

				test
				(
					'a value that is neither yes nor no is warned about, by name',
					() =>
					{
						let warningsFor = (pValue) =>
						{
							let tmpFable = new libFable(defaultFableSettings);
							let tmpWarnings = [];
							tmpFable.log.warn = (pText) => { tmpWarnings.push(pText); };
							tmpFable.serviceManager.addServiceType('OratorAuthentication', libOratorAuthentication);
							tmpFable.serviceManager.instantiateServiceProvider('OratorAuthentication', { MaskSessionIDs: pValue });
							return tmpWarnings;
						};

						Expect(warningsFor('yes')).to.deep.equal([ 'OratorAuthentication: MaskSessionIDs value "yes" is not true or false; session IDs stay in the log.' ]);
						for (let tmpValue of [ undefined, false, 'false', '0', '', true, 'true', '1' ])
						{
							Expect(warningsFor(tmpValue), String(tmpValue)).to.deep.equal([]);
						}
					}
				);

				test
				(
					'the label is session# plus the first 8 hex characters of the SHA-256 of the ID',
					() =>
					{
						let tmpLabel = textFor({ MaskSessionIDs: true });
						Expect(tmpLabel).to.match(/^session#[0-9a-f]{8}$/);
						Expect(tmpLabel).to.equal(expectedSessionLabel('0x1234-abcd'));
						Expect(expectedSessionLabel('0x1234-abce')).to.not.equal(tmpLabel);
					}
				);
			}
		);

		suite
		(
			'Flows',
			() =>
			{
				/**
				 * Check what the log says about one session.
				 *
				 * @param {object} pHarness - From createRestifyHarness
				 * @param {string} pSessionID - The session ID
				 * @param {boolean} pMasked - Whether the option is on
				 * @param {Array<Array<string>>} pLines - For each line to find, what is in it beside the session
				 */
				function checkLog(pHarness, pSessionID, pMasked, pLines)
				{
					let tmpText = pMasked ? expectedSessionLabel(pSessionID) : pSessionID;
					for (let tmpFragments of pLines)
					{
						Expect(hasLineWith(pHarness.logCapture, tmpFragments.concat(`[${tmpText}]`)), tmpFragments.join(' ')).to.equal(true);
					}

					let tmpLogText = pHarness.logCapture.Lines.join('\n');
					Expect(tmpLogText.indexOf(pSessionID) >= 0).to.equal(!pMasked);
					for (let tmpSecret of [ TEST_PASSWORD, MOCK_ACCESS_TOKEN, MOCK_REFRESH_TOKEN, MOCK_ID_TOKEN ])
					{
						Expect(tmpLogText.indexOf(tmpSecret) >= 0).to.equal(false);
					}
				}

				for (let tmpMasked of [ false, true ])
				{
					test
					(
						`sign-in, context switch and sign-out log the session ${tmpMasked ? 'label with the option' : 'ID without the option'}`,
						(fDone) =>
						{
							createRestifyHarness({ MaskSessionIDs: tmpMasked },
								(pHarness) =>
								{
									pHarness.auth.setSessionContextResolver(
										(pCurrentUserRecord, pContextKey, fResolved) =>
										{
											if (pContextKey === '3')
											{
												return fResolved(null, Object.assign({}, pCurrentUserRecord, { IDCustomer: 3 }));
											}
											return fResolved(null, null);
										});
									pHarness.auth.connectRoutes();

									httpRequest(pHarness, 'POST', '/1.0/Authenticate', { Body: { UserName: TEST_USERNAME, Password: TEST_PASSWORD } },
										(pSignInError, pSignIn) =>
										{
											let tmpSessionID = (pSignIn && pSignIn.JSON) ? pSignIn.JSON.SessionID : null;
											let tmpCookie = `SessionID=${tmpSessionID}`;

											httpRequest(pHarness, 'POST', '/1.0/Session/Context/3', { Body: {}, Cookie: tmpCookie },
												(pSwitchError, pSwitch) =>
												{
													httpRequest(pHarness, 'GET', '/1.0/Deauthenticate', { Cookie: tmpCookie },
														(pSignOutError, pSignOut) =>
														{
															finish(pHarness, fDone,
																() =>
																{
																	Expect(pSignInError).to.equal(null);
																	Expect(pSwitchError).to.equal(null);
																	Expect(pSignOutError).to.equal(null);

																	// The flows really ran: a live session ID went out as the cookie, the
																	// switch took, and sign-out ended the session.
																	Expect(typeof tmpSessionID === 'string' && tmpSessionID.length > 0).to.equal(true);
																	Expect(pSignIn.SetCookie[0].indexOf(`SessionID=${tmpSessionID};`) === 0).to.equal(true);
																	Expect(pSwitch.JSON.Switched === true).to.equal(true);
																	Expect(pSignOut.JSON.LoggedIn === false).to.equal(true);
																	Expect(pHarness.auth.sessionStore.has(tmpSessionID)).to.equal(false);

																	// Each event is logged, with what ties the three lines to one session.
																	checkLog(pHarness, tmpSessionID, tmpMasked, [ [ TEST_USERNAME, 'authenticated' ], [ 'switched context to [3]' ], [ 'deauthenticated' ] ]);
																});
														});
												});
										});
								});
						}
					);
				}

				for (let tmpMasked of [ false, true ])
				{
					test
					(
						`an OAuth sign-in logs the session ${tmpMasked ? 'label with the option' : 'ID without the option'}`,
						(fDone) =>
						{
							createRestifyHarness(
								{
									MaskSessionIDs: tmpMasked,
									OAuthProviders:
									{
										'mock':
										{
											Type: 'openid-connect',
											IssuerURL: 'https://mock.example.com',
											ClientID: 'test',
											ClientSecret: 'test',
											CallbackURL: 'http://localhost:9999/1.0/OAuth/Callback/mock'
										}
									}
								},
								(pHarness) =>
								{
									pHarness.auth.oauthProviderInstances['mock'] = createMockOAuthProvider();
									pHarness.auth.connectRoutes();

									let tmpState = 'log-redaction-oauth-state';
									pHarness.auth._storeOAuthState(tmpState,
										{
											CodeVerifier: 'test-code-verifier',
											Nonce: 'test-nonce',
											Provider: 'mock'
										});

									httpRequest(pHarness, 'GET', `/1.0/OAuth/Callback/mock?code=mock-code&state=${tmpState}`, {},
										(pError, pResult) =>
										{
											finish(pHarness, fDone,
												() =>
												{
													Expect(pError).to.equal(null);
													Expect(pResult.Status).to.equal(302);

													let tmpSessions = Array.from(pHarness.auth.sessionStore.values());
													Expect(tmpSessions.length).to.equal(1);
													let tmpSessionID = tmpSessions[0].SessionID;
													Expect(pResult.SetCookie[0].indexOf(`SessionID=${tmpSessionID};`) === 0).to.equal(true);

													// The sign-in is logged with the user, the provider and the session.
													checkLog(pHarness, tmpSessionID, tmpMasked, [ [ 'mockuser', '[mock]', 'authenticated' ] ]);
												});
										});
								});
						}
					);
				}
			}
		);
	}
);
