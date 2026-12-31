# setSessionStore()

Keep sessions somewhere other than the in-memory `Map`, so they outlive the process.
[orator-session-store](https://github.com/fable-retold/orator-session-store) is a store
that reads from memory and keeps sessions in PostgreSQL.

## Signature

```javascript
setSessionStore(pSessionStore)
```

Returns `true` when the store was taken. If it lacks `get`, `set` or `delete`, that is
logged as an error, the store in use stays, and it returns `false`.

Call it before the server listens. Sessions already in the `Map` are not moved.

## What a store has

| Method | |
|--------|-------------|
| `get(pSessionID)` | Returns the session, or `undefined` |
| `set(pSessionID, pSession)` | Holds a new session |
| `delete(pSessionID)` | Ends a session |
| `confirmDelete(pSessionID, fCallback)` | Optional. Calls back with `(pError)` once the delete is stored |

`get`, `set` and `delete` are synchronous, so a store answers from memory and does its
writing in the background. `get` has to return the session itself and not a copy:
`LastAccess` and a [context switch](api-setSessionContextResolver.md) change it in place,
with no call to `set`.

## Sign-out

A store that writes in the background can lose a sign-out if the process ends first, and
then a restart brings that session back. If the store has `confirmDelete`, `Deauthenticate`
calls it right after `delete` and answers when it calls back.

- The store has to call back in every case, so it should give up after a few seconds and
  pass an error. The answer is the same then, because the user is signed out on this
  server, and the error is logged as a warning. Only the first call counts.
- `delete` and `confirmDelete` are called for every sign-out that has a session cookie,
  also when `get` did not find the session. It may be saved and not loaded yet, or be on
  its way out from a click just before. The cookie can also be made up, so a store that
  has all its sessions loaded should write nothing for one it does not know. A sign-out
  with only a bearer token is passed on under the token session's ID, `token`.

With a store that has no `confirmDelete`, `Deauthenticate` answers at once.

## The log

The session ID is logged at every sign-in and sign-out unless
[`MaskSessionIDs`](session-management.md#what-gets-logged) is on. With a store that
outlives the process, an ID in the log can sign someone in long after. Turn it on.

## Example

```javascript
const libOratorSessionStore = require('orator-session-store');

_Fable.serviceManager.addServiceType('OratorSessionStore', libOratorSessionStore);
_Fable.serviceManager.instantiateServiceProvider('OratorSessionStore');

_Fable.OratorAuthentication.setSessionStore(_Fable.OratorSessionStore);
await _Fable.OratorSessionStore.start();
```
