import type { UserSession } from '../../types'
import { defineEventHandler } from 'h3'
import { SESSION_FETCH_REFRESH_WAIT_MS } from '../utils/refresh-lock'
import {
  getCookieUserSession,
  getUserSession,
  isRefreshInProgressError,
  sessionHooks,
} from '../utils/session'

export default defineEventHandler(async (event) => {
  let session: UserSession
  try {
    session = await getUserSession(event, { refreshWaitMs: SESSION_FETCH_REFRESH_WAIT_MS })
  } catch (error) {
    // Another request is still refreshing this session. The user is signed in: answer with the
    // cookie session (no tokens, `expireAt` not yet updated) rather than `{}`, which clients read
    // as "signed out" and answer with a new sign-in. Proxies keep getting the 503.
    if (!isRefreshInProgressError(error)) return {}
    try {
      session = await getCookieUserSession(event)
    } catch {
      return {}
    }
  }
  try {
    await sessionHooks.callHookParallel('fetch', session, event)
    return session || {}
  } catch {
    return {}
  }
})
