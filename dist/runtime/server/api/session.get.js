import { defineEventHandler } from "h3";
import { SESSION_FETCH_REFRESH_WAIT_MS } from "../utils/refresh-lock.js";
import {
  getCookieUserSession,
  getUserSession,
  isRefreshInProgressError,
  sessionHooks
} from "../utils/session.js";
export default defineEventHandler(async (event) => {
  let session;
  try {
    session = await getUserSession(event, { refreshWaitMs: SESSION_FETCH_REFRESH_WAIT_MS });
  } catch (error) {
    if (!isRefreshInProgressError(error)) return {};
    try {
      session = await getCookieUserSession(event);
    } catch {
      return {};
    }
  }
  try {
    await sessionHooks.callHookParallel("fetch", session, event);
    return session || {};
  } catch {
    return {};
  }
});
