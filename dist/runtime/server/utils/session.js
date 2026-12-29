import { useRuntimeConfig } from "#imports";
import { defu } from "defu";
import { createError, deleteCookie, sendRedirect, useSession } from "h3";
import { createHooks } from "hookable";
import { useStorage } from "nitropack/runtime";
import * as providerPresets from "../../providers/index.js";
import { buildHtu, generateDPoPProof } from "./dpop.js";
import { configMerger, refreshAccessToken, useOidcLogger } from "./oidc.js";
import {
  coordinateRefresh,
  REFRESH_REQUEST_TIMEOUT_MS,
  RefreshLockTimeoutError,
  sameRefreshToken
} from "./refresh-lock.js";
import { decryptToken, encryptToken } from "./security.js";
import { resolveMissingPersistentSessionMode } from "./session-options.js";
const DEFAULT_SESSION_NAME = "nuxt-oidc-auth";
let sessionConfig;
const providerSessionConfigs = {};
export function isRefreshInProgressError(error) {
  const { statusCode, data } = error ?? {};
  return statusCode === 503 && data?.refreshInProgress === true;
}
export async function useAuthSession(event, maxAge = 300) {
  const session = await useSession(event, {
    name: "oidc",
    password: process.env.NUXT_OIDC_AUTH_SESSION_SECRET,
    maxAge
  });
  return session;
}
export const sessionHooks = createHooks();
export const logoutHooks = createHooks();
export async function setUserSession(event, data) {
  const session = await _useSession(event);
  await session.update(defu(data, session.data));
  return session.data;
}
export async function clearUserSession(event, skipHook = false) {
  const session = await _useSession(event);
  const sessionId = session.id;
  let singleSignOutSessionId;
  if (session.data.singleSignOut) {
    const persistentSession = await useStorage("oidc").getItem(
      sessionId
    );
    singleSignOutSessionId = persistentSession?.singleSignOutId;
  }
  await useStorage("oidc").removeItem(sessionId);
  if (!skipHook) {
    await sessionHooks.callHookParallel("clear", event);
  }
  await session.clear();
  deleteCookie(event, sessionConfig?.name || DEFAULT_SESSION_NAME);
  if (singleSignOutSessionId) {
    await logoutHooks.callHookParallel(singleSignOutSessionId);
  } else {
    await logoutHooks.callHookParallel(sessionId);
  }
}
async function handleSessionError(event, message, options = {}) {
  if (options.errorBehavior === "redirect") {
    return await sendRedirect(event, "/", 302);
  }
  throw createError({
    statusCode: 401,
    message
  });
}
const PERSIST_ATTEMPTS = 3;
const PERSIST_BACKOFF_MS = 100;
async function storeRefreshedSession(sessionId, value, provider, logger) {
  for (let attempt = 1; ; attempt++) {
    try {
      await useStorage("oidc").setItem(sessionId, value);
      if (attempt > 1) {
        logger.info(
          `[${provider}] Stored refreshed tokens on attempt ${attempt}/${PERSIST_ATTEMPTS}`
        );
      }
      return;
    } catch (error) {
      if (attempt >= PERSIST_ATTEMPTS) {
        logger.error(
          `[${provider}] Failed to store refreshed tokens after ${attempt} attempts. The stored refresh token is already redeemed and the next refresh may be rejected as a replay: ${String(error)}`
        );
        throw error;
      }
      logger.warn(
        `[${provider}] Failed to store refreshed tokens (attempt ${attempt}/${PERSIST_ATTEMPTS}), retrying: ${String(error)}`
      );
      await new Promise((resolve) => setTimeout(resolve, PERSIST_BACKOFF_MS * attempt));
    }
  }
}
async function completeRefresh(event, session, provider, user, tokens) {
  const sessionName = sessionConfig?.name || DEFAULT_SESSION_NAME;
  const rawSession = event.context.sessions?.[sessionName];
  if (rawSession) {
    rawSession.createdAt = Date.now();
  }
  await session.update(defu(user, session.data));
  return {
    ...session.data,
    ...tokens.accessToken && (useRuntimeConfig(event).oidc.providers[provider]?.exposeAccessToken || providerPresets[provider]?.exposeAccessToken) && { accessToken: tokens.accessToken },
    ...tokens.idToken && (useRuntimeConfig(event).oidc.providers[provider]?.exposeIdToken || providerPresets[provider]?.exposeIdToken) && { idToken: tokens.idToken }
  };
}
async function adoptConcurrentRefresh(event, session, provider, persistentSession) {
  const tokenKey = process.env.NUXT_OIDC_TOKEN_KEY;
  const accessToken = await decryptToken(persistentSession.accessToken, tokenKey);
  const idToken = persistentSession.idToken ? await decryptToken(persistentSession.idToken, tokenKey) : void 0;
  return await completeRefresh(
    event,
    session,
    provider,
    {
      canRefresh: true,
      updatedAt: Math.trunc(new Date(persistentSession.updatedAt).getTime() / 1e3),
      expireAt: persistentSession.exp
    },
    { accessToken, idToken: idToken || void 0 }
  );
}
const inFlightRefreshes = /* @__PURE__ */ new Map();
async function awaitRefresh(refresh, waitMs) {
  if (waitMs !== void 0) {
    let timer;
    const timedOut = new Promise((resolve) => {
      timer = setTimeout(() => resolve("timeout"), waitMs);
    });
    try {
      const first = await Promise.race([refresh.coordinated.then(() => "coordinated"), timedOut]);
      if (first === "timeout") throw new RefreshLockTimeoutError(waitMs);
    } finally {
      clearTimeout(timer);
    }
  }
  return await refresh.outcome;
}
async function endRefreshedSession(event, sessionId, logger) {
  if (!event.handled) {
    await clearUserSessionOrCookie(event, logger);
    return { kind: "failed", clearedBy: event };
  }
  try {
    await useStorage("oidc").removeItem(sessionId);
  } catch (error) {
    logger.error(`Failed to remove the stored session: ${String(error)}`);
  }
  return { kind: "failed" };
}
async function clearUserSessionOrCookie(event, logger) {
  try {
    await clearUserSession(event);
  } catch (error) {
    logger.error(`Failed to clear the session, deleting the session cookie only: ${String(error)}`);
    await (await _useSession(event)).clear();
    deleteCookie(event, sessionConfig?.name || DEFAULT_SESSION_NAME);
  }
}
export async function refreshUserSession(event, options = {}) {
  const session = await _useSession(event);
  const provider = session.data.provider;
  const sessionId = session.id;
  const persistentSession = await useStorage("oidc").getItem(
    sessionId
  );
  const logger = useOidcLogger();
  if (!session.data.canRefresh || !persistentSession?.refreshToken) {
    await clearUserSession(event);
    return await handleSessionError(
      event,
      `[${provider}] Token refresh failed: No refresh token`,
      options
    );
  }
  let outcome;
  try {
    let refresh = inFlightRefreshes.get(sessionId);
    if (refresh) {
      logger.info(`[${provider}] Joining the token refresh running in this process`);
    } else {
      let coordinated;
      const started = {
        coordinated: new Promise((resolve) => coordinated = resolve),
        outcome: runRefresh(
          event,
          sessionId,
          provider,
          persistentSession,
          logger,
          () => coordinated()
        ).finally(() => {
          coordinated();
          inFlightRefreshes.delete(sessionId);
        })
      };
      started.outcome.catch(() => {
      });
      inFlightRefreshes.set(sessionId, started);
      refresh = started;
    }
    outcome = await awaitRefresh(refresh, options.refreshWaitMs);
  } catch (error) {
    if (!(error instanceof RefreshLockTimeoutError)) throw error;
    logger.warn(`[${provider}] ${error.message}`);
    if (options.errorBehavior === "redirect") {
      return await sendRedirect(event, "/", 302);
    }
    throw createError({
      statusCode: 503,
      message: `[${provider}] Token refresh in progress`,
      data: { refreshInProgress: true }
    });
  }
  switch (outcome.kind) {
    case "gone":
      await clearUserSessionOrCookie(event, logger);
      return await handleSessionError(
        event,
        `[${provider}] Token refresh failed: No refresh token`,
        options
      );
    case "failed":
      if (outcome.clearedBy !== event) await clearUserSessionOrCookie(event, logger);
      return await handleSessionError(event, `[${provider}] Token refresh failed`, options);
    case "adopted":
      logger.info(`[${provider}] Token already refreshed by a concurrent request`);
      return await adoptConcurrentRefresh(event, session, provider, outcome.persistentSession);
    case "refreshed":
      return await completeRefresh(event, session, provider, outcome.user, outcome.tokens);
  }
}
async function runRefresh(event, sessionId, provider, seen, logger, onCoordinated) {
  const coordination = await coordinateRefresh(
    sessionId,
    seen,
    (error) => logger.warn(`[${provider}] Failed to release the token refresh lock: ${String(error)}`)
  );
  onCoordinated();
  if (coordination.kind === "gone") return { kind: "gone" };
  if (coordination.kind === "refreshed") {
    return { kind: "adopted", persistentSession: coordination.persistentSession };
  }
  const release = coordination.kind === "locked" ? coordination.release : async () => {
  };
  const persistentSession = coordination.kind === "locked" ? coordination.persistentSession : seen;
  try {
    return await refreshWithProvider(event, sessionId, provider, persistentSession, logger);
  } finally {
    await release();
  }
}
async function refreshWithProvider(event, sessionId, provider, persistentSession, logger) {
  const tokenKey = process.env.NUXT_OIDC_TOKEN_KEY;
  const refreshToken = await decryptToken(persistentSession.refreshToken, tokenKey);
  const config = configMerger(
    useRuntimeConfig().oidc.providers[provider],
    providerPresets[provider]
  );
  const { dpopEncryptedPrivateKey, dpopPublicKeyJWK, dpopJkt } = persistentSession;
  let tokenRefreshResponse;
  try {
    let dpopProof;
    if (dpopEncryptedPrivateKey || dpopPublicKeyJWK || dpopJkt) {
      if (!dpopEncryptedPrivateKey || !dpopPublicKeyJWK || !dpopJkt) {
        throw new Error("Incomplete DPoP keypair in persistent session");
      }
      dpopProof = await generateDPoPProof(dpopEncryptedPrivateKey, dpopPublicKeyJWK, tokenKey, {
        htm: "POST",
        htu: buildHtu(config.tokenUrl)
      });
    }
    tokenRefreshResponse = await refreshAccessToken(
      refreshToken,
      config,
      dpopProof,
      { timeoutMs: REFRESH_REQUEST_TIMEOUT_MS }
    );
  } catch (error) {
    logger.error(`[${provider}] Token refresh failed: ${String(error)}`);
    const latest = await useStorage("oidc").getItem(sessionId).catch(() => null);
    if (latest?.refreshToken && !sameRefreshToken(persistentSession, latest)) {
      logger.warn(`[${provider}] Using the tokens another request stored after the failed refresh`);
      return { kind: "adopted", persistentSession: latest };
    }
    return await endRefreshedSession(event, sessionId, logger);
  }
  const { user, tokens, expiresIn, parsedAccessToken } = tokenRefreshResponse;
  const updatedPersistentSession = {
    createdAt: persistentSession.createdAt,
    updatedAt: /* @__PURE__ */ new Date(),
    exp: parsedAccessToken.exp || Math.trunc(Date.now() / 1e3) + Number.parseInt(expiresIn),
    iat: parsedAccessToken.iat || Math.trunc(Date.now() / 1e3),
    accessToken: await encryptToken(tokens.accessToken, tokenKey),
    refreshToken: await encryptToken(tokens.refreshToken, tokenKey),
    ...tokens.idToken && { idToken: await encryptToken(tokens.idToken, tokenKey) },
    ...persistentSession.singleSignOutId && {
      singleSignOutId: persistentSession.singleSignOutId
    },
    ...dpopEncryptedPrivateKey && { dpopEncryptedPrivateKey, dpopPublicKeyJWK, dpopJkt }
  };
  try {
    await storeRefreshedSession(sessionId, updatedPersistentSession, provider, logger);
  } catch {
    return await endRefreshedSession(event, sessionId, logger);
  }
  const { accessToken: _accessToken, idToken: _idToken, ...userWithoutToken } = user;
  return { kind: "refreshed", user: userWithoutToken, tokens };
}
export async function requireUserSession(event, options = {}) {
  return await getUserSession(event, options);
}
export async function getUserSession(event, options = {}) {
  const logger = useOidcLogger();
  const session = await _useSession(event);
  const userSession = session.data;
  if (Object.keys(userSession).length === 0) {
    return await handleSessionError(event, "Unauthorized", options);
  }
  const provider = userSession.provider;
  if (providerSessionConfigs[provider]?.expirationCheck) {
    const sessionId = session.id;
    let persistentSession = null;
    if (userSession.canRefresh) {
      persistentSession = await useStorage("oidc").getItem(
        sessionId
      );
      if (!persistentSession) {
        const missingPersistentSessionMode = resolveMissingPersistentSessionMode(
          providerSessionConfigs[provider],
          userSession
        );
        if (missingPersistentSessionMode === "clear") {
          logger.info("Persistent user session not found, clearing stale session");
          await clearUserSession(event);
          return await handleSessionError(event, "Session not found", options);
        }
        if (missingPersistentSessionMode === "warn") {
          logger.warn("Persistent user session not found");
        }
      }
    }
    let expired = true;
    if (persistentSession) {
      expired = persistentSession?.exp <= Math.trunc(Date.now() / 1e3) + (providerSessionConfigs[provider].expirationThreshold && typeof providerSessionConfigs[provider].expirationThreshold === "number" ? providerSessionConfigs[provider].expirationThreshold : 0);
    } else if (userSession) {
      expired = userSession?.expireAt <= Math.trunc(Date.now() / 1e3) + (providerSessionConfigs[provider].expirationThreshold && typeof providerSessionConfigs[provider].expirationThreshold === "number" ? providerSessionConfigs[provider].expirationThreshold : 0);
    } else {
      throw createError({
        statusCode: 401,
        message: "Session not found"
      });
    }
    if (expired) {
      logger.info("Session expired");
      if (providerSessionConfigs[provider].automaticRefresh) {
        return await refreshUserSession(event, options);
      } else {
        logger.warn("Session expired, automatic refresh disabled");
        await clearUserSession(event);
        return await handleSessionError(event, "Session expired", options);
      }
    }
  }
  const providerConfig = useRuntimeConfig(event).oidc.providers[provider];
  const exposeAccessToken = providerConfig?.exposeAccessToken || providerPresets[provider]?.exposeAccessToken;
  const exposeIdToken = providerConfig?.exposeIdToken || providerPresets[provider]?.exposeIdToken;
  if (exposeAccessToken || exposeIdToken) {
    const persistentSession = await useStorage("oidc").getItem(
      session.id
    );
    const tokenKey = process.env.NUXT_OIDC_TOKEN_KEY;
    if (exposeAccessToken && persistentSession)
      userSession.accessToken = await decryptToken(persistentSession.accessToken, tokenKey);
    if (exposeIdToken && persistentSession?.idToken)
      userSession.idToken = await decryptToken(persistentSession.idToken, tokenKey) || void 0;
  }
  return userSession;
}
export async function getCookieUserSession(event) {
  const {
    accessToken: _accessToken,
    idToken: _idToken,
    ...userSession
  } = (await _useSession(event)).data;
  return userSession;
}
export async function getUserSessionId(event) {
  return (await _useSession(event)).id;
}
export async function getSingleSignOutSessionId(event) {
  const session = await _useSession(event);
  const persistentSession = await useStorage("oidc").getItem(
    session.id
  );
  if (session.data.canRefresh && !persistentSession) {
    return void 0;
  }
  return persistentSession?.singleSignOutId || session.id;
}
function resolveSessionName(config) {
  const customName = config?.cookieName;
  return customName && customName.length > 0 ? customName : DEFAULT_SESSION_NAME;
}
function _useSession(event) {
  if (!sessionConfig || !Object.keys(providerSessionConfigs).length) {
    const runtimeConfig = useRuntimeConfig(event).oidc;
    const config = runtimeConfig.session;
    const missingPersistentSession = config.missingPersistentSession;
    const sessionName = resolveSessionName(config);
    sessionConfig = defu(
      { password: process.env.NUXT_OIDC_SESSION_SECRET, name: sessionName },
      config
    );
    for (const key of Object.keys(runtimeConfig.providers)) {
      providerSessionConfigs[key] = defu(
        runtimeConfig.providers[key]?.sessionConfiguration,
        providerPresets[key].sessionConfiguration,
        {
          automaticRefresh: config.automaticRefresh,
          expirationCheck: config.expirationCheck,
          expirationThreshold: config.expirationThreshold,
          missingPersistentSession
        }
      );
    }
  }
  return useSession(event, sessionConfig);
}
