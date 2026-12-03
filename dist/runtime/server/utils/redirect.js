const CONTROL_OR_SPACE_RE = /[\u0000-\u0020\u007F]/;
const ENCODED_SEPARATOR_RE = /%5c|^\/%2f/i;
const LOCAL_ORIGIN = "http://local.invalid";
export function sanitizeCallbackRedirectUrl(value) {
  if (typeof value !== "string") {
    return void 0;
  }
  if (!value.startsWith("/") || value.startsWith("//") || value.includes("\\") || CONTROL_OR_SPACE_RE.test(value) || ENCODED_SEPARATOR_RE.test(value)) {
    return void 0;
  }
  let parsed;
  try {
    parsed = new URL(value, LOCAL_ORIGIN);
  } catch {
    return void 0;
  }
  if (parsed.origin !== LOCAL_ORIGIN) {
    return void 0;
  }
  return value;
}
export function resolveCallbackRedirectUrl({
  configuredCallbackRedirectUrl,
  hasConfiguredCallbackRedirectUrl,
  sessionCallbackRedirectUrl
}) {
  if (hasConfiguredCallbackRedirectUrl && configuredCallbackRedirectUrl) {
    return configuredCallbackRedirectUrl;
  }
  return sanitizeCallbackRedirectUrl(sessionCallbackRedirectUrl) || configuredCallbackRedirectUrl || "/";
}
