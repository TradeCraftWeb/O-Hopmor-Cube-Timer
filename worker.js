const ALLOWED_ORIGIN = "https://www.cubeclock.co.uk";
const DATABASE_URL = "https://o-hopmore-cube-timer-default-rtdb.firebaseio.com";
const ALLOWED_EMAILS = new Set([
  "julie@cubetimer.app",
  "rod@cubetimer.app",
  "alex@cubetimer.app",
  "katie@cubetimer.app",
  "chris@cubetimer.app",
  "hannah@cubetimer.app",
  "nick@cubetimer.app",
  "rachel@cubetimer.app",
]);

const AUTH_ENDPOINTS = {
  signIn: "https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword",
  signUp: "https://identitytoolkit.googleapis.com/v1/accounts:signUp",
  refresh: "https://securetoken.googleapis.com/v1/token",
};

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
    "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Max-Age": "86400",
    "Cache-Control": "no-store",
    Vary: "Origin",
  };
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...corsHeaders(), "Content-Type": "application/json" },
  });
}

function firebaseAuthError(data) {
  const message = data?.error?.message || "Authentication request failed.";
  const codes = {
    EMAIL_EXISTS: ["auth/email-already-in-use", "This account already has a password."],
    INVALID_LOGIN_CREDENTIALS: ["auth/invalid-credential", "Wrong password or no password set yet."],
    EMAIL_NOT_FOUND: ["auth/invalid-credential", "Wrong password or no password set yet."],
    INVALID_PASSWORD: ["auth/invalid-credential", "Wrong password or no password set yet."],
    WEAK_PASSWORD: ["auth/weak-password", "Password must be at least 6 characters."],
    USER_DISABLED: ["auth/user-disabled", "This account is disabled."],
    TOO_MANY_ATTEMPTS_TRY_LATER: ["auth/too-many-requests", "Too many attempts. Try again later."],
  };
  const [code, friendlyMessage] = codes[message] || ["auth/request-failed", message];
  return { code, message: friendlyMessage };
}

function authResult(data) {
  return {
    email: data.email,
    localId: data.localId || data.user_id,
    idToken: data.idToken || data.id_token,
    refreshToken: data.refreshToken || data.refresh_token,
    expiresIn: Number(data.expiresIn || data.expires_in),
  };
}

async function handleAuth(request, action, env) {
  if (!env.FIREBASE_API_KEY) {
    return jsonResponse({ code: "auth/server-config", message: "Worker API key is not configured." }, 500);
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ code: "auth/invalid-request", message: "Expected a JSON request body." }, 400);
  }

  let endpoint;
  let payload;
  let headers = { "Content-Type": "application/json" };
  if (action === "refresh") {
    if (!body.refreshToken) {
      return jsonResponse({ code: "auth/invalid-request", message: "Refresh token is required." }, 400);
    }
    endpoint = new URL(AUTH_ENDPOINTS.refresh);
    payload = new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: body.refreshToken,
    });
    headers = { "Content-Type": "application/x-www-form-urlencoded" };
  } else {
    const email = String(body.email || "").toLowerCase();
    if (!ALLOWED_EMAILS.has(email) || typeof body.password !== "string") {
      return jsonResponse({ code: "auth/invalid-request", message: "Invalid account details." }, 400);
    }
    endpoint = new URL(action === "signUp" ? AUTH_ENDPOINTS.signUp : AUTH_ENDPOINTS.signIn);
    payload = JSON.stringify({ email, password: body.password, returnSecureToken: true });
  }

  endpoint.searchParams.set("key", env.FIREBASE_API_KEY);
  const upstream = await fetch(endpoint, { method: "POST", headers, body: payload });
  const data = await upstream.json().catch(() => ({}));
  if (!upstream.ok) {
    return jsonResponse(firebaseAuthError(data), upstream.status);
  }
  return jsonResponse(authResult(data));
}

async function handleTimes(request, segments) {
  const [, user, entryId] = segments;
  if (!ALLOWED_EMAILS.has(`${String(user).toLowerCase()}@cubetimer.app`)) {
    return jsonResponse({ message: "Unknown user." }, 404);
  }

  const method = request.method;
  if (method === "GET") {
    if (segments.length > 3) return jsonResponse({ message: "Invalid time path." }, 404);
  } else if (method === "POST") {
    if (segments.length !== 2) return jsonResponse({ message: "Invalid time path." }, 404);
  } else if (method === "PATCH" || method === "DELETE") {
    if (segments.length !== 3 || !entryId) return jsonResponse({ message: "Time ID is required." }, 400);
  } else {
    return jsonResponse({ message: "Method not allowed." }, 405);
  }

  const token = request.headers.get("Authorization")?.replace(/^Bearer\s+/i, "");
  if (method !== "GET" && !token) {
    return jsonResponse({ code: "auth/unauthenticated", message: "Sign in to change times." }, 401);
  }

  const path = `/times/${encodeURIComponent(user)}${entryId ? `/${encodeURIComponent(entryId)}` : ""}.json`;
  const target = new URL(path, DATABASE_URL);
  if (token) target.searchParams.set("auth", token);

  const headers = new Headers();
  if (method !== "GET") headers.set("Content-Type", "application/json");
  const upstream = await fetch(target, {
    method,
    headers,
    body: method === "POST" || method === "PATCH" ? await request.text() : undefined,
  });
  const responseBody = await upstream.text();
  if (!upstream.ok) {
    let message = responseBody;
    try {
      message = JSON.parse(responseBody).error || responseBody;
    } catch {}
    return jsonResponse({ code: "database/request-failed", message }, upstream.status);
  }

  if (upstream.status === 204 || !responseBody) {
    return new Response(null, { status: upstream.status, headers: corsHeaders() });
  }
  return new Response(responseBody, {
    status: upstream.status,
    headers: { ...corsHeaders(), "Content-Type": "application/json" },
  });
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin");
    if (origin && origin !== ALLOWED_ORIGIN) {
      return new Response("Forbidden", { status: 403, headers: corsHeaders() });
    }
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    const url = new URL(request.url);
    const segments = url.pathname.split("/").filter(Boolean).map(decodeURIComponent);
    if (segments[0] === "auth" && segments.length === 2 && request.method === "POST") {
      const actions = { signin: "signIn", signup: "signUp", refresh: "refresh" };
      const action = actions[segments[1]];
      if (action) return handleAuth(request, action, env);
    }
    if (segments[0] === "times" && segments.length >= 2 && segments.length <= 3) {
      return handleTimes(request, segments);
    }
    return jsonResponse({ message: "Not found." }, 404);
  },
};