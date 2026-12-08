const crypto = require("crypto");

const COOKIE_NAME = "khc_doctor_session";
const SESSION_SECONDS = 8 * 60 * 60;

function json(statusCode, data, extraHeaders = {}) {
  return {
    statusCode,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store, no-cache, must-revalidate",
      "Pragma": "no-cache",
      ...extraHeaders
    },
    body: JSON.stringify(data)
  };
}

function safeEqual(a, b) {
  const aa = Buffer.from(String(a || ""));
  const bb = Buffer.from(String(b || ""));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}

function sign(value, secret) {
  return crypto.createHmac("sha256", secret).update(value).digest("base64url");
}

function readCookie(header, name) {
  const parts = String(header || "").split(";");
  for (const part of parts) {
    const index = part.indexOf("=");
    if (index < 0) continue;
    if (part.slice(0, index).trim() === name) return part.slice(index + 1).trim();
  }
  return "";
}

function validSession(event, secret) {
  const token = readCookie(event.headers.cookie || event.headers.Cookie, COOKIE_NAME);
  const dot = token.lastIndexOf(".");
  if (!token || dot < 1) return false;

  const payloadPart = token.slice(0, dot);
  const signature = token.slice(dot + 1);
  if (!safeEqual(signature, sign(payloadPart, secret))) return false;

  try {
    const payload = JSON.parse(Buffer.from(payloadPart, "base64url").toString("utf8"));
    return payload.exp > Math.floor(Date.now() / 1000) && payload.sub === "khc-doctor";
  } catch (_) {
    return false;
  }
}

function originAllowed(event) {
  const origin = event.headers.origin || event.headers.Origin || "";
  return !origin || origin === "https://kareemhomeoclinic.netlify.app";
}

exports.handler = async (event) => {
  const password = process.env.DOCTOR_PANEL_PASSWORD;
  const masterSecret = process.env.KHC_GAS_SHARED_SECRET;
  // Derive a separate signing key so a second secret does not need to be stored in Netlify.
  const sessionSecret = masterSecret
    ? crypto.createHmac("sha256", masterSecret).update("KHC_DOCTOR_SESSION_V1").digest("hex")
    : "";

  if (!password || !sessionSecret) {
    return json(503, { ok: false, message: "Doctor login is not configured yet." });
  }

  if (!originAllowed(event)) return json(403, { ok: false, message: "Origin not allowed." });

  if (event.httpMethod === "GET") {
    return json(200, { ok: true, authenticated: validSession(event, sessionSecret) });
  }

  if (event.httpMethod === "DELETE") {
    return json(200, { ok: true, authenticated: false }, {
      "Set-Cookie": `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`
    });
  }

  if (event.httpMethod !== "POST") {
    return json(405, { ok: false, message: "Method not allowed." }, { Allow: "GET, POST, DELETE" });
  }

  let data;
  try {
    data = JSON.parse(event.body || "{}");
  } catch (_) {
    return json(400, { ok: false, message: "Invalid request." });
  }

  if (!safeEqual(data.password, password)) {
    return json(401, { ok: false, message: "پاس ورڈ درست نہیں ہے۔" });
  }

  const payload = Buffer.from(JSON.stringify({
    sub: "khc-doctor",
    exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS
  })).toString("base64url");
  const token = payload + "." + sign(payload, sessionSecret);

  return json(200, { ok: true, authenticated: true }, {
    "Set-Cookie": `${COOKIE_NAME}=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_SECONDS}`
  });
};
