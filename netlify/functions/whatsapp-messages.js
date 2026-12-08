const crypto = require("crypto");

const COOKIE_NAME = "khc_doctor_session";

function safeEqual(a, b) {
  const aa = Buffer.from(String(a || ""));
  const bb = Buffer.from(String(b || ""));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}

function sign(value, secret) {
  return crypto.createHmac("sha256", secret).update(value).digest("base64url");
}

function readCookie(header, name) {
  for (const part of String(header || "").split(";")) {
    const index = part.indexOf("=");
    if (index < 0) continue;
    if (part.slice(0, index).trim() === name) return part.slice(index + 1).trim();
  }
  return "";
}

function validSession(event, secret) {
  const headers = event.headers || {};
  const token = readCookie(headers.cookie || headers.Cookie, COOKIE_NAME);
  const dot = token.lastIndexOf(".");
  if (!token || dot < 1) return false;
  const payloadPart = token.slice(0, dot);
  if (!safeEqual(token.slice(dot + 1), sign(payloadPart, secret))) return false;
  try {
    const payload = JSON.parse(Buffer.from(payloadPart, "base64url").toString("utf8"));
    return payload.sub === "khc-doctor" && payload.exp > Math.floor(Date.now() / 1000);
  } catch (_) {
    return false;
  }
}

function json(statusCode, data) {
  return {
    statusCode,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store, no-cache, must-revalidate",
      "Pragma": "no-cache"
    },
    body: JSON.stringify(data)
  };
}

exports.handler = async (event) => {
  if (event.httpMethod !== "GET") return json(405, { ok: false, message: "Method not allowed." });

  const masterSecret = process.env.KHC_GAS_SHARED_SECRET;
  const gasUrl = process.env.KHC_GAS_WEBHOOK_URL;
  if (!masterSecret || !gasUrl) return json(503, { ok: false, message: "Message storage is not configured." });

  const sessionSecret = crypto.createHmac("sha256", masterSecret)
    .update("KHC_DOCTOR_SESSION_V1").digest("hex");

  if (!validSession(event, sessionSecret)) return json(401, { ok: false, message: "Login required." });

  try {
    const response = await fetch(gasUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "list", limit: 200, khc_secret: masterSecret }),
      redirect: "follow"
    });
    const result = await response.json();
    if (!response.ok || result.status !== "success") {
      console.error("Apps Script message read failed:", response.status);
      return json(502, { ok: false, message: "پیغامات حاصل نہیں ہو سکے۔ Apps Script کا نیا کوڈ درکار ہے۔" });
    }
    return json(200, { ok: true, messages: result.messages || [] });
  } catch (error) {
    console.error("Message read failed:", error);
    return json(502, { ok: false, message: "پیغامات حاصل نہیں ہو سکے۔" });
  }
};
