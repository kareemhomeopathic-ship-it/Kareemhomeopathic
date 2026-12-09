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
  if (event.httpMethod !== "POST") return json(405, {ok:false, message:"Method not allowed."});

  const masterSecret = process.env.KHC_GAS_SHARED_SECRET;
  const gasUrl = process.env.KHC_GAS_WEBHOOK_URL;
  if (!masterSecret || !gasUrl) return json(503, {ok:false, message:"Storage is not configured."});

  const sessionSecret = crypto.createHmac("sha256", masterSecret)
    .update("KHC_DOCTOR_SESSION_V1").digest("hex");
  if (!validSession(event, sessionSecret)) return json(401, {ok:false, message:"Login required."});

  const origin = (event.headers || {}).origin || (event.headers || {}).Origin || "";
  if (origin && origin !== "https://kareemhomeoclinic.netlify.app") {
    return json(403, {ok:false, message:"Origin not allowed."});
  }

  let data;
  try {
    data = JSON.parse(event.body || "{}");
  } catch (_) {
    return json(400, {ok:false, message:"Invalid request."});
  }

  const messageId = String(data.messageId || "").trim();
  const matchedSymptoms = String(data.matchedSymptoms || "").slice(0, 10000);
  const doctorNotes = String(data.doctorNotes || "").slice(0, 10000);
  const allowedStatuses = ["Received", "Reviewed", "Replied", "Resolved"];
  const messageStatus = allowedStatuses.includes(data.messageStatus) ? data.messageStatus : "Received";
  if (!messageId) return json(400, {ok:false, message:"Message ID is missing."});

  try {
    const response = await fetch(gasUrl, {
      method: "POST",
      headers: {"Content-Type":"application/json"},
      body: JSON.stringify({
        action: "update",
        messageId,
        matchedSymptoms,
        doctorNotes,
        messageStatus,
        khc_secret: masterSecret
      }),
      redirect: "follow"
    });
    const result = await response.json();
    if (!response.ok || result.status !== "success") {
      console.error("Apps Script doctor update failed:", response.status, result.message || "");
      return json(502, {ok:false, message: result.message || "ریکارڈ محفوظ نہیں ہو سکا۔"});
    }
    return json(200, {ok:true});
  } catch (error) {
    console.error("Doctor update failed:", error);
    return json(502, {ok:false, message:"ریکارڈ محفوظ نہیں ہو سکا۔"});
  }
};
