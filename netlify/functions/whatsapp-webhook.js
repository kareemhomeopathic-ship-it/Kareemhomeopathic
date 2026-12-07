const crypto = require("crypto");

exports.handler = async (event) => {
  const verifyToken = process.env.WA_VERIFY_TOKEN;
  const appSecret = process.env.META_APP_SECRET;
  const gasUrl = process.env.KHC_GAS_WEBHOOK_URL;

  if (event.httpMethod === "GET") {
    const q = event.queryStringParameters || {};
    if (
      q["hub.mode"] === "subscribe" &&
      verifyToken &&
      q["hub.verify_token"] === verifyToken &&
      q["hub.challenge"]
    ) {
      return { statusCode: 200, body: q["hub.challenge"] };
    }
    return { statusCode: 403, body: "Webhook verification failed" };
  }

  if (event.httpMethod !== "POST") {
    return { statusCode: 405, body: "Method not allowed" };
  }

  if (!appSecret || !gasUrl) {
    console.error("Missing META_APP_SECRET or KHC_GAS_WEBHOOK_URL");
    return { statusCode: 500, body: "Webhook is not configured" };
  }

  const rawBody = event.body || "";
  const signature = event.headers["x-hub-signature-256"] ||
                    event.headers["X-Hub-Signature-256"] || "";
  const expected = "sha256=" + crypto
    .createHmac("sha256", appSecret)
    .update(rawBody, "utf8")
    .digest("hex");

  const a = Buffer.from(signature);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { statusCode: 401, body: "Invalid signature" };
  }

  try {
    const response = await fetch(gasUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: rawBody,
      redirect: "follow"
    });
    const result = await response.text();
    if (!response.ok) {
      console.error("Apps Script returned", response.status, result.slice(0, 500));
      return { statusCode: 502, body: "Storage forwarding failed" };
    }
    return { statusCode: 200, body: "EVENT_RECEIVED" };
  } catch (error) {
    console.error("Webhook forwarding error:", error);
    return { statusCode: 502, body: "Storage forwarding failed" };
  }
};
