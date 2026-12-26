const { randomInt } = require("node:crypto");
const {
  OTP_COLLECTION,
  OTP_RESEND_MS,
  OTP_TTL_MS,
  Timestamp,
  getFirebaseServices,
  hashOtp,
  normalizeEmail,
  otpDocumentId,
  parseBody,
  sendJson,
  validEmail,
  validPurpose,
} = require("../lib/firebase-admin");

function isUserNotFound(error) {
  return error?.code === "auth/user-not-found";
}

async function deleteIfCodeMatches(ref, expectedHash) {
  await ref.firestore.runTransaction(async (transaction) => {
    const snapshot = await transaction.get(ref);
    if (snapshot.exists && snapshot.get("codeHash") === expectedHash) {
      transaction.delete(ref);
    }
  });
}

module.exports = async function handler(req, res) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return sendJson(res, 405, { error: "Method not allowed." });
  }

  const body = parseBody(req);
  if (!body || !validEmail(body.email) || !validPurpose(body.purpose)) {
    return sendJson(res, 400, {
      error: "Provide a valid email and purpose (register or reset).",
    });
  }

  const email = normalizeEmail(body.email);
  const { purpose } = body;

  try {
    const { auth, db, pepper } = getFirebaseServices();
    const apiKey = process.env.BREVO_API_KEY;
    const senderEmail = process.env.SENDER_EMAIL;
    if (!apiKey || !senderEmail) {
      return sendJson(res, 503, { error: "Email verification is not configured." });
    }

    let user;
    try {
      user = await auth.getUserByEmail(email);
    } catch (error) {
      if (purpose === "reset" && isUserNotFound(error)) {
        return sendJson(res, 200, { ok: true });
      }
      if (isUserNotFound(error)) {
        return sendJson(res, 400, {
          error: "Complete registration before requesting a code.",
        });
      }
      throw error;
    }

    if (purpose === "register" && user.emailVerified) {
      return sendJson(res, 409, {
        error: "This email is already verified. Log in instead.",
      });
    }

    const ref = db
      .collection(OTP_COLLECTION)
      .doc(otpDocumentId(email, purpose));
    const code = String(randomInt(0, 1_000_000)).padStart(6, "0");
    const codeHash = hashOtp(pepper, email, purpose, code);
    const now = Date.now();
    const created = await db.runTransaction(async (transaction) => {
      const existing = await transaction.get(ref);
      const sentAt = existing.exists ? existing.get("sentAt") : undefined;
      if (sentAt && now - sentAt.toMillis() < OTP_RESEND_MS) return false;

      transaction.set(ref, {
        codeHash,
        purpose,
        attempts: 0,
        used: false,
        sentAt: Timestamp.fromMillis(now),
        expiresAt: Timestamp.fromMillis(now + OTP_TTL_MS),
      });
      return true;
    });
    if (!created) {
      return sendJson(res, 200, { ok: true });
    }

    const action = purpose === "register" ? "verify your email" : "reset your password";
    const textContent =
      `Your Trade Like A Pro code to ${action} is ${code}. ` +
      "It expires in 10 minutes. If you did not request this, ignore this email.";
    const htmlContent =
      `<p>Your Trade Like A Pro code to ${action} is:</p>` +
      `<p style="font-size:28px;font-weight:bold;letter-spacing:6px">${code}</p>` +
      "<p>It expires in 10 minutes. If you did not request this, ignore this email.</p>";

    let response;
    try {
      response = await fetch("https://api.brevo.com/v3/smtp/email", {
        method: "POST",
        headers: {
          accept: "application/json",
          "api-key": apiKey,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          sender: { name: "Trade Like A Pro", email: senderEmail },
          to: [{ email }],
          subject:
            purpose === "register"
              ? "Your Trade Like A Pro verification code"
              : "Your Trade Like A Pro password reset code",
          textContent,
          htmlContent,
        }),
      });
    } catch (error) {
      await deleteIfCodeMatches(ref, codeHash);
      throw error;
    }

    if (!response.ok) {
      await deleteIfCodeMatches(ref, codeHash);
      console.error("Brevo email request failed with status", response.status);
      return sendJson(res, 502, { error: "Could not send the verification email." });
    }

    return sendJson(res, 200, { ok: true });
  } catch (error) {
    console.error("send-code failed", error);
    return sendJson(res, 500, { error: "Could not send a verification code." });
  }
};
