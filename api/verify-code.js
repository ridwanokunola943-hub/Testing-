const {
  OTP_COLLECTION,
  OTP_MAX_ATTEMPTS,
  Timestamp,
  getFirebaseServices,
  hashOtp,
  matchesOtp,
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

module.exports = async function handler(req, res) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return sendJson(res, 405, { error: "Method not allowed." });
  }

  const body = parseBody(req);
  if (
    !body ||
    !validEmail(body.email) ||
    !validPurpose(body.purpose) ||
    typeof body.code !== "string" ||
    !/^\d{6}$/.test(body.code) ||
    (body.purpose === "reset" &&
      (typeof body.newPassword !== "string" || body.newPassword.length < 6))
  ) {
    return sendJson(res, 400, { error: "Invalid verification details." });
  }

  const email = normalizeEmail(body.email);
  const { purpose, code, newPassword } = body;

  try {
    const { auth, db, pepper } = getFirebaseServices();
    let user;
    try {
      user = await auth.getUserByEmail(email);
    } catch (error) {
      if (isUserNotFound(error)) {
        return sendJson(res, 400, { error: "Invalid or expired verification code." });
      }
      throw error;
    }

    if (purpose === "register" && user.emailVerified) {
      return sendJson(res, 400, { error: "Invalid or expired verification code." });
    }

    const ref = db
      .collection(OTP_COLLECTION)
      .doc(otpDocumentId(email, purpose));
    const expectedHash = hashOtp(pepper, email, purpose, code);
    const valid = await db.runTransaction(async (transaction) => {
      const snapshot = await transaction.get(ref);
      if (!snapshot.exists) return false;

      const stored = snapshot.data();
      if (
        stored.purpose !== purpose ||
        stored.used ||
        !stored.expiresAt ||
        stored.expiresAt.toMillis() <= Date.now() ||
        stored.attempts >= OTP_MAX_ATTEMPTS
      ) {
        return false;
      }

      if (!matchesOtp(expectedHash, stored.codeHash)) {
        const attempts = (stored.attempts || 0) + 1;
        transaction.update(ref, {
          attempts,
          ...(attempts >= OTP_MAX_ATTEMPTS ? { used: true } : {}),
        });
        return false;
      }

      transaction.update(ref, {
        used: true,
        usedAt: Timestamp.now(),
      });
      return true;
    });

    if (!valid) {
      return sendJson(res, 400, { error: "Invalid or expired verification code." });
    }

    try {
      if (purpose === "register") {
        await auth.updateUser(user.uid, { emailVerified: true });
      } else {
        await auth.updateUser(user.uid, { password: newPassword });
      }
    } catch (error) {
      console.error("Firebase account update after OTP failed", error);
      return sendJson(res, 503, {
        error: "The code was accepted, but the account could not be updated. Request a new code.",
      });
    }

    return sendJson(res, 200, { ok: true });
  } catch (error) {
    console.error("verify-code failed", error);
    return sendJson(res, 500, { error: "Could not verify the code." });
  }
};
