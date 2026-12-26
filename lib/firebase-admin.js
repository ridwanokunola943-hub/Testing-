const { cert, getApps, initializeApp } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const { getFirestore, Timestamp } = require("firebase-admin/firestore");
const { createHmac, createHash, timingSafeEqual } = require("node:crypto");

const OTP_COLLECTION = "emailVerificationCodes";
const OTP_TTL_MS = 10 * 60 * 1000;
const OTP_RESEND_MS = 60 * 1000;
const OTP_MAX_ATTEMPTS = 5;

function getFirebaseServices() {
  const raw = process.env.FIREBASE_SERVICE_ACCOUNT;
  if (!raw) throw new Error("FIREBASE_SERVICE_ACCOUNT is not configured.");

  let serviceAccount;
  try {
    serviceAccount = JSON.parse(raw);
  } catch {
    throw new Error("FIREBASE_SERVICE_ACCOUNT must contain valid JSON.");
  }

  if (
    !serviceAccount.project_id ||
    !serviceAccount.client_email ||
    !serviceAccount.private_key
  ) {
    throw new Error("FIREBASE_SERVICE_ACCOUNT is missing required fields.");
  }

  const app =
    getApps()[0] ||
    initializeApp({
      credential: cert(serviceAccount),
      projectId: serviceAccount.project_id,
    });

  return {
    auth: getAuth(app),
    db: getFirestore(app),
    pepper: serviceAccount.private_key,
  };
}

function normalizeEmail(email) {
  return email.trim().toLowerCase();
}

function otpDocumentId(email, purpose) {
  return createHash("sha256").update(`${purpose}:${email}`).digest("hex");
}

function hashOtp(pepper, email, purpose, code) {
  return createHmac("sha256", pepper)
    .update(`${purpose}:${email}:${code}`)
    .digest("hex");
}

function matchesOtp(expected, actual) {
  if (typeof actual !== "string" || !/^[a-f0-9]{64}$/.test(actual)) return false;
  return timingSafeEqual(Buffer.from(expected, "hex"), Buffer.from(actual, "hex"));
}

function parseBody(req) {
  if (req.body && typeof req.body === "object" && !Array.isArray(req.body)) {
    return req.body;
  }
  if (typeof req.body === "string") {
    try {
      return JSON.parse(req.body);
    } catch {
      return null;
    }
  }
  return null;
}

function validEmail(email) {
  return typeof email === "string" &&
    email.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function validPurpose(purpose) {
  return purpose === "register" || purpose === "reset";
}

function sendJson(res, status, body) {
  res.setHeader("Cache-Control", "no-store");
  return res.status(status).json(body);
}

module.exports = {
  OTP_COLLECTION,
  OTP_MAX_ATTEMPTS,
  OTP_RESEND_MS,
  OTP_TTL_MS,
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
};
