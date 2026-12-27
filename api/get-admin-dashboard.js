const { getFirebaseServices, sendJson } = require("../lib/firebase-admin");

const ADMIN_EMAILS = new Set(["okunolaridwan284@gmail.com"]);
const INVALID_TOKEN_CODES = new Set([
  "auth/argument-error",
  "auth/id-token-expired",
  "auth/id-token-revoked",
  "auth/invalid-id-token",
  "auth/user-disabled",
  "auth/user-not-found",
]);

function countEntries(value) {
  if (Array.isArray(value)) return value.length;
  return Number.isFinite(value) ? value : 0;
}

function serializeDate(value) {
  if (value && typeof value.toDate === "function") return value.toDate().toISOString();
  if (value instanceof Date) return value.toISOString();
  return value || null;
}

function isInvalidToken(error) {
  return INVALID_TOKEN_CODES.has(error?.code) ||
    (typeof error?.code === "string" && error.code.startsWith("auth/id-token-"));
}

function bearerToken(req) {
  const authorization = req.headers?.authorization;
  const match = typeof authorization === "string"
    ? authorization.match(/^Bearer\s+(\S+)$/i)
    : null;
  return match ? match[1] : null;
}

module.exports = async function handler(req, res) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return sendJson(res, 405, { error: "Method not allowed." });
  }

  const token = bearerToken(req);
  if (!token) {
    return sendJson(res, 401, { error: "Authentication required." });
  }

  try {
    const { auth, db } = getFirebaseServices();
    let decodedToken;
    try {
      decodedToken = await auth.verifyIdToken(token, true);
    } catch (error) {
      if (isInvalidToken(error)) {
        return sendJson(res, 401, { error: "Invalid or expired authentication token." });
      }
      throw error;
    }

    const email = typeof decodedToken.email === "string"
      ? decodedToken.email.trim().toLowerCase()
      : "";
    if (!ADMIN_EMAILS.has(email)) {
      return sendJson(res, 403, { error: "Admin access is restricted." });
    }

    const [usersSnapshot, profilesSnapshot, workspacesSnapshot, announcementsSnapshot] =
      await Promise.all([
        db.collection("users").get(),
        db.collection("learnerProfiles").get(),
        db.collection("workspaces").get(),
        db.collection("announcements").get(),
      ]);

    const records = new Map();
    for (const snapshot of [profilesSnapshot, usersSnapshot]) {
      for (const document of snapshot.docs) {
        const data = document.data();
        const key = (typeof data.email === "string" ? data.email : document.id).toLowerCase();
        records.set(key, {
          ...(records.get(key) || {}),
          ...data,
          id: document.id,
        });
      }
    }

    const workspaces = new Map();
    for (const document of workspacesSnapshot.docs) {
      const workspace = document.data();
      const keys = [document.id, workspace.uid, workspace.userId, workspace.email]
        .filter((key) => typeof key === "string")
        .map((key) => key.toLowerCase());
      for (const key of keys) workspaces.set(key, workspace);
    }

    const users = Array.from(records.entries(), ([key, record]) => {
      const workspace = workspaces.get(key) ||
        workspaces.get(typeof record.uid === "string" ? record.uid.toLowerCase() : "") || {};
      const completedModules = workspace.completedModules ?? record.completedModules;
      return {
        id: record.id,
        email: record.email || "",
        name: record.name || record.displayName || "",
        verified: Boolean(record.verified ?? record.emailVerified),
        createdAt: serializeDate(record.createdAt || record.creationTime),
        chaptersComplete: countEntries(completedModules ?? record.chaptersComplete),
        journalEntries: countEntries(workspace.journalEntries ?? record.journalEntries),
        bestQuizScore: record.bestQuizScore ?? workspace.bestQuizScore ?? null,
      };
    });
    const announcements = announcementsSnapshot.docs.map((document) => {
      const announcement = document.data();
      return {
        id: document.id,
        title: announcement.title || "",
        body: announcement.body || "",
        createdAt: serializeDate(announcement.createdAt),
      };
    });

    return sendJson(res, 200, {
      totalAccounts: users.length,
      verifiedAccounts: users.filter((record) => record.verified).length,
      unverifiedAccounts: users.filter((record) => !record.verified).length,
      chaptersCompleted: workspacesSnapshot.docs.reduce(
        (total, document) => total + countEntries(document.data().completedModules),
        0,
      ),
      journalEntries: workspacesSnapshot.docs.reduce(
        (total, document) => total + countEntries(document.data().journalEntries),
        0,
      ),
      quizAttempts: workspacesSnapshot.docs.reduce(
        (total, document) => total + countEntries(document.data().quizAttempts),
        0,
      ),
      learnerProfiles: profilesSnapshot.size,
      users,
      announcements,
      announcementCount: announcements.length,
      brevoConfigured: false,
      brevoSender: "",
    });
  } catch (error) {
    console.error("get-admin-dashboard failed", error);
    return sendJson(res, 500, { error: "Could not load the admin dashboard." });
  }
};
