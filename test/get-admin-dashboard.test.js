const assert = require("node:assert/strict");
const test = require("node:test");
const firebaseAdmin = require("../lib/firebase-admin");

let decodedToken;
let verificationError;
let verifiedArguments;
let queriedCollections = [];

function document(id, data) {
  return { id, data: () => data };
}

function snapshot(docs) {
  return { docs, size: docs.length };
}

function makeServices() {
  const collections = {
    users: snapshot([
      document("learner@example.com", {
        email: "learner@example.com",
        displayName: "Learner",
        emailVerified: true,
      }),
    ]),
    learnerProfiles: snapshot([]),
    workspaces: snapshot([
      document("learner@example.com", {
        completedModules: ["one", "two"],
        journalEntries: ["entry"],
        quizAttempts: ["attempt"],
      }),
    ]),
    announcements: snapshot([
      document("welcome", { title: "Welcome", body: "Hello" }),
    ]),
  };
  return {
    auth: {
      verifyIdToken: async (...args) => {
        verifiedArguments = args;
        if (verificationError) throw verificationError;
        return decodedToken;
      },
    },
    db: {
      collection: (name) => {
        queriedCollections.push(name);
        return { get: async () => collections[name] };
      },
    },
  };
}

firebaseAdmin.getFirebaseServices = makeServices;
const handler = require("../api/get-admin-dashboard");

function response() {
  return {
    headers: {},
    setHeader(name, value) {
      this.headers[name] = value;
    },
    status(status) {
      this.statusCode = status;
      return this;
    },
    json(body) {
      this.body = body;
      return this;
    },
  };
}

test("rejects unsupported methods and missing bearer tokens", async () => {
  const methodResponse = response();
  await handler({ method: "POST", headers: {} }, methodResponse);
  assert.equal(methodResponse.statusCode, 405);
  assert.equal(methodResponse.headers.Allow, "GET");

  const authResponse = response();
  await handler({ method: "GET", headers: {} }, authResponse);
  assert.equal(authResponse.statusCode, 401);
  assert.deepEqual(queriedCollections, []);
});

test("rejects invalid tokens and non-admin users before reading Firestore", async () => {
  queriedCollections = [];
  verificationError = Object.assign(new Error("bad token"), {
    code: "auth/invalid-id-token",
  });
  const invalidResponse = response();
  await handler(
    { method: "GET", headers: { authorization: "Bearer invalid" } },
    invalidResponse,
  );
  assert.equal(invalidResponse.statusCode, 401);

  verificationError = null;
  decodedToken = { email: "learner@example.com" };
  const forbiddenResponse = response();
  await handler(
    { method: "GET", headers: { authorization: "Bearer valid" } },
    forbiddenResponse,
  );
  assert.equal(forbiddenResponse.statusCode, 403);
  assert.deepEqual(queriedCollections, []);
  assert.deepEqual(verifiedArguments, ["valid", true]);
});

test("returns dashboard data to the allowlisted admin using Firebase Admin services", async () => {
  queriedCollections = [];
  decodedToken = { email: " OKUNOLARIDWAN284@GMAIL.COM " };
  const res = response();
  await handler(
    { method: "GET", headers: { authorization: "Bearer admin-token" } },
    res,
  );

  assert.equal(res.statusCode, 200);
  assert.equal(res.headers["Cache-Control"], "no-store");
  assert.deepEqual(queriedCollections.sort(), [
    "announcements",
    "learnerProfiles",
    "users",
    "workspaces",
  ]);
  assert.equal(res.body.totalAccounts, 1);
  assert.equal(res.body.verifiedAccounts, 1);
  assert.equal(res.body.chaptersCompleted, 2);
  assert.equal(res.body.journalEntries, 1);
  assert.equal(res.body.quizAttempts, 1);
  assert.equal(res.body.users[0].name, "Learner");
  assert.equal(res.body.users[0].chaptersComplete, 2);
  assert.equal(res.body.announcementCount, 1);
});
