# Trade Like A Pro

## Vercel configuration

Set `FIREBASE_SERVICE_ACCOUNT` in the Vercel project's environment variables to
the full Firebase service-account JSON for the same project used by the client.
The API uses this credential to initialize Firebase Admin Auth and Firestore;
do not commit the service-account JSON to the repository.

The admin dashboard endpoint requires a Firebase ID token and only allows the
administrator email configured in both `index.html` and
`api/get-admin-dashboard.js`.
