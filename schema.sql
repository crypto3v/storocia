-- Storocia Publish submissions in D1 (database: storocia, binding: DB).
-- Run once: Dashboard -> Storage & databases -> D1 -> storocia -> Console,
-- paste this whole file and execute. Or: npx wrangler d1 execute storocia --remote --file=schema.sql
-- Files are chunked BLOBs (<=768 KiB per row) because D1 rows have size limits.
-- Reassemble a file by concatenating data ordered by idx for its kind.

CREATE TABLE IF NOT EXISTS submissions (
  id TEXT PRIMARY KEY,
  status TEXT NOT NULL DEFAULT 'pending-review',
  submitted_at TEXT NOT NULL,
  name TEXT NOT NULL,
  bundle_id TEXT NOT NULL,
  version TEXT NOT NULL,
  description TEXT NOT NULL,
  min_ios TEXT NOT NULL,
  category TEXT NOT NULL,
  package_ext TEXT NOT NULL,
  package_name TEXT NOT NULL,
  package_size INTEGER NOT NULL,
  package_sha256 TEXT NOT NULL,
  icon_ext TEXT NOT NULL,
  icon_name TEXT NOT NULL,
  icon_size INTEGER NOT NULL,
  icon_sha256 TEXT NOT NULL,
  metadata_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS submission_chunks (
  submission_id TEXT NOT NULL REFERENCES submissions(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('package','icon')),
  idx INTEGER NOT NULL,
  data BLOB NOT NULL,
  PRIMARY KEY (submission_id, kind, idx)
);

CREATE INDEX IF NOT EXISTS idx_submissions_status ON submissions(status, submitted_at);

-- Opt-in subscribers (POST /api/subscribe). services is a JSON array subset
-- of ["storocia","koko"]. Only the SHA-256 hash of the unsubscribe token is
-- stored. Duplicate email upserts services/consent_at/status.
CREATE TABLE IF NOT EXISTS subscribers (
  email TEXT PRIMARY KEY,
  services TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'subscribed',
  consent_at TEXT NOT NULL,
  unsubscribe_token_hash TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_subscribers_status ON subscribers(status, consent_at);
