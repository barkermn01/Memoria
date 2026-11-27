-- Memoria signing PoC schema (handoff section 8). Timestamps are ISO-8601 UTC strings.

CREATE TABLE developers (
  id            TEXT PRIMARY KEY,          -- GitHub user id
  github_login  TEXT NOT NULL,
  created_at    TEXT NOT NULL
);

CREATE TABLE cert_requests (
  id                 TEXT PRIMARY KEY,
  developer_id       TEXT NOT NULL REFERENCES developers(id),
  csr_pem            TEXT NOT NULL,
  cn_handle          TEXT NOT NULL,
  org                TEXT,
  email              TEXT NOT NULL,
  email_verified     INTEGER NOT NULL DEFAULT 0,
  nexus_handle       TEXT,
  github_handle      TEXT,
  discord_handle     TEXT,
  source_sample_ref  TEXT,
  status             TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied')),
  reviewed_by        TEXT,
  review_reason      TEXT,
  created_at         TEXT NOT NULL,
  updated_at         TEXT NOT NULL,
  reviewed_at        TEXT
);
CREATE INDEX idx_cert_requests_status ON cert_requests(status);

CREATE TABLE certificates (
  serial          TEXT PRIMARY KEY,
  cert_request_id TEXT NOT NULL REFERENCES cert_requests(id),
  developer_id    TEXT NOT NULL REFERENCES developers(id),
  public_key_pem  TEXT NOT NULL,
  not_before      TEXT NOT NULL,
  not_after       TEXT NOT NULL,
  cert_pem        TEXT NOT NULL,
  status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked'))
);
CREATE INDEX idx_certificates_request ON certificates(cert_request_id);

CREATE TABLE revocations (
  serial      TEXT PRIMARY KEY REFERENCES certificates(serial),
  reason      TEXT NOT NULL,
  revoked_by  TEXT NOT NULL,
  revoked_at  TEXT NOT NULL
);
