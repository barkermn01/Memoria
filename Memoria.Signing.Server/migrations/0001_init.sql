-- Memoria mod signing: base schema. Timestamps are ISO-8601 UTC strings.
-- Identity is always the numeric GitHub id; every *_login column is a display-only snapshot (logins can be renamed or re-registered).
-- PKI: Root -> Issuing CA -> per-staff CA -> Author. No private keys are ever stored in D1 (staff CA keys are sealed in the
-- signing Worker's Durable Object).

-- Everyone who signs in with GitHub. role is authoritative; BOOTSTRAP_ADMIN_GITHUB_IDS only seeds NEW rows (see src/staff.ts).
CREATE TABLE developers (
  id               TEXT PRIMARY KEY,          -- numeric GitHub user id
  github_login     TEXT NOT NULL,             -- display only
  created_at       TEXT NOT NULL,
  role             TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'staff', 'admin')),
  role_updated_at  TEXT
);
CREATE INDEX idx_developers_role ON developers(role);

CREATE TABLE cert_requests (
  id                 TEXT PRIMARY KEY,
  developer_id       TEXT NOT NULL REFERENCES developers(id),
  csr_pem            TEXT NOT NULL,
  cn_handle          TEXT NOT NULL,
  org                TEXT,
  email              TEXT NOT NULL,
  email_verified     INTEGER NOT NULL DEFAULT 0,
  email_in_cert      INTEGER NOT NULL DEFAULT 0,  -- opt-in: put the email in the certificate subject
  nexus_handle       TEXT,
  github_handle      TEXT,
  discord_handle     TEXT,
  source_sample_ref  TEXT,
  status             TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied')),
  reviewed_by        TEXT,                        -- numeric GitHub id of the reviewing staff member
  reviewed_by_login  TEXT,                        -- display only
  review_reason      TEXT,
  created_at         TEXT NOT NULL,
  updated_at         TEXT NOT NULL,
  reviewed_at        TEXT
);
CREATE INDEX idx_cert_requests_status ON cert_requests(status);

-- One CA per staff member, issued by the Issuing CA. Public data and lifecycle only.
-- retired = offboarding (issues nothing new, existing certs stay valid, on no CRL); revoked = abuse (on the Issuing CA CRL).
CREATE TABLE staff_cas (
  serial            TEXT PRIMARY KEY,
  github_id         TEXT NOT NULL REFERENCES developers(id),
  login_snapshot    TEXT NOT NULL,
  cert_pem          TEXT NOT NULL,
  public_key_pem    TEXT NOT NULL,
  not_before        TEXT NOT NULL,
  not_after         TEXT NOT NULL,
  status            TEXT NOT NULL CHECK (status IN ('active', 'retired', 'revoked')),
  created_at        TEXT NOT NULL,
  retired_at        TEXT,
  retired_by_id     TEXT,
  retired_by_login  TEXT,
  revoked_at        TEXT,
  revoke_reason     TEXT,
  needs_retirement  INTEGER NOT NULL DEFAULT 0
);
-- One ACTIVE staff CA per staffer.
CREATE UNIQUE INDEX idx_staff_cas_active ON staff_cas(github_id) WHERE status = 'active';
CREATE INDEX idx_staff_cas_status ON staff_cas(status);

-- Abuse revocation of a staff CA needs two different people: one proposes, a second confirms.
CREATE TABLE staff_ca_revocation_proposals (
  id                 TEXT PRIMARY KEY,
  staff_ca_serial    TEXT NOT NULL REFERENCES staff_cas(serial),
  proposed_by_id     TEXT NOT NULL,
  proposed_by_login  TEXT NOT NULL,
  reason             TEXT NOT NULL,
  affected_certs     INTEGER NOT NULL DEFAULT 0,
  created_at         TEXT NOT NULL,
  expires_at         TEXT NOT NULL,
  status             TEXT NOT NULL CHECK (status IN ('open', 'confirmed', 'cancelled', 'expired')),
  resolved_by_id     TEXT,
  resolved_by_login  TEXT,
  resolved_at        TEXT
);
CREATE UNIQUE INDEX idx_staff_ca_proposal_open ON staff_ca_revocation_proposals(staff_ca_serial) WHERE status = 'open';

-- Author (developer) certificates, each signed by the approving staffer's CA.
CREATE TABLE certificates (
  serial          TEXT PRIMARY KEY,
  cert_request_id TEXT NOT NULL REFERENCES cert_requests(id),
  developer_id    TEXT NOT NULL REFERENCES developers(id),
  staff_ca_serial TEXT,                         -- issuing staff CA
  public_key_pem  TEXT NOT NULL,
  not_before      TEXT NOT NULL,
  not_after       TEXT NOT NULL,
  cert_pem        TEXT NOT NULL,
  status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked'))
);
CREATE INDEX idx_certificates_request ON certificates(cert_request_id);
CREATE INDEX idx_certificates_staff_ca ON certificates(staff_ca_serial);

CREATE TABLE revocations (
  serial            TEXT PRIMARY KEY REFERENCES certificates(serial),
  reason            TEXT NOT NULL,
  revoked_by        TEXT NOT NULL,              -- numeric GitHub id (staff member, or the developer for self-revocation)
  revoked_by_login  TEXT,                       -- display only
  revoked_at        TEXT NOT NULL
);

-- Every approve / deny / revoke / self-revoke / blocklist / staff CA / role / block action.
CREATE TABLE audit_log (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  at            TEXT NOT NULL,
  actor_id      TEXT NOT NULL,     -- numeric GitHub id (the identity)
  actor_login   TEXT NOT NULL,     -- display only
  action        TEXT NOT NULL,     -- see AuditAction in src/audit.ts
  target_type   TEXT NOT NULL,
  target_id     TEXT NOT NULL,
  note          TEXT
);
CREATE INDEX idx_audit_log_at ON audit_log(at);

-- Developer block register. A block is active while unblocked_at IS NULL AND (expires_at IS NULL OR expires_at > now).
-- Re-blocking upserts the row and clears unblocked_*.
CREATE TABLE blocked_developers (
  github_id          TEXT PRIMARY KEY,
  login_snapshot     TEXT NOT NULL,
  reason             TEXT NOT NULL,
  show_reason        INTEGER NOT NULL DEFAULT 0,
  blocked_by_id      TEXT NOT NULL,
  blocked_by_login   TEXT NOT NULL,
  blocked_at         TEXT NOT NULL,
  expires_at         TEXT,
  unblocked_at       TEXT,
  unblocked_by_id    TEXT,
  unblocked_by_login TEXT,
  certs_revoked      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE blocked_emails (
  email_norm         TEXT PRIMARY KEY,          -- trimmed + lower-cased
  reason             TEXT NOT NULL,
  show_reason        INTEGER NOT NULL DEFAULT 0,
  blocked_by_id      TEXT NOT NULL,
  blocked_by_login   TEXT NOT NULL,
  blocked_at         TEXT NOT NULL,
  expires_at         TEXT,
  unblocked_at       TEXT,
  unblocked_by_id    TEXT,
  unblocked_by_login TEXT
);
