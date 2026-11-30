-- PSPM: security hardening (docs/security-hardening.md §12.1). Expand only (plan §10.3): new
-- columns with defaults and new tables, so an older app release keeps working against it.

-- Trust per site (§5): the sites an authorisation applies to; '*' is every site (admin-trusted
-- entries and every row from before).
ALTER TABLE trusted_ips ADD COLUMN scopes text[] NOT NULL DEFAULT '{*}';

-- Deleting a CA is a soft delete (§10.3): its revoked certificates stay refused until no release
-- nginx may run lists the CA; then the rows go.
ALTER TABLE cas ADD COLUMN deleted_at timestamptz;

-- The firewall phase of a block and the hits in its nginx phase (§11.1). NULL: the firewall for
-- the whole block (every row from before).
ALTER TABLE blocks ADD COLUMN firewall_until timestamptz;
ALTER TABLE blocks ADD COLUMN nginx_hits integer NOT NULL DEFAULT 0;
ALTER TABLE blocks ADD COLUMN nginx_attack_hits integer NOT NULL DEFAULT 0;
ALTER TABLE blocks ADD COLUMN nginx_last_at timestamptz;
CREATE INDEX block_history_created ON block_history(created_at);

-- The ordinary-visitor veto (§4.2): how often a trap went back to proposed because an ordinary visitor
-- requested its path in shadow; three vetoes reject it.
ALTER TABLE traps ADD COLUMN vetoes integer NOT NULL DEFAULT 0;

-- Who hit a trap while it was in shadow (§4.2): the ordinary-visitor veto reads it.
CREATE TABLE trap_shadow_hits (
  trap_id bigint  NOT NULL REFERENCES traps(id) ON DELETE CASCADE,
  ip      cidr    NOT NULL,
  day     date    NOT NULL,
  hits    integer NOT NULL DEFAULT 1,
  PRIMARY KEY (trap_id, ip, day)
);

-- An existing box keeps 30 days of authorisation until an admin changes it; the code default
-- becomes 7 for new installations (§5). A fresh database has no users yet, so it gets no row.
INSERT INTO settings (key, value)
  SELECT 'trust', '{"authorised_days": 30}'::jsonb WHERE EXISTS (SELECT 1 FROM users)
  ON CONFLICT (key) DO NOTHING;
