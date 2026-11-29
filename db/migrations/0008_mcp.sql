-- MCP connector (docs/mcp-connector.md §4.1, §10, §11): tokens and the call log.

-- A token is valid for 8 hours from creation, fixed. Only its SHA-256 and the 8 characters
-- after "pspm_mcp_" are stored.
CREATE TABLE mcp_tokens (
  id           uuid PRIMARY KEY,
  user_id      bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  label        text NOT NULL,
  token_hash   text NOT NULL UNIQUE,           -- SHA-256 of the token
  prefix       text NOT NULL,                  -- 8 characters after pspm_mcp_, to recognise it
  scope        text NOT NULL CHECK (scope IN ('read', 'write')),
  expires_at   timestamptz NOT NULL,           -- always created_at + 8 hours
  write_count  integer NOT NULL DEFAULT 0,     -- writes made with this token, at most 25
  last_used_at timestamptz,
  last_used_ip inet,
  last_client  text,
  revoked_at   timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now(),
  CHECK (expires_at = created_at + interval '8 hours')
);
CREATE INDEX mcp_tokens_user ON mcp_tokens(user_id);

-- no extending: the lifetime cannot be changed after the fact
CREATE FUNCTION mcp_tokens_fixed_lifetime() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.created_at IS DISTINCT FROM OLD.created_at OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
     OR NEW.scope IS DISTINCT FROM OLD.scope THEN
    RAISE EXCEPTION 'mcp_tokens: lifetime and scope are fixed';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER mcp_tokens_fixed_lifetime BEFORE UPDATE ON mcp_tokens
  FOR EACH ROW EXECUTE FUNCTION mcp_tokens_fixed_lifetime();

CREATE TABLE mcp_calls (
  id           bigserial PRIMARY KEY,
  at           timestamptz NOT NULL DEFAULT now(),
  token_id     uuid,                           -- no foreign key: calls outlive revoked tokens
  user_id      bigint,
  ip           inet,
  client       text,
  method       text NOT NULL,
  tool         text,
  write        boolean NOT NULL DEFAULT false,
  arguments    jsonb,                          -- shortened, after redaction
  result       text NOT NULL CHECK (result IN ('ok', 'error', 'denied', 'asked', 'declined')),
  error        text,
  duration_ms  integer,
  redactor_hit boolean NOT NULL DEFAULT false
);
CREATE INDEX mcp_calls_at ON mcp_calls(at DESC);
CREATE INDEX mcp_calls_token_at ON mcp_calls(token_id, at DESC);
