-- Link clearances are already site-specific web exemptions. Keep one per source
-- so revoking a link cannot erase a different, still valid grant on the same site.
ALTER TABLE cleared_ips DROP CONSTRAINT cleared_ips_pkey;
ALTER TABLE cleared_ips ADD UNIQUE NULLS NOT DISTINCT (scope, ip, link_id);
DELETE FROM trusted_ips WHERE kind = 'authorised' AND source LIKE 'link:%';

-- Record dismissals until pending decisions have expired, including manual unblocks.
CREATE TABLE block_releases (
    ip cidr PRIMARY KEY,
    released_at timestamptz NOT NULL
);

-- Older per-hour totals included cross-site bytes and timing. Do not use those
-- hours for volume decisions, or execute a pending volume block on that evidence.
UPDATE behaviour_hours SET data = data - 'bytes' - 'mins' ||
    jsonb_build_object('req', greatest(0, (data->>'req')::int - (data->>'xs_req')::int))
    WHERE (data->>'xs_req')::int > 0;
UPDATE risk_findings SET deadline = NULL, note = 'Needs review after security update'
    WHERE status = 'open' AND (pattern IN ('scraping', 'ai_disputed') OR ai ? 'verifier');
