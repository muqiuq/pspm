<?php
declare(strict_types=1);

/**
 * What is not live yet, and what each revision changed (plan §4, §6.8, §7.7;
 * docs/mcp-connector.md §7.1). An open change sits in one of two stages: edits in the
 * working copy (newest revision → working copy) or a revision waiting for install.sh
 * (the live release's revision.json → newest revision, the pair install.sh compares).
 * Drift, changes made outside PSPM, is the third kind. The items come from
 * Review::compare(). Used by the Changes page, the dashboard tile Changes and MCP.
 */
final class Changes
{
    public const APPLY = 'sudo /opt/pspm/install.sh';
    public const NEXT_EDITS = 'An admin marks it ready on Changes (Ready to apply).';
    public const NEXT_READY = 'On the server run ' . self::APPLY . '.';

    /**
     * What is live, what is newest and whether the working copy has edits, with the
     * sentences of the Changes tile: live_revision, newest_revision (ids or null), edits,
     * ready, database_behind (bools), lines, summary.
     */
    public static function state(): array
    {
        return self::facts()[2];
    }

    /** The working copy rendered with the facts of the last apply, as Changes previews it. */
    public static function preview(?array $doc = null): array
    {
        return (new Renderer(['id' => 'working copy', 'document' => $doc ?? Model::document()], Live::previewFacts()))->render();
    }

    /**
     * The open changes: live_revision (id), newest_revision ({id, author, message,
     * created_at}), database_behind, stages {edits, ready, drift} (null when nothing is
     * open there), pending_certificates, summary. $preview: the page's preview, so it
     * renders once.
     *   edits: from_revision, items (editItems()), blocking (also Signin::secretsMissing()), warnings, next
     *   ready: revision, from_revision (the live one, null: nothing applied), skipped, items, next
     *   drift: findings (Live::drift())
     */
    public static function open(?array $preview = null): array
    {
        [$live, $latest, $st] = self::facts();
        $stages = ['edits' => null, 'ready' => null, 'drift' => null];
        if ($st['edits']) {
            $doc = Model::document();
            $preview ??= self::preview($doc);
            $stages['edits'] = ['from_revision' => $st['newest_revision'], 'items' => self::editItems($doc),
                // the renderer checks the document first: its errors stop Ready to apply, as does a stored value that differs
                // from its checked form in a field that decides access, and a provider without its client secret
                'blocking' => [...$preview['errors'], ...Model::differenceProblems($preview['differences'] ?? []), ...Signin::secretsMissing()],
                'warnings' => $preview['warnings'], 'next' => self::NEXT_EDITS];
        }
        if ($st['ready']) {
            $rev = Revisions::get($st['newest_revision']);
            $skipped = DB::all('SELECT id, author, message, created_at FROM config_revisions WHERE id > ? AND id < ? ORDER BY id DESC',
                [$st['live_revision'] ?? 0, $st['newest_revision']]);
            $stages['ready'] = ['revision' => self::rev($rev), 'from_revision' => $st['live_revision'], 'skipped' => array_map([self::class, 'rev'], $skipped),
                'items' => Review::compare(Review::document($live), $rev['document']), 'next' => self::NEXT_READY];
        }
        if ($drift = Live::drift()) $stages['drift'] = ['findings' => $drift];
        return ['live_revision' => $st['live_revision'], 'newest_revision' => $latest ? self::rev($latest) : null, 'database_behind' => $st['database_behind'],
            'stages' => $stages, 'pending_certificates' => Live::pendingCertificates(), 'summary' => $st['summary']];
    }

    /**
     * The items of stage edits: the newest revision (an empty document before the first)
     * against the working copy, each with changed_by, changed_at and via_mcp. Without a
     * preview, so a write can say cheaply what it left open (the MCP write tools).
     */
    public static function editItems(?array $doc = null): array
    {
        $latest = Revisions::latest();
        // the working copy is assembled from rows, the revision read back from jsonb: compare them with sorted keys
        $base = $latest ? Revisions::get((int)$latest['id'])['document'] : Review::empty();
        return self::stamp(Review::compare(ksort_deep($base), ksort_deep($doc ?? Model::document())), $latest['created_at'] ?? null);
    }

    /**
     * The history, newest first: one entry per revision with revision, created_at, author,
     * message, live, applies [{id, finished_at, ssh_user, result}] and changes (the items
     * against the revision before; the first against an empty document). Filters: since,
     * until (times), object (a site id or host name, a backend id or name, a provider or
     * CA id or name, or 'settings': only revisions that changed it, and only its items),
     * opens_only (only items with OPENS lines, and only revisions with such items).
     * $cursor: a next_cursor from before; $limit: 1–100. Returns entries and next_cursor
     * (a revision id; null when nothing older is left).
     */
    public static function history(array $filters = [], ?int $cursor = null, int $limit = 20): array
    {
        $limit = max(1, min(100, $limit));
        $where = []; $args = [];
        // to the second, as the entries give created_at
        foreach (['since' => '>=', 'until' => '<='] as $k => $cmp) {
            if (($filters[$k] ?? null) === null || $filters[$k] === '') continue;
            try { $t = new DateTimeImmutable((string)$filters[$k]); } catch (Exception) { throw new InvalidArgumentException("$k: not a time: {$filters[$k]}"); }
            $where[] = "date_trunc('second', created_at) $cmp date_trunc('second', ?::timestamptz)"; $args[] = $t->format('Y-m-d H:i:s.uP');
        }
        $object = isset($filters['object']) && $filters['object'] !== '' ? (string)$filters['object'] : null;
        $opensOnly = !empty($filters['opens_only']);
        $liveId = (int)(Live::revision()['id'] ?? 0);
        $docs = [];
        $doc = function (?int $id) use (&$docs): array {
            if ($id === null) return Review::empty();
            if (count($docs) > 4) $docs = array_slice($docs, -2, null, true);
            return $docs[$id] ??= Revisions::get($id)['document'];
        };
        $entries = []; $next = null; $below = $cursor;
        while (true) {
            $w = $where; $a = $args;
            if ($below !== null) { $w[] = 'id < ?'; $a[] = $below; }
            $rows = DB::all('SELECT id, created_at, author, message FROM config_revisions' . ($w ? ' WHERE ' . implode(' AND ', $w) : '') . ' ORDER BY id DESC LIMIT 50', $a);
            foreach ($rows as $r) {
                if (count($entries) === $limit) { $next = (int)$entries[$limit - 1]['revision']; break 2; }
                $id = (int)$r['id']; $below = $id;
                $prev = DB::val('SELECT max(id) FROM config_revisions WHERE id < ?', [$id]);
                $old = $doc($prev === null ? null : (int)$prev); $new = $doc($id);
                $items = Review::compare($old, $new);
                if ($object !== null) $items = array_values(array_filter($items, fn($it) => self::concerns($it, $object, $old, $new)));
                if ($opensOnly) $items = array_values(array_filter($items, fn($it) => (bool)$it['opens']));
                if (($object !== null || $opensOnly) && !$items) continue;
                $applies = array_map(fn($x) => ['id' => (int)$x['id'], 'finished_at' => self::iso($x['finished_at']), 'ssh_user' => $x['ssh_user'], 'result' => $x['result']],
                    DB::all('SELECT id, finished_at, ssh_user, result FROM applies WHERE revision_id = ? ORDER BY finished_at DESC', [$id]));
                $entries[] = ['revision' => $id, 'created_at' => self::iso($r['created_at']), 'author' => $r['author'], 'message' => $r['message'],
                    'live' => $id === $liveId, 'applies' => $applies, 'changes' => $items];
            }
            if (count($rows) < 50) break;
        }
        return ['entries' => $entries, 'next_cursor' => $next];
    }

    /** [live revision.json, newest revision row, state] */
    private static function facts(): array
    {
        $live = Live::revision();
        $latest = Revisions::latest();
        $liveId = isset($live['id']) ? (int)$live['id'] : null;
        $newest = $latest ? (int)$latest['id'] : null;
        $edits = Revisions::workingChanged();
        // after a restore the database can be older than what is live: nothing waits for install.sh then
        $behind = $liveId !== null && $newest !== null && $liveId > $newest;
        $ready = $newest !== null && $liveId !== $newest && !$behind;
        if ($behind) $lines = ["The database is older than the live configuration: revision $liveId is live, the newest revision here is $newest. An admin can load the live configuration as working copy on Changes."];
        elseif ($ready) $lines = array_merge(["Revision $newest is ready. " . self::NEXT_READY], $edits ? ['More edits are not marked ready yet.'] : []);
        elseif ($edits) $lines = ['Edits are not marked Ready to apply yet.'];
        else $lines = ['Everything is applied.'];
        return [$live, $latest, ['live_revision' => $liveId, 'newest_revision' => $newest, 'edits' => $edits, 'ready' => $ready,
            'database_behind' => $behind, 'lines' => $lines, 'summary' => implode(' ', $lines)]];
    }

    /** Who changed each item of the working copy, and when: from its row, or for a removal (and a CA) from the audit log since $since. */
    private static function stamp(array $items, ?string $since): array
    {
        $table = ['site' => 'sites', 'backend' => 'backends', 'signin_provider' => 'oauth_providers'];
        $actions = ['site' => ['site.delete'], 'backend' => ['backend.delete'], 'signin_provider' => ['signin.delete'],
            'trusted_ca' => ['ca.create', 'ca.import', 'ca.trust', 'ca.delete']];
        $prefix = ['site' => 'site', 'backend' => 'backend', 'signin_provider' => 'provider', 'trusted_ca' => 'ca'];
        foreach ($items as &$it) {
            if ($it['kind'] === 'setting') $r = DB::one("SELECT updated_by AS by, updated_at AS at FROM settings WHERE key = 'global'");
            elseif ($it['op'] !== 'remove' && isset($table[$it['kind']])) $r = DB::one("SELECT updated_by AS by, updated_at AS at FROM {$table[$it['kind']]} WHERE id = ?", [$it['id']]);
            else {
                $p = $prefix[$it['kind']];
                $r = DB::one('SELECT actor AS by, at FROM audit_log WHERE action IN (SELECT jsonb_array_elements_text(?::jsonb))
                              AND object IN (SELECT jsonb_array_elements_text(?::jsonb))' . ($since ? ' AND at >= ?::timestamptz' : '') . ' ORDER BY at DESC LIMIT 1',
                    array_merge([$actions[$it['kind']], ["$p:{$it['name']}", "$p:{$it['id']}"]], $since ? [$since] : []));
            }
            $by = $r['by'] ?? null;
            $it += ['changed_by' => $by, 'changed_at' => self::iso($r['at'] ?? null), 'via_mcp' => $by !== null && str_ends_with($by, ' (MCP)')];
        }
        unset($it);
        return $items;
    }

    /** Does an item of a revision concern the object (history filter)? */
    private static function concerns(array $it, string $object, array $old, array $new): bool
    {
        if ($object === 'settings' || $it['kind'] === 'setting') return $object === 'settings' && $it['kind'] === 'setting';
        if ($it['id'] === $object || $it['name'] === $object) return true;
        $list = ['site' => 'sites', 'backend' => 'backends', 'signin_provider' => 'providers', 'trusted_ca' => 'cas'][$it['kind']];
        foreach ([$old, $new] as $d) foreach ($d[$list] ?? [] as $x) {
            if (($x['id'] ?? null) === $it['id'] && (($x['name'] ?? null) === $object || in_array(strtolower($object), $x['hosts'] ?? [], true))) return true;
        }
        return false;
    }

    private static function rev(array $r): array
    {
        return ['id' => (int)$r['id'], 'author' => $r['author'], 'message' => $r['message'], 'created_at' => self::iso($r['created_at'])];
    }

    /** A database time as ISO 8601 in UTC. */
    private static function iso(?string $t): ?string
    {
        return $t === null ? null : (new DateTimeImmutable($t))->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d\TH:i:s\Z');
    }
}
